package sandbox

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/guestdebug"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
)

const (
	defaultGuestReadLimit = 32 << 10
	maxGuestCommand       = 16 << 10
	MaxGuestStagedBytes   = 64 << 20
)

// GuestExclusionStatus reports the debug staging exclusion after verification.
type GuestExclusionStatus struct {
	Path    string `json:"path"`
	Present bool   `json:"present"`
	Added   bool   `json:"added"`
}

// GuestExecResult is one bounded command result.
type GuestExecResult struct {
	ExitCode  int    `json:"exit_code"`
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
	Duration  int64  `json:"duration_ms"`
}

// GuestRunner is the sandbox guest command and file surface. The debugger
// worker is the only role that receives it.
type GuestRunner interface {
	Exec(ctx context.Context, command string, timeout time.Duration) (GuestExecResult, error)
	ReadFile(ctx context.Context, path string, offset, limit int64) ([]byte, error)
	EnsureExclusion(ctx context.Context) (GuestExclusionStatus, error)
	Close() error
}

type GuestSSH struct {
	cfg GuestSSHConfig

	conn atomic.Pointer[ssh.Client]
}

func NewGuestSSH(cfg GuestSSHConfig, storeRoot string) (*GuestSSH, error) {
	if err := cfg.Normalize(storeRoot); err != nil {
		return nil, err
	}
	return &GuestSSH{cfg: cfg}, nil
}

func NewGuestSSHUnchecked(cfg GuestSSHConfig) *GuestSSH {
	return &GuestSSH{cfg: cfg}
}

func (g *GuestSSH) Close() error {
	conn := g.conn.Swap(nil)
	if conn == nil {
		return nil
	}
	return conn.Close()
}

// dropConn forgets a broken connection so the next call reconnects.
func (g *GuestSSH) dropConn() {
	if conn := g.conn.Swap(nil); conn != nil {
		_ = conn.Close()
	}
}

// client reconnects lazily. The connection is published atomically, so
// dialing, the handshake (which includes host-key file I/O), and closing never
// hold a lock.
func (g *GuestSSH) client(ctx context.Context) (*ssh.Client, error) {
	if existing := g.conn.Load(); existing != nil {
		return existing, nil
	}
	key, err := os.ReadFile(g.cfg.KeyPath)
	if err != nil {
		return nil, fmt.Errorf("read guest SSH key: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("parse guest SSH key: %w", err)
	}
	config := &ssh.ClientConfig{
		User:    g.cfg.User,
		Auth:    []ssh.AuthMethod{ssh.PublicKeys(signer)},
		Timeout: g.cfg.Timeout,
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			return g.verifyHostKey(key)
		},
	}
	dialer := &net.Dialer{Timeout: g.cfg.Timeout}
	conn, err := dialer.DialContext(ctx, "tcp", g.cfg.Addr())
	if err != nil {
		return nil, fmt.Errorf("dial guest %s: %w", g.cfg.Addr(), err)
	}
	clientConn, chans, reqs, err := ssh.NewClientConn(conn, g.cfg.Addr(), config)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("guest SSH handshake: %w", err)
	}
	client := ssh.NewClient(clientConn, chans, reqs)
	if g.conn.CompareAndSwap(nil, client) {
		return client, nil
	}
	current := g.conn.Load()
	_ = client.Close()
	if current == nil {
		return nil, fmt.Errorf("guest SSH connection closed during handshake")
	}
	return current, nil
}

// verifyHostKey enforces a pinned fingerprint or a TOFU record. The first
// connection writes the fingerprint; a later mismatch fails closed.
func (g *GuestSSH) verifyHostKey(key ssh.PublicKey) error {
	if g.cfg.Insecure {
		return nil
	}
	fingerprint := ssh.FingerprintSHA256(key)
	if g.cfg.Fingerprint != "" {
		if subtle.ConstantTimeCompare([]byte(fingerprint), []byte(g.cfg.Fingerprint)) != 1 {
			return fmt.Errorf("guest host key %s does not match the pinned fingerprint", fingerprint)
		}
		return nil
	}
	known, err := g.knownHostKey()
	if err != nil {
		return err
	}
	if known == "" {
		return g.rememberHostKey(fingerprint)
	}
	if known != fingerprint {
		return fmt.Errorf("guest host key changed: recorded %s, got %s", known, fingerprint)
	}
	return nil
}

func (g *GuestSSH) knownHostKey() (string, error) {
	data, err := os.ReadFile(g.cfg.KnownHostsPath)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read guest known hosts: %w", err)
	}
	target := g.cfg.Addr()
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == target {
			return fields[1], nil
		}
	}
	return "", nil
}

func (g *GuestSSH) rememberHostKey(fingerprint string) error {
	if err := os.MkdirAll(filepath.Dir(g.cfg.KnownHostsPath), 0o700); err != nil {
		return fmt.Errorf("create guest known-hosts directory: %w", err)
	}
	line := g.cfg.Addr() + " " + fingerprint + "\n"
	file, err := os.OpenFile(g.cfg.KnownHostsPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open guest known hosts: %w", err)
	}
	defer func() { _ = file.Close() }()
	if _, err := file.WriteString(line); err != nil {
		return fmt.Errorf("record guest host key: %w", err)
	}
	return file.Sync()
}

func (g *GuestSSH) Exec(ctx context.Context, command string, timeout time.Duration) (GuestExecResult, error) {
	return g.exec(ctx, command, timeout)
}

// exec is the single command path. Commands run inside the PID-namespaced
// sandbox guest; the only host-side credential is the SSH key.
func (g *GuestSSH) exec(ctx context.Context, command string, timeout time.Duration) (GuestExecResult, error) {
	command = strings.TrimSpace(command)
	if command == "" {
		return GuestExecResult{}, fmt.Errorf("guest command is empty")
	}
	if len(command) > maxGuestCommand {
		return GuestExecResult{}, fmt.Errorf("guest command exceeds %d bytes", maxGuestCommand)
	}
	if timeout <= 0 {
		timeout = g.cfg.Timeout
	}
	commandCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	client, err := g.client(commandCtx)
	if err != nil {
		return GuestExecResult{}, err
	}
	session, err := client.NewSession()
	if err != nil {
		g.dropConn()
		return GuestExecResult{}, fmt.Errorf("open guest session: %w", err)
	}
	defer func() { _ = session.Close() }()
	stdout := &limitedWriter{limit: g.cfg.MaxOutput}
	stderr := &limitedWriter{limit: g.cfg.MaxOutput / 4}
	session.Stdout = stdout
	session.Stderr = stderr
	started := time.Now()
	done := make(chan error, 1)
	remoteCommand := command
	if g.cfg.Platform == model.PlatformWindows {
		remoteCommand = guestdebug.WindowsCommand(command)
	} else {
		remoteCommand = "bash -lc " + guestdebug.ShellQuote(command)
	}
	go func() {
		done <- session.Run(remoteCommand)
	}()
	var runErr error
	select {
	case runErr = <-done:
	case <-commandCtx.Done():
		// Session.Close does not reliably terminate the remote process, so do
		// not wait for it. The buffered result channel lets the goroutine finish
		// without leaking.
		_ = session.Close()
		return GuestExecResult{}, fmt.Errorf("guest command timed out after %s", timeout)
	}
	result := GuestExecResult{
		Stdout:    sanitize.SanitizeText(stdout.String()),
		Stderr:    sanitize.SanitizeText(stderr.String()),
		Truncated: stdout.truncated || stderr.truncated,
		Duration:  time.Since(started).Milliseconds(),
	}
	if runErr != nil {
		var exit *ssh.ExitError
		if errors.As(runErr, &exit) {
			result.ExitCode = exit.ExitStatus()
			return result, nil
		}
		g.dropConn()
		return result, fmt.Errorf("guest command: %w", runErr)
	}
	return result, nil
}

func (g *GuestSSH) ReadFile(ctx context.Context, path string, offset, limit int64) ([]byte, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, fmt.Errorf("guest path is required")
	}
	if offset < 0 {
		return nil, fmt.Errorf("guest read offset is negative")
	}
	if limit <= 0 || limit > defaultGuestReadLimit {
		limit = defaultGuestReadLimit
	}
	var script string
	if g.cfg.Platform == model.PlatformWindows {
		script = fmt.Sprintf(`$p='%s'; $fs=[IO.File]::OpenRead($p); try { $fs.Seek(%d,'Begin') | Out-Null; $buf=New-Object byte[] %d; $n=$fs.Read($buf,0,%d) } finally { $fs.Close() }; [Convert]::ToBase64String($buf,0,$n)`,
			guestdebug.StringsQuote(path), offset, limit, limit)
	} else {
		script = fmt.Sprintf("dd if=%s bs=1 skip=%d count=%d 2>/dev/null | base64 -w0", guestdebug.ShellQuote(path), offset, limit)
	}
	result, err := g.Exec(ctx, script, 0)
	if err != nil {
		return nil, err
	}
	if result.ExitCode != 0 {
		return nil, fmt.Errorf("guest read failed: %s", model.ClipUTF8(result.Stderr, 400))
	}
	body := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, result.Stdout)
	data, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return nil, fmt.Errorf("decode guest file chunk: %w", err)
	}
	return data, nil
}

// limitedWriter keeps a bounded tail-free prefix of command output. A command
// that writes unbounded output is terminated by the timeout, not by memory.
type limitedWriter struct {
	buf       strings.Builder
	limit     int
	truncated bool
}

func (w *limitedWriter) Write(p []byte) (int, error) {
	original := len(p)
	if w.buf.Len() >= w.limit {
		w.truncated = true
		return original, nil
	}
	remaining := w.limit - w.buf.Len()
	if remaining < len(p) {
		w.buf.Write(p[:remaining])
		w.truncated = true
		return original, nil
	}
	w.buf.Write(p)
	return original, nil
}

func (w *limitedWriter) String() string { return w.buf.String() }

func (g *GuestSSH) EnsureExclusion(ctx context.Context) (GuestExclusionStatus, error) {
	path := g.cfg.StageDir()
	if g.cfg.Platform == model.PlatformLinux {
		script := fmt.Sprintf("mkdir -p -- %s && test -d %s", guestdebug.ShellQuote(path), guestdebug.ShellQuote(path))
		result, err := g.exec(ctx, script, 0)
		if err != nil {
			return GuestExclusionStatus{Path: path}, err
		}
		if result.ExitCode != 0 {
			return GuestExclusionStatus{Path: path}, fmt.Errorf("create guest staging directory: %s", model.ClipUTF8(result.Stderr, 400))
		}
		return GuestExclusionStatus{Path: path, Present: true}, nil
	}
	script := fmt.Sprintf(`$p='%s'; if (-not (Test-Path -LiteralPath $p)) { New-Item -ItemType Directory -Force -Path $p | Out-Null }; $before=@((Get-MpPreference).ExclusionPath); $present=($before -contains $p); $added=$false; if (-not $present) { Add-MpPreference -ExclusionPath $p -ErrorAction Stop; $added=$true; $present=@((Get-MpPreference).ExclusionPath) -contains $p }; [pscustomobject]@{path=$p;present=$present;added=$added} | ConvertTo-Json -Compress`, guestdebug.StringsQuote(path))
	result, err := g.exec(ctx, script, 0)
	if err != nil {
		return GuestExclusionStatus{Path: path}, err
	}
	if result.ExitCode != 0 {
		return GuestExclusionStatus{Path: path}, fmt.Errorf("verify guest exclusion: %s", model.ClipUTF8(result.Stderr, 400))
	}
	var status GuestExclusionStatus
	if err := json.Unmarshal([]byte(strings.TrimSpace(result.Stdout)), &status); err != nil {
		return GuestExclusionStatus{Path: path}, fmt.Errorf("decode exclusion status: %w", err)
	}
	if !status.Present {
		return status, fmt.Errorf("guest exclusion %s is not present after the update", path)
	}
	return status, nil
}

// --- tool -----------------------------------------------------------------

type GuestDebugRun struct {
	Artifact   string `json:"artifact"`
	GuestPath  string `json:"guest_path"`
	SHA256     string `json:"sha256"`
	Command    string `json:"command"`
	Started    bool   `json:"started"`
	Exited     bool   `json:"exited"`
	ExitCode   int    `json:"exit_code"`
	PID        int    `json:"pid,omitempty"`
	Output     string `json:"output,omitempty"`
	DurationMS int64  `json:"duration_ms"`
}

// GuestDebugRunner is the optional guest surface for staging and launching one
// host artifact. It stays optional so lighter GuestRunner fakes keep working.
type GuestDebugRunner interface {
	DebugRun(ctx context.Context, localPath string) (GuestDebugRun, error)
}

func (g *GuestSSH) stageGuestFile(ctx context.Context, localPath, remotePath string) error {
	file, err := os.Open(localPath)
	if err != nil {
		return fmt.Errorf("open artifact: %w", err)
	}
	defer func() { _ = file.Close() }()
	platform := g.cfg.Platform
	if platform == "" {
		platform = guestdebug.PlatformWindows
	}
	script, err := guestdebug.UploadScript(remotePath, platform)
	if err != nil {
		return err
	}
	command := script
	if platform == guestdebug.PlatformWindows {
		command = guestdebug.WindowsCommand(script)
	}
	timeout := g.cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultGuestSSHTimeout
	}
	commandCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	client, err := g.client(commandCtx)
	if err != nil {
		return err
	}
	session, err := client.NewSession()
	if err != nil {
		g.dropConn()
		return fmt.Errorf("open guest session: %w", err)
	}
	defer func() { _ = session.Close() }()
	stderr := &limitedWriter{limit: g.cfg.MaxOutput / 4}
	session.Stderr = stderr
	reader, writer := io.Pipe()
	session.Stdin = reader
	go func() {
		encoder := base64.NewEncoder(base64.StdEncoding, writer)
		_, copyErr := io.Copy(encoder, file)
		if closeErr := encoder.Close(); copyErr == nil {
			copyErr = closeErr
		}
		_ = writer.CloseWithError(copyErr)
	}()
	done := make(chan error, 1)
	go func() { done <- session.Run(command) }()
	var runErr error
	select {
	case runErr = <-done:
	case <-commandCtx.Done():
		_ = reader.Close()
		_ = session.Close()
		return fmt.Errorf("guest artifact upload timed out after %s", timeout)
	}
	_ = reader.Close()
	if runErr != nil {
		var exit *ssh.ExitError
		if errors.As(runErr, &exit) {
			return fmt.Errorf("guest artifact upload failed (%d): %s", exit.ExitStatus(), model.ClipUTF8(stderr.String(), 400))
		}
		g.dropConn()
		return fmt.Errorf("guest artifact upload: %w", runErr)
	}
	return nil
}

// DebugRun uploads the local artifact into the guest exclusion directory and
// launches it there with a bounded wait.
func (g *GuestSSH) DebugRun(ctx context.Context, localPath string) (GuestDebugRun, error) {
	info, err := os.Lstat(localPath)
	if err != nil {
		return GuestDebugRun{}, fmt.Errorf("stat artifact: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return GuestDebugRun{}, fmt.Errorf("artifact must be a regular file")
	}
	if info.Size() <= 0 || info.Size() > MaxGuestStagedBytes {
		return GuestDebugRun{}, fmt.Errorf("artifact size %d is out of bounds", info.Size())
	}
	digest, err := model.FileDigest(localPath)
	if err != nil {
		return GuestDebugRun{}, fmt.Errorf("hash artifact: %w", err)
	}
	platform := g.cfg.Platform
	if platform == "" {
		platform = guestdebug.PlatformWindows
	}
	stageDir := g.cfg.StageDir()
	remotePath, err := guestdebug.RemotePath(stageDir, guestdebug.StagedName(localPath, digest, platform), platform)
	if err != nil {
		return GuestDebugRun{}, err
	}
	if _, err := g.EnsureExclusion(ctx); err != nil {
		return GuestDebugRun{}, fmt.Errorf("prepare guest exclusion: %w", err)
	}
	started := time.Now()
	if err := g.stageGuestFile(ctx, localPath, remotePath); err != nil {
		return GuestDebugRun{}, err
	}
	var (
		script string
		result GuestExecResult
		state  guestdebug.RunState
	)
	if platform == guestdebug.PlatformWindows {
		script = guestdebug.WindowsRunScript(remotePath, stageDir)
		result, err = g.Exec(ctx, script, 20*time.Second)
		if err == nil {
			state, err = guestdebug.ParseWindowsRun(result.Stdout)
		}
	} else {
		script = guestdebug.LinuxRunCommand(remotePath, stageDir)
		result, err = g.Exec(ctx, script, 20*time.Second)
		if err == nil {
			state, err = guestdebug.ParseLinuxRun(result.Stdout)
		}
	}
	if err != nil {
		return GuestDebugRun{}, err
	}
	return GuestDebugRun{
		Artifact:   localPath,
		GuestPath:  remotePath,
		SHA256:     digest,
		Command:    script,
		Started:    state.Started,
		Exited:     state.Exited,
		ExitCode:   state.ExitCode,
		PID:        state.PID,
		Output:     model.ClipUTF8(state.Output, 4000),
		DurationMS: time.Since(started).Milliseconds(),
	}, nil
}

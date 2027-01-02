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
	"sync"
	"sync/atomic"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
)

const (
	defaultGuestReadLimit = 32 << 10
	maxGuestCommand       = 16 << 10
	MaxGuestStagedBytes   = 64 << 20
)

// model.GuestExclusionStatus reports the debug staging exclusion after verification.

type GuestSSH struct {
	cfg model.GuestSSHConfig

	conn atomic.Pointer[ssh.Client]
}

func NewGuestSSH(cfg model.GuestSSHConfig, storeRoot string) (*GuestSSH, error) {
	if err := cfg.Normalize(storeRoot); err != nil {
		return nil, err
	}
	return &GuestSSH{cfg: cfg}, nil
}

func NewGuestSSHUnchecked(cfg model.GuestSSHConfig) *GuestSSH {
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

// connect dials a fresh SSH connection with the configured credentials and
// pinned host-key policy, bounding both TCP dial and SSH handshake with ctx.
func (g *GuestSSH) connect(ctx context.Context) (*ssh.Client, error) {
	key, err := os.ReadFile(g.cfg.KeyPath)
	if err != nil {
		return nil, fmt.Errorf("read guest SSH key: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("parse guest SSH key: %w", err)
	}
	timeout := g.cfg.Timeout
	if timeout <= 0 {
		timeout = model.DefaultGuestSSHTimeout
	}
	config := &ssh.ClientConfig{
		User:    g.cfg.User,
		Auth:    []ssh.AuthMethod{ssh.PublicKeys(signer)},
		Timeout: timeout,
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			return g.verifyHostKey(key)
		},
	}
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", g.cfg.Addr())
	if err != nil {
		return nil, fmt.Errorf("dial guest %s: %w", g.cfg.Addr(), err)
	}
	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		deadline = time.Now().Add(timeout)
	}
	_ = conn.SetDeadline(deadline)
	handshakeDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-handshakeDone:
		}
	}()
	clientConn, chans, reqs, err := ssh.NewClientConn(conn, g.cfg.Addr(), config)
	close(handshakeDone)
	if err != nil {
		_ = conn.Close()
		if ctx.Err() != nil {
			return nil, fmt.Errorf("guest SSH handshake: %w", ctx.Err())
		}
		return nil, fmt.Errorf("guest SSH handshake: %w", err)
	}
	_ = conn.SetDeadline(time.Time{})
	return ssh.NewClient(clientConn, chans, reqs), nil
}

// client reconnects lazily. The connection is published atomically, so
// dialing, the handshake (which includes host-key file I/O), and closing never
// hold a lock.
func (g *GuestSSH) client(ctx context.Context) (*ssh.Client, error) {
	if existing := g.conn.Load(); existing != nil {
		return existing, nil
	}
	client, err := g.connect(ctx)
	if err != nil {
		return nil, err
	}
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

func (g *GuestSSH) Exec(ctx context.Context, command string, timeout time.Duration) (model.GuestExecResult, error) {
	return g.exec(ctx, command, timeout)
}

// exec is the single command path. Commands run inside the PID-namespaced
// sandbox guest; the only host-side credential is the SSH key.
func (g *GuestSSH) exec(ctx context.Context, command string, timeout time.Duration) (model.GuestExecResult, error) {
	command = strings.TrimSpace(command)
	if command == "" {
		return model.GuestExecResult{}, fmt.Errorf("guest command is empty")
	}
	if len(command) > maxGuestCommand {
		return model.GuestExecResult{}, fmt.Errorf("guest command exceeds %d bytes", maxGuestCommand)
	}
	if timeout <= 0 {
		timeout = g.cfg.Timeout
	}
	commandCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	client, err := g.client(commandCtx)
	if err != nil {
		return model.GuestExecResult{}, err
	}
	session, err := client.NewSession()
	if err != nil {
		g.dropConn()
		return model.GuestExecResult{}, fmt.Errorf("open guest session: %w", err)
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
		remoteCommand = WindowsCommand(command)
	} else {
		remoteCommand = "bash -lc " + ShellQuote(command)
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
		return model.GuestExecResult{}, fmt.Errorf("guest command timed out after %s", timeout)
	}
	result := model.GuestExecResult{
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
			StringsQuote(path), offset, limit, limit)
	} else {
		script = fmt.Sprintf("dd if=%s bs=1 skip=%d count=%d 2>/dev/null | base64 -w0", ShellQuote(path), offset, limit)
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

func (g *GuestSSH) EnsureExclusion(ctx context.Context) (model.GuestExclusionStatus, error) {
	path := g.cfg.StageDir()
	if g.cfg.Platform == model.PlatformLinux {
		script := fmt.Sprintf("mkdir -p -- %s && test -d %s", ShellQuote(path), ShellQuote(path))
		result, err := g.exec(ctx, script, 0)
		if err != nil {
			return model.GuestExclusionStatus{Path: path}, err
		}
		if result.ExitCode != 0 {
			return model.GuestExclusionStatus{Path: path}, fmt.Errorf("create guest staging directory: %s", model.ClipUTF8(result.Stderr, 400))
		}
		return model.GuestExclusionStatus{Path: path, Present: true}, nil
	}
	script := fmt.Sprintf(`$p='%s'; if (-not (Test-Path -LiteralPath $p)) { New-Item -ItemType Directory -Force -Path $p | Out-Null }; $before=@((Get-MpPreference).ExclusionPath); $present=($before -contains $p); $added=$false; if (-not $present) { Add-MpPreference -ExclusionPath $p -ErrorAction Stop; $added=$true; $present=@((Get-MpPreference).ExclusionPath) -contains $p }; [pscustomobject]@{path=$p;present=$present;added=$added} | ConvertTo-Json -Compress`, StringsQuote(path))
	result, err := g.exec(ctx, script, 0)
	if err != nil {
		return model.GuestExclusionStatus{Path: path}, err
	}
	if result.ExitCode != 0 {
		return model.GuestExclusionStatus{Path: path}, fmt.Errorf("verify guest exclusion: %s", model.ClipUTF8(result.Stderr, 400))
	}
	var status model.GuestExclusionStatus
	if err := json.Unmarshal([]byte(strings.TrimSpace(result.Stdout)), &status); err != nil {
		return model.GuestExclusionStatus{Path: path}, fmt.Errorf("decode exclusion status: %w", err)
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
	Mode       string `json:"mode,omitempty"`
	Command    string `json:"command"`
	Started    bool   `json:"started"`
	Exited     bool   `json:"exited"`
	ExitCode   int    `json:"exit_code"`
	PID        int    `json:"pid,omitempty"`
	DumpPath   string `json:"dump_path,omitempty"`
	Output     string `json:"output,omitempty"`
	DurationMS int64  `json:"duration_ms"`
}

// GuestDumpAnalysis is the result of one offline post-mortem dump analysis.
type GuestDumpAnalysis struct {
	DumpPath   string `json:"dump_path"`
	Tool       string `json:"tool"`
	Command    string `json:"command"`
	ExitCode   int    `json:"exit_code"`
	Output     string `json:"output,omitempty"`
	DurationMS int64  `json:"duration_ms"`
}

// GuestDumpAnalyzer analyzes an existing crash dump offline (cdb -z / gdb -c).
type GuestDumpAnalyzer interface {
	AnalyzeDump(ctx context.Context, dumpPath, commands string, timeout time.Duration) (GuestDumpAnalysis, error)
}

// GuestDebugRunOptions selects how DebugRun launches the staged artifact.
type GuestDebugRunOptions struct {
	Mode             string
	DebuggerCommands string
	Timeout          time.Duration
}

// GuestDebugRunner is the optional guest surface for staging and launching one
// host artifact. It stays optional so lighter model.GuestRunner fakes keep working.
type GuestDebugRunner interface {
	DebugRun(ctx context.Context, localPath string) (GuestDebugRun, error)
}

// GuestDebugTraceRunner is the optional guest surface for launching one host
// artifact under a tracked mode (normal run or cdb/gdb crash trace).
type GuestDebugTraceRunner interface {
	DebugRunWithOptions(ctx context.Context, localPath string, opts GuestDebugRunOptions) (GuestDebugRun, error)
}

// GuestDebugCleaner is the optional guest surface for terminating prior
// tracked sample processes and clearing stale staged binaries.
type GuestDebugCleaner interface {
	CleanDebugStage(ctx context.Context, pids []int, removeArtifacts bool) error
}

func (g *GuestSSH) stageGuestFile(ctx context.Context, localPath, remotePath string) error {
	_, err := g.UploadFile(ctx, localPath, remotePath)
	return err
}

// guestSFTPPath converts a guest-native path into the POSIX-style path the
// Windows OpenSSH SFTP server expects, for example C:\dir\file becomes
// /C:/dir/file.
func guestSFTPPath(path, platform string) string {
	path = strings.TrimSpace(path)
	if platform == PlatformLinux {
		return path
	}
	path = strings.ReplaceAll(path, `\`, "/")
	if len(path) >= 2 && path[1] == ':' && path[0] != '/' {
		path = "/" + path
	}
	return path
}

func isASCIILetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// ValidateGuestTransferPath enforces platform-appropriate absolute file paths
// with no traversal segments, control characters, UNC shares, or bare roots.
func ValidateGuestTransferPath(path, platform string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return fmt.Errorf("guest path is empty")
	}
	if strings.ContainsAny(path, "\x00\r\n") {
		return fmt.Errorf("guest path contains control characters")
	}
	if len(path) > 4096 {
		return fmt.Errorf("guest path is too long")
	}
	if model.HasTraversalPath(path) {
		return fmt.Errorf("guest path must not contain traversal segments")
	}
	if platform == PlatformLinux {
		if !strings.HasPrefix(path, "/") || strings.Contains(path, `\`) {
			return fmt.Errorf("guest path must be an absolute Linux path")
		}
		if path == "/" || strings.HasSuffix(path, "/") {
			return fmt.Errorf("guest path must name a file, not a directory")
		}
		return nil
	}
	if strings.HasPrefix(path, `\\`) || strings.HasPrefix(path, "//") {
		return fmt.Errorf("guest path must not be a UNC path")
	}
	if strings.Contains(path, "/") && strings.Contains(path, `\`) {
		return fmt.Errorf("guest path must not use mixed path separators")
	}
	norm := strings.ReplaceAll(path, `\`, "/")
	if strings.HasPrefix(norm, "/") && len(norm) >= 3 && norm[2] == ':' {
		norm = norm[1:]
	}
	if len(norm) < 4 || !isASCIILetter(norm[0]) || norm[1:3] != ":/" {
		return fmt.Errorf("guest path must be an absolute Windows file path")
	}
	if strings.HasSuffix(norm, "/") {
		return fmt.Errorf("guest path must name a file, not a directory")
	}
	return nil
}

func guestSFTPContextError(parentCtx, commandCtx context.Context, op string, timeout time.Duration) error {
	if parentCtx.Err() != nil {
		return fmt.Errorf("guest SFTP %s cancelled: %w", op, parentCtx.Err())
	}
	if errors.Is(commandCtx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("guest SFTP %s timed out after %s: %w", op, timeout, context.DeadlineExceeded)
	}
	return fmt.Errorf("guest SFTP %s: %w", op, commandCtx.Err())
}

// withSFTP opens a dedicated SSH connection and SFTP session, runs fn, and
// closes both even when ctx expires.
func (g *GuestSSH) withSFTP(ctx context.Context, timeout time.Duration, fn func(*sftp.Client) error) error {
	if timeout <= 0 {
		timeout = g.cfg.Timeout
	}
	if timeout <= 0 {
		timeout = model.DefaultGuestSSHTimeout
	}
	commandCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	sshClient, err := g.connect(commandCtx)
	if err != nil {
		return err
	}
	type opened struct {
		client *sftp.Client
		err    error
	}
	openedCh := make(chan opened, 1)
	go func() {
		client, openErr := sftp.NewClient(sshClient)
		openedCh <- opened{client: client, err: openErr}
	}()
	var sftpClient *sftp.Client
	select {
	case result := <-openedCh:
		if result.err != nil {
			_ = sshClient.Close()
			if commandCtx.Err() != nil {
				return guestSFTPContextError(ctx, commandCtx, "open", timeout)
			}
			return fmt.Errorf("open guest SFTP: %w", result.err)
		}
		sftpClient = result.client
	case <-commandCtx.Done():
		_ = sshClient.Close()
		go func() {
			if result := <-openedCh; result.client != nil {
				_ = result.client.Close()
			}
		}()
		return guestSFTPContextError(ctx, commandCtx, "open", timeout)
	}
	done := make(chan struct{})
	var closeOnce sync.Once
	closeAll := func() {
		closeOnce.Do(func() {
			_ = sftpClient.Close()
			_ = sshClient.Close()
		})
	}
	go func() {
		select {
		case <-commandCtx.Done():
			closeAll()
		case <-done:
		}
	}()
	transferErr := fn(sftpClient)
	close(done)
	closeAll()
	if transferErr != nil {
		if commandCtx.Err() != nil {
			return guestSFTPContextError(ctx, commandCtx, "transfer", timeout)
		}
		return transferErr
	}
	if commandCtx.Err() != nil {
		return guestSFTPContextError(ctx, commandCtx, "transfer", timeout)
	}
	return nil
}

// UploadFile streams a local file to the guest over SFTP.
func (g *GuestSSH) UploadFile(ctx context.Context, localPath, guestPath string) (model.GuestFileTransfer, error) {
	localPath = strings.TrimSpace(localPath)
	if localPath == "" {
		return model.GuestFileTransfer{}, fmt.Errorf("local path is empty")
	}
	platform := g.cfg.Platform
	if platform == "" {
		platform = PlatformWindows
	}
	if err := ValidateGuestTransferPath(guestPath, platform); err != nil {
		return model.GuestFileTransfer{}, err
	}
	info, err := os.Lstat(localPath)
	if err != nil {
		return model.GuestFileTransfer{}, fmt.Errorf("stat local file: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return model.GuestFileTransfer{}, fmt.Errorf("local path must be a regular file")
	}
	if info.Size() < 0 || info.Size() > MaxGuestStagedBytes {
		return model.GuestFileTransfer{}, fmt.Errorf("local file size %d is out of bounds", info.Size())
	}
	remoteSFTPPath := guestSFTPPath(guestPath, platform)
	var written int64
	err = g.withSFTP(ctx, g.cfg.Timeout, func(client *sftp.Client) error {
		src, err := os.Open(localPath)
		if err != nil {
			return fmt.Errorf("open local file: %w", err)
		}
		defer func() { _ = src.Close() }()
		srcInfo, err := src.Stat()
		if err != nil {
			return fmt.Errorf("stat open local file: %w", err)
		}
		if !srcInfo.Mode().IsRegular() {
			return fmt.Errorf("local path must be a regular file")
		}
		if srcInfo.Size() < 0 || srcInfo.Size() > MaxGuestStagedBytes {
			return fmt.Errorf("local file size %d is out of bounds", srcInfo.Size())
		}
		dst, err := client.OpenFile(remoteSFTPPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
		if err != nil {
			return fmt.Errorf("open guest file: %w", err)
		}
		written, err = io.Copy(dst, io.LimitReader(src, MaxGuestStagedBytes+1))
		closeErr := dst.Close()
		if err != nil {
			_ = client.Remove(remoteSFTPPath)
			return fmt.Errorf("write guest file: %w", err)
		}
		if closeErr != nil {
			_ = client.Remove(remoteSFTPPath)
			return fmt.Errorf("close guest file: %w", closeErr)
		}
		if written > MaxGuestStagedBytes {
			_ = client.Remove(remoteSFTPPath)
			return fmt.Errorf("local file exceeds %d bytes", MaxGuestStagedBytes)
		}
		if platform == PlatformLinux {
			if chmodErr := client.Chmod(remoteSFTPPath, 0o700); chmodErr != nil {
				_ = client.Remove(remoteSFTPPath)
				return fmt.Errorf("set guest file mode: %w", chmodErr)
			}
		}
		return nil
	})
	if err != nil {
		return model.GuestFileTransfer{}, fmt.Errorf("upload guest file: %w", err)
	}
	return model.GuestFileTransfer{LocalPath: localPath, GuestPath: guestPath, Bytes: written}, nil
}

// DownloadFile streams a guest file to the host over SFTP.
func (g *GuestSSH) DownloadFile(ctx context.Context, guestPath, localPath string) (model.GuestFileTransfer, error) {
	localPath = strings.TrimSpace(localPath)
	if localPath == "" {
		return model.GuestFileTransfer{}, fmt.Errorf("local path is empty")
	}
	platform := g.cfg.Platform
	if platform == "" {
		platform = PlatformWindows
	}
	if err := ValidateGuestTransferPath(guestPath, platform); err != nil {
		return model.GuestFileTransfer{}, err
	}
	remoteSFTPPath := guestSFTPPath(guestPath, platform)
	dir := filepath.Dir(localPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return model.GuestFileTransfer{}, fmt.Errorf("create local download directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, "")
	if err != nil {
		return model.GuestFileTransfer{}, fmt.Errorf("create local temp file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	var written int64
	err = g.withSFTP(ctx, g.cfg.Timeout, func(client *sftp.Client) error {
		remote, err := client.Open(remoteSFTPPath)
		if err != nil {
			return fmt.Errorf("open guest file: %w", err)
		}
		defer func() { _ = remote.Close() }()
		remoteInfo, err := remote.Stat()
		if err != nil {
			return fmt.Errorf("stat guest file: %w", err)
		}
		if remoteInfo.IsDir() {
			return fmt.Errorf("guest path is a directory")
		}
		if remoteInfo.Mode()&os.ModeType != 0 {
			return fmt.Errorf("guest path must be a regular file")
		}
		if remoteInfo.Size() > MaxGuestStagedBytes {
			return fmt.Errorf("guest file exceeds %d bytes", MaxGuestStagedBytes)
		}
		written, err = io.Copy(tmp, io.LimitReader(remote, MaxGuestStagedBytes+1))
		if err != nil {
			return fmt.Errorf("read guest file: %w", err)
		}
		if written > MaxGuestStagedBytes {
			return fmt.Errorf("guest file exceeds %d bytes", MaxGuestStagedBytes)
		}
		if err := tmp.Sync(); err != nil {
			return fmt.Errorf("sync local file: %w", err)
		}
		return tmp.Close()
	})
	if err != nil {
		_ = tmp.Close()
		return model.GuestFileTransfer{}, fmt.Errorf("download guest file: %w", err)
	}
	if err := os.Rename(tmpName, localPath); err != nil {
		return model.GuestFileTransfer{}, fmt.Errorf("install local file: %w", err)
	}
	return model.GuestFileTransfer{LocalPath: localPath, GuestPath: guestPath, Bytes: written}, nil
}

// CleanDebugStage terminates any tracked PIDs and running sample-* processes
// on the guest, and optionally removes stale staged binaries from the debug
// exclusion directory.
func (g *GuestSSH) CleanDebugStage(ctx context.Context, pids []int, removeArtifacts bool) error {
	platform := g.cfg.Platform
	if platform == "" {
		platform = PlatformWindows
	}
	stageDir := g.cfg.StageDir()
	var cmd string
	if platform == PlatformWindows {
		cmd = WindowsCleanStageScript(stageDir, pids, removeArtifacts)
	} else {
		cmd = LinuxCleanStageCommand(stageDir, pids, removeArtifacts)
	}
	_, err := g.Exec(ctx, cmd, 15*time.Second)
	return err
}

// DebugRun uploads the local artifact into the guest exclusion directory and
// launches it there with a bounded wait.
func (g *GuestSSH) DebugRun(ctx context.Context, localPath string) (GuestDebugRun, error) {
	return g.DebugRunWithOptions(ctx, localPath, GuestDebugRunOptions{Mode: DebugRunModeRun})
}

// DebugRunWithOptions uploads the local artifact into the guest exclusion
// directory and launches it in either normal "run" mode or debugger "trace"
// mode (cdb on Windows, gdb on Linux).
func (g *GuestSSH) DebugRunWithOptions(ctx context.Context, localPath string, opts GuestDebugRunOptions) (GuestDebugRun, error) {
	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	if mode == "" {
		mode = DebugRunModeRun
	}
	if mode != DebugRunModeRun && mode != DebugRunModeTrace {
		return GuestDebugRun{}, fmt.Errorf("unsupported debug run mode %q (want %q or %q)", opts.Mode, DebugRunModeRun, DebugRunModeTrace)
	}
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
		platform = PlatformWindows
	}
	stageDir := g.cfg.StageDir()
	remotePath, err := RemotePath(stageDir, StagedName(localPath, digest, platform), platform)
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
		script      string
		recordedCmd string
		result      model.GuestExecResult
		state       RunState
		outputLimit = 4000
	)
	execTimeout := g.cfg.Timeout
	if execTimeout <= 0 {
		execTimeout = 20 * time.Second
	}
	if mode == DebugRunModeTrace {
		traceTimeout := NormalizeDebugTraceTimeout(opts.Timeout)
		if execTimeout < traceTimeout+15*time.Second {
			execTimeout = traceTimeout + 15*time.Second
		}
		cmds, cmdErr := NormalizeDebuggerCommands(platform, opts.DebuggerCommands)
		if cmdErr != nil {
			return GuestDebugRun{}, cmdErr
		}
		outputLimit = 32 << 10
		if platform == PlatformWindows {
			script = WindowsTraceScript(remotePath, stageDir, cmds, traceTimeout)
			recordedCmd = fmt.Sprintf("cdb.exe -o -g -G -c %q %s", cmds, remotePath)
			result, err = g.Exec(ctx, script, execTimeout)
			if err == nil {
				state, err = ParseWindowsRun(result.Stdout)
			}
		} else {
			script = LinuxTraceCommand(remotePath, stageDir, cmds, traceTimeout)
			recordedCmd = fmt.Sprintf("gdb -batch --args %s", remotePath)
			result, err = g.Exec(ctx, script, execTimeout)
			if err == nil {
				state, err = ParseLinuxRun(result.Stdout)
			}
		}
	} else {
		if platform == PlatformWindows {
			script = WindowsRunScript(remotePath, stageDir)
			recordedCmd = script
			result, err = g.Exec(ctx, script, execTimeout)
			if err == nil {
				state, err = ParseWindowsRun(result.Stdout)
			}
		} else {
			script = LinuxRunCommand(remotePath, stageDir)
			recordedCmd = script
			result, err = g.Exec(ctx, script, execTimeout)
			if err == nil {
				state, err = ParseLinuxRun(result.Stdout)
			}
		}
	}
	if err != nil {
		return GuestDebugRun{}, err
	}
	if state.Error != "" && !state.Started {
		return GuestDebugRun{}, fmt.Errorf("debug run %s: %s", mode, state.Error)
	}
	return GuestDebugRun{
		Artifact:   localPath,
		GuestPath:  remotePath,
		SHA256:     digest,
		Mode:       mode,
		Command:    recordedCmd,
		Started:    state.Started,
		Exited:     state.Exited,
		ExitCode:   state.ExitCode,
		PID:        state.PID,
		DumpPath:   state.DumpPath,
		Output:     model.ClipUTF8(state.Output, outputLimit),
		DurationMS: time.Since(started).Milliseconds(),
	}, nil
}

// AnalyzeDump runs cdb -z (Windows) or gdb -c (Linux) strictly against an
// existing crash dump file so it can never launch a live process.
func (g *GuestSSH) AnalyzeDump(ctx context.Context, dumpPath, commands string, timeout time.Duration) (GuestDumpAnalysis, error) {
	platform := g.cfg.Platform
	if platform == "" {
		platform = PlatformWindows
	}
	dumpPath = strings.TrimSpace(dumpPath)
	if err := ValidateGuestTransferPath(dumpPath, platform); err != nil {
		return GuestDumpAnalysis{}, err
	}
	cmds, err := NormalizeDumpCommands(platform, commands)
	if err != nil {
		return GuestDumpAnalysis{}, err
	}
	traceTimeout := NormalizeDebugTraceTimeout(timeout)
	execTimeout := g.cfg.Timeout
	if execTimeout < traceTimeout+15*time.Second {
		execTimeout = traceTimeout + 15*time.Second
	}
	stageDir := g.cfg.StageDir()
	started := time.Now()
	var (
		script      string
		recordedCmd string
		toolName    string
		result      model.GuestExecResult
		state       RunState
	)
	if platform == PlatformWindows {
		toolName = "cdb"
		script = WindowsDumpAnalyzeScript(dumpPath, stageDir, cmds, traceTimeout)
		recordedCmd = fmt.Sprintf("cdb.exe -z %s -c %q", dumpPath, cmds)
		result, err = g.Exec(ctx, script, execTimeout)
		if err == nil {
			state, err = ParseWindowsRun(result.Stdout)
		}
	} else {
		toolName = "gdb"
		script = LinuxDumpAnalyzeCommand(dumpPath, stageDir, cmds, traceTimeout)
		recordedCmd = fmt.Sprintf("gdb -batch -c %s", dumpPath)
		result, err = g.Exec(ctx, script, execTimeout)
		if err == nil {
			state, err = ParseLinuxRun(result.Stdout)
		}
	}
	if err != nil {
		return GuestDumpAnalysis{}, err
	}
	if state.Error != "" && !state.Started {
		return GuestDumpAnalysis{}, fmt.Errorf("analyze dump: %s", state.Error)
	}
	return GuestDumpAnalysis{
		DumpPath:   dumpPath,
		Tool:       toolName,
		Command:    recordedCmd,
		ExitCode:   state.ExitCode,
		Output:     model.ClipUTF8(state.Output, 32<<10),
		DurationMS: time.Since(started).Milliseconds(),
	}, nil
}

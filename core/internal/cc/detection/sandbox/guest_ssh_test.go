package sandbox

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/guestdebug"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

func TestPowershellEncodedRoundTrip(t *testing.T) {
	script := "Get-Process | Where-Object { $_.ProcessName -eq 'loader' }"
	decoded, err := base64.StdEncoding.DecodeString(guestdebug.PowershellEncoded(script))
	if err != nil {
		t.Fatal(err)
	}
	values := make([]uint16, 0, len(decoded)/2)
	for i := 0; i+1 < len(decoded); i += 2 {
		values = append(values, uint16(decoded[i])|uint16(decoded[i+1])<<8)
	}
	if got := string(utf16.Decode(values)); got != script {
		t.Fatalf("decoded = %q, want %q", got, script)
	}
}

func TestGuestSSHKeyPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not expose Unix permission bits")
	}
	key := filepath.Join(t.TempDir(), "guest_key")
	if err := os.WriteFile(key, []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(key, 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := GuestSSHConfig{Host: "127.0.0.1", User: "litterbox", KeyPath: key, ExcludePath: DefaultStageDir}
	if err := cfg.Normalize(t.TempDir()); err == nil {
		t.Fatal("a group/world-readable key was accepted")
	}
	if err := os.Chmod(key, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Normalize(t.TempDir()); err != nil {
		t.Fatalf("a 0600 key was rejected: %v", err)
	}
}

func TestValidateGuestExcludePath(t *testing.T) {
	for _, path := range []string{`C:\LitterBox\emp-debug`, `D:\stage`, `C:\LitterBox\Config`, `C:\LitterBox\Uploads`} {
		if err := ValidateExcludePath(path, model.PlatformWindows); err != nil {
			t.Fatalf("valid path rejected: %v", err)
		}
	}
	for _, path := range []string{
		`C:\`, `relative\stage`, `C:\Windows\System32\..\stage`, `C:\Stage` + "\x00",
	} {
		if err := ValidateExcludePath(path, model.PlatformWindows); err == nil {
			t.Fatalf("invalid path accepted: %q", path)
		}
	}
}

func TestGuestHostKeyTOFUAndPin(t *testing.T) {
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := ssh.FingerprintSHA256(key)
	known := filepath.Join(t.TempDir(), "known_hosts")
	g := &GuestSSH{cfg: GuestSSHConfig{
		Host: "127.0.0.1", Port: 2222, KnownHostsPath: known,
		ExcludePath: DefaultStageDir,
	}}
	if err := g.verifyHostKey(key); err != nil {
		t.Fatalf("first host key rejected: %v", err)
	}
	recorded, err := g.knownHostKey()
	if err != nil || recorded != fingerprint {
		t.Fatalf("recorded = %q err=%v, want %q", recorded, err, fingerprint)
	}
	if err := g.verifyHostKey(key); err != nil {
		t.Fatalf("recorded host key rejected: %v", err)
	}

	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := ssh.NewPublicKey(other)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.verifyHostKey(otherKey); err == nil {
		t.Fatal("a changed host key was accepted")
	}

	pinned := &GuestSSH{cfg: GuestSSHConfig{Fingerprint: "SHA256:wrong", KnownHostsPath: known}}
	if err := pinned.verifyHostKey(key); err == nil {
		t.Fatal("a pinned fingerprint mismatch was accepted")
	}
}

func TestLinuxGuestConfigStagingPath(t *testing.T) {
	key := filepath.Join(t.TempDir(), "guest_key")
	if err := os.WriteFile(key, []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := GuestSSHConfig{Platform: model.PlatformLinux, Host: "127.0.0.1", Port: 2223, User: "penguinbox", KeyPath: key}
	if err := cfg.Normalize(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if cfg.ExcludePath != DefaultLinuxStageDir {
		t.Fatalf("linux staging path = %q, want %q", cfg.ExcludePath, DefaultLinuxStageDir)
	}
	if err := ValidateExcludePath("/tmp/../etc", model.PlatformLinux); err == nil {
		t.Fatal("Linux traversal path accepted")
	}
	if err := ValidateExcludePath("relative", model.PlatformLinux); err == nil {
		t.Fatal("relative Linux staging path accepted")
	}
}

func TestValidateGuestTransferPathAndSFTPPath(t *testing.T) {
	valid := []struct {
		platform string
		path     string
		wantSFTP string
	}{
		{guestdebug.PlatformWindows, `C:\LitterBox\emp-debug\sample.exe`, `/C:/LitterBox/emp-debug/sample.exe`},
		{guestdebug.PlatformWindows, `D:/stage/out.log`, `/D:/stage/out.log`},
		{guestdebug.PlatformWindows, `/C:/LitterBox/emp-debug/sample.exe`, `/C:/LitterBox/emp-debug/sample.exe`},
		{guestdebug.PlatformLinux, `/tmp/emp3r0r-debug/sample`, `/tmp/emp3r0r-debug/sample`},
	}
	for _, tc := range valid {
		if err := ValidateGuestTransferPath(tc.path, tc.platform); err != nil {
			t.Fatalf("ValidateGuestTransferPath(%q, %q) unexpected error: %v", tc.path, tc.platform, err)
		}
		if got := guestSFTPPath(tc.path, tc.platform); got != tc.wantSFTP {
			t.Fatalf("guestSFTPPath(%q, %q) = %q, want %q", tc.path, tc.platform, got, tc.wantSFTP)
		}
	}

	invalid := []struct {
		platform string
		path     string
	}{
		{guestdebug.PlatformWindows, ""},
		{guestdebug.PlatformWindows, "sample.exe"},
		{guestdebug.PlatformWindows, `C:sample.exe`},
		{guestdebug.PlatformWindows, `C:\`},
		{guestdebug.PlatformWindows, `C:\LitterBox\emp-debug\`},
		{guestdebug.PlatformWindows, `\\attacker\share\file.exe`},
		{guestdebug.PlatformWindows, `//attacker/share/file.exe`},
		{guestdebug.PlatformWindows, `C:\LitterBox\..\Windows\evil.exe`},
		{guestdebug.PlatformWindows, `C:\LitterBox/mixed.exe`},
		{guestdebug.PlatformWindows, "/tmp/linux-file"},
		{guestdebug.PlatformWindows, "C:\\LitterBox\\bad\x00.exe"},
		{guestdebug.PlatformLinux, ""},
		{guestdebug.PlatformLinux, "relative/file"},
		{guestdebug.PlatformLinux, "/"},
		{guestdebug.PlatformLinux, "/tmp/dir/"},
		{guestdebug.PlatformLinux, "/tmp/../etc/passwd"},
		{guestdebug.PlatformLinux, `C:\LitterBox\sample.exe`},
		{guestdebug.PlatformLinux, "/tmp/bad\nname"},
	}
	for _, tc := range invalid {
		if err := ValidateGuestTransferPath(tc.path, tc.platform); err == nil {
			t.Fatalf("ValidateGuestTransferPath(%q, %q) = nil, want error", tc.path, tc.platform)
		}
	}
}

func startTestSFTPServer(t *testing.T, stallSFTP bool) (host string, port int, clientKeyPath, hostFingerprint string) {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	clientPub, clientPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshClientPub, err := ssh.NewPublicKey(clientPub)
	if err != nil {
		t.Fatal(err)
	}
	pemBlock, err := ssh.MarshalPrivateKey(clientPriv, "")
	if err != nil {
		t.Fatal(err)
	}
	clientKeyPath = filepath.Join(t.TempDir(), "guest_ed25519")
	if err := os.WriteFile(clientKeyPath, pem.EncodeToMemory(pemBlock), 0o600); err != nil {
		t.Fatal(err)
	}

	serverCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), sshClientPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unauthorized key")
		},
	}
	serverCfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			rawConn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				sConn, chans, reqs, err := ssh.NewServerConn(c, serverCfg)
				if err != nil {
					return
				}
				defer func() { _ = sConn.Close() }()
				go ssh.DiscardRequests(reqs)
				for newChan := range chans {
					if newChan.ChannelType() != "session" {
						_ = newChan.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, chReqs, err := newChan.Accept()
					if err != nil {
						continue
					}
					go func(channel ssh.Channel, requests <-chan *ssh.Request) {
						defer func() { _ = channel.Close() }()
						for req := range requests {
							if req.Type == "subsystem" && len(req.Payload) >= 4 && string(req.Payload[4:]) == "sftp" {
								_ = req.Reply(true, nil)
								if stallSFTP {
									_, _ = io.Copy(io.Discard, channel)
									return
								}
								srv, srvErr := sftp.NewServer(channel)
								if srvErr != nil {
									return
								}
								_ = srv.Serve()
								_ = srv.Close()
								return
							}
							if req.WantReply {
								_ = req.Reply(false, nil)
							}
						}
					}(ch, chReqs)
				}
			}(rawConn)
		}
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", tcpAddr.Port, clientKeyPath, ssh.FingerprintSHA256(hostSigner.PublicKey())
}

func TestGuestSSHUploadAndDownloadEndToEndSFTP(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX path SFTP end-to-end test runs on Linux")
	}
	host, port, keyPath, fp := startTestSFTPServer(t, false)
	storeRoot := t.TempDir()
	remoteDir := t.TempDir()

	g, err := NewGuestSSH(GuestSSHConfig{
		Platform:    model.PlatformLinux,
		Host:        host,
		Port:        port,
		User:        "penguinbox",
		KeyPath:     keyPath,
		Fingerprint: fp,
		ExcludePath: remoteDir,
		Timeout:     10 * time.Second,
	}, storeRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = g.Close() }()

	// Upload a local file over real SFTP and verify bytes + 0700 mode on Linux.
	payload := bytes.Repeat([]byte("ELF-SFTP-PAYLOAD-"), 4096)
	localSrc := filepath.Join(t.TempDir(), "sample.bin")
	if err := os.WriteFile(localSrc, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	remotePath := filepath.Join(remoteDir, "staged.bin")
	up, err := g.UploadFile(t.Context(), localSrc, remotePath)
	if err != nil {
		t.Fatalf("UploadFile: %v", err)
	}
	if up.Bytes != int64(len(payload)) || up.GuestPath != remotePath {
		t.Fatalf("UploadFile result = %+v, want %d bytes at %s", up, len(payload), remotePath)
	}
	gotRemote, err := os.ReadFile(remotePath)
	if err != nil || !bytes.Equal(gotRemote, payload) {
		t.Fatalf("uploaded remote bytes mismatch: len=%d err=%v", len(gotRemote), err)
	}
	info, err := os.Stat(remotePath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("uploaded Linux file mode = %o, want 0700", info.Mode().Perm())
	}

	// Download back into a nested directory that does not exist yet.
	localDst := filepath.Join(t.TempDir(), "nested", "dir", "downloaded.bin")
	down, err := g.DownloadFile(t.Context(), remotePath, localDst)
	if err != nil {
		t.Fatalf("DownloadFile: %v", err)
	}
	if down.Bytes != int64(len(payload)) || down.LocalPath != localDst {
		t.Fatalf("DownloadFile result = %+v", down)
	}
	gotLocal, err := os.ReadFile(localDst)
	if err != nil || !bytes.Equal(gotLocal, payload) {
		t.Fatalf("downloaded local bytes mismatch: len=%d err=%v", len(gotLocal), err)
	}

	// Downloading a directory fails immediately via remote Stat.
	if _, err := g.DownloadFile(t.Context(), remoteDir, filepath.Join(t.TempDir(), "dir.out")); err == nil || !strings.Contains(err.Error(), "directory") {
		t.Fatalf("DownloadFile(dir) = %v, want directory rejection", err)
	}

	// Uploading a symlink is rejected before transfer.
	linkPath := filepath.Join(t.TempDir(), "link.bin")
	if err := os.Symlink(localSrc, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := g.UploadFile(t.Context(), linkPath, filepath.Join(remoteDir, "link-out.bin")); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("UploadFile(symlink) = %v, want regular file rejection", err)
	}
}

func TestGuestSSHSFTPCancellationPreservesContextCanceled(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX path SFTP cancellation test runs on Linux")
	}

	t.Run("stalled SSH handshake respects ctx cancellation", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		accepted := make(chan struct{})
		go func() {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			close(accepted)
			defer func() { _ = conn.Close() }()
			_, _ = io.Copy(io.Discard, conn)
		}()

		_, clientPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pemBlock, err := ssh.MarshalPrivateKey(clientPriv, "")
		if err != nil {
			t.Fatal(err)
		}
		keyPath := filepath.Join(t.TempDir(), "k")
		if err := os.WriteFile(keyPath, pem.EncodeToMemory(pemBlock), 0o600); err != nil {
			t.Fatal(err)
		}
		localSrc := filepath.Join(t.TempDir(), "a.bin")
		if err := os.WriteFile(localSrc, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}

		tcpAddr := ln.Addr().(*net.TCPAddr)
		g := NewGuestSSHUnchecked(GuestSSHConfig{
			Platform: model.PlatformLinux,
			Host:     "127.0.0.1",
			Port:     tcpAddr.Port,
			User:     "u",
			KeyPath:  keyPath,
			Insecure: true,
			Timeout:  30 * time.Second,
		})
		ctx, cancel := context.WithCancel(t.Context())
		go func() {
			<-accepted
			time.Sleep(50 * time.Millisecond)
			cancel()
		}()
		_, err = g.UploadFile(ctx, localSrc, "/tmp/x.bin")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled handshake error = %v, want context.Canceled", err)
		}
	})

	t.Run("stalled SFTP subsystem respects ctx cancellation", func(t *testing.T) {
		host, port, keyPath, fp := startTestSFTPServer(t, true)
		g, err := NewGuestSSH(GuestSSHConfig{
			Platform:    model.PlatformLinux,
			Host:        host,
			Port:        port,
			User:        "penguinbox",
			KeyPath:     keyPath,
			Fingerprint: fp,
			ExcludePath: t.TempDir(),
			Timeout:     30 * time.Second,
		}, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = g.Close() }()

		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		go func() {
			time.Sleep(100 * time.Millisecond)
			cancel()
		}()
		_, err = g.DownloadFile(ctx, "/tmp/stalled.bin", filepath.Join(t.TempDir(), "out.bin"))
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled SFTP open error = %v, want context.Canceled", err)
		}
	})
}

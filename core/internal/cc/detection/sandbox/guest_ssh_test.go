package sandbox

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"unicode/utf16"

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

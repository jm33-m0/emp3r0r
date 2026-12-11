package modules

import (
	"bytes"
	"crypto/rc4"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/def"
)

// stagedLoaderModulesRoot resolves <repo>/core/modules relative to this test
// file. Named uniquely: the package already has windows-only helpers called
// modulesRootFromTest / findConfig in other test files.
func stagedLoaderModulesRoot(t *testing.T) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("unable to resolve caller path")
	}
	return filepath.Join(filepath.Dir(filepath.Dir(filepath.Dir(filepath.Dir(thisFile)))), "modules")
}

func stagedLoaderDir(t *testing.T) string {
	t.Helper()
	return filepath.Join(stagedLoaderModulesRoot(t), "loader_windows")
}

func stagedLoaderFindConfig(t *testing.T, configs []*def.ModuleConfig, name string) *def.ModuleConfig {
	t.Helper()
	for _, c := range configs {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("module %q not found in config.json", name)
	return nil
}

// stagedLoaderHostCC returns the first native C compiler on PATH, skipping the
// test when there is none (the pack helper is compiled with it).
func stagedLoaderHostCC(t *testing.T) string {
	t.Helper()
	for _, c := range []string{"cc", "gcc", "clang"} {
		if p, err := exec.LookPath(c); err == nil {
			return p
		}
	}
	t.Skip("loader_windows pack test: no host C compiler (cc/gcc/clang) in PATH")
	return ""
}

// TestSharedModuleDirsMirrored verifies that the shared payload directories are
// mirrored from the search dirs into the operator workspace, where buildable
// modules reference them via relative paths: bof_common/common as ../<dir> and
// c_agent as ../../c_agent (it lives outside the modules tree).
func TestSharedModuleDirsMirrored(t *testing.T) {
	searchDir, workspace := newWatchTestRoot(t)
	defer setTestModuleDirs(t, searchDir, workspace)()

	for _, dir := range []string{"bof_common", "common"} {
		if err := os.MkdirAll(filepath.Join(searchDir, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	marker := filepath.Join(searchDir, "common", "shared_marker.txt")
	if err := os.WriteFile(marker, []byte("shared-marker"), 0o644); err != nil {
		t.Fatal(err)
	}
	// loader_windows also pulls the SilentMoonwalk sources from common/smw; the
	// mirror must recurse into subdirectories for that to reach the workspace.
	smwMarker := filepath.Join(searchDir, "common", "smw", "smw.h")
	if err := os.MkdirAll(filepath.Dir(smwMarker), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(smwMarker, []byte("smw-marker"), 0o644); err != nil {
		t.Fatal(err)
	}
	// c_agent is a sibling of the modules search dir and must land next to the
	// workspace's modules/ directory.
	agentDir := filepath.Join(filepath.Dir(searchDir), "c_agent")
	if err := os.MkdirAll(agentDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(agentDir, "marker.txt"), []byte("agent-marker"), 0o644); err != nil {
		t.Fatal(err)
	}

	loadModFromDirs()

	for _, dir := range []string{"bof_common", "common"} {
		dst := filepath.Join(workspace, "modules", dir)
		st, err := os.Stat(dst)
		if err != nil || !st.IsDir() {
			t.Fatalf("shared dir %q was not mirrored into the workspace", dir)
		}
	}
	mirrored, err := os.ReadFile(filepath.Join(workspace, "modules", "common", "shared_marker.txt"))
	if err != nil || string(mirrored) != "shared-marker" {
		t.Fatalf("mirrored common/shared_marker.txt content mismatch: %q, %v", mirrored, err)
	}
	mirroredSmw, err := os.ReadFile(filepath.Join(workspace, "modules", "common", "smw", "smw.h"))
	if err != nil || string(mirroredSmw) != "smw-marker" {
		t.Fatalf("mirrored common/smw/smw.h content mismatch: %q, %v", mirroredSmw, err)
	}
	mirroredAgent, err := os.ReadFile(filepath.Join(workspace, "c_agent", "marker.txt"))
	if err != nil || string(mirroredAgent) != "agent-marker" {
		t.Fatalf("mirrored c_agent/marker.txt content mismatch: %q, %v", mirroredAgent, err)
	}

	// A workspace copy belongs to the operator: later loads must not refresh
	// (and overwrite) it from the install prefix.
	if err := os.WriteFile(marker, []byte("prefix-updated"), 0o644); err != nil {
		t.Fatal(err)
	}
	loadModFromDirs()
	kept, err := os.ReadFile(filepath.Join(workspace, "modules", "common", "shared_marker.txt"))
	if err != nil || string(kept) != "shared-marker" {
		t.Fatalf("workspace shared copy was overwritten: %q, %v", kept, err)
	}
}

// TestStagedLoaderSmwVendoredInSync locks the SilentMoonwalk sources vendored
// into modules/common/smw to the canonical core/lib/syscall/smw/csrc copy.
// loader_windows cannot depend on lib/ (it is not mirrored to the operator
// workspace), so the spoofer is duplicated; this test turns drift into a
// concrete failure instead of a stale spoofer at build time.
func TestStagedLoaderSmwVendoredInSync(t *testing.T) {
	coreRoot := filepath.Dir(stagedLoaderModulesRoot(t))
	src := filepath.Join(coreRoot, "lib", "syscall", "smw", "csrc")
	dst := filepath.Join(stagedLoaderModulesRoot(t), "common", "smw")

	for _, name := range []string{
		"Common.h", "Functions.h", "Spoof.h", "SilentMoonwalk.c", "DesyncSpoofer.asm",
	} {
		want, err := os.ReadFile(filepath.Join(src, name))
		if err != nil {
			t.Fatalf("read canonical %s: %v", name, err)
		}
		got, err := os.ReadFile(filepath.Join(dst, name))
		if err != nil {
			t.Fatalf("read vendored %s: %v", name, err)
		}
		if !bytes.Equal(want, got) {
			t.Errorf("vendored %s differs from core/lib/syscall/smw/csrc/%s; re-copy it", name, name)
		}
	}
}

// TestStagedLoaderConfigParse verifies the local module registry: it must be a
// local module driven by build.sh and expose the parameters operators use.
func TestStagedLoaderConfigParse(t *testing.T) {
	configs, err := readModConfigs(filepath.Join(stagedLoaderDir(t), "config.json"))
	if err != nil {
		t.Fatalf("readModConfigs: %v", err)
	}

	cfg := stagedLoaderFindConfig(t, configs, "loader_windows")
	if !cfg.IsLocal {
		t.Fatalf("loader_windows should be a local (C2-side) module, got IsLocal=%v", cfg.IsLocal)
	}
	if cfg.Build != "bash ./build.sh" {
		t.Fatalf("loader_windows build = %q, want %q", cfg.Build, "bash ./build.sh")
	}
	if !strings.EqualFold(cfg.Platform, "windows") {
		t.Fatalf("loader_windows platform = %q, want Windows", cfg.Platform)
	}

	mustOption := func(name string) *def.ModOption {
		t.Helper()
		opt := cfg.Options[name]
		if opt == nil {
			t.Fatalf("parameter %q missing from loader_windows config", name)
		}
		return opt
	}
	sc := mustOption("shellcode")
	if !sc.Required {
		t.Fatalf("shellcode parameter should be required")
	}
	proc := mustOption("process")
	if proc.Val != "dllhost.exe" {
		t.Fatalf("process default = %q, want dllhost.exe", proc.Val)
	}
	arch := mustOption("arch")
	if arch.Val != "x64" {
		t.Fatalf("arch default = %q, want x64", arch.Val)
	}
	if len(arch.Vals) != 2 || arch.Vals[0] != "x64" || arch.Vals[1] != "x86" {
		t.Fatalf("arch choices = %v, want [x64 x86]", arch.Vals)
	}

	// The build-time knobs the module exposes alongside the existing ones.
	format := mustOption("format")
	if format.Val != "exe" {
		t.Fatalf("format default = %q, want exe", format.Val)
	}
	if len(format.Vals) != 3 || format.Vals[0] != "exe" || format.Vals[1] != "dll" || format.Vals[2] != "service" {
		t.Fatalf("format choices = %v, want [exe dll service]", format.Vals)
	}
	inject := mustOption("inject")
	if inject.Val != "self" {
		t.Fatalf("inject default = %q, want self", inject.Val)
	}
	if len(inject.Vals) != 3 || inject.Vals[0] != "self" || inject.Vals[1] != "apc" || inject.Vals[2] != "ct" {
		t.Fatalf("inject choices = %v, want [self apc ct]", inject.Vals)
	}
	smw := mustOption("smw")
	if smw.Val != "on" {
		t.Fatalf("smw default = %q, want on", smw.Val)
	}
	if len(smw.Vals) != 2 || smw.Vals[0] != "on" || smw.Vals[1] != "off" {
		t.Fatalf("smw choices = %v, want [on off]", smw.Vals)
	}
	verifyMS := mustOption("verify-ms")
	if verifyMS.Val != "5000" {
		t.Fatalf("verify-ms default = %q, want 5000", verifyMS.Val)
	}
}

// TestStagedLoaderPackRC4RoundTrip builds the production RC4 pack helper with the
// host C compiler and checks it against the Go standard library's crypto/rc4
// as an independent reference: fixed-key ciphertext must match exactly, the
// Go decrypt must recover the original blob, and the random-key/invalid-key
// paths must behave.
func TestStagedLoaderPackRC4RoundTrip(t *testing.T) {
	cc := stagedLoaderHostCC(t)
	dir := stagedLoaderDir(t)
	tmp := t.TempDir()

	packExe := filepath.Join(tmp, "pack")
	if runtime.GOOS == "windows" {
		packExe += ".exe"
	}
	buildPack := exec.Command(cc, "-O2", "-Wall",
		"-I", "../../c_agent/include",
		"-I", "../../c_agent/src/pe_identity",
		"-o", packExe,
		"pack.c",
		"../../c_agent/src/pe_identity/pe_identity.c",
		"../../c_agent/src/freestanding/rc4.c")
	buildPack.Dir = dir
	if out, err := buildPack.CombinedOutput(); err != nil {
		t.Fatalf("compiling pack: %v\n%s", err, out)
	}

	// Deterministic pseudo-shellcode (pattern bytes are fine; this is not a
	// key). A 6 MB Donut blob would be wasteful here; 64 KiB covers stream
	// state carry-over across many KSA/PRGA rounds.
	plain := make([]byte, 1<<16)
	for i := range plain {
		plain[i] = byte((i*7 + 3) % 251)
	}
	plainPath := filepath.Join(tmp, "in.bin")
	if err := os.WriteFile(plainPath, plain, 0o600); err != nil {
		t.Fatalf("write plaintext: %v", err)
	}

	keyHex := "000102030405060708090a0b0c0d0e0f"
	key, err := hex.DecodeString(keyHex)
	if err != nil {
		t.Fatalf("decode key: %v", err)
	}
	payloadPath := filepath.Join(tmp, "payload.bin")
	keyPath := filepath.Join(tmp, "key.bin")

	if out, err := exec.Command(packExe, plainPath, payloadPath, keyPath, keyHex).
		CombinedOutput(); err != nil {
		t.Fatalf("pack encrypt: %v\n%s", err, out)
	}
	payload, err := os.ReadFile(payloadPath)
	if err != nil {
		t.Fatalf("read payload: %v", err)
	}
	if len(payload) != len(plain) {
		t.Fatalf("payload length = %d, want %d", len(payload), len(plain))
	}
	storedKey, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("read key: %v", err)
	}
	if !bytes.Equal(storedKey, key) {
		t.Fatalf("stored key = %x, want %x", storedKey, key)
	}

	// Ciphertext must match an independent RC4 implementation exactly.
	stream, err := rc4.NewCipher(key)
	if err != nil {
		t.Fatalf("rc4.NewCipher: %v", err)
	}
	want := make([]byte, len(plain))
	stream.XORKeyStream(want, plain)
	if !bytes.Equal(payload, want) {
		t.Fatalf("pack ciphertext differs from Go crypto/rc4 reference")
	}

	// Decryption round trip (RC4 is symmetric) must recover the input.
	back := make([]byte, len(payload))
	stream2, err := rc4.NewCipher(key)
	if err != nil {
		t.Fatalf("rc4.NewCipher: %v", err)
	}
	stream2.XORKeyStream(back, payload)
	if !bytes.Equal(back, plain) {
		t.Fatalf("decrypted payload differs from original plaintext")
	}

	// Random-key mode: a fresh 16-byte key file and different ciphertext.
	randPayload := filepath.Join(tmp, "rand_payload.bin")
	randKey := filepath.Join(tmp, "rand_key.bin")
	if out, err := exec.Command(packExe, plainPath, randPayload, randKey).
		CombinedOutput(); err != nil {
		t.Fatalf("pack random key: %v\n%s", err, out)
	}
	randKeyBytes, err := os.ReadFile(randKey)
	if err != nil {
		t.Fatalf("read random key: %v", err)
	}
	if len(randKeyBytes) != 16 {
		t.Fatalf("random key length = %d, want 16", len(randKeyBytes))
	}
	randPayloadBytes, err := os.ReadFile(randPayload)
	if err != nil {
		t.Fatalf("read random payload: %v", err)
	}
	if bytes.Equal(randPayloadBytes, payload) {
		t.Fatalf("random-key ciphertext must differ from the fixed-key one")
	}

	// Invalid key hex must be rejected.
	badPayload := filepath.Join(tmp, "bad_payload.bin")
	if out, err := exec.Command(packExe, plainPath, badPayload, randKey, "zznothex").
		CombinedOutput(); err == nil {
		t.Fatalf("pack accepted an invalid hex key:\n%s", out)
	}
}

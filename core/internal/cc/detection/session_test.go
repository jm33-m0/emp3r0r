package detection

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeTestModuleManifest(t *testing.T, dir, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(content), 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
}

func TestResolveLoopModule(t *testing.T) {
	winDir := t.TempDir()
	writeTestModuleManifest(t, winDir, `[{"name":"loader_windows","build":"bash ./build.sh","is_local":true,"detection":true,"platform":"Windows"}]`)

	got, err := ResolveLoopModule("", winDir)
	if err != nil || got != "loader_windows" {
		t.Fatalf("ResolveLoopModule(inferred) = (%q, %v), want (loader_windows, nil)", got, err)
	}
	got, err = ResolveLoopModule("  LOADER_WINDOWS ", winDir)
	if err != nil || got != "loader_windows" {
		t.Fatalf("ResolveLoopModule(explicit) = (%q, %v), want (loader_windows, nil)", got, err)
	}
	if _, err := ResolveLoopModule("unknown_module", winDir); err == nil {
		t.Fatal("expected error for uncovered module")
	}
}

func TestValidateLoopBuildOptions(t *testing.T) {
	linuxDir := t.TempDir()
	writeTestModuleManifest(t, linuxDir, `[{"name":"stager_linux","build":"bash ./build.sh","is_local":true,"detection":true,"platform":"Linux","parameters":[{"name":"format","type":"string","choices":["executable","so"]}]}]`)

	// Empty / whitespace-only values are a no-op.
	if err := ValidateLoopBuildOptions(linuxDir, "stager_linux", "linux", map[string]string{"format": "  "}, "--format", "--agent-type windows_pico"); err != nil {
		t.Fatalf("empty options failed: %v", err)
	}
	// Linux rejects non-executable format.
	err := ValidateLoopBuildOptions(linuxDir, "stager_linux", "linux", map[string]string{"format": "so"}, "--format", "--agent-type windows_pico")
	if err == nil || !strings.Contains(err.Error(), "always builds format=executable") || !strings.Contains(err.Error(), "--format") {
		t.Fatalf("expected Linux executable guardrail error, got %v", err)
	}
	// Linux allows executable.
	if err := ValidateLoopBuildOptions(linuxDir, "stager_linux", "linux", map[string]string{"format": "executable"}, "--format", "--agent-type windows_pico"); err != nil {
		t.Fatalf("linux format=executable failed: %v", err)
	}

	winDir := t.TempDir()
	writeTestModuleManifest(t, winDir, `[{"name":"loader_windows","build":"bash ./build.sh","is_local":true,"detection":true,"platform":"Windows","parameters":[{"name":"format","type":"string","choices":["exe","dll","service"]}]}]`)

	// Windows format=pico emits the tailored PICO hint.
	err = ValidateLoopBuildOptions(winDir, "loader_windows", "windows", map[string]string{"format": "pico"}, "format", "agent_type=windows_pico")
	if err == nil || !strings.Contains(err.Error(), "agent_type=windows_pico") {
		t.Fatalf("expected PICO hint error, got %v", err)
	}
	// Valid Windows format passes.
	if err := ValidateLoopBuildOptions(winDir, "loader_windows", "windows", map[string]string{"format": "dll"}, "format", "agent_type=windows_pico"); err != nil {
		t.Fatalf("windows format=dll failed: %v", err)
	}
}

func TestC2VerifyOpsFailClosedAndDelegation(t *testing.T) {
	uuid := "00000000-0000-4000-8000-000000000042"

	// Scoped with nil Allowed must fail closed on every method.
	failClosed := C2VerifyOps{Scoped: true}
	if _, err := failClosed.AgentStatus(context.Background(), uuid); err == nil {
		t.Fatal("AgentStatus allowed nil Allowed callback")
	}
	if _, err := failClosed.RunVerifyCommand(context.Background(), uuid, VerifyCommand{Kind: VerifyKindBuiltin, Name: "pwd"}); err == nil {
		t.Fatal("RunVerifyCommand allowed nil Allowed callback")
	}
	if err := failClosed.ForgetAgent(context.Background(), uuid); err == nil {
		t.Fatal("ForgetAgent allowed nil Allowed callback")
	}

	// Scoped with Allowed returning false rejects; returning true invokes custom Forget.
	denied := C2VerifyOps{Scoped: true, Allowed: func(string) bool { return false }}
	if err := denied.ForgetAgent(context.Background(), uuid); err == nil || !strings.Contains(err.Error(), "outside this loop") {
		t.Fatalf("expected scope error, got %v", err)
	}

	var forgot string
	allowed := C2VerifyOps{
		Scoped:  true,
		Allowed: func(id string) bool { return id == uuid },
		Forget:  func(id string) error { forgot = id; return nil },
	}
	if err := allowed.ForgetAgent(context.Background(), uuid); err != nil {
		t.Fatalf("ForgetAgent(allowed) failed: %v", err)
	}
	if forgot != uuid {
		t.Fatalf("Forget callback got %q, want %q", forgot, uuid)
	}
}

func TestWaitForAgentOnlineReturnsOnErrorOrCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := WaitForAgentOnline(ctx, "00000000-0000-4000-8000-000000000099", 50*time.Millisecond); err == nil {
		t.Fatal("expected error from WaitForAgentOnline with no C2 / cancelled context")
	}
}

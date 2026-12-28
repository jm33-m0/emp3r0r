package report

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
)

func writeModuleManifest(t *testing.T, name, options string) string {
	t.Helper()
	dir := t.TempDir()
	body := `[{"name":"` + name + `","build":"bash ./build.sh","is_local":true,"detection":true,"platform":"Windows","parameters":` + options + `}]`
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestNormalizeEvolveInputsAllowsAgentOnlyModule(t *testing.T) {
	const (
		platform = "windows"
		module   = "agent_dll_test"
	)
	dir := writeModuleManifest(t, module, `[{"name":"output","type":"string"}]`)
	cfg := &evolvecore.EvolveConfig{
		Module: module, ModuleDir: dir, Platform: platform,
		StoreRoot: t.TempDir(),
	}
	if err := normalizeEvolveInputs(cfg, platform); err != nil {
		t.Fatalf("agent-only module without shellcode failed: %v", err)
	}

	loaderDir := writeModuleManifest(t, "loader_windows", `[{"name":"shellcode","type":"string"}]`)
	loaderCfg := &evolvecore.EvolveConfig{
		Module: "loader_windows", ModuleDir: loaderDir, Platform: platform,
		StoreRoot: t.TempDir(),
	}
	if err := normalizeEvolveInputs(loaderCfg, platform); err == nil {
		t.Fatal("loader module without shellcode was accepted")
	}
}

func TestNormalizeEvolveReadRootsExpandsHomeAndDeduplicates(t *testing.T) {
	root := t.TempDir()
	homeDir := filepath.Join(root, "home")
	depsDir := filepath.Join(homeDir, "deps")
	if err := os.MkdirAll(depsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(root, "deps_link")
	if err := os.Symlink(depsDir, linkDir); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", homeDir)

	cfg := &evolvecore.EvolveConfig{
		ReadRoots: []string{"  ", "~/deps", linkDir, depsDir},
	}
	if err := normalizeEvolveReadRoots(cfg); err != nil {
		t.Fatalf("normalizeEvolveReadRoots: %v", err)
	}
	if len(cfg.ReadRoots) != 1 || cfg.ReadRoots[0] != depsDir {
		t.Fatalf("ReadRoots = %v, want [%s]", cfg.ReadRoots, depsDir)
	}

	badCfg := &evolvecore.EvolveConfig{
		ReadRoots: []string{filepath.Join(root, "missing")},
	}
	if err := normalizeEvolveReadRoots(badCfg); err == nil {
		t.Fatal("normalizeEvolveReadRoots accepted missing directory")
	}
}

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

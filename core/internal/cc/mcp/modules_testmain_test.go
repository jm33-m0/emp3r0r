package mcp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/lib/modconfig"
)

func TestMain(m *testing.M) {
	registerBundledModules()
	os.Exit(m.Run())
}

// registerBundledModules loads the bundled detection and producer manifests so
// package tests see the same registry an operator install has. No module name
// is assumed: each manifest declares its own role.
func registerBundledModules() {
	root := filepath.Join("..", "..", "..", "modules")
	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		dir := filepath.Join(root, entry.Name())
		configs, err := modconfig.ReadConfigs(filepath.Join(dir, "config.json"))
		if err != nil {
			continue
		}
		for _, mod := range configs {
			if mod == nil || (!mod.Detection && !mod.Producer) {
				continue
			}
			mod.Path = dir
			def.Modules.Store(strings.ToLower(mod.Name), mod)
		}
	}
}

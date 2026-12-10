package detection

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/lib/modconfig"
)

// TestMain registers the bundled detection and producer manifests so package tests see the
// same module coverage a real install does. The registry is the single source
// of truth; no module name is assumed.
func TestMain(m *testing.M) {
	registerBundledDetectionModules()
	os.Exit(m.Run())
}

func registerBundledDetectionModules() {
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

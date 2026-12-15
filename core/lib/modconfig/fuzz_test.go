package modconfig

import (
	"os"
	"testing"
)

// FuzzReadConfigs feeds arbitrary JSON to the manifest parser, including the
// per-agent variant map. A malformed manifest must be rejected without a panic
// or a partially built variant that would crash dispatch.
func FuzzReadConfigs(f *testing.F) {
	f.Add([]byte(`{"name":"dual","platform":"Windows","agent_config":{"type":"starlark","files":["run.star"]},"agent_configs":{"go":{"type":"starlark","files":["run.star"]},"c":{"type":"coff","files":["probe.x64.o"]}},"parameters":[],"invocation":{"coff_export":"go"}}`))
	f.Add([]byte(`{"name":"bad","platform":"Windows","agent_config":{"type":"coff"},"agent_configs":{"other":{"type":"coff"}}}`))
	f.Add([]byte(`[{"name":"a","agent_config":{"type":"starlark"}},{"name":"b","agent_config":{"type":"coff"}}]`))
	path, err := os.CreateTemp("", "emp3r0r-config-*.json")
	if err != nil {
		f.Fatalf("create config: %v", err)
	}
	pathName := path.Name()
	_ = path.Close()
	defer os.Remove(pathName)
	f.Fuzz(func(t *testing.T, data []byte) {
		if err := os.WriteFile(pathName, data, 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		configs, err := ReadConfigs(pathName)
		if err != nil {
			return
		}
		for _, cfg := range configs {
			if cfg == nil {
				t.Fatal("ReadConfigs returned a nil module")
			}
			for _, impl := range []string{"", "go", "c", "other"} {
				view := cfg.ForAgent(impl)
				if view == nil {
					t.Fatalf("ForAgent(%q) returned nil", impl)
				}
			}
		}
	})
}

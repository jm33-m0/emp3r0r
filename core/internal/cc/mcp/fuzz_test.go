package mcp

import (
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/def"
)

func FuzzOpsecScreen(f *testing.F) {
	f.Add("ls -la /tmp", "linux", "sa_linux_pwd", "dst", "/etc/passwd")
	f.Add("powershell -enc AAAA > C:\\temp\\out.txt", "windows", "kerbeus_asktgt", "params", "/user:admin")
	f.Add("", "", "", "", "")

	f.Fuzz(func(t *testing.T, cmd, goos, modName, flagKey, flagVal string) {
		target := &def.Emp3r0rAgent{GOOS: goos, Tag: "fuzz-agent"}
		r1 := ReviewBuiltin(cmd, target)
		r2 := ReviewBuiltin(cmd, target)
		if r1.Noise != r2.Noise || len(r1.Rules) != len(r2.Rules) {
			t.Fatalf("ReviewBuiltin non-deterministic for %q", cmd)
		}

		mod := &def.ModuleConfig{
			Name:     modName,
			Platform: goos,
			AgentConfig: def.AgentModuleConfig{
				Type: "coff",
			},
		}
		_ = ReviewModule(mod, map[string]string{flagKey: flagVal}, cmd, target)
	})
}

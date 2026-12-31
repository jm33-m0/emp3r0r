package util

import (
	"strings"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/def"
)

func FuzzParseCmdAndAgentID(f *testing.F) {
	f.Add(`ls -la "/tmp/a b" 'single quoted'`, "agent-1234", "\x1b[31mhost\x07\n")
	f.Add(`put --src "unclosed quote`, "../bad\x00id", "\x1b]52;c;YQ==\x07user\r\t")
	f.Add("", "", "")

	f.Fuzz(func(t *testing.T, cmd, id, meta string) {
		_ = ParseCmd(cmd)
		_ = IsAgentID(id)

		a := &def.Emp3r0rAgent{
			Tag:      meta,
			Name:     meta,
			Hostname: meta,
			User:     meta,
			OS:       meta,
			CWD:      meta,
			IPs:      []string{meta},
			Process:  &def.AgentProcess{Cmdline: meta, Parent: meta},
		}
		SanitizeAgentMetadata(a)
		for _, field := range []string{a.Tag, a.Name, a.Hostname, a.User, a.OS, a.CWD, a.Process.Cmdline} {
			if strings.ContainsAny(field, "\x1b\x00\r\n") {
				t.Fatalf("SanitizeAgentMetadata left control byte in %q", field)
			}
		}
	})
}

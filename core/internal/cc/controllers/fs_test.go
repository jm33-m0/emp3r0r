package controllers

import (
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/def"
)

func TestInternalFSCommandsNeverUseBOF(t *testing.T) {
	cAgent := &def.Emp3r0rAgent{AgentImpl: "c"}
	goAgent := &def.Emp3r0rAgent{AgentImpl: "go"}

	tests := []struct {
		name    string
		agent   *def.Emp3r0rAgent
		builtin string
		want    bool
	}{
		{"completion on C agent", cAgent, "!ls_dir --path /tmp", false},
		{"stat on C agent", cAgent, "!stat --path /tmp/a", false},
		{"user ls on C agent", cAgent, "ls --dst /tmp", true},
		{"user cat on C agent", cAgent, "cat --dst /tmp/a", true},
		{"user ls on Go agent", goAgent, "ls --dst /tmp", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := fsCommandUsesBOF(tc.agent, tc.builtin); got != tc.want {
				t.Fatalf("fsCommandUsesBOF(%q) = %v, want %v", tc.builtin, got, tc.want)
			}
		})
	}
}

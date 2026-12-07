package modules

import (
	"strings"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/def"
)

// TestDispatchExecRejectsNonAMD64 pins the capability boundary: the exec BOF
// forks a host process, and the RV32 interpreter has no fork, so a guest build
// would only report a bare "exec: failed" on the agent.
func TestDispatchExecRejectsNonAMD64(t *testing.T) {
	for _, arch := range []string{"arm64", "386", "riscv64", "arm"} {
		agent := &def.Emp3r0rAgent{GOOS: "linux", GOArch: arch, AgentImpl: "c"}
		_, err := DispatchExec(agent, "id", true)
		if err == nil {
			t.Fatalf("%s: DispatchExec dispatched a command", arch)
		}
		if !strings.Contains(err.Error(), "no fork") {
			t.Fatalf("%s: error = %v, want the fork explanation", arch, err)
		}
	}
}

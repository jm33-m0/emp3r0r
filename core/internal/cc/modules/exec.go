package modules

import (
	"fmt"
	"strings"
	"sync"

	c2context "github.com/jm33-m0/emp3r0r/core/internal/cc/context"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/jobs"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/internal/live"
	"github.com/jm33-m0/emp3r0r/core/lib/util"
)

// ModExec is the command-execution BOF a C agent runs for `exec`.
const ModExec = "exec"

// dispatchMu serializes the module selection around a dispatch: the module
// runner reads live.ActiveModule, which the console also owns.
var dispatchMu sync.Mutex

// CanRunExecBOF reports whether target runs `exec` through the exec BOF. The Go
// agent has command execution built in; the C agent runs the BOF. x86-64 runs
// the native object, every other Linux architecture runs the RV32 guest.
func CanRunExecBOF(target *def.Emp3r0rAgent) bool {
	if target == nil || !strings.EqualFold(target.GOOS, "linux") {
		return false
	}
	return strings.EqualFold(target.AgentImpl, "c")
}

// DispatchExec runs command on target through the exec BOF. It returns the job
// that carries the command's output, so the caller (and tests) can wait for it.
//
// shell selects `/bin/sh -c`; without it the agent splits the command line into
// words and execs the program directly, so no shell process appears.
func DispatchExec(target *def.Emp3r0rAgent, command string, shell bool) (string, error) {
	if !CanRunExecBOF(target) {
		return "", fmt.Errorf("agent %s does not run the exec BOF",
			util.AgentRef(target.UUID))
	}
	command = strings.TrimSpace(command)
	if command == "" {
		return "", fmt.Errorf("command is empty")
	}
	arch := target.GOArch
	if arch == "" {
		arch = target.Arch
	}
	// The exec BOF owns process creation, and the RV32 gate has no fork/clone,
	// so only the native x86-64 object can run a command. A guest build would
	// fail at fork() and report a bare "exec: failed" to the operator.
	if normalizeAgentArch(arch) != "amd64" {
		return "", fmt.Errorf("agent %s (%s) cannot run commands: exec needs a native x86-64 BOF, the RV32 interpreter has no fork",
			util.AgentRef(target.UUID), normalizeAgentArch(arch))
	}
	if _, ok := def.GetModule(ModExec); !ok {
		return "", fmt.Errorf("module %s is not installed", ModExec)
	}
	mode := "exec"
	if shell {
		mode = "shell"
	}
	flags := map[string]string{"cmd": command, "mode": mode}

	dispatchMu.Lock()
	defer dispatchMu.Unlock()
	prev := live.ActiveModule
	SetActiveModule(ModExec)
	defer func() { live.ActiveModule = prev }()
	if live.ActiveModule == nil || !strings.EqualFold(live.ActiveModule.Name, ModExec) {
		return "", fmt.Errorf("module %s is not available", ModExec)
	}

	job := jobs.CreateJob(command, "command", target.Tag)
	if job == nil {
		return "", fmt.Errorf("cannot create a job for agent %s",
			util.AgentRef(target.UUID))
	}

	ctx := &c2context.C2Context{Target: target, Flags: flags}
	jobID := moduleCustomWithJobID(ctx, job.ID)
	if jobID != job.ID {
		return "", fmt.Errorf("dispatching %s", ModExec)
	}
	return job.ID, nil
}

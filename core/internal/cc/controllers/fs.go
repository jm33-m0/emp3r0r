package controllers

import (
	"errors"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/modules"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
)

// isInternalCommand reports commands the operator uses for its own plumbing
// (path completion, file-transfer sizing). They must never be implemented as
// BOFs: a completion runs on every keystroke and must not download a module.
func isInternalCommand(builtin string) bool {
	return strings.HasPrefix(strings.TrimSpace(builtin), "!")
}

// fsCommandUsesBOF reports whether command is a user-facing filesystem command
// on a C agent. Internal commands always take the native agent path.
func fsCommandUsesBOF(agent *def.Emp3r0rAgent, builtin string) bool {
	return !isInternalCommand(builtin) && modules.CanRunFsBOF(agent)
}

// ExecuteFsCommand runs one filesystem command with the same behaviour on both
// agent implementations. User-facing commands run the fs BOF collection on a C
// agent and the native handler on a Go agent. Internal commands always run the
// agent's native handler.
func ExecuteFsCommand(agent *def.Emp3r0rAgent, command, builtin string, flags map[string]string) (string, error) {
	if agent == nil {
		return "", errors.New("no agent specified")
	}
	if fsCommandUsesBOF(agent, builtin) {
		return modules.DispatchFs(agent, command, flags)
	}
	return ExecuteCommandWithJob(builtin, "", agent.Tag)
}

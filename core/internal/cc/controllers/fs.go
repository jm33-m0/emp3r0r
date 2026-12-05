package controllers

import (
	"errors"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/modules"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
)

// ExecuteFsCommand runs one filesystem command with the same behaviour on both
// agent implementations. The Go agent has native handlers, sent as builtin;
// the C agent runs the matching BOF from the fs collection. It returns the job
// ID that tracks the output.
func ExecuteFsCommand(agent *def.Emp3r0rAgent, command, builtin string, flags map[string]string) (string, error) {
	if agent == nil {
		return "", errors.New("no agent specified")
	}
	if modules.CanRunFsBOF(agent) {
		return modules.DispatchFs(agent, command, flags)
	}
	return ExecuteCommandWithJob(builtin, "", agent.Tag)
}

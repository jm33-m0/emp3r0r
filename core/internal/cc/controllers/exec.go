package controllers

import (
	"fmt"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/base/agents"
	c2context "github.com/jm33-m0/emp3r0r/core/internal/cc/context"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

// execRawCommand dispatches one raw command; swapped in unit tests.
var execRawCommand = ExecuteCommand

// ExecuteRawCommand sends a raw command to one target or all connected targets.
func ExecuteRawCommand(ctx *c2context.C2Context) {
	execOnTarget := func(agentTag string) {
		cmdOpt, ok := ctx.Flags["cmd_to_exec"]
		if !ok {
			logging.Errorf("Option 'cmd_to_exec' not found")
			return
		}
		// C agents enforce zero process creation by design; raw command
		// execution is disabled and operators use in-memory modules instead.
		var agent *def.Emp3r0rAgent
		if ctx.Target != nil && ctx.Target.Tag == agentTag {
			agent = ctx.Target
		} else {
			agent = agents.GetAgentByTag(agentTag)
		}
		if agent != nil && strings.EqualFold(agent.AgentImpl, "c") {
			logging.Errorf("exec is disabled on C agents by design (zero process creation); use in-memory modules instead")
			return
		}
		jobID := ""
		if ctx.Job != nil {
			jobID = ctx.Job.ID
		}
		err := execRawCommand(cmdOpt, jobID, agentTag)
		if err != nil {
			logging.Errorf("ExecuteCommand: %v", err)
		}
	}

	if ctx.Target == nil {
		cmdOpt, ok := ctx.Flags["cmd_to_exec"]
		if !ok {
			logging.Errorf("Option 'cmd_to_exec' not found")
			return
		}
		connected := agents.GetConnectedAgents()
		if len(connected) == 0 {
			logging.Errorf("No connected agents")
			return
		}
		logging.Warningf("emp3r0r will execute `%s` on all targets this time", cmdOpt)
		for _, target := range connected {
			execOnTarget(target.Tag)
		}
		return
	}

	execOnTarget(ctx.Target.Tag)
}

// ExecuteAgentCommand sends one command to one agent.
func ExecuteAgentCommand(agent *def.Emp3r0rAgent, cmd, _ string) error {
	if agent == nil {
		return fmt.Errorf("no agent specified")
	}
	if agent.Tag == "" {
		return fmt.Errorf("agent tag is empty")
	}
	return ExecuteCommand(cmd, "", agent.Tag)
}

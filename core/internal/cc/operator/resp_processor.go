package operator

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/fatih/color"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/controllers"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/lib/cli"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
)

// CommandHandler handles specific command responses from agents
type CommandHandler func(out []byte, target *def.Emp3r0rAgent) string

// CommandHandlers maps command names to their handlers
var CommandHandlers sync.Map // map[string]CommandHandler

// commandReportsTime excludes only internal completion helpers. Modules and
// actual operator commands report their elapsed time.
func commandReportsTime(command string) bool {
	switch command {
	case def.C2CmdListDir, def.C2CmdStat:
		return false
	default:
		return true
	}
}

func init() {
	CommandHandlers.Store("ps", CommandHandler(handlePS))
	CommandHandlers.Store("ls", CommandHandler(handleLS))
	CommandHandlers.Store("stat", CommandHandler(handleStat))
	CommandHandlers.Store("list_tokens", CommandHandler(handleListTokens))
	CommandHandlers.Store("list_sessions", CommandHandler(handleListSessions))
}

func handlePS(out []byte, target *def.Emp3r0rAgent) string {
	// Call controller for parsing (business logic)
	parsed, err := controllers.ParsePSOutput(out)
	if err != nil {
		logging.Debugf("ps: %v", err)
		logging.Errorf("ps: %v", err)
		return ""
	}

	// UI rendering only
	outTable := cli.BuildTable(parsed.Headers, parsed.Rows)
	cli.AdaptiveTable(outTable)
	return outTable
}

func handleLS(out []byte, target *def.Emp3r0rAgent) string {
	// Call controller for parsing (business logic)
	parsed, err := controllers.ParseLSOutput(out)
	if err != nil {
		logging.Debugf("ls: %v", err)
		logging.Errorf("ls: %v", err)
		return ""
	}

	// UI rendering only
	outTable := cli.BuildTable(parsed.Headers, parsed.Rows)
	cli.AdaptiveTable(outTable)
	return outTable
}

func handleStat(out []byte, target *def.Emp3r0rAgent) string {
	// Call controller for parsing (business logic)
	parsed, err := controllers.ParseStatOutput(out)
	if err != nil {
		logging.Debugf("stat: %v", err)
		logging.Errorf("stat: %v", err)
		return ""
	}

	// UI rendering only
	outTable := cli.BuildTable(parsed.Headers, parsed.Rows)
	cli.AdaptiveTable(outTable)
	return outTable
}

func handleListTokens(out []byte, target *def.Emp3r0rAgent) string {
	parsed, err := controllers.ParseTokensOutput(out)
	if err != nil {
		logging.Debugf("list_tokens: %v", err)
		logging.Errorf("list_tokens: %v", err)
		return ""
	}
	if len(parsed.Rows) == 0 {
		return "No cached tokens (run: steal_token --pid <PID>, or pass --user <USER> to a Windows module to create a netlogon session)"
	}

	outTable := cli.BuildTable(parsed.Headers, parsed.Rows)
	cli.AdaptiveTable(outTable)
	return outTable
}

func handleListSessions(out []byte, target *def.Emp3r0rAgent) string {
	parsed, err := controllers.ParseSessionsOutput(out)
	if err != nil {
		logging.Debugf("list_sessions: %v", err)
		logging.Errorf("list_sessions: %v", err)
		return ""
	}
	if len(parsed.Rows) == 0 {
		return "No netlogon sessions (pass --user <USER> to a Windows starlark/BOF/DLL module to create one)"
	}

	outTable := cli.BuildTable(parsed.Headers, parsed.Rows)
	cli.AdaptiveTable(outTable)
	return outTable
}

// handleRelayMessage serves operator-side stream traffic: an agent that wants
// a file from this operator's www root, or an FTP transfer proxied through the
// C2, arrives as a message on the operator tunnel. Relays carry no job output,
// so they must be dispatched before any agent lookup treats the tag as a target
// and drops the request. It reports whether the message was a relay frame.
func handleRelayMessage(data *def.OperatorMsg) bool {
	return handleFTPRelayMessage(data) || handleWWWRelayMessage(data)
}

// ProcessAgentDataOnly records an agent response without rendering console
// output. The MCP server fetches job output through the operator API, but still
// populates the in-process result cache and agent state. Skipping the render
// path keeps the tunnel read loop responsive to C2 ping frames.
//
// Relays are transport, not rendering: they are still served here, otherwise a
// module the agent asks this operator to deliver never arrives and its job
// stays pending.
func ProcessAgentDataOnly(data *def.OperatorMsg) {
	if handleRelayMessage(data) {
		return
	}
	if _, err := controllers.ProcessAgentResponse(data); err != nil {
		logging.Errorf("%v", err)
	}
}

// processAgentData handles data from agent side
// UI layer - calls controller for business logic, renders output
func processAgentData(data *def.OperatorMsg) {
	if handleRelayMessage(data) {
		return
	}

	// Call controller for business logic
	resp, err := controllers.ProcessAgentResponse(data)
	if err != nil {
		logging.Errorf("%v", err)
		return
	}

	// Handle different message types (UI rendering)
	switch resp.MessageType {
	case "success":
		logging.Successf("%s", resp.Output)
		select {
		case AgentRefreshCh <- struct{}{}:
		default:
		}
		return
	case "error":
		logging.Errorf("%s", resp.Output)
		select {
		case AgentRefreshCh <- struct{}{}:
		default:
		}
		return
	case "warn":
		logging.Warningf("%s", resp.Output)
		return
	case "info":
		logging.Infof("%s", resp.Output)
		return
	}

	// For command output, check if we should show it
	if !resp.ShouldShow {
		return
	}

	// Handle special command processing
	lookupCmd := strings.TrimPrefix(resp.DisplayCommand, "!")
	if h, ok := CommandHandlers.Load(lookupCmd); ok {
		switch handler := h.(type) {
		case CommandHandler:
			resp.Output = handler([]byte(resp.Output), resp.Agent)
		default:
			logging.Warningf("Ignoring command handler for %q: unsupported type %T", lookupCmd, h)
		}
	}

	// Sanitize command output before rendering (Response field may contain untrusted output)
	// Agent.Name and Command are already sanitized at storage time
	stripped := sanitize.SanitizeText(resp.Output)
	agentOutput := fmt.Sprintf("\n[%s] %s:\n%s\n",
		color.CyanString("%s - %s", resp.Agent.Tag, resp.Agent.Name),
		color.HiMagentaString("%s", resp.DisplayCommand),
		color.HiWhiteString(stripped))

	// Report command/module time. Completion helpers are internal plumbing and
	// stay silent; real commands and modules report their turnaround.
	if resp.TimeSpent > 0 && commandReportsTime(resp.DisplayCommand) {
		agentOutput = fmt.Sprintf("%s\n%s", agentOutput,
			color.HiCyanString("Time spent: %s\n\n", resp.TimeSpent.Round(time.Millisecond)))
	}

	logging.Infof("%s", logging.Raw(agentOutput))
}

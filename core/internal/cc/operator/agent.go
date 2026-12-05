package operator

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/api/client"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/internal/live"
	"github.com/jm33-m0/emp3r0r/core/lib/cli"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
	"github.com/jm33-m0/emp3r0r/core/lib/util"
	"github.com/spf13/cobra"
)

// lastCommandSent tracks, for each agent tag, when the operator last
// successfully dispatched a command to that agent. It is keyed by agent tag
// because command dispatch is reported with the tag and the active agent is
// looked up by tag in RenderAgentTable.
var lastCommandSent sync.Map // agentTag -> time.Time

// markAgentCommandSent records that the agent with the given tag has just
// received a command from this operator.
func markAgentCommandSent(agentTag string) {
	if agentTag == "" {
		return
	}
	lastCommandSent.Store(agentTag, time.Now())
}

// operatorIdleFor returns how long ago the operator last sent a command to the
// given agent tag. The second return value reports whether a command has been
// sent yet.
func operatorIdleFor(agentTag string) (time.Duration, bool) {
	val, ok := lastCommandSent.Load(agentTag)
	if !ok {
		return 0, false
	}
	last, ok := val.(time.Time)
	if !ok || last.IsZero() {
		return 0, false
	}
	return time.Since(last), true
}

// SelectTarget points this operator at an agent. The server acquires the
// operator lock for it, then the local registry, idle tracking, and agent list
// follow. Shared by the console command and the MCP server.
func SelectTarget(identifier string) (*def.Emp3r0rAgent, error) {
	agent, err := client.SetActiveAgent(identifier)
	if err != nil {
		return nil, fmt.Errorf("set active agent: %w", err)
	}
	if agent == nil {
		return nil, fmt.Errorf("target does not exist")
	}
	live.SetActiveAgent(agent)

	// Reset operator-idle tracking for the newly selected agent so the status
	// bar shows "Operator idle: 0s" instead of "--".
	markAgentCommandSent(agent.Tag)

	// Refresh the list immediately so the newly selected agent's Last seen/RTT
	// reflect the latest server state instead of waiting for the next 10s tick.
	safeRefreshAgentList()
	return agent, nil
}

// cmdSetActiveAgent sets the active agent for the operator
func CmdSetActiveAgent(cmd *cobra.Command, args []string) {
	agent, err := SelectTarget(args[0])
	if err != nil {
		logging.Errorf("Failed to set active agent: %v", err)
		return
	}
	logging.Successf("Now targeting %s (%s)", agent.Tag, agent.Name)
	logging.Infof("  OS: %s\n  User: %s\n  IPs: %s",
		agent.OS, agent.User, strings.Join(agent.IPs, ", "))

	// Update tmux window title to show the active agent's short identifier.
	// Headless callers (MCP) have no tmux panes.
	if cli.CommandPane != nil {
		setTitleErr := cli.TmuxSetWindowTitle(tmuxSafeAgentID(agent.Tag), cli.CommandPane.WindowID)
		if setTitleErr != nil {
			logging.Warningf("Failed to set tmux window title: %v", setTitleErr)
		}
	}
}

// tmuxSafeAgentID returns the agent identifier only when it is a well-formed
// derived ID, otherwise a fixed placeholder. tmux interprets its own format
// syntax (#{...}, #(...)) in some rendering contexts, so agent-derived strings
// must never reach a tmux command unvalidated.
func tmuxSafeAgentID(id string) string {
	if util.IsAgentID(id) {
		return id
	}
	return "unknown"
}

// cmdListAgents triggers a refresh of the agent list and switches to the agent list pane
func CmdListAgents(_ *cobra.Command, _ []string) {
	err := refreshAgentList()
	if err != nil {
		logging.Errorf("Failed to list agents: %v", err)
		return
	}
	cli.TmuxSwitchWindow(cli.AgentListPane.WindowID)
}

// agentColumn describes one agent-list column. Always-visible columns carry
// the identity of every row; the rest appear only when at least one agent
// reports a value, so a minimal C agent does not grow empty columns.
type agentColumn struct {
	header string
	always bool
	value  func(*def.Emp3r0rAgent) string
}

func agentComputer(a *def.Emp3r0rAgent) string {
	if a == nil {
		return ""
	}
	if host := strings.TrimSpace(a.Hostname); host != "" {
		return host
	}
	return strings.TrimSpace(a.Name)
}

func agentProcess(a *def.Emp3r0rAgent) string {
	if a == nil || a.Process == nil {
		return ""
	}
	return strings.TrimSpace(a.Process.Cmdline)
}

func agentPID(a *def.Emp3r0rAgent) string {
	if a == nil || a.Process == nil || a.Process.PID <= 0 {
		return ""
	}
	return strconv.Itoa(a.Process.PID)
}

func agentArch(a *def.Emp3r0rAgent) string {
	if a == nil {
		return ""
	}
	if arch := strings.TrimSpace(a.GOArch); arch != "" {
		return arch
	}
	return strings.TrimSpace(a.Arch)
}

func agentColumns() []agentColumn {
	return []agentColumn{
		{header: "ID", always: true, value: func(a *def.Emp3r0rAgent) string {
			if a == nil {
				return ""
			}
			return a.Tag
		}},
		{header: "Computer", always: true, value: agentComputer},
		{header: "User", always: true, value: func(a *def.Emp3r0rAgent) string {
			if a == nil {
				return ""
			}
			return a.User
		}},
		{header: "Process", value: agentProcess},
		{header: "PID", value: agentPID},
		{header: "Arch", value: agentArch},
		{header: "Internal IP", value: func(a *def.Emp3r0rAgent) string {
			if a == nil {
				return ""
			}
			return strings.Join(a.IPs, ", ")
		}},
		{header: "OS", always: true, value: func(a *def.Emp3r0rAgent) string {
			if a == nil {
				return ""
			}
			return a.OS
		}},
		{header: "Last seen", always: true, value: agentLastSeen},
		{header: "Operator", value: func(a *def.Emp3r0rAgent) string {
			if a == nil {
				return ""
			}
			return a.Owner
		}},
		{header: "From", value: func(a *def.Emp3r0rAgent) string {
			if a == nil {
				return ""
			}
			return a.From
		}},
		{header: "C2", value: func(a *def.Emp3r0rAgent) string {
			if a == nil {
				return ""
			}
			return a.Transport
		}},
		{header: "Mesh", value: func(a *def.Emp3r0rAgent) string {
			if a == nil {
				return ""
			}
			return a.MeshRoute
		}},
		{header: "UUID", value: func(a *def.Emp3r0rAgent) string {
			if a == nil {
				return ""
			}
			return a.UUID
		}},
	}
}

// visibleAgentColumns keeps always-visible columns and optional columns that
// at least one agent reports. The header and every row are built from the same
// slice, so columns cannot drift out of alignment.
func visibleAgentColumns(agents []*def.Emp3r0rAgent) []agentColumn {
	columns := agentColumns()
	visible := make([]agentColumn, 0, len(columns))
	for _, column := range columns {
		if column.always {
			visible = append(visible, column)
			continue
		}
		for _, agent := range agents {
			if agent != nil && strings.TrimSpace(column.value(agent)) != "" {
				visible = append(visible, column)
				break
			}
		}
	}
	return visible
}

// RenderAgentTable builds and returns a table string for the given agents.
func RenderAgentTable(agents []*def.Emp3r0rAgent) {
	columns := visibleAgentColumns(agents)
	header := make([]string, len(columns))
	for i, column := range columns {
		header[i] = column.header
	}

	tdata := [][]string{}
	var tail []string

	// Snapshot the selection once: the agent-list refresher may replace it while
	// we render.
	activeAgent := live.GetActiveAgent()
	for _, target := range agents {
		if target == nil {
			continue
		}
		row := make([]string, len(columns))
		for i, column := range columns {
			row[i] = column.value(target)
		}
		if activeAgent != nil && activeAgent.UUID == target.UUID {
			tail = row
			continue
		}
		tdata = append(tdata, row)
	}
	if tail != nil {
		tdata = append(tdata, tail)
	}

	// Set tmux status with agent count, RTT, agent last-seen and operator idle.
	rtt := "⚡--"
	lastSeen := "Last seen: --"
	lastSeenColor := "red"
	operatorIdle := "Operator idle: --"
	operatorIdleColor := "red"

	if activeAgent != nil {
		// Use the freshly-fetched agent entry rather than the possibly stale
		// activeAgent snapshot, so LastSeen/RTT always reflect the server's
		// latest state for the selected agent.
		var active *def.Emp3r0rAgent
		for _, a := range agents {
			if a != nil && a.UUID == activeAgent.UUID {
				active = a
				break
			}
		}

		if active == nil {
			// The selected agent is no longer in the connected-agent list.
			// Show this explicitly instead of a stale, ever-growing idle time.
			rtt = "⚡--"
			lastSeen = "Agent offline"
			lastSeenColor = "red"
		} else {
			if active.LastSeenRTT > 0 {
				rtt = fmt.Sprintf("⚡%.1fms", float64(active.LastSeenRTT)/float64(time.Millisecond))
			} else {
				rtt = "⚡0ms"
			}

			lastSeenTime := time.Since(active.LastSeen).Seconds()
			if active.LastSeen.IsZero() {
				lastSeen = "Last seen: --"
				lastSeenColor = "red"
			} else {
				lastSeen = fmt.Sprintf("Last seen: %s", formatIdle(lastSeenTime))
				if lastSeenTime > 240 {
					lastSeenColor = "red"
				} else if lastSeenTime > 120 {
					lastSeenColor = "yellow"
				} else {
					lastSeenColor = "green"
				}
			}
		}

		if opIdle, ok := operatorIdleFor(activeAgent.Tag); ok {
			operatorIdle = fmt.Sprintf("Operator idle: %s", formatIdle(opIdle.Seconds()))
			operatorIdleColor = "green"
		}
	}

	// Agent Count Color
	agentCountColor := "red"
	if len(agents) > 0 {
		agentCountColor = "green"
	}

	// The status bar exists only inside the console's tmux session. Headless
	// callers (MCP) have no panes, and spawning tmux on every refresh would
	// fail once per tick.
	if cli.CommandPane != nil {
		// Status Left: [emp3r0r] 🛡️ AgentCount
		status_left := fmt.Sprintf("#[fg=colour15,bg=colour235,bold] [emp3r0r] #[fg=%s,bg=colour235,nobold]🛡️ %d Agents ",
			agentCountColor, len(agents))
		_ = cli.TmuxSetStatusLeft(status_left)

		// Status Right: RTT | Last seen | Operator idle.
		// When no target is selected, avoid showing a misleading red "timeout"
		// status; the per-agent Last seen column in the list carries that info.
		var status_right string
		if activeAgent == nil {
			status_right = fmt.Sprintf("#[fg=colour15,bg=colour235,bold] %s | #[fg=yellow]No active target ",
				rtt)
		} else {
			status_right = fmt.Sprintf("#[fg=colour15,bg=colour235,bold] %s | #[fg=%s]%s | #[fg=%s]%s ",
				rtt, lastSeenColor, lastSeen, operatorIdleColor, operatorIdle)
		}
		_ = cli.TmuxSetStatusRight(status_right)
	}

	tabStr := cli.BuildTable(header, tdata)
	if cli.AgentListPane != nil {
		cli.AgentListPane.Printf(true, "%s", tabStr)
	}
}

// formatIdle renders an idle duration in a compact human-readable form
// (seconds, minutes, hours, or days) instead of a raw second count.
func formatIdle(seconds float64) string {
	if seconds < 0 {
		seconds = 0
	}
	total := int64(seconds)
	days := total / 86400
	hours := (total % 86400) / 3600
	minutes := (total % 3600) / 60
	secs := total % 60

	switch {
	case days > 0:
		if hours > 0 {
			return fmt.Sprintf("%dd%dh", days, hours)
		}
		return fmt.Sprintf("%dd", days)
	case hours > 0:
		if minutes > 0 {
			return fmt.Sprintf("%dh%dm", hours, minutes)
		}
		return fmt.Sprintf("%dh", hours)
	case minutes > 0:
		if secs > 0 {
			return fmt.Sprintf("%dm%ds", minutes, secs)
		}
		return fmt.Sprintf("%dm", minutes)
	default:
		return fmt.Sprintf("%ds", secs)
	}
}

// agentLastSeen formats an agent's last-seen time for display in the agent list.
func agentLastSeen(a *def.Emp3r0rAgent) string {
	if a == nil || a.LastSeen.IsZero() {
		return "--"
	}
	return formatIdle(time.Since(a.LastSeen).Seconds())
}

// safeRefreshAgentList runs refreshAgentList and never lets a panic stop the
// refresher loop.
func safeRefreshAgentList() {
	defer func() {
		if r := recover(); r != nil {
			logging.Errorf("refreshAgentList panicked: %v", r)
		}
	}()
	if err := refreshAgentList(); err != nil {
		logging.Errorf("Failed to refresh agent list: %v", err)
	}
}

// AgentListRefresher refreshes agent list every 10 seconds
func agentListRefresher() {
	safeRefreshAgentList() // refresh immediately
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-AgentRefreshCh:
			safeRefreshAgentList()
		case <-ticker.C:
			safeRefreshAgentList()
		}
	}
}

// refreshAgentList refreshes agent list from server
func refreshAgentList() error {
	agents, err := client.GetAgentList()
	if err != nil {
		return err
	}
	if logging.Level >= 4 {
		for _, a := range agents {
			logging.Debugf("refreshAgentList: %s LastSeen=%v (%.0fs ago)", a.Tag, a.LastSeen, time.Since(a.LastSeen).Seconds())
		}
	}
	// Rebuild the registry from the server snapshot. live.AgentRegistry is a
	// sync.Map because this refresher runs on its own goroutine while REPL
	// handlers and autocompletion read the list.
	live.ClearAgents()
	for _, a := range agents {
		if a != nil && a.UUID != "" {
			live.PublishAgent(&live.AgentRecord{Agent: a})
		}
	}
	// Update the selected target to the refreshed object to avoid staleness.
	if active := live.GetActiveAgent(); active != nil {
		for _, a := range agents {
			if a.UUID == active.UUID {
				live.SetActiveAgent(a)
				// Update tmux window title; headless callers have no panes.
				if cli.CommandPane != nil {
					_ = cli.TmuxSetWindowTitle(tmuxSafeAgentID(a.Tag), cli.CommandPane.WindowID)
				}
				break
			}
		}
	}

	RenderAgentTable(agents)
	return nil
}

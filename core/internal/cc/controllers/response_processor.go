package controllers

import (
	"fmt"
	"strings"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/base/agents"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/jobs"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/internal/live"
)

// ProcessedResponse contains processed agent response data
type ProcessedResponse struct {
	Agent       *def.Emp3r0rAgent
	Command     string
	Output      string
	JobID       string
	TimeSpent   time.Duration
	IsBuiltin   bool
	ShouldShow  bool
	MessageType string // "success", "error", "warn", "info", "output"
	// DisplayCommand is the logical command to render and to look up a
	// response handler for. It is Command except for a module dispatch, where
	// the job records the command the module implements (an fs BOF named
	// "ls", for example).
	DisplayCommand string
}

// displayCommand returns the command to render for a response. A module
// dispatch records the logical command in its job record; the raw command
// slice only carries !custom_module.
func displayCommand(command, jobID string) string {
	if !strings.EqualFold(strings.TrimPrefix(command, "!"), "custom_module") {
		return command
	}
	if job := jobs.GetJob(jobID); job != nil && job.Name != "" {
		return job.Name
	}
	return command
}

// ProcessAgentResponse processes agent data and returns structured response
// This is pure business logic - no UI rendering
func ProcessAgentResponse(data *def.OperatorMsg) (*ProcessedResponse, error) {
	resp := &ProcessedResponse{
		JobID: data.JobID,
	}

	// Check if this is a broadcast message
	switch data.Tag {
	case "SUCCESS":
		resp.MessageType = "success"
		resp.Output = string(data.Response)
		resp.ShouldShow = true
		return resp, nil
	case "ERROR":
		resp.MessageType = "error"
		resp.Output = string(data.Response)
		resp.ShouldShow = true
		return resp, nil
	case "WARN":
		resp.MessageType = "warn"
		resp.Output = string(data.Response)
		resp.ShouldShow = true
		return resp, nil
	case "INFO":
		resp.MessageType = "info"
		resp.Output = string(data.Response)
		resp.ShouldShow = true
		return resp, nil
	}

	// The C2 derives the agent tag from the authenticated UUID and overwrites
	// this field at the trust boundary before forwarding the response.
	target := agents.GetAgentByTag(data.Tag)
	if target == nil {
		return nil, fmt.Errorf("target %s cannot be found, message: %v",
			data.Tag, data.CmdSlice)
	}

	resp.Agent = target
	resp.MessageType = "output"

	// Update agent state
	target.LastSeen = time.Now()

	// Extract command info
	if len(data.CmdSlice) == 0 {
		return nil, fmt.Errorf("empty command slice")
	}
	resp.Command = data.CmdSlice[0]
	resp.IsBuiltin = strings.HasPrefix(resp.Command, "!")
	resp.Output = string(data.Response)
	resp.DisplayCommand = displayCommand(resp.Command, data.JobID)

	// Cache command result
	live.CmdResults.Store(data.JobID, resp.Output)
	// Signal any waiting goroutine that a result is ready.
	live.SignalCmdResultReady(data.JobID)
	// The agent answered this job, so it is no longer pending. Errored
	// commands still report through the normal output channel; the job is
	// complete either way.
	jobs.FinishJob(data.JobID, nil)

	// Calculate time spent. CmdTime is the authoritative start time; fall back
	// to the job creation time for commands whose dispatch path did not record
	// one.
	var startTime time.Time
	if val, ok := live.CmdTime.Load(data.JobID); ok {
		if started, isTime := val.(time.Time); isTime {
			startTime = started
		}
	}
	if startTime.IsZero() {
		if job := jobs.GetJob(data.JobID); job != nil {
			startTime = job.Created
		}
	}
	if !startTime.IsZero() {
		resp.TimeSpent = time.Since(startTime)
		target.LastSeenRTT = resp.TimeSpent
		target.LastSeen = time.Now()
	}

	// Completion helpers are internal plumbing. A C agent implements !ls_dir
	// as the fs ls BOF, whose job name is "ls_dir" without the "!" prefix.
	lsDir := strings.TrimPrefix(def.C2CmdListDir, "!")
	noNeedToShow := strings.HasPrefix(resp.Command, def.C2CmdListDir) ||
		strings.HasPrefix(resp.DisplayCommand, def.C2CmdListDir) ||
		resp.DisplayCommand == lsDir
	// Quiet responses (completion queries like `!list_tokens --quiet`) still
	// carry their data back for the completion machinery, but must not be
	// rendered in the operator console.
	for _, a := range data.CmdSlice[1:] {
		if a == "--quiet" {
			noNeedToShow = true
			break
		}
	}

	resp.ShouldShow = !noNeedToShow

	return resp, nil
}

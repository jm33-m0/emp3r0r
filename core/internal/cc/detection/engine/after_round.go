package engine

import (
	"context"
	"fmt"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
)

// AfterRound gives the planner the decision it owes before it can plan again.
func (c *coordinator) AfterRound(ctx context.Context) error {
	e := c.e
	if e.db == nil {
		return nil
	}
	round, ok, err := e.db.UndecidedRound(ctx, e.roundLoopID())
	if err != nil || !ok {
		return err
	}
	// A newly measured round supersedes any previous round's diagnosis so a
	// resolved crash brief cannot leak into later planner or editor prompts.
	c.LastDiagnosis = nil
	note := fmt.Sprintf("Round %d was measured and is awaiting a decision: call RoundDecision with the candidate id that should become the champion (0 keeps the current one) and the traits to keep or drop, then plan the next round.", round)
	targets := e.takeDebugTargets()
	if c.DebuggerPolicy() == debuggerPolicyCandidate && len(targets) > 0 {
		trigger := fmt.Sprintf("round %d: %d candidate(s) produced no verified check-in", round, len(targets))
		diag, debugErr := c.Debug(ctx, debugRequest{Trigger: trigger, Targets: targets})
		switch {
		case debugErr != nil:
			note += " The candidate debugger failed: " + analysis.Clip(debugErr.Error(), 400) + "."
		case diag != nil:
			names := make([]string, 0, len(targets))
			for _, target := range targets {
				names = append(names, fmt.Sprintf("candidate %d %s", target.CandidateID, evolvecore.HeaderOrNone(target.Name)))
			}
			note += fmt.Sprintf(" The debugger inspected %s: cause=%s, source_fix_required=%v.",
				strings.Join(names, ", "), analysis.Clip(sanitize.SanitizeOneLine(diag.Cause), 500), diag.SourceFixRequired)
			if diag.EditorBrief != "" {
				note += " Debugger fix: " + analysis.Clip(sanitize.SanitizeOneLine(diag.EditorBrief), 700) + "."
			}
			if diag.SourceFixRequired {
				note += " The debugger applied and verified the source crash fix inside its own session; plan detection work against the retained source."
			}
		}
	}
	c.PlannerNote = note
	return nil
}

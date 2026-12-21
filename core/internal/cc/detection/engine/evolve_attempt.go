package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/lib/logging"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/pathutil"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/telemetry"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
)

// ErrRoundBudgetExhausted means the logical loop has used its whole round budget
// across attempts and a restart cannot run another baseline.
var ErrRoundBudgetExhausted = errors.New("detection loop round budget exhausted")

// loadAttemptState seeds a restart with the prior attempts' cycles, answer,
// pending edits, and last executing payload. Without this, every restart looks
// like cycle 1 of a fresh 20-cycle experiment.
func (e *evolver) loadAttemptState(ctx context.Context) error {
	prior, err := e.db.CyclesForLogicalLoop(ctx, e.baseLoopID, e.cfg.LoopID, e.attempt)
	if err != nil {
		return err
	}
	e.priorCycles = prior
	e.globalUsed = len(prior)
	for i := range e.priorCycles {
		e.priorCycles[i].Attempt = model.LogicalAttempt(e.baseLoopID, e.priorCycles[i].LoopID)
		e.priorCycles[i].GlobalIteration = i + 1
		var summary cycleSummary
		if json.Unmarshal([]byte(e.priorCycles[i].Summary), &summary) == nil {
			if summary.Shellcode != "" {
				e.testedShellcodes.Store(summary.Shellcode, struct{}{})
			}
			if summary.SourceTreeHash != "" {
				e.priorSourceHash = summary.SourceTreeHash
			}
			if e.edrSelected() && summary.MLScore > 0 && (e.bestEDR == nil || summary.MLScore < e.bestEDRScore) {
				e.bestEDR = &e.priorCycles[i]
				e.bestEDRScore = summary.MLScore
			}
		}
	}
	for i := len(prior) - 1; i >= 0; i-- {
		if prior[i].Execution == executionVerified || (prior[i].Execution == "" && prior[i].Executed) {
			e.priorLastGood = &prior[i]
			break
		}
	}
	if e.priorLastGood != nil {
		// A resumed attempt needs a restore target before its first cycle
		// records one. The source tree is the saved attempt state, so this
		// baseline is exactly what a build rollback should return to.
		e.lastExecuting = e.priorLastGood
	}
	for i := len(prior) - 1; i >= 0; i-- {
		if prior[i].Execution != executionVerified && (prior[i].Execution != "" || !prior[i].Executed) {
			continue
		}
		var summary cycleSummary
		if json.Unmarshal([]byte(prior[i].Summary), &summary) == nil && evolvecore.CoverageComplete(summary) {
			e.lastComparable = &prior[i]
			break
		}
	}

	loopIDs := uniqueLoopIDs(prior)
	if len(loopIDs) > 0 {
		answer, err := e.db.LastAnswerForLoops(ctx, loopIDs)
		if err != nil {
			e.logClass(logging.ClassWarning, "read prior attempt answer: %v", err)
		} else if answer != nil {
			e.priorAnswer = answer
			if uuid, ok := answer["expected_agent_uuid"].(string); ok && strings.TrimSpace(uuid) != "" {
				e.testedAgentUUIDs.Store(uuid, struct{}{})
			}
		}
	}

	for _, loopID := range loopIDs {
		edits, err := e.db.UncycledEdits(ctx, loopID)
		if err != nil {
			e.logClass(logging.ClassWarning, "read pending edits for %s: %v", loopID, err)
			continue
		}
		e.pendingEdits = append(e.pendingEdits, edits...)
	}
	sort.SliceStable(e.pendingEdits, func(i, j int) bool {
		return e.pendingEdits[i].CreatedAt.After(e.pendingEdits[j].CreatedAt)
	})
	// Restore the build state of the payload later cycles can actually return
	// to, not the newest attempted cycle. A rejected or offline last cycle must
	// not seed the resumed attempt with options that never executed.
	restoreCycle := e.priorLastGood
	if restoreCycle == nil && len(e.priorCycles) > 0 {
		restoreCycle = &e.priorCycles[len(e.priorCycles)-1]
	}
	if restoreCycle != nil {
		var summary cycleSummary
		if json.Unmarshal([]byte(restoreCycle.Summary), &summary) == nil {
			e.summaryBuildOptions(&summary)
		}
		e.retainedBaseline = restoreCycle
		if e.lastExecuting != nil {
			e.setPreservedShellcode(cycleShellcode(e.lastExecuting))
		} else if e.bestEDR != nil {
			e.setPreservedShellcode(cycleShellcode(e.bestEDR))
		}
	}
	e.log("attempt %d (%s): carried %d prior cycles, %d pending edits, last executing payload %s, build options %s",
		e.attempt, evolvecore.AttemptLabel(e.attempt), len(e.priorCycles), len(e.pendingEdits), evolvecore.LastGoodRef(e.priorLastGood),
		evolvecore.FormatBuildOptions(e.buildOptionsSnapshot()))
	return nil
}

func (e *evolver) usedRounds() int {
	return e.globalUsed + e.iteration()
}

// iteration reports the completed round count. The tool goroutine increments
// it; briefs and the coordinator read it through this accessor.
func (e *evolver) iteration() int {
	return int(e.iter.Load())
}

// normalizeTechnique reduces a free-form technique label to a stable key. The
// planner may phrase it as prose; the key must survive a round trip through
// stored summaries.
func normalizeTechnique(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	var b strings.Builder
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-', r == '_', r == ' ', r == '/', r == '.':
			b.WriteRune('-')
		}
	}
	key := strings.Trim(b.String(), "-")
	for strings.Contains(key, "--") {
		key = strings.ReplaceAll(key, "--", "-")
	}
	return analysis.Clip(key, 60)
}

func (e *evolver) recentCycles(limit int) []model.Cycle {
	all := make([]model.Cycle, 0, len(e.priorCycles)+len(e.cycles))
	all = append(all, e.priorCycles...)
	all = append(all, e.cycles...)
	if limit > 0 && len(all) > limit {
		all = all[len(all)-limit:]
	}
	return all
}

func (e *evolver) pendingEditLines(limit int) []string {
	if len(e.pendingEdits) == 0 {
		return nil
	}
	lines := make([]string, 0, min(limit, len(e.pendingEdits)))
	for _, edit := range e.pendingEdits {
		path := edit.File
		if edit.Module != "" {
			path = edit.Module + "/" + edit.File
		}
		reason := strings.TrimSpace(sanitize.SanitizeOneLine(edit.Reason))
		label := "pending source edit"
		if telemetry.EditKind(edit.Kind) == model.EditKindRestore || strings.HasPrefix(strings.ToLower(reason), "revert to payload") {
			label = "pending revert"
		}
		line := fmt.Sprintf("%s: %s", label, path)
		if reason != "" {
			line += " — " + reason
		}
		line += "; no cycle recorded"
		lines = append(lines, model.ClipUTF8(line, 300))
		if len(lines) >= limit {
			break
		}
	}
	return lines
}

// computeSourceTreeHash hashes the editable source and dependency roots. It
// records the state that produced a payload without storing the tree itself.
func (e *evolver) computeSourceTreeHash() string {
	if e.roots == nil {
		return ""
	}
	names := append([]string(nil), e.roots.Names...)
	sort.Strings(names)
	h := sha256.New()
	wrote := false
	for _, name := range names {
		root, ok := e.roots.Roots[name]
		if !ok {
			continue
		}
		_ = pathutil.WalkSourceFiles(root.Dir, func(rel, path string) error {
			data, err := os.ReadFile(path)
			if err != nil {
				return nil
			}
			_, _ = fmt.Fprintf(h, "%s/%s\x00", name, rel)
			_, _ = h.Write(data)
			_, _ = h.Write([]byte{0})
			wrote = true
			return nil
		})
	}
	if !wrote {
		return ""
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

func uniqueLoopIDs(cycles []model.Cycle) []string {
	seen := make(map[string]bool, len(cycles))
	var out []string
	for _, cycle := range cycles {
		if cycle.LoopID == "" || seen[cycle.LoopID] {
			continue
		}
		seen[cycle.LoopID] = true
		out = append(out, cycle.LoopID)
	}
	return out
}

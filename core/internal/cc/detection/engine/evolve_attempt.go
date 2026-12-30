package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/lib/logging"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/telemetry"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
)

// ErrRoundBudgetExhausted means the logical loop has used its whole round budget
// across attempts and a restart cannot run another baseline.
var ErrRoundBudgetExhausted = errors.New("detection loop round budget exhausted")

// loadAttemptState seeds a restart with prior attempts' round count, answer,
// and pending edits from loop_rounds / loop_results / loop_edits.
func (e *evolver) loadAttemptState(ctx context.Context) error {
	rounds, err := e.db.RoundsForLogicalLoop(ctx, e.baseLoopID)
	if err != nil {
		return err
	}
	e.globalUsed = len(rounds)

	loopIDs, err := e.db.PriorAttemptLoopIDs(ctx, e.baseLoopID, e.cfg.LoopID, e.attempt)
	if err != nil {
		e.logClass(logging.ClassWarning, "read prior attempt ids: %v", err)
	}
	if len(loopIDs) > 0 {
		answer, err := e.db.LastAnswerForLoops(ctx, loopIDs)
		if err != nil {
			e.logClass(logging.ClassWarning, "read prior attempt answer: %v", err)
		} else if answer != nil {
			e.priorAnswer = answer
			if uuid, ok := answer["expected_agent_uuid"].(string); ok && strings.TrimSpace(uuid) != "" {
				e.testedAgentUUIDs.Store(uuid, struct{}{})
			}
			if sc, ok := answer["shellcode"].(string); ok && strings.TrimSpace(sc) != "" {
				e.testedShellcodes.Store(sc, struct{}{})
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
	e.log("attempt %d (%s): carried %d prior rounds, %d pending edits, build options %s",
		e.attempt, model.AttemptLabel(e.attempt), e.globalUsed, len(e.pendingEdits),
		model.FormatBuildOptions(e.buildOptionsSnapshot()))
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
		line += "; no round recorded"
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
		_ = model.WalkSourceFiles(root.Dir, func(rel, path string) error {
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

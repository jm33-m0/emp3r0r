package loopmem

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/telemetry"
)

// OptionOutcome is one measured build-option-only candidate across any loop.
// The candidate history is authoritative: it already stores the effective
// options, verdict, score model, and evaluation score for every loop, so
// reading it here avoids a second memory table that could drift from the round
// records.
type OptionOutcome struct {
	LoopID          string
	Round           int
	Verdict         string
	ScoreModel      string
	Module          string
	BuildOptions    map[string]string
	ProducerOptions map[string]string
	Score           float64
	Execution       string
}

// OptionOutcomes returns measured build-option-only candidates for the active
// module and score model, newest first. Results from an older detector model
// are not comparable and are filtered out when the active model is known.
func (e *Store) OptionOutcomes(ctx context.Context) []OptionOutcome {
	if e == nil || e.DB == nil || e.DB.SQL() == nil {
		return nil
	}
	return e.optionOutcomesFor(ctx, e.ActiveScoreModel(ctx))
}

func (e *Store) optionOutcomesFor(ctx context.Context, activeModel string) []OptionOutcome {
	if e == nil || e.DB == nil || e.DB.SQL() == nil {
		return nil
	}
	activeModule := strings.TrimSpace(e.Cfg.Module)
	rows, err := e.DB.SQL().QueryContext(ctx, `
		SELECT c.loop_id, c.round, COALESCE(c.verdict, ''), c.build_options, c.producer_options,
		       COALESCE(e.ml_model, ''), AVG(COALESCE(e.ml_score, 0)),
		       COALESCE(MAX(e.execution), ''), COALESCE(NULLIF(MAX(p.module), ''), MAX(t.module), '')
		FROM loop_candidates c
		JOIN loop_evaluations e ON e.candidate_id = c.id
		LEFT JOIN traces t ON t.id = e.trace_pk
		LEFT JOIN payloads p ON p.id = t.payload_id
		WHERE c.name = ? AND c.state = ?
		GROUP BY c.id, e.ml_model
		ORDER BY c.id DESC
		LIMIT 200`, model.BuildOptionsCandidateName, model.CandidateStateEvaluated)
	if err != nil {
		return nil
	}
	defer func() { _ = rows.Close() }()
	var out []OptionOutcome
	for rows.Next() {
		var item OptionOutcome
		var rawBuild, rawProd string
		if err := rows.Scan(&item.LoopID, &item.Round, &item.Verdict, &rawBuild, &rawProd,
			&item.ScoreModel, &item.Score, &item.Execution, &item.Module); err != nil {
			continue
		}
		item.Module = sanitizeMemoryText(item.Module, 200)
		item.ScoreModel = sanitizeMemoryText(item.ScoreModel, 160)
		if activeModule != "" && !strings.EqualFold(item.Module, activeModule) {
			continue
		}
		if activeModel != "" && item.ScoreModel != activeModel {
			continue
		}
		item.Execution = sanitizeMemoryText(item.Execution, 40)
		if item.Execution != model.ExecutionVerified && item.Execution != model.ExecutionBlocked &&
			item.Execution != model.ExecutionStatic {
			continue
		}
		if item.Score <= 0 {
			continue
		}
		item.LoopID = sanitizeMemoryText(item.LoopID, 160)
		item.Verdict = sanitizeMemoryText(item.Verdict, 40)
		item.BuildOptions = sanitizeOptionMap(rawBuild)
		item.ProducerOptions = sanitizeOptionMap(rawProd)
		out = append(out, item)
	}
	return out
}

// optionSetKey canonicalizes one effective option set for comparison. Empty
// and nil maps encode identically so a merged plan and a stored candidate with
// no producer options compare equal.
func optionSetKey(buildOpts, producerOpts map[string]string) string {
	canonical := func(opts map[string]string) string {
		if len(opts) == 0 {
			return "{}"
		}
		return telemetry.EncodeStored(opts)
	}
	return canonical(buildOpts) + "\x00" + canonical(producerOpts)
}

// KnownBadOptionOutcome reports an exact option set already measured as a
// rejected or neutral build-option-only candidate for the active module and
// score model. Repeating it cannot produce new evidence.
func (e *Store) KnownBadOptionOutcome(ctx context.Context, buildOpts, producerOpts map[string]string) (OptionOutcome, bool) {
	want := optionSetKey(buildOpts, producerOpts)
	for _, outcome := range e.OptionOutcomes(ctx) {
		exact := optionSetKey(outcome.BuildOptions, outcome.ProducerOptions) == want
		shape := outcome.Execution == model.ExecutionBlocked &&
			model.SameFileShape(buildOpts, outcome.BuildOptions) &&
			optionSetKey(nil, producerOpts) == optionSetKey(nil, outcome.ProducerOptions)
		if !exact && !shape {
			continue
		}
		// OptionOutcomes is newest first. A newer accepted result supersedes
		// an older regression for the same set or file shape.
		switch outcome.Verdict {
		case string(model.CandidateVerdictAccepted):
			return OptionOutcome{}, false
		case string(model.CandidateVerdictRejected), string(model.CandidateVerdictNeutral):
			return outcome, true
		}
	}
	return OptionOutcome{}, false
}

// MemoryGuardBrief summarizes host-enforced memory without listing individual
// trials, so the planner sees the constraint rather than a trait menu.
func (e *Store) MemoryGuardBrief(ctx context.Context) string {
	if e == nil || e.DB == nil || e.DB.SQL() == nil {
		return ""
	}
	activeModel := e.ActiveScoreModel(ctx)
	module := strings.TrimSpace(e.Cfg.Module)
	var traits, stacks int64
	if err := e.DB.SQL().QueryRowContext(ctx, `
		SELECT COUNT(*) FROM loop_memory_techniques
		WHERE losses > wins AND (? = '' OR score_model = ?)`, activeModel, activeModel).Scan(&traits); err != nil {
		return ""
	}
	if err := e.DB.SQL().QueryRowContext(ctx, `
		SELECT COUNT(*) FROM (
			SELECT traits FROM loop_memory_combinations
			WHERE (? = '' OR module = ?)
			  AND (? = '' OR score_model = ?)
			GROUP BY traits HAVING SUM(losses) > SUM(wins)
		)`, module, module, activeModel, activeModel).Scan(&stacks); err != nil {
		return ""
	}
	options := map[string]string{}
	var rejectedEntries []string
	seen := map[string]struct{}{}
	for _, outcome := range e.optionOutcomesFor(ctx, activeModel) {
		key := optionSetKey(outcome.BuildOptions, outcome.ProducerOptions)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		options[key] = outcome.Verdict
		if outcome.Verdict != string(model.CandidateVerdictRejected) && outcome.Verdict != string(model.CandidateVerdictNeutral) {
			continue
		}
		if len(rejectedEntries) < 8 {
			if text := formatOptionOutcome(outcome); text != "" {
				rejectedEntries = append(rejectedEntries, text)
			}
		}
	}
	rejected := 0
	for _, verdict := range options {
		if verdict == string(model.CandidateVerdictRejected) || verdict == string(model.CandidateVerdictNeutral) {
			rejected++
		}
	}
	if traits == 0 && stacks == 0 && rejected == 0 {
		return ""
	}
	modelLabel := activeModel
	if modelLabel == "" {
		modelLabel = "current model"
	}
	msg := fmt.Sprintf("Host memory (%s): %d dead-end trait(s), %d failed stack(s), %d rejected option set(s) are verified and rejected automatically; do not enumerate memory beyond this avoid list. A prior-loop win is a hypothesis to re-verify, not a guaranteed replay.", modelLabel, traits, stacks, rejected)
	if badTraits := e.KnownBadTraitBrief(ctx, 12); badTraits != "" {
		msg += " Known-bad traits (avoid): " + badTraits + "."
	}
	if len(rejectedEntries) > 0 {
		msg += " Rejected option sets (avoid): " + strings.Join(rejectedEntries, "; ") + "."
	}
	return msg
}

func sanitizeOptionMap(raw string) map[string]string {
	decoded := telemetry.DecodeStored[map[string]string](raw)
	if len(decoded) == 0 {
		return nil
	}
	out := make(map[string]string, min(len(decoded), 32))
	for _, key := range slices.Sorted(maps.Keys(decoded)) {
		if len(out) >= 32 {
			break
		}
		cleanKey := sanitizeMemoryText(key, 80)
		if cleanKey == "" {
			continue
		}
		out[cleanKey] = sanitizeMemoryText(decoded[key], 200)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// formatOptionOutcome renders one measured option set compactly for the
// planner brief. Option values are model-changeable build/producer options.
func formatOptionOutcome(outcome OptionOutcome) string {
	format := func(opts map[string]string) string {
		if len(opts) == 0 {
			return ""
		}
		parts := make([]string, 0, min(len(opts), 12))
		for i, key := range slices.Sorted(maps.Keys(opts)) {
			if i >= 12 {
				break
			}
			label := sanitizeMemoryText(key, 80)
			if label == "" {
				continue
			}
			parts = append(parts, label+"="+sanitizeMemoryText(opts[key], 160))
		}
		return strings.Join(parts, " ")
	}
	build := format(outcome.BuildOptions)
	producer := format(outcome.ProducerOptions)
	if build == "" && producer == "" {
		return ""
	}
	text := build
	if producer != "" {
		if text != "" {
			text += " "
		}
		text += "producer{" + producer + "}"
	}
	if outcome.Score > 0 {
		text += fmt.Sprintf(" (%.3f)", outcome.Score)
	}
	return model.ClipUTF8(text, 600)
}

package knowledge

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

// MemoryChampion is a prior loop's verified clean champion, including the
// container build options that produced the clean result. Replaying only its
// traits under a different container is a different experiment.
type MemoryChampion struct {
	LoopID          string            `json:"loop_id"`
	Module          string            `json:"module,omitempty"`
	CommitSHA       string            `json:"commit_sha"`
	Candidate       int64             `json:"candidate,omitempty"`
	Traits          []string          `json:"traits,omitempty"`
	BuildOptions    map[string]string `json:"build_options,omitempty"`
	ProducerOptions map[string]string `json:"producer_options,omitempty"`
	Score           float64           `json:"score,omitempty"`
	ScoreModel      string            `json:"score_model,omitempty"`
	StaleModel      bool              `json:"stale_model,omitempty"`
	Execution       string            `json:"execution,omitempty"`
}

// VerifiedChampions returns prior clean verified champions newest first. The
// build options are part of the verified stack: a trait that cleaned an EXE
// under inject=self must not be re-tested under the current DLL/APC defaults
// without saying so.
func (e *Store) VerifiedChampions(ctx context.Context) []MemoryChampion {
	if e == nil || e.DB == nil || e.DB.SQL() == nil {
		return nil
	}
	rows, err := e.DB.SQL().QueryContext(ctx, `
		SELECT ch.loop_id, ch.commit_sha, ch.candidate_id, ch.traits, ch.build_options,
		       ch.producer_options, ch.score, ch.score_model, ch.execution, ch.module,
		       COALESCE((SELECT p.module FROM loop_evaluations e JOIN payloads p ON p.sha256 = e.artifact_sha256
		                 WHERE e.candidate_id = ch.candidate_id LIMIT 1), '')
		FROM loop_champion ch
		WHERE ch.loop_id <> ? AND ch.execution = ? AND ch.detection_high = 0
		ORDER BY ch.updated_at DESC
		LIMIT 20`, e.RoundLoopID(), model.ExecutionVerified)
	if err != nil {
		return nil
	}
	defer func() { _ = rows.Close() }()
	seen := map[string]struct{}{}
	var out []MemoryChampion
	for rows.Next() {
		var item MemoryChampion
		var rawTraits, rawBuild, rawProducer, storedModule, derivedModule string
		if err := rows.Scan(&item.LoopID, &item.CommitSHA, &item.Candidate, &rawTraits, &rawBuild,
			&rawProducer, &item.Score, &item.ScoreModel, &item.Execution, &storedModule, &derivedModule); err != nil {
			return out
		}
		item.LoopID = sanitizeMemoryLoopID(item.LoopID)
		item.CommitSHA = sanitizeMemoryText(item.CommitSHA, 80)
		item.Module = strings.ToLower(strings.TrimSpace(storedModule))
		if item.Module == "" {
			item.Module = strings.ToLower(strings.TrimSpace(derivedModule))
		}
		currentModule := strings.ToLower(strings.TrimSpace(e.Cfg.Module))
		if currentModule != "" && !strings.EqualFold(item.Module, currentModule) {
			continue
		}
		if item.LoopID == "" || memoryShortCommit(item.CommitSHA) == "" {
			continue
		}
		item.BuildOptions = sanitizeOptionMap(rawBuild)
		item.ProducerOptions = sanitizeOptionMap(rawProducer)
		dedupKey := item.CommitSHA + "\x00" +
			model.FormatBuildOptions(item.BuildOptions) + "\x00" +
			model.FormatBuildOptions(item.ProducerOptions)
		if _, dup := seen[dedupKey]; dup {
			continue
		}
		seen[dedupKey] = struct{}{}
		for _, trait := range telemetry.DecodeStored[[]string](rawTraits) {
			if name := sanitizeMemoryText(trait, 160); name != "" {
				item.Traits = append(item.Traits, name)
			}
		}
		item.ScoreModel = sanitizeMemoryText(item.ScoreModel, 160)
		item.Execution = sanitizeMemoryText(item.Execution, 40)
		out = append(out, item)
		if len(out) >= 4 {
			break
		}
	}
	return out
}

func (e *Store) verifiedChampionsForModel(ctx context.Context, activeModel string) []MemoryChampion {
	winners := e.VerifiedChampions(ctx)
	if activeModel == "" {
		return winners
	}
	for i := range winners {
		if winners[i].ScoreModel != "" && winners[i].ScoreModel != activeModel {
			winners[i].StaleModel = true
		}
	}
	return winners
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
	traitWhere := []string{"losses > wins"}
	var traitArgs []any
	if clause, mArgs := scoreModelFilterSQL("score_model", activeModel); clause != "" {
		traitWhere = append(traitWhere, clause)
		traitArgs = append(traitArgs, mArgs...)
	}
	if err := e.DB.SQL().QueryRowContext(ctx, `
		SELECT COUNT(*) FROM loop_memory_techniques
		WHERE `+strings.Join(traitWhere, " AND "), traitArgs...).Scan(&traits); err != nil {
		return ""
	}
	comboWhere := []string{"(? = '' OR module = ?)"}
	comboArgs := []any{module, module}
	if clause, mArgs := scoreModelFilterSQL("score_model", activeModel); clause != "" {
		comboWhere = append(comboWhere, clause)
		comboArgs = append(comboArgs, mArgs...)
	}
	if err := e.DB.SQL().QueryRowContext(ctx, `
		SELECT COUNT(*) FROM (
			SELECT traits FROM loop_memory_combinations
			WHERE `+strings.Join(comboWhere, " AND ")+`
			GROUP BY traits HAVING SUM(losses) > SUM(wins)
		)`, comboArgs...).Scan(&stacks); err != nil {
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
	winners := e.verifiedChampionsForModel(ctx, activeModel)
	if traits == 0 && stacks == 0 && rejected == 0 && len(winners) == 0 {
		return ""
	}
	var sections []string
	if traits != 0 || stacks != 0 || rejected != 0 {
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
		sections = append(sections, msg)
	}
	if len(winners) > 0 {
		lines := make([]string, 0, len(winners))
		for _, winner := range winners {
			traitList := "none"
			if len(winner.Traits) > 0 {
				traitList = strings.Join(winner.Traits, " + ")
			}
			buildOpts := model.FormatBuildOptions(winner.BuildOptions)
			if buildOpts == "" {
				buildOpts = "none"
			}
			line := fmt.Sprintf("- %s (%s) commit %s: traits %s; build_options %s",
				winner.LoopID, winner.Module, memoryShortCommit(winner.CommitSHA), traitList, buildOpts)
			if producerOpts := model.FormatBuildOptions(winner.ProducerOptions); len(winner.ProducerOptions) > 0 && producerOpts != "" {
				line += "; producer_options " + producerOpts
			}
			if winner.ScoreModel != "" {
				if winner.StaleModel {
					line += " (score_model " + winner.ScoreModel + ", stale)"
				} else {
					line += " (score_model " + winner.ScoreModel + ")"
				}
			}
			lines = append(lines, line)
		}
		sections = append(sections, "Verified prior winners (replay the full source commit with its recorded build/producer options; set plan build_options and producer_options to match this container instead of testing its traits under the current container):\n"+strings.Join(lines, "\n"))
	}
	return strings.Join(sections, "\n")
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

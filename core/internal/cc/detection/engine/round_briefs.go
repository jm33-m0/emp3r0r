package engine

import (
	"context"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/knowledge"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/report"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
)

type roundPlateauState = model.RoundPlateauState

func (e *evolver) roundPlateauState(ctx context.Context) roundPlateauState {
	var st roundPlateauState
	if e == nil || e.db == nil {
		return st
	}
	loopID := e.roundLoopID()
	champion, ok, err := e.db.Champion(ctx, loopID)
	if err == nil && ok {
		st.Champion = champion
		st.HasChampion = true
		st.StaticMLBlocked = champion.Execution == executionBlocked && model.IsEndpointMLScoreModel(champion.ScoreModel)
		st.ChampionThreshold = e.championEvaluationThreshold(ctx, champion)
	}
	rounds, err := e.db.Rounds(ctx, loopID)
	if err != nil {
		return st
	}
	st.MechanismsOnChampion = map[string]int{}
	for i := len(rounds) - 1; i >= 0; i-- {
		rec := rounds[i]
		if rec.Verdict == model.RoundVerdictEvaluated {
			continue
		}
		if rec.Verdict == string(model.CandidateVerdictAccepted) {
			break
		}
		st.RoundsSincePromotion++
		mech := strings.ToLower(strings.TrimSpace(rec.Mechanism))
		if mech != "" {
			st.MechanismsOnChampion[mech]++
			if st.LastMechanism == "" {
				st.LastMechanism = mech
				st.ConsecutiveSameMechanism = 1
			} else if st.LastMechanism == mech && st.ConsecutiveSameMechanism == st.RoundsSincePromotion-1 {
				st.ConsecutiveSameMechanism++
			}
		}
	}
	if e.db.SQL() != nil {
		if st.HasChampion && strings.TrimSpace(champion.CommitSHA) != "" {
			_ = e.db.SQL().QueryRowContext(ctx, `
				SELECT COUNT(*) FROM loop_candidates
				WHERE loop_id = ? AND base_commit = ? AND name = ? AND state = 'evaluated'`,
				loopID, champion.CommitSHA, model.BuildOptionsCandidateName).Scan(&st.OptionRoundsOnChampion)
		}
		_ = e.db.SQL().QueryRowContext(ctx, `
			SELECT COUNT(*) FROM loop_evaluations ev
			JOIN loop_candidates c ON c.id = ev.candidate_id
			WHERE c.loop_id = ? AND ev.verified = 1`, loopID).Scan(&st.VerifiedCount)
	}
	return st
}

// recentRoundsBrief shows only the last few round outcomes, not a trait ledger.
func (e *evolver) recentRoundsBrief(ctx context.Context) string {
	if e == nil || e.db == nil || e.db.SQL() == nil {
		return ""
	}
	rows, err := e.db.SQL().QueryContext(ctx, `
		SELECT r.round, COALESCE(r.mechanism, ''), COALESCE(r.verdict, ''), COALESCE(MIN(ev.ml_score), 0)
		FROM loop_rounds r
		LEFT JOIN loop_candidates c ON c.loop_id = r.loop_id AND c.round = r.round
		LEFT JOIN loop_evaluations ev ON ev.candidate_id = c.id
		WHERE r.loop_id = ?
		GROUP BY r.id
		ORDER BY r.round DESC LIMIT 4`, e.roundLoopID())
	if err != nil {
		return ""
	}
	defer func() { _ = rows.Close() }()
	var lines []string
	for rows.Next() {
		var round int
		var mechanism, verdict string
		var score float64
		if rows.Scan(&round, &mechanism, &verdict, &score) != nil {
			return ""
		}
		line := fmt.Sprintf("- round %d %s: %s", round, model.HeaderOrNone(mechanism), model.HeaderOrNone(verdict))
		if score > 0 {
			line += fmt.Sprintf(" (score %.3f)", score)
		}
		lines = append(lines, line)
	}
	if len(lines) == 0 {
		return ""
	}
	slices.Reverse(lines)
	return "Recent rounds (oldest to newest):\n" + strings.Join(lines, "\n")
}

// plateauBrief summarizes prolonged stalls on the current champion so the
// planner stops cycling incremental tweaks and pivots structurally.
func (e *evolver) plateauBrief(ctx context.Context) string {
	st := e.roundPlateauState(ctx)
	if st.RoundsSincePromotion < model.PlateauWarningRounds || !st.HasChampion {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Plateau status: %d consecutive round(s) since the last champion promotion (%d verified execution(s) in this loop).",
		st.RoundsSincePromotion, st.VerifiedCount)
	if st.Champion.Measured {
		fmt.Fprintf(&b, "\n- Champion %s: score %.3f", model.ShortSHA(st.Champion.CommitSHA), st.Champion.Score)
		if st.ChampionThreshold > 0 {
			fmt.Fprintf(&b, " vs threshold %.3f (gap %+.3f)", st.ChampionThreshold, st.Champion.Score-st.ChampionThreshold)
		}
		fmt.Fprintf(&b, ", execution %s", model.HeaderOrNone(st.Champion.Execution))
		if strings.TrimSpace(st.Champion.ScoreModel) != "" {
			fmt.Fprintf(&b, ", model %s", st.Champion.ScoreModel)
		}
		b.WriteByte('.')
	}
	if len(st.MechanismsOnChampion) > 0 {
		parts := make([]string, 0, len(st.MechanismsOnChampion))
		for _, mech := range slices.Sorted(maps.Keys(st.MechanismsOnChampion)) {
			parts = append(parts, fmt.Sprintf("%s (%d)", mech, st.MechanismsOnChampion[mech]))
		}
		fmt.Fprintf(&b, "\n- Mechanisms tried since last promotion: %s.", strings.Join(parts, ", "))
	}
	if st.StaticMLBlocked {
		b.WriteString("\n- No promotion: change the file shape or structural loading path from observed evidence; runtime-only build changes and cosmetic metadata edits cannot clear a pre-execution verdict. If no new evidence-backed structural lever remains, return action=stop with the residual.")
	} else {
		b.WriteString("\n- No promotion: change the mechanism or structural lever. If no evidence-backed lever remains, return action=stop with the residual.")
	}
	return b.String()
}

// isTechniqueInLiveSource reports whether LoopMemory holds a technique matching
// slug whose recorded winning edit is already present verbatim in the live tree.
func (e *evolver) isTechniqueInLiveSource(ctx context.Context, slug string) (string, bool) {
	if e == nil || e.db == nil || e.db.SQL() == nil || strings.TrimSpace(e.cfg.ModuleDir) == "" {
		return "", false
	}
	slug = knowledge.MemoryTraitSlug(slug)
	if slug == "" {
		return "", false
	}
	rows, err := e.db.SQL().QueryContext(ctx, `
		SELECT id, name FROM loop_memory_techniques
		WHERE lower(name) = ? OR lower(name) = ?
		ORDER BY updated_at DESC LIMIT 8`, "trait|"+slug, slug)
	if err != nil {
		return "", false
	}
	type ref struct {
		id   int64
		name string
	}
	var refs []ref
	for rows.Next() {
		var r ref
		if err := rows.Scan(&r.id, &r.name); err == nil {
			refs = append(refs, r)
		}
	}
	_ = rows.Close()
	for _, r := range refs {
		examples := e.memory().MemoryExamples(ctx, r.id)
		if len(examples) == 0 {
			continue
		}
		if e.memory().MemoryTechniqueAlreadyInLiveSource(model.MemoryTechnique{ID: r.id, Name: r.name, Examples: examples}) {
			files := make([]string, 0, len(examples))
			for _, ex := range examples {
				if ex.File != "" {
					files = analysis.AppendUnique(files, ex.File)
				}
			}
			return strings.Join(files, ", "), true
		}
	}
	return "", false
}

// championBrief names the retained commit, its measured state, and what each
// retained champion trait already implements in the live source.
func (e *evolver) championBrief(ctx context.Context) string {
	champion, ok, err := e.db.Champion(ctx, e.roundLoopID())
	if err != nil || !ok || champion.CommitSHA == "" {
		return ""
	}
	storedByName := map[string]model.Trait{}
	if stored, err := e.db.TraitsInLoop(ctx, e.roundLoopID()); err == nil {
		for _, trait := range stored {
			storedByName[trait.Name] = trait
		}
	}
	traits := champion.Traits
	if len(traits) == 0 {
		// The champion row's own list can lag the trait table: a decision that
		// reloaded the round without the retained row wrote an empty set. The
		// accepted traits are what the commit actually contains.
		for _, trait := range storedByName {
			if trait.Status == model.TraitStatusAccepted {
				traits = append(traits, trait.Name)
			}
		}
		slices.Sort(traits)
	}
	carry := ""
	if len(champion.Carry) > 0 {
		carry = "; carry: " + strings.Join(champion.Carry, ", ")
	}
	if len(champion.Requires) > 0 {
		carry += "; requires: " + strings.Join(champion.Requires, ", ")
	}
	score := fmt.Sprintf("score %.3f", champion.Score)
	if champion.Measured {
		if threshold := e.championEvaluationThreshold(ctx, champion); threshold > 0 {
			score += fmt.Sprintf(" vs threshold %.3f (gap %+.3f)", threshold, champion.Score-threshold)
		}
	}
	if !champion.Measured {
		switch champion.Execution {
		case executionVerified:
			// The payload ran and checked in; no detection verdict means there
			// is no comparable score, not that it never detonated.
			score = "no score (execution verified; no detection verdict)"
		default:
			score = "unmeasured (the retained source has not detonated successfully)"
		}
	}
	meta := ""
	if strings.TrimSpace(champion.ScoreModel) != "" || strings.TrimSpace(champion.Execution) != "" {
		var parts []string
		if strings.TrimSpace(champion.ScoreModel) != "" {
			parts = append(parts, "model "+champion.ScoreModel)
		}
		if strings.TrimSpace(champion.Execution) != "" {
			parts = append(parts, "execution "+champion.Execution)
		}
		meta = " (" + strings.Join(parts, ", ") + ")"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Champion %s %s%s; traits: %s%s\n",
		model.ShortSHA(champion.CommitSHA), score, meta, model.HeaderOrNone(strings.Join(traits, ", ")), carry)
	if len(traits) > 0 {
		var details []string
		for _, name := range traits {
			trait, found := storedByName[name]
			if !found {
				continue
			}
			line := fmt.Sprintf("- `%s`", name)
			if len(trait.Files) > 0 {
				line += " (files: " + strings.Join(trait.Files, ", ") + ")"
			}
			if note := analysis.Clip(sanitize.SanitizeOneLine(trait.Note), 220); note != "" {
				line += ": " + note
			}
			details = append(details, line)
		}
		if len(details) > 0 {
			b.WriteString("Retained champion traits already applied in live source (do not re-propose or re-bundle):\n")
			for _, line := range details {
				b.WriteString(line + "\n")
			}
		}
	}
	return b.String()
}

// roundTableBrief renders the measured round a planner has not decided yet.
func (e *evolver) roundTableBrief(ctx context.Context) string {
	var b strings.Builder
	if e.db == nil {
		return ""
	}
	if round, ok, err := e.db.UndecidedRound(ctx, e.roundLoopID()); err == nil && ok {
		if result, err := e.db.LoadRound(ctx, e.roundLoopID(), round); err == nil {
			view := roundViewOf(result)
			fmt.Fprintf(&b, "Round %d is measured and undecided (band %.3f):\n", view.Round, view.Band)
			for _, candidate := range view.Candidates {
				modelTag := ""
				if m := strings.TrimSpace(candidate.ScoreModel); m != "" {
					modelTag = " model=" + m
					if result.Champion.Measured && strings.TrimSpace(result.Champion.ScoreModel) != "" && m != strings.TrimSpace(result.Champion.ScoreModel) {
						candTier := model.ScoreTier(m)
						baseTier := model.ScoreTier(result.Champion.ScoreModel)
						if candTier > baseTier {
							modelTag += fmt.Sprintf(" (tier regression %d>%d vs champion %s)", candTier, baseTier, result.Champion.ScoreModel)
						} else if candTier < baseTier {
							modelTag += fmt.Sprintf(" (tier improvement %d<%d vs champion %s)", candTier, baseTier, result.Champion.ScoreModel)
						}
					}
				}
				memTag := ""
				if candidate.MemoryScore > 0 && strings.TrimSpace(candidate.ScoreModel) != model.ScoreModelFindingsMemory {
					memTag = fmt.Sprintf(" memory_score=%.3f", candidate.MemoryScore)
				}
				fmt.Fprintf(&b, "- id=%d %s traits=%s score=%s%s%s range=%.3f-%.3f scans=%d verdict=%s execution=%s state=%s\n",
					candidate.ID, model.HeaderOrNone(candidate.Name),
					model.HeaderOrNone(strings.Join(candidate.Traits, "+")),
					candidateScoreLabel(candidate), modelTag, memTag, candidate.Low, candidate.High,
					candidate.Scans, model.HeaderOrNone(candidate.Verdict), model.HeaderOrNone(candidate.Execution),
					model.HeaderOrNone(candidate.State))
				if candidate.Reason != "" {
					fmt.Fprintf(&b, "  reason: %s\n", analysis.Clip(sanitize.SanitizeOneLine(candidate.Reason), 300))
				}
				for _, conflict := range candidate.Conflict {
					fmt.Fprintf(&b, "  conflict: %s\n", conflict)
				}
			}
			b.WriteString("Call " + model.ToolRoundDecision + " first: champion=<candidate id, 0 keeps the current one>, keep/drop the traits, then plan the next round.\n")
		}
	}
	b.WriteString(e.championBrief(ctx))
	return b.String()
}

// loopReport renders the final report. A loop that measured rounds gets a round
// report: cycle comparison counts do not exist for it, and scanner coverage
// must be read next to every finding count.
func (e *evolver) loopReport(ctx context.Context, answer map[string]any, edits []model.EditRecord) string {
	if e.db != nil {
		if rounds, err := e.db.Rounds(ctx, e.roundLoopID()); err == nil && len(rounds) > 0 {
			return e.roundsReportBody(ctx, answer, edits)
		}
	}
	return report.RenderLoopReport(answer, edits)
}

// loopSummary renders the executive summary for the same two cases.
func (e *evolver) loopSummary(ctx context.Context, answer map[string]any, edits []model.EditRecord) string {
	if e.db != nil {
		if rounds, err := e.db.Rounds(ctx, e.roundLoopID()); err == nil && len(rounds) > 0 {
			return e.roundsSummaryBody(ctx, answer)
		}
	}
	return report.RenderLoopSummary(answer, edits)
}

// roundsReportBody renders a loop that measured rounds. Unlike the cycle
// report it has no per-cycle finding comparison, so every finding count is
// shown with the scanner coverage it came from; a missing analyzer is reported
// as a gap rather than as a clean result.
func (e *evolver) roundsReportBody(ctx context.Context, answer map[string]any, edits []model.EditRecord) string {
	rounds, err := e.db.Rounds(ctx, e.roundLoopID())
	if err != nil || len(rounds) == 0 {
		return ""
	}
	var b strings.Builder
	writeRoundReportOutcome(&b, answer, roundReportLoopID(answer, e.roundLoopID()))
	report.RenderRuntimeValidation(&b, answer)

	champion, hasChampion, err := e.db.Champion(ctx, e.roundLoopID())
	writeRoundReportChampion(&b, champion, err == nil && hasChampion && champion.CommitSHA != "")

	loadedRounds := e.loadRoundResults(ctx, rounds)
	e.renderRoundDetection(&b, ctx, loadedRounds, champion)
	e.renderWinningEdits(&b, ctx, edits)
	e.renderRoundCoverage(&b, ctx, champion.Candidate)

	writeRoundReportRoundsTable(&b, rounds)
	total, verified, findingLines := e.writeRoundReportCandidatesTable(ctx, &b, loadedRounds)
	writeRoundReportFindingLines(&b, findingLines, total, verified)

	traits, err := e.db.TraitsInLoop(ctx, e.roundLoopID())
	if err == nil {
		writeRoundReportTraits(&b, traits)
	}
	writeRoundReportResiduals(&b, answer)

	report.RenderGitHistory(&b, answer)
	report.RenderModelUsage(&b, answer)
	return b.String()
}

// roundsSummaryBody is the compact round-mode summary. It names scanner
// coverage because the finding counts mean nothing without it.
func (e *evolver) roundsSummaryBody(ctx context.Context, answer map[string]any) string {
	rounds, err := e.db.Rounds(ctx, e.roundLoopID())
	if err != nil || len(rounds) == 0 {
		return ""
	}
	var b strings.Builder
	loopID := report.AnswerString(answer, "loop_id")
	if loopID == "" {
		loopID = e.roundLoopID()
	}
	fmt.Fprintf(&b, "# Detection loop `%s`\n\n", loopID)

	summary := report.AnswerString(answer, "summary")
	if summary == "" {
		summary = "The agent did not return a final summary."
	}
	fmt.Fprintf(&b, "**Outcome (model-reported):** %s\n\n", report.ClipProse(summary, 700))

	total, verified := 0, 0
	for _, round := range rounds {
		result, err := e.db.LoadRound(ctx, e.roundLoopID(), round.Round)
		if err != nil {
			continue
		}
		for _, candidate := range result.Candidates {
			total++
			if candidate.Verified {
				verified++
			}
		}
	}
	champion, hasChampion, err := e.db.Champion(ctx, e.roundLoopID())
	var championEval model.CandidateEvaluation
	if err == nil && hasChampion && champion.Candidate > 0 {
		championEval = e.lastEvaluation(ctx, champion.Candidate)
	}
	coverage := championEval.Coverage
	label := coverageLabel(coverage)

	fmt.Fprintf(&b, "| Run | Value |\n| --- | --- |\n")
	fmt.Fprintf(&b, "| Rounds | %d |\n", len(rounds))
	fmt.Fprintf(&b, "| Candidates | %d |\n", total)
	fmt.Fprintf(&b, "| Verified executions | %d/%d |\n", verified, total)
	if err == nil && hasChampion && champion.CommitSHA != "" {
		fmt.Fprintf(&b, "| Champion | `%s`, %s, execution %s, detection high %s |\n",
			model.ShortSHA(champion.CommitSHA), championScoreLabel(champion),
			model.HeaderOrNone(champion.Execution), yesNoLabel(champion.High))
	}
	if traits := acceptedTraitNames(ctx, e); len(traits) > 0 {
		fmt.Fprintf(&b, "| Winning edits | %s |\n", report.InlineCodeList(traits))
	}
	sandboxLabel := "LitterBox"
	if e.platform() == platformLinux {
		sandboxLabel = "PenguinBox"
	}
	if analyzer := analyzerFindings(championEval.Findings); len(analyzer) > 0 {
		fmt.Fprintf(&b, "| %s findings | %d recorded |\n", sandboxLabel, len(analyzer))
	} else {
		fmt.Fprintf(&b, "| %s findings | none recorded (coverage %s) |\n", sandboxLabel, label)
	}
	if championEval.Model != "" {
		fmt.Fprintf(&b, "| Endpoint verdict | %s |\n", endpointVerdictLabel(championEval))
	} else if err == nil && hasChampion && champion.Execution == executionVerified {
		b.WriteString("| Endpoint verdict | no score recorded (execution verified; no detection verdict) |\n")
	}
	fmt.Fprintf(&b, "| Scanner coverage | %s |\n", label)
	if usage, ok := report.TokenUsageFromAnswer(answer); ok {
		fmt.Fprintf(&b, "| Tokens | %s in / %s out |\n", model.FormatTokenCount(usage.Input), model.FormatTokenCount(usage.Output))
		fmt.Fprintf(&b, "| Estimated cost | %s |\n", model.CostLabel(usage))
	}
	if label == "none recorded" || strings.Contains(label, "incomplete") {
		fmt.Fprintf(&b, "\n> Finding counts are not a clean result: scanner coverage is %s.\n", label)
	}
	report.RenderRuntimeValidation(&b, answer)
	if coverage != nil && e.platform() == platformWindows && !coverageHasMemoryScanner(coverage) {
		fmt.Fprintf(&b, "\n> No memory scanner (%s) covered the final payload; a zero injected-memory finding count is not evidence of a clean process.\n",
			strings.Join(memoryScannerLabels(), ", "))
	}
	return b.String()
}

// renderRoundCoverage lists which analyzers produced evidence for the final
// payload and calls out the gap when one did not run.
func (e *evolver) renderRoundCoverage(b *strings.Builder, ctx context.Context, candidateID int64) {
	if candidateID <= 0 {
		return
	}
	evaluations, err := e.db.Evaluations(ctx, candidateID)
	if err != nil || len(evaluations) == 0 {
		return
	}
	coverage := evaluations[len(evaluations)-1].Coverage
	b.WriteString("## Scanner coverage\n\n")
	if coverageLabel(coverage) == "none recorded" {
		b.WriteString("No scanner coverage was recorded for the final payload. A zero finding count is a coverage gap, not a clean result.\n\n")
		return
	}
	if len(coverage.Analyzers) > 0 {
		b.WriteString("| Analyzer | Status |\n| --- | --- |\n")
		for _, name := range slices.Sorted(maps.Keys(coverage.Analyzers)) {
			fmt.Fprintf(b, "| `%s` | %s |\n", sanitize.SanitizeOneLine(name), model.HeaderOrNone(sanitize.SanitizeOneLine(coverage.Analyzers[name])))
		}
		b.WriteString("\n")
	}
	if len(coverage.Delivered) > 0 {
		fmt.Fprintf(b, "- Delivered: %s\n", analysis.Clip(sanitize.SanitizeOneLine(strings.Join(coverage.Delivered, ", ")), 600))
	}
	if len(coverage.Expected) > 0 {
		fmt.Fprintf(b, "- Expected: %s\n", analysis.Clip(sanitize.SanitizeOneLine(strings.Join(coverage.Expected, ", ")), 600))
	}
	if len(coverage.Missing) > 0 {
		fmt.Fprintf(b, "- **Missing:** %s\n", analysis.Clip(sanitize.SanitizeOneLine(strings.Join(coverage.Missing, ", ")), 600))
		b.WriteString("\n> Coverage is incomplete: these finding counts are a gap, not a clean result.\n\n")
	} else {
		b.WriteString("\n")
	}
	if e.platform() == platformWindows && !coverageHasMemoryScanner(coverage) {
		fmt.Fprintf(b, "> No memory scanner (%s) covered the final payload; a zero injected-memory finding count is not evidence of a clean process.\n\n",
			strings.Join(memoryScannerLabels(), ", "))
	}
}

func championScoreLabel(champion model.ChampionState) string {
	if champion.Measured {
		return fmt.Sprintf("score %.3f", champion.Score)
	}
	if champion.Execution == executionVerified {
		return "no score (execution verified; no detection verdict)"
	}
	return "no score"
}

func yesNoLabel(value bool) string {
	if value {
		return "yes"
	}
	return "no"
}

func coverageLabel(coverage *model.TelemetryCoverage) string {
	if coverage == nil {
		return "none recorded"
	}
	if len(coverage.Missing) > 0 {
		return fmt.Sprintf("incomplete (%d missing)", len(coverage.Missing))
	}
	if len(coverage.Delivered) == 0 && len(coverage.Analyzers) == 0 {
		return "none recorded"
	}
	return fmt.Sprintf("delivered (%d source(s), %d analyzer(s))", len(coverage.Delivered), len(coverage.Analyzers))
}

func memoryScannerLabels() []string {
	return []string{"Moneta", "pe-sieve", "HollowsHunter", "HSB", "Patriot", "Blender"}
}

func coverageHasMemoryScanner(coverage *model.TelemetryCoverage) bool {
	markers := []string{"moneta", "pe_sieve", "pe-sieve", "hollows_hunter", "hollowshunter", "hsb", "patriot", "blender"}
	matches := func(value string) bool {
		value = strings.ToLower(value)
		for _, marker := range markers {
			if strings.Contains(value, marker) {
				return true
			}
		}
		return false
	}
	for name, status := range coverage.Analyzers {
		if matches(name) && analysis.AnalyzerStatusDelivered(status) {
			return true
		}
	}
	for _, name := range coverage.Delivered {
		if matches(name) {
			return true
		}
	}
	return false
}

// lastEvaluation returns the most recent detonation recorded for a candidate.
func (e *evolver) lastEvaluation(ctx context.Context, candidateID int64) model.CandidateEvaluation {
	if candidateID <= 0 || e.db == nil {
		return model.CandidateEvaluation{}
	}
	evaluations, err := e.db.Evaluations(ctx, candidateID)
	if err != nil || len(evaluations) == 0 {
		return model.CandidateEvaluation{}
	}
	return evaluations[len(evaluations)-1]
}

// championEvaluationThreshold returns the classifier threshold that produced
// the champion's score. A traitless baseline champion has Candidate 0, so it
// resolves the baseline candidate row instead of leaving the threshold blank
// (which let the model mistake the score_model version suffix for threshold).
func (e *evolver) championEvaluationThreshold(ctx context.Context, champion model.ChampionState) float64 {
	if e == nil || e.db == nil || !champion.Measured {
		return 0
	}
	candidateID := champion.Candidate
	if candidateID <= 0 && strings.TrimSpace(champion.CommitSHA) != "" && e.db.SQL() != nil {
		_ = e.db.SQL().QueryRowContext(ctx, `
			SELECT id FROM loop_candidates
			WHERE loop_id = ? AND lower(name) = lower(?) AND lower(base_commit) = lower(?)
			ORDER BY id DESC LIMIT 1`,
			e.roundLoopID(), model.BaselineCandidateName, champion.CommitSHA).Scan(&candidateID)
	}
	if candidateID <= 0 {
		return 0
	}
	return e.lastEvaluation(ctx, candidateID).Threshold
}

// renderRoundDetection states what stopped the baseline and what the final
// payload does instead. It lists LitterBox analyzer findings when the scanners
// produced any; when they did not, it reports the EDR detection and the changes
// that bypassed it, because an unscanned process is not a clean one.
func (e *evolver) renderRoundDetection(b *strings.Builder, ctx context.Context, rounds []model.RoundResult, champion model.ChampionState) {
	var baseline, final *model.CandidateResult
	for i := range rounds {
		for j := range rounds[i].Candidates {
			candidate := &rounds[i].Candidates[j]
			if baseline == nil && model.IsBaselineCandidate(candidate.Candidate) {
				baseline = candidate
			}
			if champion.Candidate > 0 && candidate.Candidate.ID == champion.Candidate {
				final = candidate
			}
		}
	}
	if final == nil {
		return
	}
	var baselineEval model.CandidateEvaluation
	if baseline != nil {
		baselineEval = e.lastEvaluation(ctx, baseline.Candidate.ID)
	}
	finalEval := e.lastEvaluation(ctx, final.Candidate.ID)
	traits := acceptedTraitNames(ctx, e)

	b.WriteString("## Detection and bypass\n\n")
	b.WriteString("| | Baseline | Final |\n| --- | --- | --- |\n")
	fmt.Fprintf(b, "| Endpoint verdict | %s | %s |\n", endpointVerdictLabel(baselineEval), endpointVerdictLabel(finalEval))
	baselineExecution := ""
	baselineHigh := false
	if baseline != nil {
		baselineExecution = baseline.Execution
		baselineHigh = baseline.DetectionHigh
	}
	fmt.Fprintf(b, "| Execution | %s | %s |\n", model.HeaderOrNone(baselineExecution), model.HeaderOrNone(final.Execution))
	fmt.Fprintf(b, "| Detection high | %s | %s |\n", yesNoLabel(baselineHigh), yesNoLabel(final.DetectionHigh))
	if len(traits) > 0 {
		if final.DetectionHigh {
			fmt.Fprintf(b, "\n**Accepted score-reducing traits:** %s. The endpoint still records a detection high.\n\n", report.InlineCodeList(traits))
		} else {
			fmt.Fprintf(b, "\n**Bypassed by:** %s.\n\n", report.InlineCodeList(traits))
		}
	}

	sandboxLabel := "LitterBox"
	if e.platform() == platformLinux {
		sandboxLabel = "PenguinBox"
	}
	analyzer := analyzerFindings(finalEval.Findings)
	if len(analyzer) > 0 {
		fmt.Fprintf(b, "### %s analyzer findings (final payload)\n\n", sandboxLabel)
		for _, line := range model.LimitStrings(analyzer, 8) {
			fmt.Fprintf(b, "- %s\n", analysis.Clip(sanitize.SanitizeOneLine(line), 240))
		}
		b.WriteString("\n")
		return
	}

	fmt.Fprintf(b, "### %s analyzer findings\n\nNone were recorded for the final payload.\n\n", sandboxLabel)
	if label := coverageLabel(finalEval.Coverage); label == "none recorded" || strings.Contains(label, "incomplete") {
		fmt.Fprintf(b, "Scanner coverage is %s, so a zero count is a coverage gap, not a clean process.\n\n", label)
	}
	b.WriteString("### EDR detection\n\n")
	if baseline != nil {
		fmt.Fprintf(b, "- Baseline: %s; execution %s, detection high %s.\n",
			highFindingSummary(baseline.Findings), model.HeaderOrNone(baseline.Execution), yesNoLabel(baselineHigh))
	}
	fmt.Fprintf(b, "- Final: execution %s, detection high %s", model.HeaderOrNone(final.Execution), yesNoLabel(final.DetectionHigh))
	if finalEval.Model == "" {
		b.WriteString("; the endpoint raised no malware-prevention verdict")
	} else {
		fmt.Fprintf(b, " (%s)", endpointVerdictLabel(finalEval))
	}
	b.WriteString(".\n")
	if len(traits) > 0 {
		if final.DetectionHigh {
			fmt.Fprintf(b, "- Accepted score-reducing traits: %s; each accepted trait is a source edit listed below.\n", report.InlineCodeList(traits))
		} else {
			fmt.Fprintf(b, "- Bypass: %s; each accepted trait is a source edit listed below.\n", report.InlineCodeList(traits))
		}
	}
	b.WriteString("\n")
}

// renderWinningEdits lists only the source changes that carried the champion:
// the accepted traits and the model edits that own their files.
func (e *evolver) renderWinningEdits(b *strings.Builder, ctx context.Context, edits []model.EditRecord) {
	traits, err := e.db.TraitsInLoop(ctx, e.roundLoopID())
	if err != nil {
		return
	}
	modEdits := report.ModelEdits(edits)
	b.WriteString("## Winning edits\n\n")
	accepted := 0
	for _, trait := range traits {
		if trait.Status != model.TraitStatusAccepted {
			continue
		}
		accepted++
		fmt.Fprintf(b, "### `%s` (round %d)\n\n", trait.Name, trait.Round)
		if trait.CommitSHA != "" {
			fmt.Fprintf(b, "- Commit: `%s`\n", model.ShortSHA(trait.CommitSHA))
		}
		if len(trait.Files) > 0 {
			fmt.Fprintf(b, "- Files: %s\n", report.InlineCodeList(trait.Files))
		}
		if note := strings.TrimSpace(trait.Note); note != "" {
			fmt.Fprintf(b, "- Trait: %s\n", report.ClipProse(sanitize.SanitizeOneLine(note), 400))
		}
		listed := 0
		for _, edit := range modEdits {
			// Edits are recorded against the round that applied them, so a
			// shared file does not make one trait own another trait's changes.
			if trait.Round > 0 && edit.Iteration != trait.Round {
				continue
			}
			if !traitOwnsFile(trait, edit.File) {
				continue
			}
			fmt.Fprintf(b, "- `%s`: %s\n", sanitize.SanitizeOneLine(report.EditPath(edit)), report.ClipProse(sanitize.SanitizeOneLine(edit.Reason), 200))
			listed++
			if listed >= 10 {
				break
			}
		}
		b.WriteString("\n")
	}
	if accepted == 0 {
		b.WriteString("No trait was accepted.\n\n")
	}
}

// acceptedTraitNames returns the traits that carried the champion in round
// order. The champion commit chain keeps them even when a later decision names
// only the newest trait.
func acceptedTraitNames(ctx context.Context, e *evolver) []string {
	if e == nil || e.db == nil {
		return nil
	}
	traits, err := e.db.TraitsInLoop(ctx, e.roundLoopID())
	if err != nil {
		return nil
	}
	var out []string
	for _, trait := range traits {
		if trait.Status == model.TraitStatusAccepted {
			out = append(out, trait.Name)
		}
	}
	return out
}

func traitOwnsFile(trait model.Trait, file string) bool {
	norm := func(p string) string {
		p = strings.TrimSpace(p)
		if p == "" {
			return ""
		}
		return filepath.ToSlash(filepath.Clean(p))
	}
	want := norm(file)
	if want == "" {
		return false
	}
	wantHasDir := strings.Contains(want, "/")
	for _, own := range trait.Files {
		cand := norm(own)
		if cand == "" {
			continue
		}
		if cand == want {
			return true
		}
		if !wantHasDir || !strings.Contains(cand, "/") {
			if filepath.Base(cand) == filepath.Base(want) {
				return true
			}
		}
	}
	return false
}

func endpointVerdictLabel(evaluation model.CandidateEvaluation) string {
	if evaluation.Model == "" {
		return "no endpoint verdict"
	}
	return fmt.Sprintf("%s score %.3f (threshold %.2f)", evaluation.Model, evaluation.Score, evaluation.Threshold)
}

func highFindingSummary(findings []string) string {
	for _, finding := range findings {
		if strings.Contains(finding, "malware-prevention-alert") {
			return analysis.Clip(sanitize.SanitizeOneLine(finding), 220)
		}
	}
	for _, finding := range findings {
		lower := strings.ToLower(strings.TrimSpace(finding))
		if strings.HasPrefix(lower, "high ") || strings.HasPrefix(lower, "critical ") {
			return analysis.Clip(sanitize.SanitizeOneLine(finding), 220)
		}
	}
	return "no high finding recorded"
}

// analyzerFindings keeps the non-EDR, non-telemetry rows: the static and
// memory analyzer output, which is what a LitterBox run can report.
func analyzerFindings(findings []string) []string {
	var out []string
	for _, finding := range findings {
		rule := findingRule(finding)
		if strings.HasPrefix(rule, "elastic/") || strings.HasPrefix(rule, "telemetry/") {
			continue
		}
		out = analysis.AppendUnique(out, finding)
	}
	return out
}

func findingRule(finding string) string {
	fields := strings.Fields(finding)
	if len(fields) < 2 {
		return ""
	}
	return fields[1]
}

// roundReportLoopID names the loop the report belongs to.
func roundReportLoopID(answer map[string]any, fallback string) string {
	loopID := report.AnswerString(answer, "loop_id")
	if loopID == "" {
		loopID = fallback
	}
	return loopID
}

// writeRoundReportOutcome writes the report title and the model-reported
// outcome, including the parse error when the answer was not JSON.
func writeRoundReportOutcome(b *strings.Builder, answer map[string]any, loopID string) {
	fmt.Fprintf(b, "# Detection loop `%s`\n\n", loopID)

	summary := report.AnswerString(answer, "summary")
	if summary == "" {
		summary = "The agent did not return a final summary."
	}
	fmt.Fprintf(b, "## Outcome (model-reported)\n\n%s\n\n", summary)
	if parseErr := report.AnswerString(answer, "parse_error"); parseErr != "" {
		fmt.Fprintf(b, "> The agent's final text was not the requested JSON object: %s\n\n", parseErr)
	}
}

// writeRoundReportChampion names the retained commit and its measured state.
func writeRoundReportChampion(b *strings.Builder, champion model.ChampionState, valid bool) {
	if !valid {
		return
	}
	fmt.Fprintf(b, "**Champion:** `%s`, %s, execution %s, detection high %s, traits: %s.\n\n",
		model.ShortSHA(champion.CommitSHA), championScoreLabel(champion),
		model.HeaderOrNone(champion.Execution), yesNoLabel(champion.High),
		model.HeaderOrNone(strings.Join(champion.Traits, ", ")))
	if len(champion.Findings) > 0 {
		b.WriteString("Champion findings:\n\n")
		for _, finding := range model.LimitStrings(champion.Findings, 6) {
			fmt.Fprintf(b, "- %s\n", analysis.Clip(sanitize.SanitizeOneLine(finding), 240))
		}
		b.WriteString("\n")
	}
}

// loadRoundResults decodes every persisted round that can still be read.
func (e *evolver) loadRoundResults(ctx context.Context, rounds []model.RoundRecord) []model.RoundResult {
	loaded := make([]model.RoundResult, 0, len(rounds))
	for _, round := range rounds {
		result, err := e.db.LoadRound(ctx, e.roundLoopID(), round.Round)
		if err != nil {
			continue
		}
		loaded = append(loaded, result)
	}
	return loaded
}

func writeRoundReportRoundsTable(b *strings.Builder, rounds []model.RoundRecord) {
	b.WriteString("## Rounds\n\n")
	b.WriteString("| Round | Verdict | Champion candidate | Decision |\n| ---: | --- | ---: | --- |\n")
	for _, round := range rounds {
		champ := "—"
		if round.ChampionCandidate > 0 {
			champ = fmt.Sprintf("%d", round.ChampionCandidate)
		}
		fmt.Fprintf(b, "| %d | %s | %s | %s |\n", round.Round, model.HeaderOrNone(round.Verdict), champ,
			analysis.Clip(sanitize.SanitizeOneLine(round.Decision), 200))
	}
	b.WriteString("\n")
}

// writeRoundReportCandidatesTable renders every measured candidate and collects
// the per-candidate finding lines shown below the table.
func (e *evolver) writeRoundReportCandidatesTable(ctx context.Context, b *strings.Builder, loadedRounds []model.RoundResult) (total, verified int, findingLines []string) {
	b.WriteString("## Candidates\n\n")
	b.WriteString("| Round | Candidate | Traits | Score | Mem | Verdict | Execution | Runtime | Verified | High | Findings | Coverage |\n")
	b.WriteString("| ---: | --- | --- | --- | --- | --- | --- | --- | --- | --- | ---: | --- |\n")
	for _, result := range loadedRounds {
		for _, candidate := range result.Candidates {
			total++
			if candidate.Verified {
				verified++
			}
			score := "unmeasured"
			if candidate.Summary.N > 0 {
				score = fmt.Sprintf("%.3f", candidate.Summary.Median)
			}
			mem := "—"
			if candidate.MemoryScore > 0 {
				mem = fmt.Sprintf("%.3f", candidate.MemoryScore)
			}
			runtimeLabel := model.HeaderOrNone(candidate.RuntimeSummary)
			evaluations, _ := e.db.Evaluations(ctx, candidate.Candidate.ID)
			var coverage *model.TelemetryCoverage
			if len(evaluations) > 0 {
				coverage = evaluations[len(evaluations)-1].Coverage
			}
			fmt.Fprintf(b, "| %d | %s | %s | %s | %s | %s | %s | %s | %s | %s | %d | %s |\n",
				result.Round, model.HeaderOrNone(candidate.Candidate.Name),
				model.HeaderOrNone(strings.Join(candidate.Candidate.TraitNames, "+")),
				score, mem, model.HeaderOrNone(string(candidate.Verdict)), model.HeaderOrNone(candidate.Execution),
				runtimeLabel, yesNoLabel(candidate.Verified), yesNoLabel(candidate.DetectionHigh),
				len(candidate.Findings), coverageLabel(coverage))
			if len(candidate.Findings) > 0 {
				findingLines = append(findingLines, fmt.Sprintf("- `%s` (round %d): %s",
					model.HeaderOrNone(candidate.Candidate.Name), result.Round,
					analysis.Clip(strings.Join(model.LimitStrings(candidate.Findings, 4), "; "), 600)))
			}
		}
	}
	b.WriteString("\n")
	return total, verified, findingLines
}

func writeRoundReportFindingLines(b *strings.Builder, findingLines []string, total, verified int) {
	b.WriteString("Finding columns list only the analyzers that ran. When coverage is incomplete or no memory scanner is delivered, a zero count is a coverage gap, not a clean result.\n\n")
	if len(findingLines) > 0 {
		b.WriteString("Findings per candidate:\n\n")
		for _, line := range findingLines {
			b.WriteString(line + "\n")
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(b, "Measured candidates: %d; verified executions: %d.\n\n", total, verified)
}

func writeRoundReportTraits(b *strings.Builder, traits []model.Trait) {
	if len(traits) == 0 {
		return
	}
	b.WriteString("## Traits\n\n")
	for _, trait := range traits {
		note := ""
		if strings.TrimSpace(trait.Note) != "" {
			note = " — " + analysis.Clip(sanitize.SanitizeOneLine(trait.Note), 200)
		}
		fmt.Fprintf(b, "- `%s` (%s, %s): %s, commit `%s`%s\n",
			trait.Name, model.HeaderOrNone(trait.Kind), model.HeaderOrNone(trait.EffectClass),
			model.HeaderOrNone(trait.Status), model.ShortSHA(trait.CommitSHA), note)
	}
	b.WriteString("\n")
}

func writeRoundReportResiduals(b *strings.Builder, answer map[string]any) {
	residual := report.AnswerStrings(answer, "residual")
	if len(residual) == 0 {
		return
	}
	b.WriteString("## Residuals\n\n")
	for _, item := range model.LimitStrings(residual, 6) {
		fmt.Fprintf(b, "- %s\n", report.ClipProse(item, 220))
	}
	b.WriteString("\n")
}

package loopmem

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
)

// memoryTraitMeasurement is the candidate measurement that decided a trait.
type memoryTraitMeasurement struct {
	score   float64
	scans   int
	verdict string
	round   int
}

// memorySearchTechniques runs the filtered or unfiltered technique query and
// returns sanitized rows, partitioned by scoreModel when non-empty.
func (e *Store) MemorySearchTechniques(ctx context.Context, rule, mechanism, query, scoreModel string, limit int) ([]evolvecore.MemoryTechnique, error) {
	var rows *sql.Rows
	var err error
	if rule != "" || query != "" {
		statement, args := memorySearchFilteredSQL(rule, mechanism, query, scoreModel, limit)
		rows, err = e.DB.SQL().QueryContext(ctx, statement, args...)
	} else {
		statement, args := memorySearchAllSQLQuery(mechanism, scoreModel, limit)
		rows, err = e.DB.SQL().QueryContext(ctx, statement, args...)
	}
	if err != nil {
		return nil, err
	}
	out, err := scanMemorySearchRows(rows)
	_ = rows.Close()
	if err != nil {
		return nil, err
	}
	return out, nil
}

// memorySearchFilteredSQL builds the rule/query filtered technique query.
func memorySearchFilteredSQL(rule, mechanism, query, scoreModel string, limit int) (string, []any) {
	where := []string{}
	args := []any{}
	if rule != "" {
		where = append(where, "(f.rule = ? OR f.indicator = ? OR f.rule LIKE ? OR f.indicator LIKE ?)")
		like := "%" + rule + "%"
		args = append(args, rule, rule, like, like)
	}
	if terms := strings.Fields(query); len(terms) > 0 {
		// A free-text query is a set of independent terms, not a phrase.
		// "pe/entropy endpointpe score" must still find the pe/entropy
		// recipe; requiring the whole sentence as a substring returns
		// nothing and sends the planner to a worse technique. Cap the
		// terms like elasticFTSQuery: each term adds four binds, and a
		// worker can send an arbitrarily long query.
		if len(terms) > 8 {
			terms = terms[:8]
		}
		clauses := make([]string, 0, len(terms))
		for _, term := range terms {
			clauses = append(clauses, "(f.rule LIKE ? OR f.indicator LIKE ? OR t.note LIKE ? OR t.name LIKE ?)")
			like := "%" + term + "%"
			args = append(args, like, like, like, like)
		}
		where = append(where, "("+strings.Join(clauses, " OR ")+")")
	}
	if mechanism != "" {
		where = append(where, "t.mechanism = ?")
		args = append(args, mechanism)
	}
	if scoreModel = strings.TrimSpace(scoreModel); scoreModel != "" {
		where = append(where, "(t.score_model = ? OR t.score_model = '')")
		args = append(args, scoreModel)
	}
	args = append(args, limit)
	return `
			SELECT t.id, t.mechanism, t.name, t.score_model, t.module, t.files, t.commit_sha, t.commit_loop, t.note,
			       t.samples, t.wins, t.losses, t.neutral, t.avg_score, t.best_score,
			       t.last_loop, t.last_iteration, t.last_execution,
			       t.last_ml_score, t.best_ml_score, l.direction, l.count
			FROM loop_memory_findings f
			JOIN loop_memory_links l ON l.finding_id = f.id
			JOIN loop_memory_techniques t ON t.id = l.technique_id
			WHERE ` + strings.Join(where, " AND ") + `
			ORDER BY CASE WHEN EXISTS (
			             SELECT 1 FROM loop_memory_evidence ev
			             WHERE ev.technique_id = t.id AND ev.execution = 'verified'
			         ) OR t.last_execution = 'verified' THEN 0 ELSE 1 END,
			         (t.wins - t.losses) DESC, t.wins DESC, t.neutral ASC,
			         CASE l.direction WHEN 'removed' THEN 0 ELSE 1 END,
			         CASE WHEN t.best_ml_score > 0 THEN 0 ELSE 1 END,
			         CASE WHEN t.best_ml_score > 0 THEN t.best_ml_score END ASC,
			         t.avg_score DESC, t.updated_at DESC
			LIMIT ?`, args
}

// memorySearchAllSQLQuery builds the unfiltered highest-ranked technique query.
func memorySearchAllSQLQuery(mechanism, scoreModel string, limit int) (string, []any) {
	where := []string{"1=1"}
	args := []any{}
	if mechanism != "" {
		where = append(where, "mechanism = ?")
		args = append(args, mechanism)
	}
	if scoreModel = strings.TrimSpace(scoreModel); scoreModel != "" {
		where = append(where, "(score_model = ? OR score_model = '')")
		args = append(args, scoreModel)
	}
	args = append(args, limit)
	return `
			SELECT id, mechanism, name, score_model, module, files, commit_sha, commit_loop, note,
			       samples, wins, losses, neutral, avg_score, best_score,
			       last_loop, last_iteration, last_execution,
			       last_ml_score, best_ml_score, '', 0
			FROM loop_memory_techniques
			WHERE ` + strings.Join(where, " AND ") + `
			ORDER BY CASE WHEN EXISTS (
			             SELECT 1 FROM loop_memory_evidence ev
			             WHERE ev.technique_id = loop_memory_techniques.id AND ev.execution = 'verified'
			         ) OR last_execution = 'verified' THEN 0 ELSE 1 END,
			         (wins - losses) DESC, wins DESC, neutral ASC,
			         CASE WHEN best_ml_score > 0 THEN 0 ELSE 1 END,
			         CASE WHEN best_ml_score > 0 THEN best_ml_score END ASC,
			         avg_score DESC, updated_at DESC
			LIMIT ?`, args
}

// scanMemorySearchRows scans and sanitizes technique query rows.
func scanMemorySearchRows(rows *sql.Rows) ([]evolvecore.MemoryTechnique, error) {
	var out []evolvecore.MemoryTechnique
	for rows.Next() {
		var item evolvecore.MemoryTechnique
		if err := rows.Scan(&item.ID, &item.Mechanism, &item.Name, &item.ScoreModel, &item.Module, &item.Files, &item.CommitSHA, &item.CommitLoop, &item.Note,
			&item.Samples, &item.Wins, &item.Losses, &item.Neutral, &item.AvgScore, &item.BestScore,
			&item.LastLoop, &item.LastIteration, &item.LastExecution,
			&item.LastMLScore, &item.BestMLScore, &item.Direction, &item.Count); err != nil {
			return nil, err
		}
		sanitizeMemoryTechnique(&item)
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// sanitizeMemoryTechnique bounds every stored text column before it is shown.
func sanitizeMemoryTechnique(item *evolvecore.MemoryTechnique) {
	item.Mechanism = sanitizeMemoryText(item.Mechanism, 80)
	item.Name = sanitizeMemoryText(item.Name, 300)
	item.ScoreModel = sanitizeMemoryText(item.ScoreModel, 160)
	item.Module = sanitizeMemoryText(item.Module, 200)
	item.Files = sanitizeMemoryText(item.Files, 500)
	item.CommitSHA = sanitizeMemoryCommit(item.CommitSHA)
	item.CommitLoop = sanitizeMemoryLoopID(item.CommitLoop)
	item.Note = sanitizeMemoryText(item.Note, 4000)
	item.LastExecution = sanitizeMemoryText(item.LastExecution, 40)
	item.Direction = sanitizeMemoryText(item.Direction, 20)
}

// memoryTraitMeasurements indexes each measured trait by the first decisive
// candidate that carried it. A trait row may carry no round (an extracted
// trait before its round is recorded), so the fallback scan finds its
// measurement instead of reporting a bare status.
func (e *Store) MemoryTraitMeasurements(ctx context.Context, loopID string) map[string]memoryTraitMeasurement {
	measured := map[string]memoryTraitMeasurement{}
	rounds, err := e.DB.Rounds(ctx, loopID)
	if err != nil {
		return measured
	}
	for _, record := range rounds {
		result, err := e.DB.LoadRound(ctx, loopID, record.Round)
		if err != nil {
			continue
		}
		for _, candidate := range result.Candidates {
			if !memoryCandidateMeasured(candidate) {
				continue
			}
			for _, name := range candidate.Candidate.TraitNames {
				if _, dup := measured[name]; dup {
					continue
				}
				measured[name] = memoryTraitMeasurement{
					score: candidate.Summary.Median, scans: candidate.Summary.N,
					verdict: string(candidate.Verdict), round: record.Round,
				}
			}
		}
	}
	return measured
}

// memoryTraitOutcome builds one trait's outcome and applies its measurement
// when one exists.
func memoryTraitOutcome(trait model.Trait, measured map[string]memoryTraitMeasurement) traitOutcome {
	item := traitOutcome{
		Name: trait.Name, Status: trait.Status, Round: trait.Round,
		Files: trait.Files, CommitSHA: sanitizeMemoryCommit(trait.CommitSHA),
		CommitLoop: sanitizeMemoryLoopID(trait.LoopID), Note: trait.Note,
	}
	value, ok := measured[trait.Name]
	if !ok {
		return item
	}
	item.Score = value.score
	item.Scans = value.scans
	item.Verdict = value.verdict
	if item.Round == 0 {
		item.Round = value.round
	}
	return item
}

// memoryTraitOutcomeLines renders trait outcomes into known-good, known-bad,
// and dropped line groups.
func memoryTraitOutcomeLines(outcomes []traitOutcome) (good, bad, neutral []string) {
	for _, item := range outcomes {
		if item.Verdict == "" && item.Status != model.TraitStatusAccepted {
			// An invalid build or unmeasured candidate is not a detection
			// result; do not label it a known-bad or neutral measurement.
			continue
		}
		line := memoryTraitOutcomeLine(item)
		switch {
		case item.Verdict == string(model.CandidateVerdictAccepted), item.Status == model.TraitStatusAccepted:
			// A measured improvement stays good even when the planner did not
			// promote it; a retained champion trait is what the loop runs.
			good = append(good, line)
		case item.Verdict == string(model.CandidateVerdictRejected):
			bad = append(bad, line)
		case item.Status == model.TraitStatusDropped:
			neutral = append(neutral, line)
		}
	}
	return good, bad, neutral
}

// memoryTraitOutcomeLine formats one trait outcome for the brief.
func memoryTraitOutcomeLine(item traitOutcome) string {
	line := fmt.Sprintf("`%s` (round %d", item.Name, item.Round)
	if item.Scans > 0 && item.Score > 0 {
		line += fmt.Sprintf(", %s %.3f", evolvecore.HeaderOrNone(item.Verdict), item.Score)
	}
	if commit := memoryShortCommit(item.CommitSHA); commit != "" {
		line += ", commit " + commit
		if item.CommitLoop != "" {
			line += "@" + item.CommitLoop
		}
	}
	line += ")"
	if note := analysis.Clip(sanitize.SanitizeOneLine(item.Note), 160); note != "" && item.Status != model.TraitStatusAccepted {
		line += ": " + note
	}
	return line
}

// memoryCombinationOutcomeLines renders combination outcomes into known-good
// and known-bad line groups.
func memoryCombinationOutcomeLines(combos []combinationOutcome) (good, bad []string) {
	for _, item := range combos {
		line := memoryCombinationOutcomeLine(item)
		switch item.Verdict {
		case string(model.CandidateVerdictAccepted):
			good = append(good, line)
		case string(model.CandidateVerdictRejected):
			bad = append(bad, line)
		}
	}
	return good, bad
}

// memoryCombinationOutcomeLine formats one combination outcome for the brief.
func memoryCombinationOutcomeLine(item combinationOutcome) string {
	line := fmt.Sprintf("`%s` (round %d", strings.Join(item.Traits, " + "), item.Round)
	if item.Scans > 0 && item.Score > 0 {
		line += fmt.Sprintf(", %s %.3f", evolvecore.HeaderOrNone(item.Verdict), item.Score)
	}
	if commits := memoryCommitRefsBrief(item.Commits, item.CommitLoops); commits != "" {
		line += ", commits " + commits
	}
	return line + ")"
}

// writeMemoryBriefSection appends one labeled, bounded line section.
func writeMemoryBriefSection(b *strings.Builder, label string, lines []string, limit int) {
	if len(lines) == 0 {
		return
	}
	fmt.Fprintf(b, "\n%s: %s", label, strings.Join(evolvecore.LimitStrings(lines, limit), "; "))
}

// memoryBriefCandidates returns the champion's parsed rule findings.
func memoryBriefCandidates(state evolvecore.RoundState) []evolvecore.MemoryFinding {
	var candidates []evolvecore.MemoryFinding
	for _, finding := range state.Champion.Findings {
		if parsed, ok := evolvecore.ParseMemoryFinding(finding); ok && parsed.Rule != "" {
			candidates = append(candidates, parsed)
		}
	}
	return candidates
}

// memoryExampleEditReason returns the first example's measured edit reason.
func memoryExampleEditReason(technique evolvecore.MemoryTechnique) string {
	if len(technique.Examples) == 0 {
		return ""
	}
	return strings.TrimSpace(technique.Examples[0].Reason)
}

// memoryTechniqueBriefLine formats one technique line for the brief.
func memoryTechniqueBriefLine(rule string, technique evolvecore.MemoryTechnique, noteLimit int) string {
	var line string
	if rule != "" {
		line = fmt.Sprintf("- %s: `%s` (%s): %d win(s)/%d run(s)",
			rule, technique.Name, technique.Mechanism,
			technique.Wins, technique.Samples)
	} else {
		line = fmt.Sprintf("- `%s` (%s): %d win(s)/%d run(s)",
			technique.Name, technique.Mechanism, technique.Wins, technique.Samples)
	}
	if outcome := MemoryOutcome(technique); outcome != "" {
		line += "; " + outcome
	}
	if commit := memoryShortCommit(technique.CommitSHA); commit != "" {
		line += "; commit " + commit
		if loopID := sanitizeMemoryLoopID(technique.CommitLoop); loopID != "" {
			line += "@" + loopID
		}
	}
	line += "; " + model.ClipUTF8(technique.Note, noteLimit)
	if reason := memoryExampleEditReason(technique); reason != "" {
		line += "; measured edit: " + model.ClipUTF8(reason, 160)
	}
	return line
}

// memoryBriefRuleLines returns up to three eligible techniques for the
// champion's findings.
func (e *Store) MemoryBriefRuleLines(ctx context.Context, candidates []evolvecore.MemoryFinding, _ model.ChampionState, suppressBlocked bool) []string {
	var lines []string
	seen := map[string]bool{}
	for _, finding := range candidates {
		techniques, err := e.MemorySearch(ctx, finding.Rule, "", "", 5)
		if err != nil || len(techniques) == 0 {
			continue
		}
		for _, technique := range techniques {
			if seen[technique.Name] || !memoryBriefTechniqueEligible(technique, suppressBlocked) {
				continue
			}
			seen[technique.Name] = true
			lines = append(lines, memoryTechniqueBriefLine(finding.Rule, technique, 220))
			break
		}
		if len(lines) >= 3 {
			break
		}
	}
	return lines
}

// memoryBriefFallbackLines returns up to two eligible global techniques when
// no champion rule matched.
func (e *Store) MemoryBriefFallbackLines(ctx context.Context, _ model.ChampionState, suppressBlocked bool) []string {
	techniques, err := e.MemorySearch(ctx, "", "", "", 6)
	if err != nil {
		return nil
	}
	var lines []string
	for _, technique := range techniques {
		if !memoryBriefTechniqueEligible(technique, suppressBlocked) {
			continue
		}
		lines = append(lines, memoryTechniqueBriefLine("", technique, 200))
		if len(lines) >= 2 {
			break
		}
	}
	return lines
}

// memoryBriefCombinationLines returns up to two eligible combination lines
// matching the champion's findings, falling back to unfiltered combinations
// when no finding rule matches.
func (e *Store) MemoryBriefCombinationLines(ctx context.Context, candidates []evolvecore.MemoryFinding, champion model.ChampionState, suppressBlocked bool) []string {
	var lines []string
	seen := map[int64]bool{}
	tested := e.TestedSingleTraitsOnChampion(ctx, champion)
	appendCombos := func(combos []MemoryCombination) {
		for _, combo := range combos {
			if len(combo.Traits) < 2 || seen[combo.ID] || !memoryBriefCombinationEligible(combo, champion, tested, suppressBlocked) {
				continue
			}
			seen[combo.ID] = true
			lines = append(lines, memoryCombinationBriefLine(combo))
			if len(lines) >= 2 {
				return
			}
		}
	}
	for _, finding := range candidates {
		combos, err := e.MemoryCombinationSearch(ctx, finding.Rule, "", "", 5)
		if err != nil || len(combos) == 0 {
			continue
		}
		appendCombos(combos)
		if len(lines) >= 2 {
			break
		}
	}
	if len(lines) == 0 {
		if combos, err := e.MemoryCombinationSearch(ctx, "", "", "", 5); err == nil {
			appendCombos(combos)
		}
	}
	return lines
}

func memoryCombinationBriefLine(combo MemoryCombination) string {
	outcome := combo.Outcome
	if outcome == "" {
		outcome = CombinationOutcomeLabel(combo.Wins, combo.Losses, combo.Neutral)
	}
	line := fmt.Sprintf("- combination `%s` (%s, %s): %d win(s)/%d run(s)",
		strings.Join(combo.Traits, " + "), combo.Mechanism, outcome, combo.Wins, combo.Samples)
	if combo.Neutral > 0 {
		line += fmt.Sprintf(", %d neutral", combo.Neutral)
	}
	if combo.LastMLScore > 0 {
		line += fmt.Sprintf("; %s endpoint score %.3f",
			evolvecore.HeaderOrNone(combo.LastExecution), combo.LastMLScore)
		if combo.LastExecution == evolvecore.ExecutionBlocked {
			line += " (did not bypass)"
		}
	}
	if commits := memoryCommitRefsBrief(combo.Commits, combo.CommitLoops); commits != "" {
		line += "; commits " + commits
	}
	if note := model.ClipUTF8(combo.Note, 200); note != "" {
		line += "; " + note
	}
	if reason := memoryExampleEditReason(evolvecore.MemoryTechnique{Examples: combo.Examples}); reason != "" {
		line += "; measured edit: " + model.ClipUTF8(reason, 160)
	}
	return line
}

// memoryBriefContext builds the bounded context used by the brief helpers.
func memoryBriefContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 2*time.Second)
}

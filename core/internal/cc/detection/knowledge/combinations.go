package knowledge

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/lib/logging"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/telemetry"
)

// memoryCombination is one measured multi-trait candidate returned by
// LoopMemory. It keeps the composition as a first-class result, linked to the
// techniques that contain the exact source edits.
type MemoryCombination struct {
	ID            int64                 `json:"id"`
	Mechanism     string                `json:"mechanism"`
	Module        string                `json:"module,omitempty"`
	Traits        []string              `json:"traits"`
	Commits       map[string]string     `json:"commits,omitempty"`
	CommitLoops   map[string]string     `json:"commit_loops,omitempty"`
	ScoreModel    string                `json:"score_model,omitempty"`
	StaleModel    bool                  `json:"stale_model,omitempty"`
	Note          string                `json:"note,omitempty"`
	Samples       int                   `json:"samples"`
	Wins          int                   `json:"wins"`
	Losses        int                   `json:"losses"`
	Neutral       int                   `json:"neutral,omitempty"`
	AvgScore      float64               `json:"avg_score"`
	BestScore     float64               `json:"best_score"`
	LastLoop      string                `json:"last_loop,omitempty"`
	LastIteration int                   `json:"last_iteration,omitempty"`
	LastExecution string                `json:"last_execution,omitempty"`
	LastMLScore   float64               `json:"last_ml_score,omitempty"`
	BestMLScore   float64               `json:"best_ml_score,omitempty"`
	Outcome       string                `json:"outcome,omitempty"`
	Direction     string                `json:"direction,omitempty"`
	Count         int                   `json:"count,omitempty"`
	Examples      []model.MemoryExample `json:"examples,omitempty"`
}

func CombinationOutcomeLabel(wins, losses, neutral int) string {
	switch {
	case wins > 0 && wins > losses:
		return "known-good"
	case wins > 0 && wins == losses:
		return "mixed"
	case losses > wins:
		return "known-bad"
	case neutral > 0:
		return "neutral"
	default:
		return "unmeasured"
	}
}

// combinationOutcome is one combination's measured result in this loop.
type combinationOutcome struct {
	Traits      []string          `json:"traits"`
	Commits     map[string]string `json:"commits,omitempty"`
	CommitLoops map[string]string `json:"commit_loops,omitempty"`
	Verdict     string            `json:"verdict,omitempty"`
	Round       int               `json:"round"`
	Score       float64           `json:"score,omitempty"`
	Scans       int               `json:"scans,omitempty"`
}

// canonicalTraitNames returns the sorted, de-duplicated trait names that
// identify a measured combination independent of declaration order.
func canonicalTraitNames(names []string) []string {
	seen := make(map[string]struct{}, len(names))
	out := make([]string, 0, len(names))
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

// recordCombinationOutcome stores one measured multi-trait candidate as a
// first-class combination, linked to its constituent techniques, rule, edits,
// and evidence, so a pair win is not flattened into independent trait wins.
func (e *Store) RecordCombinationOutcome(ctx context.Context, loopID string, round int, mechanism, scoreModel, baseModel string, baseScore float64, target model.MemoryFinding, deltas []memoryFindingDelta, stored map[string]model.Trait, candidate model.CandidateResult, stack []string, win, loss, neutral int, now int64) {
	if e == nil || e.DB == nil || e.DB.SQL() == nil {
		return
	}
	traits := canonicalTraitNames(stack)
	if len(traits) < 2 {
		return
	}
	mechanism = sanitizeMemoryText(strings.TrimSpace(mechanism), 80)
	if mechanism == "" {
		mechanism = "round-combo"
	}
	scoreModel = sanitizeMemoryText(strings.TrimSpace(scoreModel), 160)
	module := ""
	var notes []string
	for _, name := range traits {
		trait, ok := stored[name]
		if !ok {
			continue
		}
		if module == "" && strings.TrimSpace(trait.Module) != "" {
			module = sanitizeMemoryText(trait.Module, 200)
		}
		if note := strings.TrimSpace(trait.Note); note != "" {
			notes = append(notes, sanitizeMemoryText(note, 300))
		}
	}
	score := candidate.Summary.Median
	note := strings.TrimSpace(strings.Join(notes, " | "))
	if note != "" {
		note += " | "
	}
	note += "combination " + strings.Join(traits, " + ")
	note = memoryMeasurementNote(note, scoreModel, baseModel, score, baseScore, string(candidate.Verdict), candidate.Summary.N)
	note = sanitizeMemoryText(note, 1000)
	mlScore := memoryMLScore(scoreModel, score)
	execution := model.HeaderOrNone(candidate.Execution)
	traitsKey := telemetry.EncodeStored(traits)
	commits, commitLoops := memoryCommitRefMaps(memoryTraitCommitRefs(traits, stored, candidate, loopID))
	commitsKey := encodeMemoryCommits(commits)
	commitLoopsKey := encodeMemoryCommitLoops(commitLoops)
	if _, err := e.DB.SQL().ExecContext(ctx, `
		INSERT INTO loop_memory_combinations
			(mechanism, module, traits, commits, commit_loops, score_model, note, samples, wins, losses, neutral, avg_score, best_score, last_score,
			 last_loop, last_iteration, last_execution, last_ml_score, best_ml_score, updated_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(mechanism, module, traits, score_model) DO UPDATE SET
			samples = samples + 1,
			wins = wins + excluded.wins,
			losses = losses + excluded.losses,
			neutral = neutral + excluded.neutral,
			avg_score = (avg_score * samples + excluded.last_score) / (samples + 1),
			best_score = CASE
				WHEN excluded.last_score <= 0 THEN best_score
				WHEN best_score <= 0 OR excluded.last_score < best_score THEN excluded.last_score
				ELSE best_score END,
			last_score = excluded.last_score,
			commits = CASE
				WHEN excluded.commits IS NOT NULL AND excluded.commits NOT IN ('', '{}', 'null') THEN excluded.commits
				ELSE commits END,
			commit_loops = CASE
				WHEN excluded.commit_loops IS NOT NULL AND excluded.commit_loops NOT IN ('', '{}', 'null') THEN excluded.commit_loops
				ELSE commit_loops END,
			note = CASE
				WHEN excluded.last_ml_score > 0 AND (last_ml_score <= 0 OR excluded.last_ml_score <= last_ml_score) THEN excluded.note
				WHEN excluded.last_ml_score <= 0 AND excluded.last_score > 0 AND (best_score <= 0 OR excluded.last_score <= best_score) THEN excluded.note
				WHEN note = '' THEN excluded.note
				ELSE note END,
			last_loop = excluded.last_loop,
			last_iteration = excluded.last_iteration,
			last_execution = excluded.last_execution,
			last_ml_score = excluded.last_ml_score,
			best_ml_score = CASE
				WHEN excluded.best_ml_score <= 0 THEN best_ml_score
				WHEN best_ml_score <= 0 OR excluded.best_ml_score < best_ml_score THEN excluded.best_ml_score
				ELSE best_ml_score END,
			updated_at = excluded.updated_at`,
		mechanism, module, traitsKey, commitsKey, commitLoopsKey, scoreModel, note,
		win, loss, neutral, score, score, score,
		loopID, round, execution, mlScore, mlScore, now); err != nil {
		e.LogClass(logging.ClassWarning, "round memory: combination %s: %v", strings.Join(traits, "+"), err)
		return
	}
	var combinationID int64
	if err := e.DB.SQL().QueryRowContext(ctx, `
		SELECT id FROM loop_memory_combinations
		WHERE mechanism = ? AND module = ? AND traits = ? AND score_model = ?`,
		mechanism, module, traitsKey, scoreModel).Scan(&combinationID); err != nil {
		e.LogClass(logging.ClassWarning, "round memory: combination id %s: %v", strings.Join(traits, "+"), err)
		return
	}
	for _, traitName := range traits {
		name := model.ClipUTF8("trait|"+sanitizeMemoryText(traitName, 120), 180)
		var techniqueID int64
		if err := e.DB.SQL().QueryRowContext(ctx, `
			SELECT id FROM loop_memory_techniques WHERE mechanism = 'round-trait' AND name = ? AND score_model = ?`,
			name, scoreModel).Scan(&techniqueID); err != nil {
			continue
		}
		if _, err := e.DB.SQL().ExecContext(ctx, `
			INSERT OR IGNORE INTO loop_memory_combination_techniques(combination_id, technique_id)
			VALUES(?, ?)`, combinationID, techniqueID); err != nil {
			e.LogClass(logging.ClassWarning, "round memory: link combination technique %s: %v", traitName, err)
		}
	}
	linkComboFinding := func(f model.MemoryFinding, dir string) {
		if f.Rule == "" && f.Indicator == "" {
			return
		}
		if dir != "removed" {
			dir = "observed"
		}
		if findingID, err := e.EnsureCombinationFinding(ctx, f, loopID, now); err == nil {
			if _, err := e.DB.SQL().ExecContext(ctx, `
				INSERT INTO loop_memory_combination_findings
					(combination_id, finding_id, direction, count, last_loop, last_iteration)
				VALUES(?, ?, ?, 1, ?, ?)
				ON CONFLICT(combination_id, finding_id, direction) DO UPDATE SET
					count = count + 1,
					last_loop = excluded.last_loop,
					last_iteration = excluded.last_iteration`,
				combinationID, findingID, dir, loopID, round); err != nil {
				e.LogClass(logging.ClassWarning, "round memory: link combination finding: %v", err)
			}
		}
	}
	if len(deltas) > 0 {
		for _, d := range deltas {
			linkComboFinding(d.finding, d.direction)
		}
	} else if target.Rule != "" || target.Indicator != "" {
		linkComboFinding(target, "observed")
	}
	if win > 0 {
		e.LinkCombinationEdits(ctx, combinationID, loopID, round, traits, stored)
	}
	delivered := ""
	if candidate.Coverage != nil {
		delivered = strings.Join(candidate.Coverage.Delivered, ",")
	}
	if _, err := e.DB.SQL().ExecContext(ctx, `
		INSERT INTO loop_memory_combination_evidence
			(combination_id, loop_id, iteration, trace_id, score, ml_score, score_model, execution, coverage, note, created_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		combinationID, loopID, round, candidate.TracePK, score, mlScore, scoreModel, candidate.Execution,
		delivered, sanitizeMemoryText(candidate.Candidate.Name, 300), now); err != nil {
		e.LogClass(logging.ClassWarning, "round memory: combination evidence: %v", err)
		return
	}
	if _, err := e.DB.SQL().ExecContext(ctx, `
		DELETE FROM loop_memory_combination_evidence
		WHERE combination_id = ? AND id NOT IN (
			SELECT id FROM loop_memory_combination_evidence
			WHERE combination_id = ? ORDER BY id DESC LIMIT 20
		)`, combinationID, combinationID); err != nil {
		e.LogClass(logging.ClassWarning, "round memory: trim combination evidence: %v", err)
	}
}

// ensureCombinationFinding upserts the rule a combination was measured
// against and returns its row id.
func (e *Store) EnsureCombinationFinding(ctx context.Context, target model.MemoryFinding, loopID string, now int64) (int64, error) {
	target = sanitizeMemoryFinding(target)
	if _, err := e.DB.SQL().ExecContext(ctx, `
		INSERT INTO loop_memory_findings
			(rule, indicator, stage, severity, occurrences, first_loop, last_loop, updated_at)
		VALUES(?, ?, ?, ?, 1, ?, ?, ?)
		ON CONFLICT(rule, indicator) DO UPDATE SET
			occurrences = occurrences + 1,
			last_loop = excluded.last_loop,
			updated_at = excluded.updated_at`,
		target.Rule, target.Indicator, target.Stage, target.Severity, loopID, loopID, now); err != nil {
		return 0, err
	}
	var findingID int64
	if err := e.DB.SQL().QueryRowContext(ctx,
		`SELECT id FROM loop_memory_findings WHERE rule = ? AND indicator = ?`,
		target.Rule, target.Indicator).Scan(&findingID); err != nil {
		return 0, err
	}
	return findingID, nil
}

// linkCombinationEdits attaches every constituent trait's source edits to the
// combination so a winning stack returns the full change set.
func (e *Store) LinkCombinationEdits(ctx context.Context, combinationID int64, loopID string, round int, traits []string, stored map[string]model.Trait) {
	editLoopID := strings.TrimSpace(e.Cfg.LoopID)
	if editLoopID == "" {
		editLoopID = loopID
	}
	for _, name := range traits {
		trait, ok := stored[name]
		if !ok {
			continue
		}
		traitRound := round
		if trait.Round > 0 {
			traitRound = trait.Round
		}
		for _, file := range trait.Files {
			file = strings.TrimSpace(file)
			if file == "" {
				continue
			}
			file = filepath.ToSlash(filepath.Clean(file))
			if _, err := e.DB.SQL().ExecContext(ctx, `
			INSERT OR IGNORE INTO loop_memory_combination_edits(combination_id, edit_id)
			SELECT ?, id FROM loop_edits
			WHERE id = (
				SELECT MAX(e2.id) FROM loop_edits e2
				WHERE e2.loop_id IN (?, ?) AND e2.iteration = ? AND e2.kind = ? AND e2.reverted = 0
				  AND (e2.file = ? OR (COALESCE(e2.module, '') <> '' AND e2.module || '/' || e2.file = ?))
			)`,
				combinationID, loopID, editLoopID, traitRound, model.EditKindModel, file, file); err != nil {
				e.LogClass(logging.ClassWarning, "round memory: link combination edit %s: %v", file, err)
			}
		}
	}
}

// KnownBadCombinations loads trait sets whose LoopMemory record for the
// active module, mechanism, and score_model is a regression. It includes
// single traits so an explicit or generated single-trait candidate cannot
// re-test a prior rejection; a new stack containing that trait is still
// allowed because the regression may be stack-specific.
func (e *Store) KnownBadCombinations(ctx context.Context) (map[string]string, error) {
	if e == nil || e.DB == nil || e.DB.SQL() == nil {
		return nil, nil
	}
	module := strings.TrimSpace(e.Cfg.Module)
	mechanism := strings.TrimSpace(e.CurrentRoundMechanism())
	scoreModel := e.ActiveScoreModel(ctx)
	bad := map[string]string{}
	comboWhere := []string{"(? = '' OR module = ?)", "(? = '' OR mechanism = ?)"}
	comboArgs := []any{module, module, mechanism, mechanism}
	if clause, mArgs := scoreModelFilterSQL("score_model", scoreModel); clause != "" {
		comboWhere = append(comboWhere, clause)
		comboArgs = append(comboArgs, mArgs...)
	}
	rows, err := e.DB.SQL().QueryContext(ctx, `
		SELECT traits, SUM(wins), SUM(losses), MAX(mechanism)
		FROM loop_memory_combinations
		WHERE `+strings.Join(comboWhere, " AND ")+`
		GROUP BY traits
		HAVING SUM(losses) > SUM(wins)
		ORDER BY MAX(updated_at) DESC LIMIT 500`,
		comboArgs...)
	if err != nil {
		return nil, fmt.Errorf("query known-bad combinations: %w", err)
	}
	for rows.Next() {
		var traits, mech string
		var wins, losses int64
		if err := rows.Scan(&traits, &wins, &losses, &mech); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("scan known-bad combination: %w", err)
		}
		names := canonicalTraitNames(telemetry.DecodeStored[[]string](traits))
		if len(names) < 2 {
			continue
		}
		mech = sanitizeMemoryText(mech, 80)
		bad[model.TraitSetKey(names)] = fmt.Sprintf("%s: %d loss(es)/%d win(s)", mech, losses, wins)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, fmt.Errorf("iterate known-bad combinations: %w", err)
	}
	_ = rows.Close()

	traitWhere := []string{"mechanism = 'round-trait'", "losses > wins"}
	traitArgs := []any{}
	if clause, mArgs := scoreModelFilterSQL("score_model", scoreModel); clause != "" {
		traitWhere = append(traitWhere, clause)
		traitArgs = append(traitArgs, mArgs...)
	}
	traitRows, err := e.DB.SQL().QueryContext(ctx, `
		SELECT name, wins, losses, last_loop, last_iteration, last_ml_score, last_score, score_model
		FROM loop_memory_techniques
		WHERE `+strings.Join(traitWhere, " AND ")+`
		ORDER BY updated_at DESC LIMIT 500`, traitArgs...)
	if err != nil {
		return nil, fmt.Errorf("query known-bad traits: %w", err)
	}
	for traitRows.Next() {
		var name, lastLoop, rowModel string
		var wins, losses, iteration int64
		var mlScore, lastScore float64
		if err := traitRows.Scan(&name, &wins, &losses, &lastLoop, &iteration, &mlScore, &lastScore, &rowModel); err != nil {
			_ = traitRows.Close()
			return nil, fmt.Errorf("scan known-bad trait: %w", err)
		}
		slug := MemoryTraitSlug(name)
		if slug == "" {
			continue
		}
		lastLoop = sanitizeMemoryText(lastLoop, 160)
		score := mlScore
		if score <= 0 {
			score = lastScore
		}
		modelTag := ""
		if rowModel = sanitizeMemoryText(rowModel, 80); rowModel != "" && mlScore <= 0 {
			modelTag = " " + rowModel
		}
		bad[model.TraitSetKey([]string{slug})] = fmt.Sprintf("trait %s: %d loss(es)/%d win(s), last %s round %d,%s score %.3f",
			slug, losses, wins, lastLoop, iteration, modelTag, score)
	}
	if err := traitRows.Err(); err != nil {
		_ = traitRows.Close()
		return nil, fmt.Errorf("iterate known-bad traits: %w", err)
	}
	_ = traitRows.Close()
	return bad, nil
}

// filterKnownBadCandidates drops auto-generated candidates that repeat a
// known-bad combination and rejects explicit known-bad candidates or rounds
// where no valid candidate remains.
func (e *Store) FilterKnownBadCandidates(ctx context.Context, planned []model.PlannedCandidate, generated bool) ([]model.PlannedCandidate, error) {
	if len(planned) == 0 {
		return planned, nil
	}
	bad, err := e.KnownBadCombinations(ctx)
	if err != nil {
		e.LogClass(logging.ClassWarning, "known-bad combination lookup failed: %v", err)
		return nil, err
	}
	if len(bad) == 0 {
		return planned, nil
	}
	kept := make([]model.PlannedCandidate, 0, len(planned))
	var firstBadName, firstBadDetail string
	for _, plan := range planned {
		names := canonicalTraitNames(plan.Traits)
		key := model.TraitSetKey(names)
		if len(names) == 1 {
			key = model.TraitSetKey([]string{MemoryTraitSlug(names[0])})
		}
		detail, isBad := bad[key]
		if !isBad {
			kept = append(kept, plan)
			continue
		}
		if !generated {
			return nil, fmt.Errorf("candidate %q repeats a known-bad trait or combination in LoopMemory (%s); change at least one trait or name candidate sets that test a new composition", plan.Name, detail)
		}
		if firstBadName == "" {
			firstBadName = plan.Name
			firstBadDetail = detail
		}
	}
	if len(kept) == 0 {
		return nil, fmt.Errorf("candidate %q repeats a known-bad trait or combination in LoopMemory (%s); change at least one trait or name candidate sets that test a new composition", firstBadName, firstBadDetail)
	}
	return kept, nil
}

// memoryCombinationSearch returns measured combinations for a rule, a free
// text query, or the highest-scoring combinations when neither is given,
// scoped to the active score_model when one is known.
func (e *Store) MemoryCombinationSearch(ctx context.Context, rule, mechanism, query string, limit int) ([]MemoryCombination, error) {
	return e.MemoryCombinationSearchWithOptions(ctx, rule, mechanism, query, limit, false)
}

func (e *Store) MemoryCombinationSearchWithOptions(ctx context.Context, rule, mechanism, query string, limit int, allModels bool) ([]MemoryCombination, error) {
	if e == nil || e.DB == nil || e.DB.SQL() == nil {
		return nil, fmt.Errorf("loop memory is unavailable")
	}
	if limit <= 0 || limit > 10 {
		limit = 5
	}
	activeModel := e.ActiveScoreModel(ctx)
	filterModel := activeModel
	if allModels {
		filterModel = ""
	}
	sqlText, args := combinationSearchQuery(rule, mechanism, query, filterModel, limit)
	rows, err := e.DB.SQL().QueryContext(ctx, sqlText, args...)
	if err != nil {
		return nil, err
	}
	return e.ScanCombinationRows(ctx, rows, activeModel)
}

func combinationSearchQuery(rule, mechanism, query, scoreModel string, limit int) (string, []any) {
	rule = strings.TrimSpace(rule)
	mechanism = strings.TrimSpace(mechanism)
	query = strings.TrimSpace(query)
	scoreModel = strings.TrimSpace(scoreModel)
	columns := `c.id, c.mechanism, c.module, c.traits, c.commits, c.commit_loops, c.score_model, c.note,
		c.samples, c.wins, c.losses, c.neutral, c.avg_score, c.best_score,
		c.last_loop, c.last_iteration, c.last_execution,
		c.last_ml_score, c.best_ml_score`
	var b strings.Builder
	args := []any{}
	filtered := rule != "" || query != ""
	if filtered {
		dirExpr := "CASE WHEN MAX(CASE cf.direction WHEN 'removed' THEN 1 ELSE 0 END) = 1 THEN 'removed' ELSE COALESCE(MAX(cf.direction), '') END"
		countExpr := "COALESCE(SUM(cf.count), 0)"
		joinType := "LEFT JOIN"
		if rule != "" {
			joinType = "JOIN"
		}
		b.WriteString("SELECT " + columns + ", " + dirExpr + ", " + countExpr +
			" FROM loop_memory_combinations c " + joinType + " loop_memory_combination_findings cf ON cf.combination_id = c.id " +
			joinType + " loop_memory_findings f ON f.id = cf.finding_id WHERE 1=1")
		if rule != "" {
			b.WriteString(" AND (f.rule = ? OR f.indicator = ? OR f.rule LIKE ? OR f.indicator LIKE ?)")
			like := "%" + rule + "%"
			args = append(args, rule, rule, like, like)
		}
		if terms := strings.Fields(query); len(terms) > 0 {
			if len(terms) > 8 {
				terms = terms[:8]
			}
			clauses := make([]string, 0, len(terms))
			for _, term := range terms {
				clauses = append(clauses, "(COALESCE(f.rule, '') LIKE ? OR COALESCE(f.indicator, '') LIKE ? OR c.note LIKE ? OR c.traits LIKE ?)")
				like := "%" + term + "%"
				args = append(args, like, like, like, like)
			}
			b.WriteString(" AND (" + strings.Join(clauses, " OR ") + ")")
		}
	} else {
		b.WriteString("SELECT " + columns + ", '', 0 FROM loop_memory_combinations c WHERE 1=1")
	}
	if mechanism != "" {
		b.WriteString(" AND c.mechanism = ?")
		args = append(args, mechanism)
	}
	if clause, mArgs := scoreModelFilterSQL("c.score_model", scoreModel); clause != "" {
		b.WriteString(" AND " + clause)
		args = append(args, mArgs...)
	}
	if filtered {
		b.WriteString(" GROUP BY c.id")
	}
	b.WriteString(" ORDER BY (c.wins - c.losses) DESC, c.wins DESC, c.neutral ASC, ")
	if filtered {
		b.WriteString("CASE WHEN MAX(CASE cf.direction WHEN 'removed' THEN 1 ELSE 0 END) = 1 THEN 0 ELSE 1 END, ")
	}
	b.WriteString("CASE WHEN EXISTS (SELECT 1 FROM loop_memory_combination_evidence ce WHERE ce.combination_id = c.id AND ce.execution = 'verified') THEN 0 ELSE 1 END, CASE WHEN c.best_ml_score > 0 THEN 0 ELSE 1 END, CASE WHEN c.best_ml_score > 0 THEN c.best_ml_score END ASC, CASE WHEN c.avg_score > 0 THEN 0 ELSE 1 END, CASE WHEN c.avg_score > 0 THEN c.avg_score END ASC, c.updated_at DESC LIMIT ?")
	args = append(args, limit)
	return b.String(), args
}

func (e *Store) CombinationExamples(ctx context.Context, combinationID int64) []model.MemoryExample {
	type exampleKey struct {
		file   string
		reason string
		old    string
		new    string
	}
	seen := map[exampleKey]struct{}{}
	var out []model.MemoryExample
	appendExample := func(example model.MemoryExample) bool {
		key := exampleKey{example.File, example.Reason, example.Old, example.New}
		if _, dup := seen[key]; dup {
			return false
		}
		seen[key] = struct{}{}
		out = append(out, example)
		return len(out) >= 4
	}
	if rows, err := e.DB.SQL().QueryContext(ctx, `
		WITH scored AS (
			SELECT e.file, e.reason, e.old, e.new, e.id AS edit_id,
			       (SELECT MIN(COALESCE(NULLIF(ce.ml_score, 0), NULLIF(ce.score, 0))) FROM loop_memory_combination_evidence ce
			        WHERE ce.combination_id = lce.combination_id AND ce.loop_id = e.loop_id
			          AND ce.iteration = e.iteration AND (ce.ml_score > 0 OR ce.score > 0)) AS best_metric
			FROM loop_memory_combination_edits lce
			JOIN loop_edits e ON e.id = lce.edit_id
			WHERE lce.combination_id = ?
		)
		SELECT file, reason, old, new FROM scored
		ORDER BY CASE WHEN best_metric IS NULL THEN 1 ELSE 0 END,
		         best_metric ASC,
		         CASE WHEN best_metric IS NULL THEN edit_id END DESC,
		         CASE WHEN best_metric IS NOT NULL THEN edit_id END ASC,
		         edit_id DESC
		LIMIT 4`, combinationID); err == nil {
		for rows.Next() {
			var item model.MemoryExample
			if err := rows.Scan(&item.File, &item.Reason, &item.Old, &item.New); err != nil {
				break
			}
			item.File = sanitizeMemoryText(item.File, 200)
			item.Reason = sanitizeMemoryText(item.Reason, 1000)
			item.Old = model.ClipUTF8(item.Old, 4000)
			item.New = model.ClipUTF8(item.New, 4000)
			if appendExample(item) {
				break
			}
		}
		_ = rows.Close()
	}
	if len(out) > 0 {
		return out
	}
	rows, err := e.DB.SQL().QueryContext(ctx, `
		SELECT technique_id FROM loop_memory_combination_techniques
		WHERE combination_id = ? ORDER BY technique_id`, combinationID)
	if err != nil {
		return nil
	}
	defer func() { _ = rows.Close() }()
	var techniqueIDs []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil
		}
		techniqueIDs = append(techniqueIDs, id)
	}
	if err := rows.Err(); err != nil {
		return nil
	}
	for _, id := range techniqueIDs {
		for _, example := range e.MemoryExamples(ctx, id) {
			if appendExample(example) {
				return out
			}
		}
	}
	return out
}

func (e *Store) ScanCombinationRows(ctx context.Context, rows *sql.Rows, activeModel string) ([]MemoryCombination, error) {
	defer func() { _ = rows.Close() }()
	out := []MemoryCombination{}
	for rows.Next() {
		var item MemoryCombination
		var traits, rawCommits, rawCommitLoops string
		if err := rows.Scan(&item.ID, &item.Mechanism, &item.Module, &traits, &rawCommits, &rawCommitLoops, &item.ScoreModel, &item.Note,
			&item.Samples, &item.Wins, &item.Losses, &item.Neutral, &item.AvgScore, &item.BestScore,
			&item.LastLoop, &item.LastIteration, &item.LastExecution,
			&item.LastMLScore, &item.BestMLScore, &item.Direction, &item.Count); err != nil {
			return nil, err
		}
		item.Traits = telemetry.DecodeStored[[]string](traits)
		for i := range item.Traits {
			item.Traits[i] = sanitizeMemoryText(item.Traits[i], 120)
		}
		for name, commit := range telemetry.DecodeStored[map[string]string](rawCommits) {
			name = sanitizeMemoryText(name, 120)
			if commit = sanitizeMemoryCommit(commit); commit != "" {
				if item.Commits == nil {
					item.Commits = make(map[string]string)
				}
				item.Commits[name] = commit
			}
		}
		for name, loopID := range telemetry.DecodeStored[map[string]string](rawCommitLoops) {
			name = sanitizeMemoryText(name, 120)
			loopID = sanitizeMemoryLoopID(loopID)
			if name == "" || loopID == "" {
				continue
			}
			if item.CommitLoops == nil {
				item.CommitLoops = make(map[string]string)
			}
			item.CommitLoops[name] = loopID
		}
		item.Mechanism = sanitizeMemoryText(item.Mechanism, 80)
		item.Module = sanitizeMemoryText(item.Module, 200)
		item.ScoreModel = sanitizeMemoryText(item.ScoreModel, 160)
		item.StaleModel = activeModel != "" && item.ScoreModel != "" && !scoreModelsCompatible(activeModel, item.ScoreModel)
		item.Note = sanitizeMemoryText(item.Note, 4000)
		item.LastExecution = sanitizeMemoryText(item.LastExecution, 40)
		item.Direction = sanitizeMemoryText(item.Direction, 20)
		item.Outcome = CombinationOutcomeLabel(item.Wins, item.Losses, item.Neutral)
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		out[i].Examples = e.CombinationExamples(ctx, out[i].ID)
	}
	return out, nil
}

func (e *Store) CombinationOutcomes(ctx context.Context) []combinationOutcome {
	if e == nil || e.DB == nil || e.DB.SQL() == nil {
		return nil
	}
	storedTraits := map[string]model.Trait{}
	if traits, err := e.DB.TraitsInLoop(ctx, e.RoundLoopID()); err == nil {
		for _, trait := range traits {
			storedTraits[trait.Name] = trait
		}
	}
	rounds, err := e.DB.Rounds(ctx, e.RoundLoopID())
	if err != nil {
		return nil
	}
	byKey := map[string]combinationOutcome{}
	var order []string
	for _, record := range rounds {
		result, err := e.DB.LoadRound(ctx, e.RoundLoopID(), record.Round)
		if err != nil {
			continue
		}
		for _, candidate := range result.Candidates {
			names := canonicalTraitNames(candidate.Candidate.TraitNames)
			if len(names) < 2 || candidate.Candidate.State == model.CandidateStateInvalid {
				continue
			}
			if !candidate.Verified && candidate.Execution != model.ExecutionBlocked && candidate.Execution != model.ExecutionStatic {
				continue
			}
			if candidate.Verdict != model.CandidateVerdictAccepted && candidate.Verdict != model.CandidateVerdictRejected {
				continue
			}
			key := model.TraitSetKey(names)
			if _, exists := byKey[key]; !exists {
				order = append(order, key)
			}
			commits, commitLoops := memoryCommitRefMaps(memoryTraitCommitRefs(names, storedTraits, candidate, e.RoundLoopID()))
			byKey[key] = combinationOutcome{
				Traits:      names,
				Commits:     commits,
				CommitLoops: commitLoops,
				Verdict:     string(candidate.Verdict),
				Round:       record.Round,
				Score:       candidate.Summary.Median,
				Scans:       candidate.Summary.N,
			}
		}
	}
	out := make([]combinationOutcome, 0, len(order))
	for _, key := range order {
		out = append(out, byKey[key])
	}
	return out
}

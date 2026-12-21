package loopmem

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/telemetry"
)

// BackfillChampionCombinations repairs historical memory rows recorded before
// combinations carried the full champion trait stack. Older rounds only stored
// the incremental traits declared in the winning round, so a stack such as
// pair+certificate never appeared as a known-good combination.
func (e *Store) BackfillChampionCombinations(ctx context.Context) (int, error) {
	if e == nil || e.DB == nil || e.DB.SQL() == nil {
		return 0, nil
	}
	rows, err := e.DB.SQL().QueryContext(ctx, `SELECT DISTINCT loop_id FROM loop_champion ORDER BY loop_id`)
	if err != nil {
		return 0, fmt.Errorf("list champion loops: %w", err)
	}
	var loopIDs []string
	for rows.Next() {
		var loopID string
		if err := rows.Scan(&loopID); err != nil {
			_ = rows.Close()
			return 0, fmt.Errorf("scan champion loop: %w", err)
		}
		loopIDs = append(loopIDs, loopID)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, fmt.Errorf("iterate champion loops: %w", err)
	}
	_ = rows.Close()

	now := time.Now().UnixMilli()
	created := 0
	for _, loopID := range loopIDs {
		ok, err := e.backfillChampionCombination(ctx, loopID, now)
		if err != nil {
			return created, err
		}
		if ok {
			created++
		}
	}
	return created, nil
}

func (e *Store) backfillChampionCombination(ctx context.Context, loopID string, now int64) (bool, error) {
	champion, ok, err := e.DB.Champion(ctx, loopID)
	if err != nil || !ok || len(champion.Traits) < 2 {
		return false, err
	}
	if champion.Execution != evolvecore.ExecutionVerified || champion.High {
		return false, nil
	}
	traits := canonicalTraitNames(champion.Traits)
	if len(traits) < 2 {
		return false, nil
	}
	loopTraits, err := e.DB.TraitsInLoop(ctx, loopID)
	if err != nil {
		return false, fmt.Errorf("load %s traits: %w", loopID, err)
	}
	stored := make(map[string]model.Trait, len(loopTraits))
	commits := make(map[string]string, len(traits))
	commitLoops := make(map[string]string, len(traits))
	module := ""
	for _, trait := range loopTraits {
		stored[trait.Name] = trait
		if module == "" {
			module = strings.TrimSpace(trait.Module)
		}
		if commit := sanitizeMemoryCommit(trait.CommitSHA); commit != "" {
			commits[trait.Name] = commit
			commitLoops[trait.Name] = loopID
		}
	}
	if module == "" {
		module = sanitizeMemoryText(e.Cfg.Module, 200)
	}
	mechanism := ""
	if err := e.DB.SQL().QueryRowContext(ctx,
		`SELECT mechanism FROM loop_rounds WHERE loop_id = ? AND mechanism <> '' ORDER BY round DESC LIMIT 1`,
		loopID).Scan(&mechanism); err != nil && err != sql.ErrNoRows {
		return false, fmt.Errorf("load %s mechanism: %w", loopID, err)
	}
	mechanism = sanitizeMemoryText(mechanism, 80)
	if mechanism == "" {
		mechanism = "round-combo"
	}
	scoreModel := sanitizeMemoryText(strings.TrimSpace(champion.ScoreModel), 160)
	traitsJSON := telemetry.EncodeStored(traits)
	var existingID int64
	err = e.DB.SQL().QueryRowContext(ctx, `
		SELECT id FROM loop_memory_combinations
		WHERE mechanism = ? AND module = ? AND traits = ? LIMIT 1`,
		mechanism, module, traitsJSON).Scan(&existingID)
	if err == nil {
		return false, nil
	}
	if err != sql.ErrNoRows {
		return false, fmt.Errorf("check combination %s: %w", loopID, err)
	}
	var lastIteration int
	_ = e.DB.SQL().QueryRowContext(ctx, `SELECT COALESCE(MAX(round), 0) FROM loop_candidates WHERE loop_id = ?`, loopID).Scan(&lastIteration)
	note := sanitizeMemoryText("champion stack "+strings.Join(traits, " + "), 1000)
	result, err := e.DB.SQL().ExecContext(ctx, `
		INSERT INTO loop_memory_combinations
			(mechanism, module, traits, commits, commit_loops, score_model, note, samples, wins, losses, neutral, avg_score, best_score, last_score,
			 last_loop, last_iteration, last_execution, last_ml_score, best_ml_score, updated_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, 1, 1, 0, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		mechanism, module, traitsJSON, encodeMemoryCommits(commits), encodeMemoryCommitLoops(commitLoops),
		scoreModel, note, champion.Score, champion.Score, champion.Score, loopID, lastIteration,
		evolvecore.HeaderOrNone(champion.Execution), memoryMLScore(scoreModel, champion.Score), memoryMLScore(scoreModel, champion.Score), now)
	if err != nil {
		return false, fmt.Errorf("insert champion combination %s: %w", loopID, err)
	}
	combinationID, err := result.LastInsertId()
	if err != nil {
		return false, fmt.Errorf("combination id %s: %w", loopID, err)
	}
	target := championMemoryTarget(ctx, e, loopID, champion)
	var findingID int64
	if target.Rule != "" || target.Indicator != "" {
		findingID, err = e.EnsureCombinationFinding(ctx, target, loopID, now)
		if err != nil {
			return false, fmt.Errorf("combination finding %s: %w", loopID, err)
		}
		if _, err := e.DB.SQL().ExecContext(ctx, `
			INSERT OR IGNORE INTO loop_memory_combination_findings
				(combination_id, finding_id, direction, count, last_loop, last_iteration)
			VALUES(?, ?, 'observed', 1, ?, ?)`,
			combinationID, findingID, loopID, lastIteration); err != nil {
			return false, fmt.Errorf("link combination finding %s: %w", loopID, err)
		}
	}
	for _, traitName := range traits {
		name := model.ClipUTF8("trait|"+sanitizeMemoryText(traitName, 120), 180)
		techRows, err := e.DB.SQL().QueryContext(ctx, `
			SELECT id FROM loop_memory_techniques
			WHERE name = ?
			ORDER BY CASE WHEN score_model = ? THEN 0 ELSE 1 END, updated_at DESC`, name, scoreModel)
		if err != nil {
			continue
		}
		var techniqueIDs []int64
		for techRows.Next() {
			var techniqueID int64
			if err := techRows.Scan(&techniqueID); err == nil {
				techniqueIDs = append(techniqueIDs, techniqueID)
			}
		}
		_ = techRows.Close()
		for _, techniqueID := range techniqueIDs {
			_, _ = e.DB.SQL().ExecContext(ctx, `
				INSERT OR IGNORE INTO loop_memory_combination_techniques(combination_id, technique_id)
				VALUES(?, ?)`, combinationID, techniqueID)
			if findingID != 0 {
				_, _ = e.DB.SQL().ExecContext(ctx, `
					INSERT OR IGNORE INTO loop_memory_links
						(technique_id, finding_id, direction, count, last_loop, last_iteration)
					VALUES(?, ?, 'observed', 1, ?, ?)`,
					techniqueID, findingID, loopID, lastIteration)
			}
		}
	}
	if _, err := e.DB.SQL().ExecContext(ctx, `
		INSERT INTO loop_memory_combination_evidence
			(combination_id, loop_id, iteration, trace_id, score, ml_score, score_model, execution, coverage, note, created_at)
		VALUES(?, ?, ?, 0, ?, ?, ?, ?, '', ?, ?)`,
		combinationID, loopID, lastIteration, champion.Score, memoryMLScore(scoreModel, champion.Score), scoreModel,
		evolvecore.HeaderOrNone(champion.Execution), note, now); err != nil {
		return false, fmt.Errorf("combination evidence %s: %w", loopID, err)
	}
	return true, nil
}

func championMemoryTarget(ctx context.Context, e *Store, loopID string, champion model.ChampionState) evolvecore.MemoryFinding {
	for _, finding := range champion.Findings {
		if parsed, ok := evolvecore.ParseMemoryFinding(finding); ok && (parsed.Rule != "" || parsed.Indicator != "") {
			return parsed
		}
	}
	rows, err := e.DB.SQL().QueryContext(ctx, `
		SELECT e.findings FROM loop_evaluations e
		JOIN loop_candidates c ON c.id = e.candidate_id
		WHERE c.loop_id = ? AND e.findings NOT IN ('', 'null', '[]')
		ORDER BY e.id DESC LIMIT 30`, loopID)
	if err != nil {
		return evolvecore.MemoryFinding{}
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			continue
		}
		var findings []string
		if json.Unmarshal([]byte(raw), &findings) != nil {
			continue
		}
		for _, finding := range findings {
			if parsed, ok := evolvecore.ParseMemoryFinding(finding); ok && (parsed.Rule != "" || parsed.Indicator != "") {
				return parsed
			}
		}
	}
	return evolvecore.MemoryFinding{}
}

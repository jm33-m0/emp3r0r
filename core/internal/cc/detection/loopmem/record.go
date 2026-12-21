package loopmem

import (
	"context"
	"database/sql"
	"encoding/json"
	"sort"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/lib/logging"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

// memoryRecordEdit is one model edit belonging to the cycle being recorded.
type memoryRecordEdit struct {
	id     int64
	module string
	file   string
	reason string
}

// memoryRecordTechnique carries the values written to the technique row.
type memoryRecordTechnique struct {
	mechanism  string
	name       string
	scoreModel string
	module     string
	files      string
	commit     string
	commitLoop string
	note       string
	loopID     string
	iteration  int
	traceID    int64
	execution  string
	score      float64
	mlScore    float64
	win        int
	loss       int
	now        int64
}

// memoryRecordResult is the scored outcome of one recorded observation.
type memoryRecordResult struct {
	score   float64
	mlScore float64
	win     int
	loss    int
}

// memoryRecordEditSummary is the derived file list, module, and note of a
// cycle's edits.
type memoryRecordEditSummary struct {
	files  []string
	module string
	note   string
}

// memoryRecordEligible applies the execution gate and coverage requirements
// before any memory read or write happens.
func (e *Store) MemoryRecordEligible(summary evolvecore.CycleSummary, gate evolvecore.ExecutionGate) (blocked bool, ok bool) {
	if e == nil || e.DB == nil || e.DB.SQL() == nil {
		return false, false
	}
	if !evolvecore.CoverageComplete(summary) {
		return false, false
	}
	blocked = summary.Execution == evolvecore.ExecutionBlocked
	switch {
	case summary.Execution == evolvecore.ExecutionVerified:
		if gate != evolvecore.GateExecuting && gate != evolvecore.GateRegressed {
			return false, false
		}
	case blocked:
		if !e.EdrSelected() || summary.MLScore <= 0 {
			return false, false
		}
		switch gate {
		case evolvecore.GateScoreProgress, evolvecore.GateScoreRegressed, evolvecore.GateDetectionRegressed:
		default:
			return false, false
		}
	default:
		return false, false
	}
	return blocked, true
}

// memoryRecordBaseline selects and decodes the cycle this observation is
// compared against.
func (e *Store) MemoryRecordBaseline(cycle model.Cycle, summary evolvecore.CycleSummary) (*model.Cycle, evolvecore.CycleSummary, bool) {
	previous := e.retainedBaseline()
	if previous == nil {
		previous = e.lastComparison()
	}
	if previous == nil {
		previous = e.ComparisonBaselineFor(&cycle, &summary)
	}
	if previous == nil {
		previous = e.MemoryBaselineFor(&cycle)
	}
	if previous == nil {
		return nil, evolvecore.CycleSummary{}, false
	}
	var previousSummary evolvecore.CycleSummary
	if json.Unmarshal([]byte(previous.Summary), &previousSummary) != nil {
		return nil, evolvecore.CycleSummary{}, false
	}
	return previous, previousSummary, true
}

// memoryRecordTarget diff the cycle against its baseline and picks the finding
// and direction the technique name and links are built from.
func memoryRecordTarget(previousSummary, summary evolvecore.CycleSummary, mechanism string, blocked bool) (removed, added []evolvecore.MemoryFinding, target evolvecore.MemoryFinding, direction string, ok bool) {
	removed, added = diffMemoryFindings(previousSummary, summary, mechanism)
	direction = "removed"
	switch {
	case len(removed) > 0:
		target = removed[0]
	case len(added) > 0:
		target = added[0]
		direction = "added"
	case blocked || summary.Execution == evolvecore.ExecutionVerified:
		// A header or metadata change can clear the endpoint without
		// changing a static finding. Attach it to the detection rule it was
		// tested against so a later planner can query that rule and see the
		// verified or blocked outcome instead of retrying the change blind.
		target = memoryScoreTarget(summary, previousSummary)
		direction = "observed"
	default:
		return nil, nil, evolvecore.MemoryFinding{}, "", false
	}
	if target.Rule == "" && target.Indicator == "" {
		return nil, nil, evolvecore.MemoryFinding{}, "", false
	}
	target.Direction = direction
	target = sanitizeMemoryFinding(target)
	return removed, added, target, direction, true
}

// memoryRecordLoadEdits reads the cycle's live model edits inside the memory
// transaction.
func (e *Store) MemoryRecordLoadEdits(ctx context.Context, tx *sql.Tx, loopID string, iteration int) ([]memoryRecordEdit, bool) {
	editRows, err := tx.QueryContext(ctx, `
		SELECT id, COALESCE(module, ''), file, reason
		FROM loop_edits
		WHERE loop_id = ? AND iteration = ? AND kind = ? AND reverted = 0
		ORDER BY id`, loopID, iteration, model.EditKindModel)
	if err != nil {
		e.LogClass(logging.ClassWarning, "loop memory: read edits: %v", err)
		return nil, false
	}
	var edits []memoryRecordEdit
	for editRows.Next() {
		var item memoryRecordEdit
		if err := editRows.Scan(&item.id, &item.module, &item.file, &item.reason); err != nil {
			_ = editRows.Close()
			return nil, false
		}
		edits = append(edits, item)
	}
	_ = editRows.Close()
	if err := editRows.Err(); err != nil {
		return nil, false
	}
	return edits, true
}

// memoryRecordSummarizeEdits derives the sorted file list, module, and note
// (summary note plus edit reasons) stored with a technique.
func memoryRecordSummarizeEdits(edits []memoryRecordEdit, summaryNote string) memoryRecordEditSummary {
	fileSet := map[string]bool{}
	var files []string
	var reasons []string
	module := ""
	for _, edit := range edits {
		path := edit.file
		if edit.module != "" {
			path = edit.module + "/" + edit.file
			if module == "" {
				module = edit.module
			}
		}
		if !fileSet[path] {
			fileSet[path] = true
			files = append(files, sanitizeMemoryText(path, 200))
		}
		if strings.TrimSpace(edit.reason) != "" {
			reasons = append(reasons, sanitizeMemoryText(edit.reason, 1000))
		}
	}
	sort.Strings(files)
	module = sanitizeMemoryText(module, 100)
	note := sanitizeMemoryText(summaryNote, 4000)
	if len(reasons) > 0 {
		if note != "" {
			note += " | "
		}
		note += strings.Join(reasons, " | ")
	}
	note = sanitizeMemoryText(note, 4000)
	return memoryRecordEditSummary{files: files, module: module, note: note}
}

// memorySummaryCommit extracts the source commit recorded for a cycle's module.
// Older cycles have no GitCommits map, so the reference stays empty rather than
// inventing a hash.
func memorySummaryCommit(module string, summary evolvecore.CycleSummary) string {
	if len(summary.GitCommits) == 0 {
		return ""
	}
	module = strings.TrimSpace(module)
	if module != "" {
		if commit := sanitizeMemoryCommit(summary.GitCommits[module]); commit != "" {
			return commit
		}
	}
	keys := make([]string, 0, len(summary.GitCommits))
	for root := range summary.GitCommits {
		keys = append(keys, root)
	}
	sort.Strings(keys)
	for _, root := range keys {
		if commit := sanitizeMemoryCommit(summary.GitCommits[root]); commit != "" {
			return commit
		}
	}
	return ""
}

// memoryRecordScore computes the stored metric and win/loss result. The
// metric that ranks a technique must match the objective. For a blocked cycle
// the real result is the endpoint score, so a lower score is the win and a
// higher one is the loss, regardless of static counts. For a verified cycle
// executing is the win and a finding regression is the loss.
func memoryRecordScore(previousCounts, currentCounts evolvecore.FindingCounts, previousSummary, summary evolvecore.CycleSummary, gate evolvecore.ExecutionGate, blocked bool) memoryRecordResult {
	result := memoryRecordResult{score: findingScore(previousCounts, currentCounts)}
	if summary.MLScore > 0 {
		result.mlScore = summary.MLScore
	}
	if blocked {
		previousML := previousSummary.MLScore
		if previousML > 0 && result.mlScore > 0 {
			result.score = (previousML - result.mlScore) * 10
		}
		switch gate {
		case evolvecore.GateScoreProgress:
			result.win = 1
		case evolvecore.GateScoreRegressed, evolvecore.GateDetectionRegressed:
			result.loss = 1
		}
		return result
	}
	if gate == evolvecore.GateRegressed {
		result.loss = 1
	} else {
		result.win = 1
	}
	return result
}

// memoryRecordUpsertTechnique inserts or updates the technique row and returns
// its id.
func (e *Store) MemoryRecordUpsertTechnique(ctx context.Context, tx *sql.Tx, item memoryRecordTechnique) (int64, bool) {
	scoreModel := sanitizeMemoryText(item.scoreModel, 160)
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO loop_memory_techniques
			(mechanism, name, score_model, module, files, commit_sha, commit_loop, note, samples, wins, losses, avg_score, best_score, last_score, last_loop, last_iteration, last_trace, last_execution, last_ml_score, best_ml_score, updated_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(mechanism, name, score_model) DO UPDATE SET
			samples = samples + 1,
			wins = wins + excluded.wins,
			losses = losses + excluded.losses,
			avg_score = (avg_score * samples + excluded.last_score) / (samples + 1),
			best_score = MAX(best_score, excluded.last_score),
			last_score = excluded.last_score,
			commit_sha = CASE WHEN excluded.commit_sha <> '' THEN excluded.commit_sha ELSE commit_sha END,
			commit_loop = CASE WHEN excluded.commit_sha <> '' AND excluded.commit_loop <> '' THEN excluded.commit_loop ELSE commit_loop END,
			note = CASE
				WHEN note = '' THEN excluded.note
				WHEN excluded.last_ml_score > 0 AND (last_ml_score <= 0 OR excluded.last_ml_score <= last_ml_score) THEN excluded.note
				WHEN excluded.last_ml_score <= 0 AND last_ml_score <= 0 AND excluded.last_score >= last_score THEN excluded.note
				ELSE note END,
			module = CASE WHEN excluded.module <> '' THEN excluded.module ELSE module END,
			files = CASE WHEN excluded.files <> '' THEN excluded.files ELSE files END,
			last_loop = excluded.last_loop,
			last_iteration = excluded.last_iteration,
			last_trace = excluded.last_trace,
			last_execution = excluded.last_execution,
			last_ml_score = excluded.last_ml_score,
			best_ml_score = CASE
				WHEN excluded.best_ml_score <= 0 THEN best_ml_score
				WHEN best_ml_score <= 0 OR excluded.best_ml_score < best_ml_score THEN excluded.best_ml_score
				ELSE best_ml_score END,
			updated_at = excluded.updated_at`,
		item.mechanism, item.name, scoreModel, item.module, item.files, sanitizeMemoryCommit(item.commit), sanitizeMemoryLoopID(item.commitLoop), item.note, item.win, item.loss, item.score, item.score, item.score, item.loopID, item.iteration, item.traceID, item.execution, item.mlScore, item.mlScore, item.now); err != nil {
		e.LogClass(logging.ClassWarning, "loop memory: upsert technique: %v", err)
		return 0, false
	}
	var techniqueID int64
	if err := tx.QueryRowContext(ctx,
		`SELECT id FROM loop_memory_techniques WHERE mechanism = ? AND name = ? AND score_model = ?`,
		item.mechanism, item.name, scoreModel).Scan(&techniqueID); err != nil {
		e.LogClass(logging.ClassWarning, "loop memory: technique id: %v", err)
		return 0, false
	}
	return techniqueID, true
}

// memoryRecordLinkFindings links the technique to the findings it changed plus
// the observed score target when applicable.
func (e *Store) MemoryRecordLinkFindings(ctx context.Context, tx *sql.Tx, techniqueID int64, removed, added []evolvecore.MemoryFinding, target evolvecore.MemoryFinding, direction, loopID string, iteration int, now int64) bool {
	var linkErr error
	link := func(findings []evolvecore.MemoryFinding) {
		if linkErr != nil {
			return
		}
		for _, finding := range findings {
			finding = sanitizeMemoryFinding(finding)
			if finding.Rule == "" && finding.Indicator == "" {
				continue
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO loop_memory_findings
					(rule, indicator, stage, severity, occurrences, first_loop, last_loop, updated_at)
				VALUES(?, ?, ?, ?, 1, ?, ?, ?)
				ON CONFLICT(rule, indicator) DO UPDATE SET
					occurrences = occurrences + 1,
					severity = CASE WHEN excluded.severity <> '' THEN excluded.severity ELSE severity END,
					stage = CASE WHEN excluded.stage <> '' THEN excluded.stage ELSE stage END,
					last_loop = excluded.last_loop,
					updated_at = excluded.updated_at`,
				finding.Rule, finding.Indicator, finding.Stage, finding.Severity, loopID, loopID, now); err != nil {
				linkErr = err
				return
			}
			var findingID int64
			if err := tx.QueryRowContext(ctx,
				`SELECT id FROM loop_memory_findings WHERE rule = ? AND indicator = ?`,
				finding.Rule, finding.Indicator).Scan(&findingID); err != nil {
				linkErr = err
				return
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO loop_memory_links(technique_id, finding_id, direction, count, last_loop, last_iteration)
				VALUES(?, ?, ?, 1, ?, ?)
				ON CONFLICT(technique_id, finding_id, direction) DO UPDATE SET
					count = count + 1,
					last_loop = excluded.last_loop,
					last_iteration = excluded.last_iteration`,
				techniqueID, findingID, finding.Direction, loopID, iteration); err != nil {
				linkErr = err
				return
			}
		}
	}
	link(removed)
	link(added)
	if direction == "observed" {
		link([]evolvecore.MemoryFinding{target})
	}
	if linkErr != nil {
		e.LogClass(logging.ClassWarning, "loop memory: link findings: %v", linkErr)
		return false
	}
	return true
}

// memoryRecordInsertEvidence appends the observation evidence row.
func (e *Store) MemoryRecordInsertEvidence(ctx context.Context, tx *sql.Tx, techniqueID int64, loopID string, iteration int, traceID int64, score, mlScore float64, execution, delivered, note string, now int64) bool {
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO loop_memory_evidence
			(technique_id, loop_id, iteration, trace_id, score, ml_score, execution, coverage, note, created_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		techniqueID, loopID, iteration, traceID, score, mlScore, execution,
		delivered, note, now); err != nil {
		e.LogClass(logging.ClassWarning, "loop memory: evidence: %v", err)
		return false
	}
	return true
}

// memoryRecordLinkEdits attaches the cycle's edits to the technique.
func memoryRecordLinkEdits(ctx context.Context, tx *sql.Tx, techniqueID int64, edits []memoryRecordEdit) bool {
	for _, edit := range edits {
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO loop_memory_edits(technique_id, edit_id) VALUES(?, ?)`,
			techniqueID, edit.id); err != nil {
			return false
		}
	}
	return true
}

// memoryRecordTrimEvidence keeps the newest 20 evidence rows for a technique.
func memoryRecordTrimEvidence(ctx context.Context, tx *sql.Tx, techniqueID int64) bool {
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM loop_memory_evidence
		WHERE technique_id = ? AND id NOT IN (
			SELECT id FROM loop_memory_evidence WHERE technique_id = ? ORDER BY id DESC LIMIT 20
		)`, techniqueID, techniqueID); err != nil {
		return false
	}
	return true
}

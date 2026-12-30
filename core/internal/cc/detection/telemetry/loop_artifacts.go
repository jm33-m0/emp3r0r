package telemetry

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

func payloadIDByKey(ctx context.Context, db *sql.DB, key string) (int64, error) {
	if key == "" {
		return 0, nil
	}
	var id int64
	if err := db.QueryRowContext(ctx, `SELECT id FROM payloads WHERE payload_key = ?`, key).Scan(&id); err != nil {
		return 0, fmt.Errorf("payload %q: %w", key, err)
	}
	return id, nil
}

// SaveFeedback stores the full feedback body for one payload.
func (t *TelemetryDB) SaveFeedback(ctx context.Context, record FeedbackRecord) error {
	if record.PayloadID == 0 {
		return fmt.Errorf("feedback has no payload")
	}
	if len(record.Body) > maxTelemetryBytes {
		return fmt.Errorf("feedback exceeds %d bytes", maxTelemetryBytes)
	}
	if _, err := t.db.ExecContext(ctx, `
		INSERT INTO loop_feedback(loop_id, iteration, payload_id, run_id, body, created_at)
		VALUES(?, ?, ?, ?, ?, ?)`,
		record.LoopID, record.Iteration, record.PayloadID, record.RunID,
		string(record.Body), time.Now().UTC().UnixMilli()); err != nil {
		return fmt.Errorf("save feedback: %w", err)
	}
	return nil
}

// SaveBuild stores the full build log for one payload.
func (t *TelemetryDB) SaveBuild(ctx context.Context, record BuildRecord) error {
	if record.PayloadID == 0 {
		return fmt.Errorf("build has no payload")
	}
	if _, err := t.db.ExecContext(ctx, `
		INSERT INTO loop_builds(loop_id, iteration, payload_id, artifact, sha256, log, created_at)
		VALUES(?, ?, ?, ?, ?, ?, ?)`,
		record.LoopID, record.Iteration, record.PayloadID, record.Artifact,
		record.SHA256, record.Log, time.Now().UTC().UnixMilli()); err != nil {
		return fmt.Errorf("save build: %w", err)
	}
	return nil
}

// SaveEdit stores one source edit, including the replaced text. An edit made
// before the loop has a payload (a failed baseline) is kept with a NULL
// payload_id and linked to the next payload by linkEdits.
func (t *TelemetryDB) SaveEdit(ctx context.Context, record EditRecord) error {
	if err := insertEdit(ctx, t.db, record); err != nil {
		return fmt.Errorf("save edit: %w", err)
	}
	return nil
}

// SaveEditPair stores two related edits atomically. SourceMove uses it so a
// rename cannot leave a create without its matching delete in the history.
func (t *TelemetryDB) SaveEditPair(ctx context.Context, first, second EditRecord) error {
	tx, err := t.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin edit pair: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := insertEdit(ctx, tx, first); err != nil {
		return fmt.Errorf("save edit pair: %w", err)
	}
	if err := insertEdit(ctx, tx, second); err != nil {
		return fmt.Errorf("save edit pair: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit edit pair: %w", err)
	}
	return nil
}

type editExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func insertEdit(ctx context.Context, execer editExecer, record EditRecord) error {
	if record.CreatedAt.IsZero() {
		record.CreatedAt = time.Now().UTC()
	}
	var payloadID any
	if record.PayloadID != 0 {
		payloadID = record.PayloadID
	}
	_, err := execer.ExecContext(ctx, `
		INSERT INTO loop_edits(loop_id, iteration, payload_id, module, file, old, new, created, reason, kind, created_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		record.LoopID, record.Iteration, payloadID, record.Module, record.File,
		record.Old, record.New, model.BoolInt(record.Created), clip(record.Reason, 1000),
		editKind(record.Kind), record.CreatedAt.UnixMilli())
	return err
}

func editKind(kind string) string {
	if strings.TrimSpace(kind) == EditKindRestore {
		return EditKindRestore
	}
	return EditKindModel
}

const editColumns = `loop_id, iteration, COALESCE(payload_id, 0), module, file, old, new, created, reason, kind, reverted, created_at`

func scanEdits(rows *sql.Rows) ([]EditRecord, error) {
	defer func() { _ = rows.Close() }()
	var out []EditRecord
	for rows.Next() {
		var record EditRecord
		var createdAt int64
		var created, reverted int
		if err := rows.Scan(&record.LoopID, &record.Iteration, &record.PayloadID,
			&record.Module, &record.File, &record.Old, &record.New, &created, &record.Reason,
			&record.Kind, &reverted, &createdAt); err != nil {
			return nil, fmt.Errorf("scan edit: %w", err)
		}
		record.Created = created != 0
		record.Reverted = reverted != 0
		record.CreatedAt = time.UnixMilli(createdAt).UTC()
		out = append(out, record)
	}
	return out, rows.Err()
}

// EditsForPayload returns the model edits that produced one payload.
func (t *TelemetryDB) EditsForPayload(ctx context.Context, payloadKey string) ([]EditRecord, error) {
	if strings.TrimSpace(payloadKey) == "" {
		return nil, nil
	}
	id, err := payloadIDByKey(ctx, t.db, payloadKey)
	if err != nil || id == 0 {
		return nil, err
	}
	rows, err := t.db.QueryContext(ctx, `SELECT `+editColumns+`
		FROM loop_edits WHERE next_payload_id = ? AND kind = ? ORDER BY id`, id, EditKindModel)
	if err != nil {
		return nil, fmt.Errorf("read edits: %w", err)
	}
	return scanEdits(rows)
}

// LoopEdits returns every edit recorded for one loop, oldest first.
func (t *TelemetryDB) LoopEdits(ctx context.Context, loopID string) ([]EditRecord, error) {
	rows, err := t.db.QueryContext(ctx, `SELECT `+editColumns+`
		FROM loop_edits WHERE loop_id = ? ORDER BY id`, loopID)
	if err != nil {
		return nil, fmt.Errorf("read loop edits: %w", err)
	}
	return scanEdits(rows)
}

// NetworkEventCount returns how many normalized network events one trace holds.
func (t *TelemetryDB) NetworkEventCount(ctx context.Context, traceID int64) (int, error) {
	if traceID == 0 {
		return 0, nil
	}
	var count int
	if err := t.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM events WHERE trace_pk = ? AND category = 'network'`,
		traceID).Scan(&count); err != nil {
		return 0, fmt.Errorf("count network events: %w", err)
	}
	return count, nil
}

// SaveWorker records one model worker session. Prompts and outputs are capped
// so a verbose model cannot grow the database without bound; the full cycle
// evidence stays in the feedback and build tables.
func (t *TelemetryDB) SaveWorker(ctx context.Context, run WorkerRun) error {
	const maxWorkerText = 64 << 10
	if run.CreatedAt == 0 {
		run.CreatedAt = time.Now().UTC().UnixMilli()
	}
	if _, err := t.db.ExecContext(ctx, `
		INSERT INTO loop_workers(loop_id, iteration, role, model, prompt, output, status, error, reason, turns, tokens_in, tokens_out, created_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		run.LoopID, run.Iteration, run.Role, run.Model,
		clip(run.Prompt, maxWorkerText), clip(run.Output, maxWorkerText),
		run.Status, clip(run.Error, 4000), run.Reason, run.Turns,
		run.TokensIn, run.TokensOut, run.CreatedAt); err != nil {
		return fmt.Errorf("save worker run: %w", err)
	}
	return nil
}

// LoopWorkers returns the most recent worker sessions for one loop, newest
// last.
func (t *TelemetryDB) LoopWorkers(ctx context.Context, loopID string, limit int) ([]WorkerRun, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := t.db.QueryContext(ctx, `
		SELECT loop_id, iteration, role, model, prompt, output, status, error,
			reason, turns, tokens_in, tokens_out, created_at
		FROM loop_workers WHERE loop_id = ? ORDER BY id DESC LIMIT ?`, loopID, limit)
	if err != nil {
		return nil, fmt.Errorf("list worker runs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []WorkerRun
	for rows.Next() {
		var run WorkerRun
		if err := rows.Scan(&run.LoopID, &run.Iteration, &run.Role, &run.Model,
			&run.Prompt, &run.Output, &run.Status, &run.Error,
			&run.Reason, &run.Turns, &run.TokensIn, &run.TokensOut, &run.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan worker run: %w", err)
		}
		out = append(out, run)
	}
	return out, rows.Err()
}

// BuildForIteration returns the build record for one cycle.
func (t *TelemetryDB) BuildForIteration(ctx context.Context, loopID string, iteration int) (BuildRecord, bool, error) {
	var record BuildRecord
	err := t.db.QueryRowContext(ctx, `
		SELECT loop_id, iteration, payload_id, artifact, sha256, log
		FROM loop_builds WHERE loop_id = ? AND iteration = ?
		ORDER BY id DESC LIMIT 1`, loopID, iteration).
		Scan(&record.LoopID, &record.Iteration, &record.PayloadID, &record.Artifact, &record.SHA256, &record.Log)
	if errors.Is(err, sql.ErrNoRows) {
		return BuildRecord{}, false, nil
	}
	if err != nil {
		return BuildRecord{}, false, fmt.Errorf("read build: %w", err)
	}
	return record, true, nil
}

// RoundsForLogicalLoop returns all rounds recorded across attempts of one
// logical loop (stored under base or base-r*).
func (t *TelemetryDB) RoundsForLogicalLoop(ctx context.Context, base string) ([]RoundRecord, error) {
	if err := t.ready(); err != nil {
		return nil, err
	}
	base = strings.TrimSpace(base)
	if base == "" {
		return nil, nil
	}
	pattern := escapeLike(base) + "-r%"
	rows, err := t.db.QueryContext(ctx, `
		SELECT loop_id, round, plan, decision, champion_before, champion_after,
		       champion_candidate, verdict, note, mechanism, sigma, band
		FROM loop_rounds
		WHERE loop_id = ? OR loop_id LIKE ? ESCAPE '\'
		ORDER BY round, id`, base, pattern)
	if err != nil {
		return nil, fmt.Errorf("read logical loop rounds: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []RoundRecord
	for rows.Next() {
		var record RoundRecord
		if err := rows.Scan(&record.LoopID, &record.Round, &record.Plan, &record.Decision,
			&record.ChampionBefore, &record.ChampionAfter, &record.ChampionCandidate,
			&record.Verdict, &record.Note, &record.Mechanism, &record.Sigma, &record.Band); err != nil {
			return nil, fmt.Errorf("scan logical loop round: %w", err)
		}
		out = append(out, record)
	}
	return out, rows.Err()
}

// PriorAttemptLoopIDs returns distinct prior attempt loop IDs for base before
// currentAttempt across loop_results, loop_rounds, and loop_edits.
func (t *TelemetryDB) PriorAttemptLoopIDs(ctx context.Context, base, current string, currentAttempt int) ([]string, error) {
	if err := t.ready(); err != nil {
		return nil, err
	}
	base = strings.TrimSpace(base)
	if base == "" {
		return nil, nil
	}
	pattern := escapeLike(base) + "-r%"
	rows, err := t.db.QueryContext(ctx, `
		SELECT DISTINCT loop_id FROM (
			SELECT loop_id FROM loop_results WHERE loop_id = ? OR loop_id LIKE ? ESCAPE '\'
			UNION
			SELECT loop_id FROM loop_rounds WHERE loop_id = ? OR loop_id LIKE ? ESCAPE '\'
			UNION
			SELECT loop_id FROM loop_edits WHERE loop_id = ? OR loop_id LIKE ? ESCAPE '\'
		)
		WHERE loop_id <> ?
		ORDER BY loop_id`, base, pattern, base, pattern, base, pattern, current)
	if err != nil {
		return nil, fmt.Errorf("read prior attempt loop ids: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan loop id: %w", err)
		}
		if currentAttempt <= 1 || model.LogicalAttempt(base, id) < currentAttempt {
			out = append(out, id)
		}
	}
	return out, rows.Err()
}

// LastAnswerForLoops returns the newest persisted answer among prior attempts.
func (t *TelemetryDB) LastAnswerForLoops(ctx context.Context, loopIDs []string) (map[string]any, error) {
	if len(loopIDs) == 0 {
		return nil, nil
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(loopIDs)), ",")
	args := make([]any, len(loopIDs))
	for i, id := range loopIDs {
		args[i] = id
	}
	var raw string
	err := t.db.QueryRowContext(ctx,
		`SELECT answer FROM loop_results WHERE loop_id IN (`+placeholders+`) ORDER BY created_at DESC LIMIT 1`,
		args...).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read prior attempt answer: %w", err)
	}
	var answer map[string]any
	if err := json.Unmarshal([]byte(raw), &answer); err != nil {
		return nil, fmt.Errorf("decode prior attempt answer: %w", err)
	}
	return answer, nil
}

// UncycledEdits returns unlinked model edits for one loop attempt.
func (t *TelemetryDB) UncycledEdits(ctx context.Context, loopID string) ([]EditRecord, error) {
	rows, err := t.db.QueryContext(ctx, `SELECT `+editColumns+`
		FROM loop_edits WHERE loop_id = ? AND next_payload_id IS NULL AND kind = ?
		ORDER BY id DESC LIMIT 8`, loopID, EditKindModel)
	if err != nil {
		return nil, fmt.Errorf("read pending edits: %w", err)
	}
	return scanEdits(rows)
}

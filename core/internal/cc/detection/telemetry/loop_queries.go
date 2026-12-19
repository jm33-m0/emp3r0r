package telemetry

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

// CyclesForLogicalLoop returns cycles from attempts before current, ordered by
// when they ran. Attempts are derived from the loop ID suffix, so older
// databases need no schema change.
func (t *TelemetryDB) CyclesForLogicalLoop(ctx context.Context, base, current string, currentAttempt int) ([]Cycle, error) {
	if strings.TrimSpace(base) == "" {
		return nil, nil
	}
	pattern := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(base) + "-r%"
	rows, err := t.db.QueryContext(ctx, `SELECT `+cycleColumns+` `+cycleFrom+
		` WHERE (c.loop_id = ? OR c.loop_id LIKE ? ESCAPE '\') AND c.loop_id <> ?
		ORDER BY c.created_at, c.id`, base, pattern, current)
	if err != nil {
		return nil, fmt.Errorf("read logical loop cycles: %w", err)
	}
	cycles, err := scanCycleRows(rows)
	if err != nil {
		return nil, err
	}
	if currentAttempt <= 1 {
		return cycles, nil
	}
	out := cycles[:0]
	for _, cycle := range cycles {
		if model.LogicalAttempt(base, cycle.LoopID) < currentAttempt {
			out = append(out, cycle)
		}
	}
	return out, nil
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

// UncycledEdits returns edits that were made after the last recorded cycle.
func (t *TelemetryDB) UncycledEdits(ctx context.Context, loopID string) ([]EditRecord, error) {
	rows, err := t.db.QueryContext(ctx, `SELECT `+editColumns+`
		FROM loop_edits WHERE loop_id = ? AND next_payload_id IS NULL AND kind = ?
		ORDER BY id DESC LIMIT 8`, loopID, EditKindModel)
	if err != nil {
		return nil, fmt.Errorf("read pending edits: %w", err)
	}
	return scanEdits(rows)
}

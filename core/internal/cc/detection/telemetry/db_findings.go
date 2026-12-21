package telemetry

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// displayEndpoint formats a captured endpoint without assuming an IP family.
func displayEndpoint(host string, port int64) string {
	return host + ":" + strconv.FormatInt(port, 10)
}

// escapeLike escapes SQLite LIKE metacharacters for ESCAPE '\'.
func escapeLike(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `%`, `\%`)
	value = strings.ReplaceAll(value, `_`, `\_`)
	return value
}

// RuleObserved reports whether any recorded finding for loopID (or any finding
// when loopID is empty) carries the given rule fragment. Catalog lookups do
// not populate findings, so a catalog-only rule is not evidence that it fired.
func (t *TelemetryDB) RuleObserved(ctx context.Context, loopID, rule string) (bool, error) {
	if t == nil || t.db == nil || strings.TrimSpace(rule) == "" {
		return false, nil
	}
	pattern := "%" + escapeLike(strings.ToLower(strings.TrimSpace(rule))) + "%"
	loopID = strings.TrimSpace(loopID)
	var found int
	var err error
	if loopID == "" {
		err = t.db.QueryRowContext(ctx, `
			SELECT 1 FROM findings
			WHERE lower(detail) LIKE ? ESCAPE '\' OR lower(rule) LIKE ? ESCAPE '\'
			LIMIT 1`, pattern, pattern).Scan(&found)
	} else {
		err = t.db.QueryRowContext(ctx, `
			SELECT 1 FROM findings f
			WHERE (lower(f.detail) LIKE ? ESCAPE '\' OR lower(f.rule) LIKE ? ESCAPE '\')
			  AND (
				f.trace_pk IN (
					SELECT e.trace_pk FROM loop_evaluations e
					JOIN loop_candidates c ON c.id = e.candidate_id
					WHERE c.loop_id = ? AND e.trace_pk > 0
					UNION
					SELECT lc.trace_id FROM loop_cycles lc
					WHERE lc.loop_id = ? AND lc.trace_id IS NOT NULL AND lc.trace_id > 0
				)
				OR f.payload_id IN (
					SELECT lc.payload_id FROM loop_cycles lc
					WHERE lc.loop_id = ? AND lc.payload_id > 0
					UNION
					SELECT p.id FROM payloads p
					JOIN loop_evaluations e ON p.sha256 = REPLACE(e.artifact_sha256, 'sha256:', '')
					JOIN loop_candidates c ON c.id = e.candidate_id
					WHERE c.loop_id = ? AND e.artifact_sha256 != ''
				)
			  )
			LIMIT 1`, pattern, pattern, loopID, loopID, loopID, loopID).Scan(&found)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// LatestLoopTraceID returns the newest trace id recorded for loopID across
// round evaluations and cycle rows.
func (t *TelemetryDB) LatestLoopTraceID(ctx context.Context, loopID string) (int64, error) {
	if t == nil || t.db == nil || strings.TrimSpace(loopID) == "" {
		return 0, nil
	}
	var tracePK int64
	err := t.db.QueryRowContext(ctx, `
		SELECT trace_pk FROM (
			SELECT e.trace_pk AS trace_pk, e.created_at AS created_at, e.id AS row_id
			FROM loop_evaluations e
			JOIN loop_candidates c ON c.id = e.candidate_id
			WHERE c.loop_id = ? AND e.trace_pk > 0
			UNION ALL
			SELECT lc.trace_id AS trace_pk, lc.created_at AS created_at, lc.id AS row_id
			FROM loop_cycles lc
			WHERE lc.loop_id = ? AND lc.trace_id IS NOT NULL AND lc.trace_id > 0
		)
		ORDER BY created_at DESC, row_id DESC LIMIT 1`, loopID, loopID).Scan(&tracePK)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("latest trace for %s: %w", loopID, err)
	}
	return tracePK, nil
}

// persistedFindings returns the stored findings for a trace and whether they
// have already been computed. Findings are materialized because both the loop
// and the read-only SQL tool query them, and because recomputing them for every
// inspection would repeat the same scans.
func (t *TelemetryDB) persistedFindings(ctx context.Context, traceID int64) ([]Finding, bool, error) {
	var computed int
	if err := t.db.QueryRowContext(ctx,
		`SELECT findings_computed FROM traces WHERE id = ?`, traceID).Scan(&computed); err != nil {
		return nil, false, fmt.Errorf("load telemetry trace %d: %w", traceID, err)
	}
	if computed == 0 {
		return nil, false, nil
	}
	rows, err := t.db.QueryContext(ctx, `
		SELECT severity, rule, indicator, signal, detail FROM findings
		WHERE trace_pk = ?
		ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1
			WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, rule, indicator`, traceID)
	if err != nil {
		return nil, false, fmt.Errorf("read telemetry findings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Finding
	for rows.Next() {
		var finding Finding
		if err := rows.Scan(&finding.Severity, &finding.Rule, &finding.Indicator, &finding.Signal, &finding.Detail); err != nil {
			return nil, false, fmt.Errorf("scan telemetry finding: %w", err)
		}
		finding.Stage = StageTelemetry
		finding.Tool = "telemetry"
		finding.Executes = true
		if (finding.Rule == "telemetry/user-module" || finding.Rule == "telemetry/user-image") &&
			isAmbientImage(finding.Indicator, "", "") {
			finding.Signal = "noise"
			finding.Severity = "info"
		}
		sanitizeFindingText(&finding)
		out = append(out, finding)
	}
	return out, true, rows.Err()
}

func (t *TelemetryDB) saveFindings(ctx context.Context, traceID int64, findings []Finding) error {
	var payloadID sql.NullInt64
	if err := t.db.QueryRowContext(ctx,
		`SELECT payload_id FROM traces WHERE id = ?`, traceID).Scan(&payloadID); err != nil {
		return fmt.Errorf("load trace payload: %w", err)
	}
	tx, err := t.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin telemetry findings: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM findings WHERE trace_pk = ?`, traceID); err != nil {
		return fmt.Errorf("replace telemetry findings: %w", err)
	}
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO findings(trace_pk, payload_id, stage, tool, severity, rule, indicator, detail, signal, created_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("prepare telemetry findings: %w", err)
	}
	defer func() { _ = stmt.Close() }()
	now := time.Now().UTC().UnixMilli()
	for _, finding := range findings {
		signal := finding.Signal
		if strings.TrimSpace(signal) == "" {
			signal = "signal"
		}
		if _, err := stmt.ExecContext(ctx, traceID, payloadID, string(finding.Stage), finding.Tool,
			finding.Severity, finding.Rule, finding.Indicator, finding.Detail, signal, now); err != nil {
			return fmt.Errorf("store telemetry finding: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE traces SET findings_count = ?, findings_computed = 1 WHERE id = ?`,
		len(findings), traceID); err != nil {
		return fmt.Errorf("mark telemetry findings: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit telemetry findings: %w", err)
	}
	return nil
}

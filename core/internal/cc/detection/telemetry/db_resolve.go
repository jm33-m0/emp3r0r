package telemetry

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

// RoundFeedback is the synthesized feedback record loaded from round tables
// (payloads, traces, findings, loop_evaluations) when loop_feedback has no row.
type RoundFeedback struct {
	Payload   Payload
	RunID     string
	Score     float64
	Threshold float64
	Level     string
	Execution string
	MLModel   string
	Findings  []model.Finding
	Telemetry *model.TelemetryRun
}

// PayloadByID resolves one payload by its numeric primary key.
func (t *TelemetryDB) PayloadByID(ctx context.Context, id int64) (Payload, error) {
	if id <= 0 {
		return Payload{}, fmt.Errorf("payload id %d is invalid", id)
	}
	return t.scanPayloadRow(t.db.QueryRowContext(ctx, payloadSelectSQL+` WHERE p.id = ?`, id), fmt.Sprintf("id:%d", id))
}

const payloadSelectSQL = `
	SELECT p.id, p.payload_key, p.sha256, p.module, p.label, p.artifact_path,
	       p.table_name, COALESCE(p.parent_id, 0), p.created_at,
	       COALESCE((SELECT score FROM cycle_history c WHERE c.payload_id = p.id ORDER BY c.created_at DESC, c.iteration DESC LIMIT 1), 0),
	       COALESCE((SELECT level FROM cycle_history c WHERE c.payload_id = p.id ORDER BY c.created_at DESC, c.iteration DESC LIMIT 1), ''),
	       COALESCE((SELECT findings FROM cycle_history c WHERE c.payload_id = p.id ORDER BY c.created_at DESC, c.iteration DESC LIMIT 1), 0),
	       COALESCE((SELECT verdicts FROM cycle_history c WHERE c.payload_id = p.id ORDER BY c.created_at DESC, c.iteration DESC LIMIT 1), 0),
	       COALESCE((SELECT trace_id FROM cycle_history c WHERE c.payload_id = p.id ORDER BY c.created_at DESC, c.iteration DESC LIMIT 1), 0),
	       COALESCE((SELECT iteration FROM cycle_history c WHERE c.payload_id = p.id ORDER BY c.created_at DESC, c.iteration DESC LIMIT 1), 0),
	       COALESCE((SELECT run_id FROM cycle_history c WHERE c.payload_id = p.id ORDER BY c.created_at DESC, c.iteration DESC LIMIT 1), '')
	FROM payloads p`

func (t *TelemetryDB) scanPayloadRow(row *sql.Row, label string) (Payload, error) {
	var p Payload
	var created int64
	if err := row.Scan(&p.ID, &p.Key, &p.SHA256, &p.Module, &p.Label, &p.ArtifactPath,
		&p.Table, &p.ParentID, &created, &p.Score, &p.Level, &p.Findings, &p.Verdicts,
		&p.TraceID, &p.Iteration, &p.RunID); err != nil {
		return Payload{}, fmt.Errorf("payload %q not found: %w", label, err)
	}
	p.CreatedAt = time.UnixMilli(created).UTC()
	p.Label = sanitizeLine(p.Label)
	p.ArtifactPath = sanitizeLine(p.ArtifactPath)
	return p, nil
}

// ResolvePayload resolves a model-supplied payload identifier: a payload_key,
// artifact SHA-256 (or hex prefix), numeric candidate or payload ID, git commit
// SHA (or prefix) from loop_champion/loop_rounds/loop_candidates/loop_traits,
// or a candidate name.
func (t *TelemetryDB) ResolvePayload(ctx context.Context, loopID, ref string) (Payload, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return Payload{}, fmt.Errorf("payload key is required")
	}
	// 1. Exact payload_key.
	if p, err := t.PayloadByKey(ctx, ref); err == nil {
		return p, nil
	}

	raw := strings.TrimPrefix(strings.ToLower(ref), "sha256:")
	// 2. Numeric candidate ID (scoped to loopID when given) or payload ID.
	if id, err := strconv.ParseInt(ref, 10, 64); err == nil && id > 0 {
		if p, ok := t.payloadForCandidateID(ctx, loopID, id); ok {
			return p, nil
		}
		if p, err := t.PayloadByID(ctx, id); err == nil {
			return p, nil
		}
	}

	// 3. Artifact SHA-256 exact or hex prefix (>= 8 hex chars).
	if isHexPrefix(raw, 8) {
		if p, err := t.scanPayloadRow(t.db.QueryRowContext(ctx,
			payloadSelectSQL+` WHERE lower(p.sha256) = ? OR lower(p.sha256) LIKE ? ORDER BY p.id DESC LIMIT 1`,
			raw, raw+"%"), ref); err == nil {
			return p, nil
		}
		// 4. Git commit SHA / prefix (champion, round champion_after, candidate
		//    base/composition commit, or trait commit).
		if p, ok := t.payloadForCommitPrefix(ctx, loopID, raw); ok {
			return p, nil
		}
	}

	// 5. Candidate name (latest evaluated candidate with that name).
	if p, ok := t.payloadForCandidateName(ctx, loopID, ref); ok {
		return p, nil
	}
	return Payload{}, fmt.Errorf("payload %q not found", ref)
}

func isHexPrefix(s string, minLen int) bool {
	if len(s) < minLen || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func (t *TelemetryDB) payloadForCandidateID(ctx context.Context, loopID string, candidateID int64) (Payload, bool) {
	query := `
		SELECT COALESCE(t.payload_id,
			(SELECT p.id FROM payloads p WHERE lower(p.sha256) = lower(REPLACE(e.artifact_sha256, 'sha256:', '')) ORDER BY p.id DESC LIMIT 1), 0)
		FROM loop_evaluations e
		JOIN loop_candidates c ON c.id = e.candidate_id
		LEFT JOIN traces t ON t.id = e.trace_pk
		WHERE e.candidate_id = ?`
	args := []any{candidateID}
	if strings.TrimSpace(loopID) != "" {
		query += ` AND c.loop_id = ?`
		args = append(args, loopID)
	}
	query += ` ORDER BY e.id DESC LIMIT 1`
	var pid int64
	if err := t.db.QueryRowContext(ctx, query, args...).Scan(&pid); err != nil || pid <= 0 {
		return Payload{}, false
	}
	p, err := t.PayloadByID(ctx, pid)
	return p, err == nil
}

func (t *TelemetryDB) payloadForCommitPrefix(ctx context.Context, loopID, prefix string) (Payload, bool) {
	like := prefix + "%"
	contains := "%" + prefix + "%"
	loopFilter := ""
	var baseArgs []any
	if strings.TrimSpace(loopID) != "" {
		loopFilter = " AND loop_id = ?"
		baseArgs = append(baseArgs, loopID)
	}

	// Champion commit -> champion candidate_id. A traitless baseline champion
	// records candidate_id 0, so resolve its "champion" baseline candidate
	// instead of letting the base_commit fallback pick the newest candidate
	// that happens to share the base commit.
	var candID int64
	args := append([]any{like}, baseArgs...)
	if err := t.db.QueryRowContext(ctx,
		`SELECT candidate_id FROM loop_champion WHERE lower(commit_sha) LIKE ?`+loopFilter+` ORDER BY updated_at DESC LIMIT 1`,
		args...).Scan(&candID); err == nil {
		if candID > 0 {
			if p, ok := t.payloadForCandidateID(ctx, loopID, candID); ok {
				return p, true
			}
		}
		if p, ok := t.payloadForBaselineCandidate(ctx, loopID, prefix); ok {
			return p, true
		}
	}

	// Round champion_after -> champion_candidate (or the baseline candidate
	// when the round retained a traitless baseline with candidate id 0).
	var roundCandID int64
	if err := t.db.QueryRowContext(ctx,
		`SELECT champion_candidate FROM loop_rounds WHERE lower(champion_after) LIKE ?`+loopFilter+` ORDER BY round DESC LIMIT 1`,
		args...).Scan(&roundCandID); err == nil {
		if roundCandID > 0 {
			if p, ok := t.payloadForCandidateID(ctx, loopID, roundCandID); ok {
				return p, true
			}
		}
		if p, ok := t.payloadForBaselineCandidate(ctx, loopID, prefix); ok {
			return p, true
		}
	}

	// Candidate whose composition_commits or base_commit matches the prefix.
	candArgs := append([]any{contains, like}, baseArgs...)
	candArgs = append(candArgs, like)
	if err := t.db.QueryRowContext(ctx,
		`SELECT id FROM loop_candidates WHERE (lower(composition_commits) LIKE ? OR lower(base_commit) LIKE ?)`+loopFilter+`
		 ORDER BY CASE WHEN lower(composition_commits) LIKE ? THEN 0 ELSE 1 END, id DESC LIMIT 1`,
		candArgs...).Scan(&candID); err == nil && candID > 0 {
		if p, ok := t.payloadForCandidateID(ctx, loopID, candID); ok {
			return p, true
		}
	}

	// Trait commit_sha -> latest candidate carrying that trait.
	var traitName string
	if err := t.db.QueryRowContext(ctx,
		`SELECT name FROM loop_traits WHERE lower(commit_sha) LIKE ?`+loopFilter+` ORDER BY id DESC LIMIT 1`,
		args...).Scan(&traitName); err == nil && traitName != "" {
		if p, ok := t.payloadForCandidateName(ctx, loopID, traitName); ok {
			return p, true
		}
	}
	return Payload{}, false
}

// payloadForBaselineCandidate resolves a baseline commit prefix to the
// traitless "champion" candidate built from that commit. Resolving the shared
// base_commit directly would pick whichever later candidate was added last.
func (t *TelemetryDB) payloadForBaselineCandidate(ctx context.Context, loopID, prefix string) (Payload, bool) {
	query := `SELECT id FROM loop_candidates WHERE lower(name) = lower(?) AND lower(base_commit) LIKE ?`
	args := []any{model.BaselineCandidateName, prefix + "%"}
	if strings.TrimSpace(loopID) != "" {
		query += ` AND loop_id = ?`
		args = append(args, loopID)
	}
	query += ` ORDER BY id DESC LIMIT 1`
	var candID int64
	if err := t.db.QueryRowContext(ctx, query, args...).Scan(&candID); err != nil || candID <= 0 {
		return Payload{}, false
	}
	p, ok := t.payloadForCandidateID(ctx, loopID, candID)
	return p, ok
}

func (t *TelemetryDB) payloadForCandidateName(ctx context.Context, loopID, name string) (Payload, bool) {
	query := `SELECT id FROM loop_candidates WHERE lower(name) = lower(?)`
	args := []any{name}
	if strings.TrimSpace(loopID) != "" {
		query += ` AND loop_id = ?`
		args = append(args, loopID)
	}
	query += ` ORDER BY id DESC LIMIT 1`
	var candID int64
	if err := t.db.QueryRowContext(ctx, query, args...).Scan(&candID); err != nil || candID <= 0 {
		return Payload{}, false
	}
	return t.payloadForCandidateID(ctx, loopID, candID)
}

// LatestArtifactForLoop returns the newest existing artifact path recorded for
// loopID in payloads/loop_evaluations (preferring round when > 0).
func (t *TelemetryDB) LatestArtifactForLoop(ctx context.Context, loopID string, round int) (string, error) {
	tryQuery := func(query string, args ...any) string {
		rows, err := t.db.QueryContext(ctx, query, args...)
		if err != nil {
			return ""
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var path string
			if rows.Scan(&path) != nil {
				continue
			}
			path = strings.TrimSpace(path)
			if path == "" {
				continue
			}
			if info, err := os.Stat(path); err == nil && !info.IsDir() {
				return path
			}
		}
		return ""
	}
	if strings.TrimSpace(loopID) != "" {
		if round > 0 {
			if p := tryQuery(`
				SELECT p.artifact_path
				FROM loop_evaluations e
				JOIN loop_candidates c ON c.id = e.candidate_id
				LEFT JOIN traces t ON t.id = e.trace_pk
				JOIN payloads p ON p.id = COALESCE(t.payload_id,
					(SELECT p2.id FROM payloads p2 WHERE lower(p2.sha256) = lower(REPLACE(e.artifact_sha256, 'sha256:', '')) ORDER BY p2.id DESC LIMIT 1))
				WHERE c.loop_id = ? AND c.round = ? AND p.artifact_path <> ''
				ORDER BY e.id DESC LIMIT 10`, loopID, round); p != "" {
				return p, nil
			}
		}
		if p := tryQuery(`
			SELECT p.artifact_path
			FROM loop_evaluations e
			JOIN loop_candidates c ON c.id = e.candidate_id
			LEFT JOIN traces t ON t.id = e.trace_pk
			JOIN payloads p ON p.id = COALESCE(t.payload_id,
				(SELECT p2.id FROM payloads p2 WHERE lower(p2.sha256) = lower(REPLACE(e.artifact_sha256, 'sha256:', '')) ORDER BY p2.id DESC LIMIT 1))
			WHERE c.loop_id = ? AND p.artifact_path <> ''
			ORDER BY e.id DESC LIMIT 10`, loopID); p != "" {
			return p, nil
		}
	}
	if p := tryQuery(`SELECT artifact_path FROM payloads WHERE artifact_path <> '' ORDER BY id DESC LIMIT 10`); p != "" {
		return p, nil
	}
	return "", fmt.Errorf("no build artifact found for loop %q round %d", loopID, round)
}

// RoundFeedbackSummary builds a structured feedback snapshot from payloads,
// traces, findings, and loop_evaluations when loop_feedback has no row.
func (t *TelemetryDB) RoundFeedbackSummary(ctx context.Context, loopID, runID, payloadRef string) (*RoundFeedback, error) {
	var (
		tracePK     int64
		payloadID   int64
		foundRunID  string
		source      string
		payloadPID  int64
		payloadImg  string
		attribution string
		coverageRaw string
		eventCount  int
	)
	runID = strings.TrimSpace(runID)
	payloadRef = strings.TrimSpace(payloadRef)

	var p Payload
	switch {
	case runID != "":
		if err := t.db.QueryRowContext(ctx, `
			SELECT id, payload_id, run_id, source, COALESCE(payload_pid, 0), COALESCE(payload_image, ''),
			       COALESCE(attribution, ''), COALESCE(coverage, ''), COALESCE(event_count, 0)
			FROM traces WHERE run_id = ? ORDER BY id DESC LIMIT 1`, runID).Scan(
			&tracePK, &payloadID, &foundRunID, &source, &payloadPID, &payloadImg, &attribution, &coverageRaw, &eventCount); err != nil {
			return nil, fmt.Errorf("feedback for run %q not found: %w", runID, err)
		}
		if payloadID > 0 {
			p, _ = t.PayloadByID(ctx, payloadID)
		}
	case payloadRef != "":
		resolved, err := t.ResolvePayload(ctx, loopID, payloadRef)
		if err != nil {
			return nil, err
		}
		p = resolved
		payloadID = p.ID
	default:
		list, err := t.ListPayloads(ctx, 1)
		if err != nil || len(list) == 0 {
			return nil, fmt.Errorf("feedback not found: no payloads recorded")
		}
		p = list[0]
		payloadID = p.ID
	}

	if tracePK == 0 && payloadID > 0 {
		_ = t.db.QueryRowContext(ctx, `
			SELECT id, run_id, source, COALESCE(payload_pid, 0), COALESCE(payload_image, ''),
			       COALESCE(attribution, ''), COALESCE(coverage, ''), COALESCE(event_count, 0)
			FROM traces WHERE payload_id = ? ORDER BY id DESC LIMIT 1`, payloadID).Scan(
			&tracePK, &foundRunID, &source, &payloadPID, &payloadImg, &attribution, &coverageRaw, &eventCount)
	}
	if foundRunID == "" {
		foundRunID = p.RunID
	}

	var findings []model.Finding
	if tracePK > 0 {
		findings, _ = t.Findings(ctx, tracePK)
	}

	fb := &RoundFeedback{
		Payload:  p,
		RunID:    foundRunID,
		Score:    p.Score,
		Level:    p.Level,
		Findings: findings,
	}
	if tracePK > 0 {
		var cov model.TelemetryCoverage
		if strings.TrimSpace(coverageRaw) != "" {
			_ = json.Unmarshal([]byte(coverageRaw), &cov)
		}
		fb.Telemetry = &model.TelemetryRun{
			TraceID:      tracePK,
			PayloadID:    payloadID,
			PayloadKey:   p.Key,
			PayloadTable: p.Table,
			Source:       source,
			Events:       eventCount,
			PayloadPID:   payloadPID,
			PayloadImage: payloadImg,
			Attribution:  attribution,
			Coverage:     cov,
		}
		var (
			mlModel   string
			mlScore   float64
			mlThresh  float64
			execution string
			detHigh   int
		)
		if err := t.db.QueryRowContext(ctx, `
			SELECT COALESCE(ml_model, ''), ml_score, COALESCE(ml_threshold, 0), COALESCE(execution, ''), detection_high
			FROM loop_evaluations WHERE trace_pk = ? ORDER BY id DESC LIMIT 1`, tracePK).Scan(
			&mlModel, &mlScore, &mlThresh, &execution, &detHigh); err == nil {
			fb.MLModel = mlModel
			fb.Threshold = mlThresh
			if mlScore > 0 {
				fb.Score = mlScore
			}
			fb.Execution = execution
			if detHigh != 0 && fb.Level == "" {
				fb.Level = "high"
			}
		}
	}
	return fb, nil
}

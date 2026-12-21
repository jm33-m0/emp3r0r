package telemetry

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// Stats returns the bounded telemetry summary for one trace.
func (t *TelemetryDB) Stats(ctx context.Context, traceID int64) (TelemetryStats, error) {
	stats := TelemetryStats{
		TraceID:    traceID,
		ByCategory: map[string]int{}, ByRule: map[string]int{}, BySeverity: map[string]int{},
	}
	if err := t.db.QueryRowContext(ctx,
		`SELECT event_count, COALESCE(findings_count, 0) FROM traces WHERE id = ?`, traceID).
		Scan(&stats.Events, &stats.Findings); err != nil {
		return TelemetryStats{}, fmt.Errorf("load trace stats: %w", err)
	}
	eventRows, err := t.db.QueryContext(ctx, `SELECT COALESCE(payload_role, ''), COALESCE(signal, ''), COALESCE(category, ''), COALESCE(provider, ''), count(*)
		FROM events WHERE trace_pk = ? GROUP BY payload_role, signal, category, provider`, traceID)
	if err != nil {
		return TelemetryStats{}, fmt.Errorf("load trace event stats: %w", err)
	}
	for eventRows.Next() {
		var role, signal, category, provider string
		var count int
		if err := eventRows.Scan(&role, &signal, &category, &provider, &count); err != nil {
			_ = eventRows.Close()
			return TelemetryStats{}, fmt.Errorf("scan trace event stats: %w", err)
		}
		if category = sanitizeLine(category); category != "" {
			stats.ByCategory[category] += count
		}
		switch role {
		case "payload", "payload-child":
			stats.PayloadEvents += count
		}
		switch signal {
		case "signal":
			stats.SignalEvents += count
		case "unattributed":
			stats.UnattributedEvents += count
			if strings.Contains(provider, "Threat-Intelligence") {
				stats.ETWTIUnattributed += count
			}
		}
	}
	if err := eventRows.Err(); err != nil {
		_ = eventRows.Close()
		return TelemetryStats{}, fmt.Errorf("iterate trace event stats: %w", err)
	}
	_ = eventRows.Close()

	findingRows, err := t.db.QueryContext(ctx, `SELECT COALESCE(severity, ''), COALESCE(rule, ''), count(*)
		FROM findings WHERE trace_pk = ? GROUP BY severity, rule`, traceID)
	if err != nil {
		return TelemetryStats{}, fmt.Errorf("load trace finding stats: %w", err)
	}
	defer func() { _ = findingRows.Close() }()
	for findingRows.Next() {
		var severity, rule string
		var count int
		if err := findingRows.Scan(&severity, &rule, &count); err != nil {
			return TelemetryStats{}, fmt.Errorf("scan trace finding stats: %w", err)
		}
		if severity = sanitizeLine(severity); severity != "" {
			stats.BySeverity[severity] += count
		}
		if rule = sanitizeLine(rule); rule != "" {
			stats.ByRule[rule] += count
		}
	}
	if err := findingRows.Err(); err != nil {
		return TelemetryStats{}, fmt.Errorf("iterate trace finding stats: %w", err)
	}
	var coverageRaw string
	if err := t.db.QueryRowContext(ctx, `SELECT coverage FROM traces WHERE id = ?`, traceID).
		Scan(&coverageRaw); err == nil && coverageRaw != "" {
		_ = json.Unmarshal([]byte(coverageRaw), &stats.Coverage)
		stats.Coverage = sanitizeTelemetryCoverage(stats.Coverage)
	}
	return stats, nil
}

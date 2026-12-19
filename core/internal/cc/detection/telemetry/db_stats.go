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
	counts, err := t.rows(ctx, `SELECT payload_role, signal, category, provider, count(*) AS n
		FROM events WHERE trace_pk = ? GROUP BY payload_role, signal, category, provider`, traceID)
	if err != nil {
		return TelemetryStats{}, err
	}
	for _, row := range counts {
		count := row.int("n")
		if category := sanitizeLine(row.string("category")); category != "" {
			stats.ByCategory[category] += int(count)
		}
		switch row.string("payload_role") {
		case "payload", "payload-child":
			stats.PayloadEvents += int(count)
		}
		switch row.string("signal") {
		case "signal":
			stats.SignalEvents += int(count)
		case "unattributed":
			stats.UnattributedEvents += int(count)
			if strings.Contains(row.string("provider"), "Threat-Intelligence") {
				stats.ETWTIUnattributed += int(count)
			}
		}
	}
	findings, err := t.rows(ctx, `SELECT severity, rule, count(*) AS n
		FROM findings WHERE trace_pk = ? GROUP BY severity, rule`, traceID)
	if err != nil {
		return TelemetryStats{}, err
	}
	for _, row := range findings {
		if severity := sanitizeLine(row.string("severity")); severity != "" {
			stats.BySeverity[severity] += int(row.int("n"))
		}
		if rule := sanitizeLine(row.string("rule")); rule != "" {
			stats.ByRule[rule] += int(row.int("n"))
		}
	}
	var coverageRaw string
	if err := t.db.QueryRowContext(ctx, `SELECT coverage FROM traces WHERE id = ?`, traceID).
		Scan(&coverageRaw); err == nil && coverageRaw != "" {
		_ = json.Unmarshal([]byte(coverageRaw), &stats.Coverage)
		stats.Coverage = sanitizeTelemetryCoverage(stats.Coverage)
	}
	return stats, nil
}

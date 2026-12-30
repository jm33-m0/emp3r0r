package telemetry

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

var (
	queryTableRef   = regexp.MustCompile(`(?i)\b(?:from|join)\s+([a-z_][a-z0-9_]*)`)
	queryIdentifier = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
)

// ExplainQueryError turns a failed query into a correction the model can act
// on. The schema hint lists every table, but a model still guesses column
// names; returning the actual columns ends the guess-and-retry loop.
func (t *TelemetryDB) ExplainQueryError(ctx context.Context, statement string, err error) string {
	msg := err.Error()
	var b strings.Builder
	b.WriteString(msg)
	switch {
	case strings.Contains(msg, "sql is required"):
		b.WriteString("\nHint: pass one SELECT or WITH statement. Use findings for the deterministic result, events for raw evidence, and cycle_history/payload_view for history.")
	case strings.Contains(msg, "no such column"):
		seen := map[string]bool{}
		for _, table := range queryTableRef.FindAllStringSubmatch(statement, -1) {
			name := strings.ToLower(table[1])
			if seen[name] || !queryIdentifier.MatchString(name) {
				continue
			}
			seen[name] = true
			if columns := t.TableColumns(ctx, name); len(columns) > 0 {
				fmt.Fprintf(&b, "\n%s columns: %s", name, strings.Join(columns, ", "))
			}
		}
		b.WriteString("\nHint: findings has no attrs or source column; events has no tool column; payloads uses id, not payload_id; loop_candidates has no ml_score, blocked, or execution columns (join loop_evaluations on candidate_id); loop_cycles has no candidate_id (use cycle_history).")
	case strings.Contains(msg, "no such table"):
		if tables := t.TableNames(ctx); len(tables) > 0 {
			fmt.Fprintf(&b, "\nTables and views: %s", strings.Join(tables, ", "))
		}
	case strings.Contains(msg, "only one SQL statement"), strings.Contains(msg, "is not allowed"),
		strings.Contains(msg, "only SELECT"):
		b.WriteString("\nHint: use exactly one SELECT or WITH statement; no PRAGMA, temp tables, or multiple statements.")
	}
	return clipUTF8(b.String(), 4000)
}

func (t *TelemetryDB) TableColumns(ctx context.Context, table string) []string {
	if t == nil || t.RO() == nil || !queryIdentifier.MatchString(table) {
		return nil
	}
	rows, err := t.RO().QueryContext(ctx, "PRAGMA table_info("+table+")")
	if err != nil {
		return nil
	}
	defer func() { _ = rows.Close() }()
	var columns []string
	for rows.Next() {
		var cid int
		var name, typ string
		var notNull, pk int
		var defaultValue any
		if err := rows.Scan(&cid, &name, &typ, &notNull, &defaultValue, &pk); err != nil {
			return columns
		}
		columns = append(columns, name)
	}
	return columns
}

func (t *TelemetryDB) TableNames(ctx context.Context) []string {
	if t == nil || t.RO() == nil {
		return nil
	}
	rows, err := t.RO().QueryContext(ctx, `SELECT name FROM sqlite_master
		WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%' ORDER BY name LIMIT 40`)
	if err != nil {
		return nil
	}
	defer func() { _ = rows.Close() }()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return names
		}
		names = append(names, name)
	}
	return names
}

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

func isDefenderObserver(object map[string]any) bool {
	_, hasProvider := object["providerName"]
	_, hasTimestamp := object["timestamp"]
	_, hasPayload := object["payload"]
	return hasProvider && hasTimestamp && hasPayload
}

func defenderThreatName(event string, object map[string]any) string {
	lowerEvent := strings.ToLower(strings.TrimSpace(event))
	threatEvent := strings.Contains(lowerEvent, "threatfound") ||
		strings.Contains(lowerEvent, "threatdetect") ||
		strings.Contains(lowerEvent, "malwarefound") ||
		strings.Contains(lowerEvent, "detectionadded") ||
		strings.Contains(lowerEvent, "protectionalert") ||
		strings.Contains(lowerEvent, "bmdetection")
	for key, value := range object {
		lowerKey := strings.ToLower(key)
		threatKey := lowerKey == "threatname" || lowerKey == "threatid" ||
			lowerKey == "malwarename" || lowerKey == "verdict"
		if threatEvent && lowerKey == "name" {
			threatKey = true
		}
		if !threatKey {
			continue
		}
		text := strings.TrimSpace(jsonString(value))
		switch strings.ToLower(text) {
		case "", "0", "false", "n/a", "unsupported", "none":
			continue
		}
		return text
	}
	return ""
}

var windowsDevicePrefix = regexp.MustCompile(`^\\device\\harddiskvolume\d+`)

func normalizeWindowsPath(path string) string {
	lower := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(path), "/", `\`))
	lower = windowsDevicePrefix.ReplaceAllString(lower, "")
	if len(lower) >= 2 && lower[1] == ':' {
		lower = lower[2:]
	}
	return strings.TrimRight(lower, `\`)
}

func sameWindowsPath(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return normalizeWindowsPath(a) == normalizeWindowsPath(b)
}

func isWindowsImagePath(path string) bool {
	lower := strings.ToLower(strings.ReplaceAll(path, "/", `\`))
	return strings.Contains(lower, `\windows\`) || strings.Contains(lower, `\program files\`)
}

func nullableInt(value int64) any {
	if value == 0 {
		return nil
	}
	return value
}

func nullableBool(value *bool) any {
	if value == nil {
		return nil
	}
	if *value {
		return 1
	}
	return 0
}

var (
	PrepareTelemetry            = prepareTelemetry
	MigrateTelemetrySchema      = migrateTelemetrySchema
	IsSystemImage               = isSystemImage
	ParseLabTelemetryV1         = parseLabTelemetryV1
	ParsePenguinBoxDynamic      = parsePenguinBoxDynamic
	IsFalcoEvent                = isFalcoEvent
	IsTraceeEvent               = isTraceeEvent
	IsAmbientImage              = isAmbientImage
	IsSystemExecutable          = isSystemExecutable
	NormalizeFalcoEvent         = normalizeFalcoEvent
	NormalizeTelemetryObject    = normalizeTelemetryObject
	NormalizeTraceeEvent        = normalizeTraceeEvent
	PenguinBoxGuestPID          = penguinBoxGuestPID
	PenguinBoxHostPIDMapObjects = penguinBoxHostPIDMapObjects
	TelemetryObjectKey          = telemetryObjectKey
	BuildTelemetryCoverage      = buildTelemetryCoverage
	ContainsFold                = containsFold
	PenguinBoxPayloadIdentity   = penguinBoxPayloadIdentity
	PenguinBoxHostPIDMap        = penguinBoxHostPIDMap
	TraceeArgInt                = traceeArgInt
	FalcoCategory               = falcoCategory
	LooksLikeScanner            = looksLikeScanner
)

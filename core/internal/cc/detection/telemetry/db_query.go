package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
)

// ImportSandbox stores one saved LitterBox result bundle as a single telemetry
// trace. RedEdr output keeps its normalized events; the file info, every other
// analyzer block, HolyGrail, and each EDR profile become one type='analysis'
// event that carries the block JSON in attrs. A block with nothing flagged
// stays at low severity, so a clean scan never becomes a finding.
func (t *TelemetryDB) ImportSandbox(ctx context.Context, results SandboxResults, opts ImportOptions) (TelemetryTrace, error) {
	if results.Empty() {
		return TelemetryTrace{}, fmt.Errorf("sandbox results are empty")
	}
	total := len(results.Info) + len(results.Static) + len(results.Dynamic) + len(results.HolyGrail)
	for _, block := range results.EDR {
		total += len(block)
	}
	if total > maxTelemetryBytes {
		return TelemetryTrace{}, fmt.Errorf("sandbox results exceed %d bytes", maxTelemetryBytes)
	}
	if strings.TrimSpace(opts.Source) == "" {
		opts.Source = "sandbox"
	}
	var (
		parsed   parsedTelemetry
		warnings []string
	)
	linuxSandbox := false
	if len(results.Dynamic) > 0 {
		fromDynamic, err := parseTelemetry(results.Dynamic, opts.Source)
		switch {
		case err == nil:
			parsed = fromDynamic
			linuxSandbox = parsed.Platform == platformLinux
		case !json.Valid(results.Dynamic):
			// Valid JSON without RedEdr events is a normal analyzer-only
			// result. Malformed JSON is not, and would otherwise drop the
			// dynamic block without a trace.
			warnings = append(warnings, "dynamic results: "+err.Error())
		}
	}
	parsed.Source = opts.Source
	if linuxSandbox {
		// Tracee and Falco events are the dynamic result. Only the static and
		// optional analyzer blocks are additional analysis events.
		slim := SandboxResults{Static: results.Static, HolyGrail: results.HolyGrail, EDR: results.EDR}
		parsed.Events = append(parsed.Events, sandboxAnalysisEvents(slim, opts.Source)...)
	} else {
		parsed.Events = append(parsed.Events, sandboxAnalysisEvents(results, opts.Source)...)
	}
	parsed.Events = append(parsed.Events, sandboxEDRAlertEvents(results.EDR, opts.ArtifactSHA256, opts.Source)...)
	if len(parsed.Events) == 0 {
		return TelemetryTrace{}, fmt.Errorf("sandbox results carry no telemetry events")
	}
	if parsed.Meta == nil {
		parsed.Meta = map[string]any{}
	}
	if len(results.Info) > 0 {
		if info, err := decodeJSON(results.Info); err == nil {
			parsed.Meta["info"] = info
		}
	}
	if len(warnings) > 0 {
		parsed.Meta["warnings"] = warnings
	}
	seed, err := json.Marshal(results)
	if err != nil {
		return TelemetryTrace{}, fmt.Errorf("encode sandbox results: %w", err)
	}
	return t.importParsed(ctx, parsed, opts, seed)
}

// sandboxAnalysisEvents turns every analyzer block into one analysis event.
// Static and dynamic analyzers are group-qualified ("static/yara") so the
// finding rule names the stage that produced them; HolyGrail and EDR profiles
// are unambiguous on their own.
func sandboxAnalysisEvents(results SandboxResults, source string) []telemetryEvent {
	var events []telemetryEvent
	add := func(name string, raw json.RawMessage) {
		if len(raw) == 0 {
			return
		}
		severity, reported := analyzerReport(raw)
		if !reported {
			severity = "low"
		}
		events = append(events, telemetryEvent{
			Type:     "analysis",
			Source:   source,
			Event:    name,
			Category: "analysis",
			Severity: severity,
			Attrs:    string(raw),
			EventKey: "analysis:" + name,
		})
	}
	add("info", results.Info)
	forEachAnalyzer(results.Static, func(name string, raw json.RawMessage) {
		add("static/"+name, raw)
	})
	forEachAnalyzer(results.Dynamic, func(name string, raw json.RawMessage) {
		// RedEdr output is imported as its own event stream, not as an
		// analyzer blob.
		if strings.EqualFold(name, "rededr") {
			return
		}
		add("dynamic/"+name, raw)
	})
	add("holygrail", results.HolyGrail)
	profiles := make([]string, 0, len(results.EDR))
	for profile := range results.EDR {
		profiles = append(profiles, profile)
	}
	sort.Strings(profiles)
	for _, profile := range profiles {
		add("edr/"+profile, results.EDR[profile])
	}
	return events
}

// sandboxEDRAlertEvents turns each structured EDR alert into its own event so
// the alert's title, severity, process, and file evidence are queryable. The
// per-profile analysis event stays as the analyzer coverage row.
func sandboxEDRAlertEvents(blocks map[string]json.RawMessage, artifactSHA, source string) []telemetryEvent {
	names := make([]string, 0, len(blocks))
	for name := range blocks {
		names = append(names, name)
	}
	sort.Strings(names)
	artifactSHA = strings.ToLower(strings.TrimSpace(artifactSHA))
	var out []telemetryEvent
	for _, name := range names {
		var block elasticBlock
		if json.Unmarshal(blocks[name], &block) != nil || len(block.Alerts) == 0 {
			continue
		}
		profile := blockProfile(block)
		if profile == "" {
			profile = strings.TrimSpace(name)
		}
		for _, alert := range block.Alerts {
			event := elasticAlertEvent(profile, block, alert, artifactSHA, source)
			if event.Event != "" {
				out = append(out, event)
			}
		}
	}
	return out
}

// elasticAlertEvent maps one Elastic alert onto the shared telemetry event
// model. A file or process hash that equals the detonated artifact marks the
// alert as payload-attributed; an unrelated alert stays unattributed.
func elasticAlertEvent(profile string, block elasticBlock, alert elasticAlert, artifactSHA, source string) telemetryEvent {
	title := firstNonEmpty(alert.Title, alert.Details.Reason, alert.Details.RuleDescription,
		alert.Details.EventCode, string(alert.Details.EventAction))
	if title == "" {
		return telemetryEvent{}
	}
	severity, _ := elasticSeverity(alert.Severity, alert.Details.RiskScore)
	if severity == "" {
		severity = "medium"
	}
	event := telemetryEvent{
		Type:        "alert",
		Source:      source,
		Event:       title,
		Provider:    profile,
		Category:    "alert",
		Severity:    severity,
		Operation:   string(alert.Details.EventAction),
		Status:      alert.Details.EventOutcome,
		PID:         int64(alert.Details.Process.PID),
		Process:     alert.Details.Process.Name,
		Image:       alert.Details.Process.Executable,
		Path:        alert.Details.File.Path,
		TargetImage: alert.Details.File.Path,
		Command:     alert.Details.Process.CommandLine,
		EventKey: "alert:" + strings.ToLower(profile) + ":" + firstNonEmpty(alert.DetectedAt, title) +
			":" + slugRule(title),
	}
	if attrs, err := json.Marshal(map[string]any{
		"profile": profile,
		"host":    block.Hostname,
		"status":  block.Status,
		"alert":   alert,
	}); err == nil {
		event.Attrs = string(attrs)
	}
	fileSHA := alert.Details.File.SHA256
	processSHA := alert.Details.Process.SHA256
	if artifactSHA != "" && (strings.EqualFold(fileSHA, artifactSHA) || strings.EqualFold(processSHA, artifactSHA)) {
		event.Role = "payload"
	}
	if alert.DetectedAt != "" {
		if ts, err := time.Parse(time.RFC3339Nano, alert.DetectedAt); err == nil {
			event.TS = ts.UTC()
		}
	}
	return event
}

// FetchTelemetry downloads one telemetry URL from the configured sandbox
// origin. Redirects may not leave that origin: telemetry import is reachable
// from an injected model turn, so it must not become an SSRF pivot.
func FetchTelemetry(ctx context.Context, rawURL string, allowedOrigins ...string) ([]byte, error) {
	origins := make([]*url.URL, 0, len(allowedOrigins))
	for _, raw := range allowedOrigins {
		origin, err := url.Parse(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("parse telemetry origin: %w", err)
		}
		if (origin.Scheme != "http" && origin.Scheme != "https") || origin.Host == "" {
			return nil, fmt.Errorf("telemetry origin is invalid")
		}
		if origin.User != nil {
			return nil, fmt.Errorf("telemetry origin must not carry credentials")
		}
		origins = append(origins, origin)
	}
	if len(origins) == 0 {
		return nil, fmt.Errorf("telemetry origin is not configured")
	}
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("telemetry URL: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("telemetry URL must be http or https")
	}
	if parsed.Host == "" {
		return nil, fmt.Errorf("telemetry URL has no host")
	}
	if parsed.User != nil {
		return nil, fmt.Errorf("telemetry URL must not carry credentials")
	}
	var matched *url.URL
	for _, origin := range origins {
		if sameOrigin(origin, parsed) {
			matched = origin
			break
		}
	}
	if matched == nil {
		return nil, fmt.Errorf("telemetry URL must use a configured sandbox origin")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("telemetry request: %w", err)
	}
	client := &http.Client{
		Timeout: 60 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many telemetry redirects")
			}
			if req.URL.User != nil || !sameOrigin(matched, req.URL) {
				return fmt.Errorf("telemetry redirect left the sandbox origin")
			}
			return nil
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch telemetry: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("fetch telemetry: HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxTelemetryBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read telemetry: %w", err)
	}
	if len(data) > maxTelemetryBytes {
		return nil, fmt.Errorf("telemetry exceeds %d bytes", maxTelemetryBytes)
	}
	return data, nil
}

func sameOrigin(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}

// Query runs one SELECT against the telemetry database. It is the only path
// the analyst and the MCP tool use; writes, PRAGMAs, ATTACH, and multiple
// statements are rejected before SQLite sees them.
func (t *TelemetryDB) Query(ctx context.Context, statement string, limit int) (QueryResult, error) {
	statement, err := validateQuery(statement)
	if err != nil {
		return QueryResult{}, err
	}
	if limit <= 0 || limit > maxQueryRows {
		limit = maxQueryRows
	}
	started := time.Now()
	rows, err := t.ro.QueryContext(ctx,
		fmt.Sprintf("SELECT * FROM (%s) LIMIT %d", statement, limit+1))
	if err != nil {
		return QueryResult{}, fmt.Errorf("telemetry query: %w", err)
	}
	defer func() { _ = rows.Close() }()
	columns, err := rows.Columns()
	if err != nil {
		return QueryResult{}, fmt.Errorf("telemetry columns: %w", err)
	}
	for i := range columns {
		columns[i] = sanitize.SanitizeOneLine(columns[i])
	}
	result := QueryResult{Columns: columns, Rows: [][]any{}}
	for rows.Next() {
		if len(result.Rows) >= limit {
			result.Truncated = true
			break
		}
		values := make([]any, len(columns))
		pointers := make([]any, len(columns))
		for i := range values {
			pointers[i] = &values[i]
		}
		if err := rows.Scan(pointers...); err != nil {
			return QueryResult{}, fmt.Errorf("telemetry row: %w", err)
		}
		for i, value := range values {
			values[i] = queryCell(value)
		}
		result.Rows = append(result.Rows, values)
	}
	if err := rows.Err(); err != nil {
		return QueryResult{}, fmt.Errorf("telemetry rows: %w", err)
	}
	result.ElapsedMS = time.Since(started).Milliseconds()
	return result, nil
}

func queryCell(value any) any {
	switch typed := value.(type) {
	case []byte:
		return clipUTF8(sanitize.SanitizeOneLine(string(typed)), maxQueryCellBytes)
	case string:
		return clipUTF8(sanitize.SanitizeOneLine(typed), maxQueryCellBytes)
	case int64, float64, bool, nil:
		return typed
	default:
		return clipUTF8(sanitize.SanitizeOneLine(fmt.Sprintf("%v", typed)), maxQueryCellBytes)
	}
}

var (
	queryForbidden = regexp.MustCompile(`\b(attach|detach|pragma|vacuum|insert|update|delete|drop|alter|create|replace|reindex|analyze|begin|commit|rollback|savepoint|release|load_extension|writefile|readfile|backup)\b`)
	queryPrefix    = regexp.MustCompile(`^(select|with)\b`)
)

func validateQuery(statement string) (string, error) {
	statement = strings.TrimSpace(statement)
	if statement == "" {
		return "", fmt.Errorf("sql is required")
	}
	if len(statement) > 20<<10 {
		return "", fmt.Errorf("sql is too long")
	}
	if strings.Contains(statement, "--") || strings.Contains(statement, "/*") ||
		strings.Contains(statement, "*/") {
		return "", fmt.Errorf("sql comments are not allowed")
	}
	trimmed := strings.TrimSpace(strings.TrimSuffix(statement, ";"))
	if strings.Contains(trimmed, ";") {
		return "", fmt.Errorf("only one SQL statement is allowed")
	}
	lower := strings.ToLower(trimmed)
	if !queryPrefix.MatchString(lower) {
		return "", fmt.Errorf("only SELECT or WITH queries are allowed")
	}
	if location := queryForbidden.FindStringIndex(lower); location != nil {
		return "", fmt.Errorf("SQL keyword %q is not allowed", lower[location[0]:location[1]])
	}
	return trimmed, nil
}

// Findings runs the deterministic telemetry detection queries for one trace
// and returns source-mappable indicators. The SQL is intentionally exposed in
// the finding detail so an operator can re-run it with detection_query.
func (t *TelemetryDB) Findings(ctx context.Context, traceID int64) ([]Finding, error) {
	if existing, computed, err := t.persistedFindings(ctx, traceID); err != nil {
		return nil, err
	} else if computed {
		return existing, nil
	}
	meta, err := t.traceMeta(ctx, traceID)
	if err != nil {
		return nil, err
	}
	collector := newTelemetryFindingsCollector(t, ctx, traceID, meta)
	if err := collector.collect(); err != nil {
		return nil, err
	}
	findings := collector.findings
	sort.SliceStable(findings, func(i, j int) bool {
		ri, rj := severityRank(findings[i].Severity), severityRank(findings[j].Severity)
		if ri != rj {
			return ri < rj
		}
		if findings[i].Rule != findings[j].Rule {
			return findings[i].Rule < findings[j].Rule
		}
		return findings[i].Indicator < findings[j].Indicator
	})
	if err := t.saveFindings(ctx, traceID, findings); err != nil {
		return nil, err
	}
	return findings, nil
}

// systemModuleBasenames returns the module names this trace proved were loaded
// from a system path. It backs the bare-name resolution for RedEdr's
// loaded_dll inventory, whose entries have no directory.
func (t *TelemetryDB) systemModuleBasenames(ctx context.Context, traceID int64) (map[string]struct{}, error) {
	rows, err := t.rows(ctx, `SELECT DISTINCT image FROM events
		WHERE trace_pk = ? AND category IN ('image', 'module') AND image <> ''`, traceID)
	if err != nil {
		return nil, err
	}
	names := make(map[string]struct{}, len(rows))
	for _, row := range rows {
		image := row.string("image")
		if isSystemImage(image) {
			names[moduleBaseName(image)] = struct{}{}
		}
	}
	return names, nil
}

// moduleBaseName is the lowercase file name of a Windows or Linux image path.
func moduleBaseName(image string) string {
	base := filepath.Base(strings.ReplaceAll(image, `\`, "/"))
	return strings.ToLower(base)
}

type telemetryRow map[string]any

func (r telemetryRow) string(key string) string {
	value, _ := r[key].(string)
	return value
}

func (r telemetryRow) int(key string) int64 {
	return intFrom(r, key)
}

func (r telemetryRow) json(key string) map[string]any {
	text, _ := r[key].(string)
	if text == "" {
		return map[string]any{}
	}
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	var value map[string]any
	if err := dec.Decode(&value); err != nil {
		return map[string]any{}
	}
	return value
}

// raw returns the stored JSON text of one column without re-encoding it.
func (r telemetryRow) String(key string) string       { return r.string(key) }
func (r telemetryRow) Int(key string) int64           { return r.int(key) }
func (r telemetryRow) JSON(key string) map[string]any { return r.json(key) }
func (r telemetryRow) Raw(key string) json.RawMessage { return r.raw(key) }

func (r telemetryRow) raw(key string) json.RawMessage {
	text, _ := r[key].(string)
	if text == "" {
		return nil
	}
	return json.RawMessage(text)
}

func (t *TelemetryDB) Rows(ctx context.Context, query string, args ...any) ([]Row, error) {
	return t.rows(ctx, query, args...)
}

func (t *TelemetryDB) rows(ctx context.Context, query string, args ...any) ([]telemetryRow, error) {
	rows, err := t.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("telemetry findings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	columns, err := rows.Columns()
	if err != nil {
		return nil, fmt.Errorf("telemetry findings columns: %w", err)
	}
	var out []telemetryRow
	for rows.Next() {
		values := make([]any, len(columns))
		pointers := make([]any, len(columns))
		for i := range values {
			pointers[i] = &values[i]
		}
		if err := rows.Scan(pointers...); err != nil {
			return nil, fmt.Errorf("telemetry findings row: %w", err)
		}
		row := telemetryRow{}
		for i, column := range columns {
			switch typed := values[i].(type) {
			case []byte:
				row[column] = string(typed)
			default:
				row[column] = typed
			}
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func (t *TelemetryDB) traceMeta(ctx context.Context, traceID int64) (map[string]any, error) {
	var raw string
	if err := t.db.QueryRowContext(ctx, `SELECT meta FROM traces WHERE id = ?`, traceID).Scan(&raw); err != nil {
		return nil, fmt.Errorf("load telemetry trace %d: %w", traceID, err)
	}
	meta := map[string]any{}
	if raw != "" {
		dec := json.NewDecoder(strings.NewReader(raw))
		dec.UseNumber()
		_ = dec.Decode(&meta)
	}
	return meta, nil
}

func metaInt(meta map[string]any, key string) int64 { return intFrom(meta, key) }
func metaString(meta map[string]any, key string) string {
	value, _ := meta[key].(string)
	return value
}

// --- parsing ---------------------------------------------------------------

func parseTelemetry(data []byte, sourceHint string) (parsedTelemetry, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return parsedTelemetry{}, fmt.Errorf("telemetry is empty")
	}
	// A complete document wins over JSONL. Formatted JSON can put one event
	// across several lines, so the line decoder would otherwise accept a
	// partial first event and drop the rest.
	if trimmed[0] == '{' || trimmed[0] == '[' {
		if json.Valid(trimmed) {
			if parsed, ok, err := parseLabTelemetryV1(trimmed); ok {
				if err != nil {
					return parsedTelemetry{}, err
				}
				return parsed, nil
			}
			if parsed, ok, err := parsePenguinBoxDynamic(trimmed); ok {
				if err != nil {
					return parsedTelemetry{}, err
				}
				return parsed, nil
			}
			if value, err := decodeJSON(trimmed); err == nil {
				if parsed, parseErr := parseTelemetryValue(value, sourceHint); parseErr == nil {
					return parsed, nil
				}
			}
		}
	}
	if parsed, ok := parseTelemetryJSONL(trimmed, sourceHint); ok {
		return parsed, nil
	}
	value, err := decodeJSON(trimmed)
	if err != nil {
		return parsedTelemetry{}, fmt.Errorf("decode telemetry: %w", err)
	}
	if parsed, parseErr := parseTelemetryValue(value, sourceHint); parseErr == nil {
		return parsed, nil
	}
	return parsedTelemetry{}, fmt.Errorf("unsupported telemetry format")
}

func parseTelemetryValue(value any, sourceHint string) (parsedTelemetry, error) {
	maps := collectTelemetryObjects(value)
	if len(maps) == 0 {
		return parsedTelemetry{}, fmt.Errorf("unsupported telemetry object")
	}
	return parseTelemetryMaps(maps, sourceHint)
}

// collectTelemetryObjects walks a LitterBox or RedEdr envelope and returns
// every event object, merging RedEdr findings.events with raw_output and the
// kernel/hook/query records that only raw_output carries.
func collectTelemetryObjects(value any) []map[string]any {
	seen := map[string]bool{}
	var out []map[string]any
	defenderSummaries := 0
	var walk func(any)
	walk = func(value any) {
		switch typed := value.(type) {
		case []any:
			for _, item := range typed {
				walk(item)
			}
		case string:
			for _, object := range decodeTelemetryLines(typed) {
				walk(object)
			}
		case map[string]any:
			if isDefenderObserver(typed) || isRedEdrEvent(typed) {
				encoded, _ := json.Marshal(typed)
				key := string(encoded)
				if !seen[key] {
					seen[key] = true
					out = append(out, typed)
				}
				return
			}
			// RedEdr keeps the Defender threat verdicts in a summary list that
			// has no top-level ETW envelope. Lift the real threats so the
			// verdict finding is not lost when the raw events are only noise.
			if events, ok := typed["defender_events"].([]any); ok {
				for _, item := range events {
					if defenderSummaries >= maxDefenderSummaryEvents {
						break
					}
					event, ok := item.(map[string]any)
					if !ok || !defenderSummaryIsThreat(event) {
						continue
					}
					synthetic := syntheticDefenderSummary(event)
					encoded, _ := json.Marshal(synthetic)
					key := string(encoded)
					if seen[key] {
						continue
					}
					seen[key] = true
					out = append(out, synthetic)
					defenderSummaries++
				}
			}
			for _, key := range []string{"events", "findings", "rededr", "raw_output", "data"} {
				if child, ok := typed[key]; ok {
					walk(child)
				}
			}
		}
	}
	walk(value)
	return out
}

// defenderSummaryIsThreat keeps only entries with a real verdict. is_threat is
// also set on cache/bookkeeping events whose verdict is "unsupported"; those
// are related telemetry, not independent detections.
func defenderSummaryIsThreat(event map[string]any) bool {
	return !ignoredDefenderVerdict(jsonString(event["verdict"]))
}

// ignoredDefenderVerdict reports whether a RedEdr summary verdict names no
// detection. Antimalware's cache lookup reports "HIT" when it matched a cached
// threat and "MISS" when it matched nothing, so a MISS is a scan outcome, not a
// verdict: lifting it would count an unscanned artifact as a detection.
func ignoredDefenderVerdict(verdict string) bool {
	switch strings.ToLower(strings.TrimSpace(verdict)) {
	case "", "null", "none", "n/a", "unsupported", "false", "0", "miss":
		return true
	}
	return false
}

// syntheticDefenderSummary turns one RedEdr defender summary entry into the
// event shape the normalizer and the verdict finding expect.
func syntheticDefenderSummary(event map[string]any) map[string]any {
	name := clipUTF8(sanitizeLine(clipUTF8(jsonString(event["event"]), 512)), 160)
	if name == "" {
		name = "Defender threat"
	}
	verdict := clipUTF8(sanitizeLine(clipUTF8(jsonString(event["verdict"]), 256)), 80)
	label := name
	if !ignoredDefenderVerdict(verdict) {
		label = "Defender: " + verdict + " (" + name + ")"
	}
	out := map[string]any{
		"type":        "defender_summary",
		"event":       label,
		"provider":    clipUTF8(sanitizeLine(clipUTF8(jsonString(event["provider"]), 256)), 80),
		"verdict":     verdict,
		"is_threat":   true,
		"scan_target": clipUTF8(sanitizeLine(clipUTF8(jsonString(event["scan_target"]), 1024)), 300),
	}
	if value, ok := event["time"]; ok {
		out["time"] = value
	}
	if value, ok := event["event_id"]; ok {
		out["etw_event_id"] = value
	}
	return out
}

func decodeTelemetryLines(raw string) []map[string]any {
	var out []map[string]any
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		decoded, err := decodeJSON([]byte(line))
		if err != nil {
			continue
		}
		object, ok := decoded.(map[string]any)
		if !ok || (!isRedEdrEvent(object) && !isDefenderObserver(object) &&
			!isFalcoEvent(object) && !isTraceeEvent(object)) {
			continue
		}
		out = append(out, object)
	}
	return out
}

func parseTelemetryMaps(maps []map[string]any, sourceHint string) (parsedTelemetry, error) {
	if len(maps) == 0 {
		return parsedTelemetry{}, fmt.Errorf("telemetry has no events")
	}
	source := strings.ToLower(strings.TrimSpace(sourceHint))
	if source == "" || source == "auto" {
		switch {
		case isFalcoEvent(maps[0]) || isTraceeEvent(maps[0]):
			source = "penguinbox"
		case isDefenderObserver(maps[0]):
			source = "defender_observer"
		default:
			source = "rededr"
		}
	}
	parsed := parsedTelemetry{Source: source, Meta: map[string]any{}}
	if source == "penguinbox" || source == "tracee" || source == "falco" {
		parsed.Platform = platformLinux
		parsed.Meta["platform"] = platformLinux
	}
	var hostPIDs map[int64]int64
	if parsed.Platform == platformLinux {
		hostPIDs = penguinBoxHostPIDMapObjects(maps)
	}
	for _, object := range maps {
		if eventType, _ := object["type"].(string); strings.EqualFold(strings.TrimSpace(eventType), "meta") {
			for key, value := range object {
				parsed.Meta[key] = value
			}
			continue
		}
		normalizerSource := source
		switch {
		case isDefenderObserver(object):
			normalizerSource = "defender_observer"
		case isFalcoEvent(object):
			for _, event := range normalizeFalcoEvent(object) {
				event.Source = source
				if hostPIDs != nil {
					event.PID = penguinBoxGuestPID(hostPIDs, event.PID)
					event.ActorPID = event.PID
					event.ParentPID = penguinBoxGuestPID(hostPIDs, event.ParentPID)
				}
				if len(parsed.Events) >= maxTelemetryEvents {
					return parsedTelemetry{}, fmt.Errorf("telemetry exceeds %d events", maxTelemetryEvents)
				}
				parsed.Events = append(parsed.Events, event)
			}
			continue
		case isTraceeEvent(object):
			for _, event := range []telemetryEvent{normalizeTraceeEvent(object)} {
				event.Source = source
				if len(parsed.Events) >= maxTelemetryEvents {
					return parsedTelemetry{}, fmt.Errorf("telemetry exceeds %d events", maxTelemetryEvents)
				}
				parsed.Events = append(parsed.Events, event)
			}
			continue
		case isRedEdrEvent(object):
			normalizerSource = "rededr"
		}
		for _, event := range normalizeTelemetryObject(normalizerSource, object) {
			event.Source = source
			if event.EventKey == "" {
				event.EventKey = telemetryObjectKey(event.Attrs, "")
			}
			parsed.Events = append(parsed.Events, event)
			if parsed.First.IsZero() || (!event.TS.IsZero() && event.TS.Before(parsed.First)) {
				parsed.First = event.TS
			}
			if event.TS.After(parsed.Last) {
				parsed.Last = event.TS
			}
		}
	}
	parsed.ExternalID = telemetryExternalID(parsed.Source, parsed.Meta, parsed.Events)
	if len(parsed.Events) == 0 {
		return parsedTelemetry{}, fmt.Errorf("telemetry has no data events")
	}
	return parsed, nil
}

func isRedEdrEvent(object map[string]any) bool {
	if _, ok := object["etw_provider_name"]; ok {
		return true
	}
	if _, ok := object["event_time"]; ok {
		return true
	}
	eventType, _ := object["type"].(string)
	switch strings.ToLower(strings.TrimSpace(eventType)) {
	case "etw", "process_query", "proces_query", "kernel", "dll", "meta":
		return true
	}
	return false
}

func telemetryExternalID(source string, meta map[string]any, events []telemetryEvent) string {
	if value := intFrom(meta, "trace_id"); value != 0 {
		return fmt.Sprintf("trace:%d", value)
	}
	for _, event := range events {
		if event.Attrs == "" {
			continue
		}
		var object map[string]any
		dec := json.NewDecoder(strings.NewReader(event.Attrs))
		dec.UseNumber()
		if dec.Decode(&object) == nil {
			if value := intFrom(object, "trace_id"); value != 0 {
				return fmt.Sprintf("trace:%d", value)
			}
		}
	}
	return ""
}

// parseTelemetryJSONL accepts one JSON event object per line, tolerating the
// loguru INFO lines RedEdr interleaves with its JSON output.
func parseTelemetryJSONL(data []byte, sourceHint string) (parsedTelemetry, bool) {
	maps := decodeTelemetryLines(string(data))
	if len(maps) == 0 {
		return parsedTelemetry{}, false
	}
	parsed, err := parseTelemetryMaps(maps, sourceHint)
	if err != nil {
		return parsedTelemetry{}, false
	}
	return parsed, true
}

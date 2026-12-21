package telemetry

import (
	"context"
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

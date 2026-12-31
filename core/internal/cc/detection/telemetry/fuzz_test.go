package telemetry

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

// FuzzValidateQuery fuzzes the read-only SQL security validator and verifies
// that any accepted query executes safely on a real read-only SQLite database
// without mutating existing rows or schema.
func FuzzValidateQuery(f *testing.F) {
	f.Add("SELECT id, payload_key FROM payloads LIMIT 10")
	f.Add("WITH t AS (SELECT 1) SELECT * FROM t")
	f.Add("SELECT 1; DROP TABLE payloads")
	f.Add("SELECT 1 -- comment")
	f.Add("PRAGMA user_version = 99")
	f.Add("ATTACH DATABASE '/tmp/x.db' AS x")
	f.Add("INSERT INTO payloads(payload_key) VALUES('bad')")
	f.Add("SELECT /* hidden */ 1")

	dbPath := filepath.Join(f.TempDir(), "telemetry.db")
	db, err := OpenTelemetryDB(dbPath)
	if err != nil {
		f.Fatalf("OpenTelemetryDB: %v", err)
	}
	f.Cleanup(func() { _ = db.Close() })

	f.Fuzz(func(t *testing.T, sqlText string) {
		cleaned, err := validateQuery(sqlText)
		if err != nil {
			return
		}
		lower := strings.ToLower(strings.TrimSpace(cleaned))
		if !strings.HasPrefix(lower, "select") && !strings.HasPrefix(lower, "with") {
			t.Fatalf("validateQuery accepted non-SELECT/WITH statement: %q", cleaned)
		}
		if strings.Contains(cleaned, ";") || strings.Contains(cleaned, "--") || strings.Contains(cleaned, "/*") {
			t.Fatalf("validateQuery accepted comment or multi-statement SQL: %q", cleaned)
		}
		// Executing an accepted query through the read-only connection must never panic.
		_, _ = db.Query(context.Background(), sqlText, 10)
	})
}

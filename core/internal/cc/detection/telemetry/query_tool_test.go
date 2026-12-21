package telemetry

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestQueryToolErrorListsActualColumns(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	res, err := QueryTool(db).Call(context.Background(), json.RawMessage(`{"sql":"SELECT ml_score FROM loop_candidates"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("bad query succeeded: %s", res.Flatten())
	}
	out := res.Flatten()
	for _, want := range []string{"loop_candidates columns:", "verdict", "join loop_evaluations"} {
		if !strings.Contains(out, want) {
			t.Fatalf("QueryTool error missing %q:\n%s", want, out)
		}
	}
}

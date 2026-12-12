package detection

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

// TestBackfillLoopMemoryRecordsHistoricalOutcomes covers the run whose memory
// was lost: a blocked cycle that lowered the endpoint score and a verified
// cycle recorded before blocked outcomes were stored. The backfill must
// recover both, keep the exact edit from the lower-scoring observation, and
// stay idempotent.
func TestBackfillLoopMemoryRecordsHistoricalOutcomes(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()

	result, err := db.db.ExecContext(ctx,
		`INSERT INTO payloads(payload_key, sha256, module, table_name) VALUES('sha256:backfill', 'backfill', 'loader_windows', 'payload_backfill')`)
	if err != nil {
		t.Fatal(err)
	}
	payloadID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	coverage := &TelemetryStats{Coverage: TelemetryCoverage{Delivered: []string{"etw", "kernel"}}}
	summaries := []cycleSummary{
		{
			Execution:    executionBlocked,
			MLScore:      0.934,
			HighFindings: 2,
			TopFindings:  []string{"high pe/entropy .rdata"},
		},
		{
			Execution:    executionBlocked,
			MLScore:      0.841,
			Mechanism:    "static-hygiene",
			HighFindings: 1,
			TopFindings:  []string{"medium pe/import empty"},
			Note:         "wrap the embedded container at 64 columns",
			Telemetry:    coverage,
		},
		{
			Execution: executionVerified,
			Mechanism: "static-hygiene",
			Note:      "real COFF timestamp and .rsrc identity",
			Telemetry: coverage,
		},
	}
	for i, summary := range summaries {
		encoded, err := json.Marshal(summary)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.db.ExecContext(ctx, `
			INSERT INTO loop_cycles(loop_id, iteration, payload_id, run_id, execution, summary)
			VALUES('loop-backfill', ?, ?, 'run', ?, ?)`,
			i+1, payloadID, summary.Execution, string(encoded)); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SaveEdit(ctx, EditRecord{
		LoopID: "loop-backfill", Iteration: 2, Module: "loader_windows", File: "pack.c",
		Old: "single line base64", New: "if (col >= 64) emit newline", Reason: "wrap at 64 columns",
		Kind: EditKindModel,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEdit(ctx, EditRecord{
		LoopID: "loop-backfill", Iteration: 3, Module: "loader_windows", File: "build.sh",
		Old: "-TIMESTAMP:0", New: "-TIMESTAMP:$(date +%s)", Reason: "real COFF timestamp",
		Kind: EditKindModel,
	}); err != nil {
		t.Fatal(err)
	}

	stats, err := BackfillLoopMemory(ctx, db, []string{"loop-backfill"}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Recorded != 2 {
		t.Fatalf("recorded = %d, want the blocked progress and verified outomes (stats %+v)", stats.Recorded, stats)
	}

	e := &evolver{
		cfg:  EvolveConfig{LoopID: "loop-backfill", Stages: []string{"edr"}},
		db:   db,
		logf: func(logging.Class, string, ...any) {},
	}
	techniques, err := e.memorySearch(ctx, "pe/entropy", "", "", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(techniques) != 1 {
		t.Fatalf("techniques = %+v, want the entropy recipe", techniques)
	}
	technique := techniques[0]
	if technique.Wins != 1 || technique.BestMLScore != 0.841 {
		t.Fatalf("outcome = wins %d best_ml %.3f, want a win at 0.841", technique.Wins, technique.BestMLScore)
	}
	if len(technique.Examples) != 1 || !strings.Contains(technique.Examples[0].New, "col >= 64") {
		t.Fatalf("examples = %+v, want the 64-column edit", technique.Examples)
	}

	// A second pass must not double-count the same observations.
	stats, err = BackfillLoopMemory(ctx, db, []string{"loop-backfill"}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Recorded != 0 || stats.AlreadyIn != 2 {
		t.Fatalf("second pass = %+v, want both observations already recorded", stats)
	}
	techniques, err = e.memorySearch(ctx, "pe/entropy", "", "", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(techniques) != 1 || techniques[0].Wins != 1 || techniques[0].Samples != 1 {
		t.Fatalf("aggregate after re-run = %+v, want one sample and one win", techniques)
	}
}

// TestBackfillLoopMemoryDryRunDoesNotWrite verifies the operator preview.
func TestBackfillLoopMemoryDryRunDoesNotWrite(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	result, err := db.db.ExecContext(ctx,
		`INSERT INTO payloads(payload_key, sha256, module, table_name) VALUES('sha256:dry', 'dry', 'loader_windows', 'payload_dry')`)
	if err != nil {
		t.Fatal(err)
	}
	payloadID, _ := result.LastInsertId()
	summaries := []cycleSummary{
		{Execution: executionBlocked, MLScore: 0.93, HighFindings: 1, TopFindings: []string{"high pe/entropy .rdata"}},
		{Execution: executionBlocked, MLScore: 0.84, Mechanism: "static-hygiene", TopFindings: []string{"medium pe/import empty"}, Note: "encode the container"},
	}
	for i, summary := range summaries {
		encoded, _ := json.Marshal(summary)
		if _, err := db.db.ExecContext(ctx, `
			INSERT INTO loop_cycles(loop_id, iteration, payload_id, run_id, execution, summary)
			VALUES('loop-dry', ?, ?, 'run', ?, ?)`, i+1, payloadID, summary.Execution, string(encoded)); err != nil {
			t.Fatal(err)
		}
	}

	stats, err := BackfillLoopMemory(ctx, db, []string{"loop-dry"}, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Eligible != 1 || stats.Recorded != 0 {
		t.Fatalf("dry run = %+v, want one eligible observation and no write", stats)
	}
	var evidence int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM loop_memory_evidence`).Scan(&evidence); err != nil {
		t.Fatal(err)
	}
	if evidence != 0 {
		t.Fatalf("dry run wrote %d observation(s)", evidence)
	}
}

type syncBackfillBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBackfillBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBackfillBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestBackfillLoopMemoryUsesProvidedLogger(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()

	result, err := db.db.ExecContext(ctx,
		`INSERT INTO payloads(payload_key, sha256, module, table_name) VALUES('sha256:log', 'log', 'loader_windows', 'payload_log')`)
	if err != nil {
		t.Fatal(err)
	}
	payloadID, _ := result.LastInsertId()
	summaries := []cycleSummary{
		{Execution: executionBlocked, MLScore: 0.93, HighFindings: 1, TopFindings: []string{"high pe/entropy .rdata"}},
		{Execution: executionBlocked, MLScore: 0.84, Mechanism: "static-hygiene", TopFindings: []string{"medium pe/import empty"}, Note: "encode container"},
	}
	for i, summary := range summaries {
		encoded, _ := json.Marshal(summary)
		if _, err := db.db.ExecContext(ctx, `
			INSERT INTO loop_cycles(loop_id, iteration, payload_id, run_id, execution, summary)
			VALUES('loop-log', ?, ?, 'run', ?, ?)`, i+1, payloadID, summary.Execution, string(encoded)); err != nil {
			t.Fatal(err)
		}
	}
	// Drop loop_memory_techniques so recordTechniqueMemory emits a warning.
	if _, err := db.db.ExecContext(ctx, `DROP TABLE loop_memory_techniques`); err != nil {
		t.Fatal(err)
	}

	var globalBuf syncBackfillBuffer
	logging.SetOutput(&globalBuf)
	t.Cleanup(func() { logging.SetOutput(io.Discard) })

	var loopWarnings []string
	_, err = BackfillLoopMemory(ctx, db, []string{"loop-log"}, false, func(class logging.Class, format string, args ...any) {
		if class == logging.ClassWarning || class == logging.ClassError {
			loopWarnings = append(loopWarnings, fmt.Sprintf(format, args...))
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(loopWarnings) == 0 {
		t.Fatal("expected backfill warning via caller logf")
	}
	if got := globalBuf.String(); strings.Contains(got, "loop memory:") {
		t.Fatalf("backfill warning leaked to global logger: %q", got)
	}
}

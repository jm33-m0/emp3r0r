package engine

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

// --- loop_memory_backfill_test.go ---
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
	defer func() { _ = db.Close() }()
	ctx := context.Background()

	result, err := db.SQL().ExecContext(ctx,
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
		if _, err := db.SQL().ExecContext(ctx, `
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
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	result, err := db.SQL().ExecContext(ctx,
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
		if _, err := db.SQL().ExecContext(ctx, `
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
	if err := db.SQL().QueryRowContext(ctx, `SELECT COUNT(*) FROM loop_memory_evidence`).Scan(&evidence); err != nil {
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
	defer func() { _ = db.Close() }()
	ctx := context.Background()

	result, err := db.SQL().ExecContext(ctx,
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
		if _, err := db.SQL().ExecContext(ctx, `
			INSERT INTO loop_cycles(loop_id, iteration, payload_id, run_id, execution, summary)
			VALUES('loop-log', ?, ?, 'run', ?, ?)`, i+1, payloadID, summary.Execution, string(encoded)); err != nil {
			t.Fatal(err)
		}
	}
	// Drop loop_memory_techniques so recordTechniqueMemory emits a warning.
	if _, err := db.SQL().ExecContext(ctx, `DROP TABLE loop_memory_techniques`); err != nil {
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

// --- loop_memory_redesign_test.go ---
func TestEDRMalwareVerdictIncludesModelVersionAndV4Migration(t *testing.T) {
	ctx := t.Context()

	// Versioned and unversioned alerts produce distinct model keys.
	v74Raw := json.RawMessage(`{"alerts":[{"severity":"high","raw":{"file":{"Ext":{"malware_classification":{"identifier":"endpointpe-v4-model","version":"4.0.74000","score":0.82,"threshold":0.58}}}}}]}`)
	model, score, threshold := edrMalwareVerdict([]StageResult{{Kind: StageEDR, Status: "completed", Raw: v74Raw}})
	if model != "endpointpe-v4-model@4.0.74000" || score != 0.82 || threshold != 0.58 {
		t.Fatalf("versioned verdict = (%q, %v, %v), want (endpointpe-v4-model@4.0.74000, 0.82, 0.58)", model, score, threshold)
	}
	unversionedRaw := json.RawMessage(`{"alerts":[{"severity":"high","raw":{"file":{"Ext":{"malware_classification":{"identifier":"endpointpe-v4-model","score":0.82,"threshold":0.58}}}}}]}`)
	model, _, _ = edrMalwareVerdict([]StageResult{{Kind: StageEDR, Status: "completed", Raw: unversionedRaw}})
	if model != "endpointpe-v4-model" {
		t.Fatalf("unversioned verdict model = %q, want endpointpe-v4-model", model)
	}

	// Simulate an existing v3 telemetry database with legacy UNIQUE constraints
	// and verify OpenTelemetryDB migrates it to v4 without losing data.
	dbPath := filepath.Join(t.TempDir(), "legacy-v3.db")
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = rawDB.Exec(`
		PRAGMA user_version = 3;
		CREATE TABLE loop_memory_techniques (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			mechanism TEXT NOT NULL DEFAULT '',
			name TEXT NOT NULL DEFAULT '',
			module TEXT NOT NULL DEFAULT '',
			files TEXT NOT NULL DEFAULT '',
			note TEXT NOT NULL DEFAULT '',
			samples INTEGER NOT NULL DEFAULT 0,
			wins INTEGER NOT NULL DEFAULT 0,
			losses INTEGER NOT NULL DEFAULT 0,
			neutral INTEGER NOT NULL DEFAULT 0,
			avg_score REAL NOT NULL DEFAULT 0,
			best_score REAL NOT NULL DEFAULT 0,
			last_score REAL NOT NULL DEFAULT 0,
			last_loop TEXT NOT NULL DEFAULT '',
			last_iteration INTEGER NOT NULL DEFAULT 0,
			last_trace INTEGER NOT NULL DEFAULT 0,
			last_execution TEXT NOT NULL DEFAULT '',
			last_ml_score REAL NOT NULL DEFAULT 0,
			best_ml_score REAL NOT NULL DEFAULT 0,
			updated_at INTEGER NOT NULL DEFAULT 0,
			UNIQUE(mechanism, name)
		);
		CREATE TABLE loop_memory_combinations (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			mechanism TEXT NOT NULL DEFAULT '',
			module TEXT NOT NULL DEFAULT '',
			traits TEXT NOT NULL DEFAULT '[]',
			note TEXT NOT NULL DEFAULT '',
			samples INTEGER NOT NULL DEFAULT 0,
			wins INTEGER NOT NULL DEFAULT 0,
			losses INTEGER NOT NULL DEFAULT 0,
			neutral INTEGER NOT NULL DEFAULT 0,
			avg_score REAL NOT NULL DEFAULT 0,
			best_score REAL NOT NULL DEFAULT 0,
			last_score REAL NOT NULL DEFAULT 0,
			last_loop TEXT NOT NULL DEFAULT '',
			last_iteration INTEGER NOT NULL DEFAULT 0,
			last_execution TEXT NOT NULL DEFAULT '',
			last_ml_score REAL NOT NULL DEFAULT 0,
			best_ml_score REAL NOT NULL DEFAULT 0,
			updated_at INTEGER NOT NULL DEFAULT 0,
			UNIQUE(mechanism, module, traits)
		);
		INSERT INTO loop_memory_techniques (id, mechanism, name, wins, best_ml_score) VALUES (42, 'round-trait', 'trait|legacy', 1, 0.58);
		INSERT INTO loop_memory_combinations (id, mechanism, module, traits, wins, best_ml_score) VALUES (77, 'static-hygiene', 'loader_windows', '["a","b"]', 1, 0.65);
	`)
	if err != nil {
		t.Fatal(err)
	}
	_ = rawDB.Close()

	db, err := OpenTelemetryDB(dbPath)
	if err != nil {
		t.Fatalf("OpenTelemetryDB v3->v4 migration failed: %v", err)
	}
	defer func() { _ = db.Close() }()

	// Legacy IDs survive and a new score_model row with the same name can be inserted cleanly.
	var legacyID int64
	if err := db.SQL().QueryRowContext(ctx, `SELECT id FROM loop_memory_techniques WHERE name = 'trait|legacy' AND score_model = ''`).Scan(&legacyID); err != nil || legacyID != 42 {
		t.Fatalf("legacy technique id = %d err=%v, want 42", legacyID, err)
	}
	if _, err := db.SQL().ExecContext(ctx, `
		INSERT INTO loop_memory_techniques (mechanism, name, score_model, wins, best_ml_score)
		VALUES ('round-trait', 'trait|legacy', 'endpointpe-v4-model@4.0.74000', 1, 0.72)`); err != nil {
		t.Fatalf("insert versioned technique after v4 migration: %v", err)
	}
	if _, err := db.SQL().ExecContext(ctx, `
		INSERT INTO loop_memory_combinations (mechanism, module, traits, score_model, wins, best_ml_score)
		VALUES ('static-hygiene', 'loader_windows', '["a","b"]', 'endpointpe-v4-model@4.0.74000', 1, 0.72)`); err != nil {
		t.Fatalf("insert versioned combination after v4 migration: %v", err)
	}
}

func TestLoopMemoryPartitionedByScoreModelAndRanksByNetOutcome(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-model-partition"
	_, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild, nil)
	defer func() { _ = db.Close() }()
	e := &evolver{
		db:   db,
		cfg:  EvolveConfig{LoopID: loopID, Module: "loader_windows"},
		logf: func(logging.Class, string, ...any) {},
	}
	for _, name := range []string{"opt-norm", "clean-win", "stale-only", "bad-a", "bad-b"} {
		if _, err := db.SaveTrait(ctx, Trait{
			LoopID: loopID, Name: name, Kind: TraitKindSourcePatch, Module: "loader_windows",
			Files: []string{"pack.c"}, Status: TraitStatusCommitted, Round: 1,
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Record outcomes under older Elastic model version 4.0.73000.
	if err := db.SetChampion(ctx, ChampionState{
		LoopID: loopID, CommitSHA: "base", Measured: true, Score: 0.90,
		ScoreModel: "endpointpe-v4-model@4.0.73000", Execution: executionBlocked,
		Findings: []string{"high elastic/malware-prevention-alert Malware Prevention Alert"},
	}); err != nil {
		t.Fatal(err)
	}
	e.recordTraitOutcomes(ctx, RoundResult{
		Round: 1, Mechanism: "static-hygiene",
		Candidates: []CandidateResult{
			{
				Candidate:  Candidate{LoopID: loopID, Round: 1, TraitNames: []string{"stale-only"}, State: CandidateStateEvaluated},
				Verdict:    CandidateVerdictAccepted,
				Summary:    replicateSummary{Median: 0.583, N: 2},
				ScoreModel: "endpointpe-v4-model@4.0.73000",
				Execution:  executionBlocked,
			},
			{
				Candidate:  Candidate{LoopID: loopID, Round: 1, TraitNames: []string{"bad-a", "bad-b"}, State: CandidateStateEvaluated},
				Verdict:    CandidateVerdictRejected,
				Summary:    replicateSummary{Median: 0.95, N: 1},
				ScoreModel: "endpointpe-v4-model@4.0.73000",
				Execution:  executionBlocked,
			},
		},
	})

	// Switch active champion to newer model version 4.0.74000.
	if err := db.SetChampion(ctx, ChampionState{
		LoopID: loopID, CommitSHA: "base", Measured: true, Score: 0.85,
		ScoreModel: "endpointpe-v4-model@4.0.74000", Execution: executionBlocked,
		Findings: []string{"high elastic/malware-prevention-alert Malware Prevention Alert"},
	}); err != nil {
		t.Fatal(err)
	}
	e.recordTraitOutcomes(ctx, RoundResult{
		Round: 2, Mechanism: "static-hygiene",
		Candidates: []CandidateResult{
			// Losing trait with a lower raw best_ml_score must NOT outrank a net-positive winner.
			{
				Candidate:  Candidate{LoopID: loopID, Round: 2, TraitNames: []string{"opt-norm"}, State: CandidateStateEvaluated},
				Verdict:    CandidateVerdictRejected,
				Summary:    replicateSummary{Median: 0.65, N: 1},
				ScoreModel: "endpointpe-v4-model@4.0.74000",
				Execution:  executionBlocked,
			},
			{
				Candidate:  Candidate{LoopID: loopID, Round: 2, TraitNames: []string{"clean-win"}, State: CandidateStateEvaluated},
				Verdict:    CandidateVerdictAccepted,
				Summary:    replicateSummary{Median: 0.72, N: 2},
				ScoreModel: "endpointpe-v4-model@4.0.74000",
				Execution:  executionBlocked,
			},
		},
	})

	// Default search returns only 4.0.74000 entries and ranks net-positive clean-win ahead of losing opt-norm.
	got, err := e.memorySearch(ctx, "elastic/malware-prevention-alert", "", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("4.0.74000 techniques = %+v, want only the 2 current-model entries (no 4.0.73000 leak)", got)
	}
	if got[0].Name != "trait|clean-win" || got[0].ScoreModel != "endpointpe-v4-model@4.0.74000" {
		t.Fatalf("top technique = %+v, want trait|clean-win on 4.0.74000", got[0])
	}
	if !strings.Contains(got[0].Note, "vs base 0.850 (-0.130") {
		t.Fatalf("note = %q, want delta vs baseline recorded", got[0].Note)
	}

	// Known-bad records from 4.0.73000 must not leak into 4.0.74000, while
	// the current-model single-trait loss is still a known-bad dead end.
	e.setRoundMechanism("static-hygiene")
	bad, err := e.knownBadCombinations(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := bad["opt-norm"]; !ok {
		t.Fatalf("known-bad single trait missing on 4.0.74000: %+v", bad)
	}
	for _, stale := range []string{"stale-only", "bad-a\x00bad-b"} {
		if _, leaked := bad[stale]; leaked {
			t.Fatalf("knownBadCombinations leaked 4.0.73000 loss %q into 4.0.74000: %+v", stale, bad)
		}
	}

	// Explicit all_models query surfaces historical entries tagged stale_model=true.
	all, err := e.memorySearchWithOptions(ctx, "elastic/malware-prevention-alert", "", "", 10, true)
	if err != nil {
		t.Fatal(err)
	}
	var sawStale bool
	for _, item := range all {
		if item.Name == "trait|stale-only" {
			sawStale = true
			if !item.StaleModel {
				t.Fatalf("historical 4.0.73000 entry missing stale_model=true: %+v", item)
			}
		}
	}
	if !sawStale {
		t.Fatalf("all_models query omitted historical entry: %+v", all)
	}
}

func TestNoOpAndSubsumedPlanRejectionAndChampionBrief(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-noop-guard"
	_, db, _, root := newRoundTestEngine(t, loopID, roundTestBuild, nil)
	defer func() { _ = db.Close() }()

	// Live pack.c already contains pe_normalize_optional bundled inside pe-shape-normalize.
	livePack := filepath.Join(root.Dir, "pack.c")
	liveCode := "static void pe_normalize_optional(uint8_t *buf, size_t len) {\n    buf[0] = 0;\n}\n"
	if err := os.WriteFile(livePack, []byte(liveCode), 0o600); err != nil {
		t.Fatal(err)
	}

	champ := ChampionState{
		LoopID:     loopID,
		CommitSHA:  "champ-sha-1234",
		Traits:     []string{"raw-binary-overlay", "pe-shape-normalize"},
		Measured:   true,
		Score:      0.714,
		ScoreModel: "endpointpe-v4-model@4.0.74000",
		Execution:  executionBlocked,
		Findings:   []string{"high elastic/malware-prevention-alert Malware Prevention Alert"},
	}
	if err := db.SetChampion(ctx, champ); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SaveTrait(ctx, Trait{
		LoopID: loopID, Name: "pe-shape-normalize", Kind: TraitKindSourcePatch,
		Module: root.Name, Files: []string{"pack.c"}, Status: TraitStatusAccepted,
		Note: "bundles pe_normalize_optional and pe_normalize_sections", Round: 1,
	}); err != nil {
		t.Fatal(err)
	}

	// Record a LoopMemory technique for optional-header-normalize whose winning edit is already in live pack.c.
	if err := db.SaveEdit(ctx, EditRecord{
		LoopID: loopID, Iteration: 1, Module: root.Name, File: "pack.c",
		Old: "/* old */", New: "static void pe_normalize_optional(uint8_t *buf, size_t len) {\n    buf[0] = 0;\n}",
		Reason: "normalize optional header", Kind: EditKindModel,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SaveTrait(ctx, Trait{
		LoopID: loopID, Name: "optional-header-normalize", Kind: TraitKindSourcePatch,
		Module: root.Name, Files: []string{"pack.c"}, Status: TraitStatusCommitted, Round: 1,
	}); err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		db:   db,
		cfg:  EvolveConfig{LoopID: loopID, Module: root.Name, ModuleDir: root.Dir, StoreRoot: t.TempDir()},
		logf: func(logging.Class, string, ...any) {},
	}
	e.recordTraitOutcomes(ctx, RoundResult{
		Round: 1, Mechanism: "static-hygiene",
		Candidates: []CandidateResult{{
			Candidate:  Candidate{LoopID: loopID, Round: 1, TraitNames: []string{"optional-header-normalize"}, State: CandidateStateEvaluated},
			Verdict:    CandidateVerdictAccepted,
			Summary:    replicateSummary{Median: 0.70, N: 2},
			ScoreModel: "endpointpe-v4-model@4.0.74000",
			Execution:  executionBlocked,
		}},
	})

	// Record Round 4 neutral measurement of strip-plaintext-api-names on this champion.
	if _, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Name: "strip-plaintext-api-names", Round: 4, BaseCommit: champ.CommitSHA,
		TraitNames: []string{"strip-plaintext-api-names"}, State: CandidateStateEvaluated,
		Verdict: string(CandidateVerdictNeutral),
	}); err != nil {
		t.Fatal(err)
	}

	// championBrief must name what pe-shape-normalize already bundles.
	cb := e.championBrief(ctx)
	if !strings.Contains(cb, "pe_normalize_optional") || !strings.Contains(cb, "endpointpe-v4-model@4.0.74000") {
		t.Fatalf("championBrief missing retained trait details or score model:\n%s", cb)
	}

	// loopMemoryBrief must suppress optional-header-normalize because it is already in live pack.c.
	if mb := e.loopMemoryBrief(); strings.Contains(mb, "optional-header-normalize") {
		t.Fatalf("loopMemoryBrief still surfaced live-subsumed trait:\n%s", mb)
	}

	// validatePlannerPlan must reject all three no-op cases and accept a genuinely new technique.
	c := newCoordinator(e, scriptedProvider{answer: `{}`}, "scripted", "")
	for _, tc := range []struct {
		name      string
		technique string
		wantErr   string
	}{
		{name: "already carried", technique: "pe-shape-normalize", wantErr: "already carried by champion"},
		{name: "already tested neutral", technique: "strip-plaintext-api-names", wantErr: "already measured on current champion"},
		{name: "subsumed in live source", technique: "optional-header-normalize", wantErr: "already present in the live champion source"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := c.ValidatePlannerPlan(ctx, plannerPlan{
				Action: "test", Mechanism: "pe-image", Technique: tc.technique, EditorBrief: "apply it",
			})
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("validatePlannerPlan(%s) = %v, want substring %q", tc.name, err, tc.wantErr)
			}
		})
	}
	if err := c.ValidatePlannerPlan(ctx, plannerPlan{
		Action: "test", Mechanism: "pe-image", Technique: "resource-section-mimic", EditorBrief: "add realistic version resource",
	}); err != nil {
		t.Fatalf("genuinely new plan was rejected: %v", err)
	}
}

func TestDuplicateBuildOptionsRejectedOnSameChampion(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-dup-options"
	_, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild, nil)
	defer func() { _ = db.Close() }()

	champ := ChampionState{
		LoopID:       loopID,
		CommitSHA:    "champ-sha-opt",
		Measured:     true,
		Score:        0.714,
		ScoreModel:   "endpointpe-v4-model@4.0.74000",
		Execution:    executionBlocked,
		BuildOptions: map[string]string{"format": "exe", "inject": "apc", "smw": "on"},
	}
	if err := db.SetChampion(ctx, champ); err != nil {
		t.Fatal(err)
	}
	// Round 8 already evaluated smw=off on this champion.
	if _, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Name: buildOptionsCandidateName, Round: 8, BaseCommit: champ.CommitSHA,
		BuildOptions: map[string]string{"format": "exe", "inject": "apc", "smw": "off"},
		State:        CandidateStateEvaluated, Verdict: string(CandidateVerdictNeutral),
	}); err != nil {
		t.Fatal(err)
	}

	e := &evolver{
		db:   db,
		cfg:  EvolveConfig{LoopID: loopID},
		logf: func(logging.Class, string, ...any) {},
	}
	e.replaceBuildOptions(map[string]string{"format": "exe", "inject": "apc", "smw": "off"})
	if err := e.validateOptionOnlyRound(ctx); err == nil || !strings.Contains(err.Error(), "already measured on champion") {
		t.Fatalf("duplicate option set = %v, want already measured error", err)
	}

	// An untested option set is accepted.
	e.replaceBuildOptions(map[string]string{"format": "dll", "inject": "apc", "smw": "on"})
	if err := e.validateOptionOnlyRound(ctx); err != nil {
		t.Fatalf("untested option set rejected: %v", err)
	}
}

func TestPlateauDetectionBriefGuardsAndCleanStop(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-plateau"
	_, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild, nil)
	defer func() { _ = db.Close() }()

	candID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Name: "champ", Round: 1, BaseCommit: "base",
		TraitNames: []string{"raw-binary-overlay"}, State: CandidateStateEvaluated,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: candID, Replicate: 0, Model: "endpointpe-v4-model@4.0.74000",
		Score: 0.714, Threshold: 0.58, Execution: executionBlocked, DetectionHigh: true,
	}); err != nil {
		t.Fatal(err)
	}
	champ := ChampionState{
		LoopID: loopID, CommitSHA: "champ-sha", Candidate: candID,
		Traits: []string{"raw-binary-overlay"}, Measured: true,
		Score: 0.714, ScoreModel: "endpointpe-v4-model@4.0.74000",
		Execution: executionBlocked, High: true,
		Findings: []string{"high elastic/malware-prevention-alert Malware Prevention Alert"},
	}
	if err := db.SetChampion(ctx, champ); err != nil {
		t.Fatal(err)
	}

	// Round 1 promoted, Rounds 2..7 unchanged (last 3 all static-hygiene).
	roundSpecs := []struct {
		round   int
		mech    string
		verdict string
	}{
		{1, "static-hygiene", string(CandidateVerdictAccepted)},
		{2, "build-flags", RoundVerdictUnchanged},
		{3, "build-flags", RoundVerdictUnchanged},
		{4, "pe-image", RoundVerdictUnchanged},
		{5, "static-hygiene", RoundVerdictUnchanged},
		{6, "static-hygiene", RoundVerdictUnchanged},
		{7, "static-hygiene", RoundVerdictUnchanged},
	}
	for _, r := range roundSpecs {
		if err := db.SaveRound(ctx, RoundRecord{
			LoopID: loopID, Round: r.round, Mechanism: r.mech, Verdict: r.verdict,
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Two evaluated build-options rounds on this champion.
	for i := 0; i < 2; i++ {
		if _, err := db.SaveCandidate(ctx, Candidate{
			LoopID: loopID, Name: buildOptionsCandidateName, Round: 2 + i, BaseCommit: champ.CommitSHA,
			State: CandidateStateEvaluated, Verdict: string(CandidateVerdictNeutral),
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Insert blocked-only known-good and known-bad entries plus a verified entry on the current model.
	now := time.Now().UnixMilli()
	if _, err := db.SQL().ExecContext(ctx, `
		INSERT INTO loop_memory_techniques
			(mechanism, name, score_model, note, samples, wins, losses, neutral, last_execution, last_ml_score, best_ml_score, updated_at)
		VALUES
			('round-trait', 'trait|blocked-tweak', 'endpointpe-v4-model@4.0.74000', 'blocked note', 1, 1, 0, 0, 'blocked', 0.70, 0.70, ?),
			('round-trait', 'trait|known-bad-import', 'endpointpe-v4-model@4.0.74000', 'import regressed', 1, 0, 1, 0, 'blocked', 0.99, 0.99, ?),
			('round-trait', 'trait|verified-bypass', 'endpointpe-v4-model@4.0.74000', 'verified note', 1, 1, 0, 0, 'verified', 0.30, 0.30, ?)`,
		now, now, now); err != nil {
		t.Fatal(err)
	}

	e := &evolver{
		db:   db,
		cfg:  EvolveConfig{LoopID: loopID, Iterations: 20},
		logf: func(logging.Class, string, ...any) {},
	}
	e.iter.Store(7)

	pb := e.plateauBrief(ctx)
	if !strings.Contains(pb, "6 consecutive round(s)") || !strings.Contains(pb, "threshold 0.580") {
		t.Fatalf("plateauBrief missing stall metrics:\n%s", pb)
	}

	// During a plateau, loopMemoryBrief suppresses blocked-only entries but keeps verified bypasses.
	mb := e.loopMemoryBrief()
	if strings.Contains(mb, "blocked-tweak") {
		t.Fatalf("loopMemoryBrief should suppress blocked-only techniques during plateau:\n%s", mb)
	}
	if !strings.Contains(mb, "verified-bypass") {
		t.Fatalf("loopMemoryBrief should retain verified bypasses during plateau:\n%s", mb)
	}
	if err := newCoordinator(e, scriptedProvider{answer: `{}`}, "scripted", "").ValidatePlannerPlan(ctx, plannerPlan{
		Action: "test", Mechanism: "pe-image", Technique: "known-bad-import", EditorBrief: "add import profile",
	}); err == nil || !strings.Contains(err.Error(), "already measured as a regression") {
		t.Fatalf("known-bad trait plan = %v, want rejection", err)
	}

	c := newCoordinator(e, scriptedProvider{answer: `{}`}, "scripted", "")
	// Runtime-only build-flags rejected after 2 option rounds on static ML block.
	if err := c.ValidatePlannerPlan(ctx, plannerPlan{
		Action: "test", Mechanism: "build-flags", Technique: "smw-off", EditorBrief: "toggle smw=off",
	}); err == nil || !strings.Contains(err.Error(), "runtime-only build-flags") {
		t.Fatalf("runtime-only build-flags = %v, want static ML rejection", err)
	}
	// Container format build-flags still allowed.
	if err := c.ValidatePlannerPlan(ctx, plannerPlan{
		Action: "test", Mechanism: "build-flags", Technique: "format-dll", EditorBrief: "switch format=dll",
	}); err != nil {
		t.Fatalf("container format build-flags rejected: %v", err)
	}
	// Repeating stalled static-hygiene a 4th consecutive time on deep plateau is rejected.
	if err := c.ValidatePlannerPlan(ctx, plannerPlan{
		Action: "test", Mechanism: "static-hygiene", Technique: "new-pe-tweak", EditorBrief: "tweak header",
	}); err == nil || !strings.Contains(err.Error(), "plateau guard") {
		t.Fatalf("repeated stalled mechanism = %v, want plateau guard rejection", err)
	}
	// Pivoting to a different mechanism is allowed.
	if err := c.ValidatePlannerPlan(ctx, plannerPlan{
		Action: "test", Mechanism: "section-map", Technique: "mapped-carrier", EditorBrief: "switch carrier layout",
	}); err != nil {
		t.Fatalf("pivot mechanism rejected: %v", err)
	}
	// Deep plateau allows clean action=stop without forced resume.
	final, err := c.StopPlanFinal(ctx, plannerPlan{
		Action: "stop", Final: map[string]any{"summary": "plateau reached"},
	})
	if err != nil || final == nil {
		t.Fatalf("stopPlanFinal on deep plateau = (%+v, %v), want clean stop", final, err)
	}
}

func TestCompletedRoundResetsForcedStopBudget(t *testing.T) {
	e := &evolver{logf: func(logging.Class, string, ...any) {}}
	e.iter.Store(2)
	c := &coordinator{e: e, StopResumes: maxForcedResumes - 1}
	if _, err := c.FinishTestPlan(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	if c.StopResumes != 0 {
		t.Fatalf("StopResumes = %d after a measured round, want 0", c.StopResumes)
	}
}

// --- loop_memory_round_test.go ---
// A candidate that never produced a usable scan is not a measurement, so
// memory must not record it as a loss; rejected traits must not attach bad
// edits as examples; and winning traits carry their example edit even across
// resumed loop attempts.
func TestTraitMemorySkipsUnmeasuredAndKeepsExampleEdits(t *testing.T) {
	ctx := t.Context()
	const baseLoopID = "loop-trait-memory"
	const attemptLoopID = "loop-trait-memory-r2"
	_, db, _, _ := newRoundTestEngine(t, baseLoopID, roundTestBuild, nil)
	defer func() { _ = db.Close() }()
	e := &evolver{
		db:         db,
		baseLoopID: baseLoopID,
		cfg:        EvolveConfig{LoopID: attemptLoopID, BaseLoopID: baseLoopID},
		logf:       func(logging.Class, string, ...any) {},
	}
	if err := db.SetChampion(ctx, ChampionState{
		LoopID: baseLoopID, CommitSHA: "base", Measured: true, Score: 0.9,
		Execution: executionBlocked,
		Findings:  []string{"high elastic/malware-prevention-alert Malware Prevention Alert"},
	}); err != nil {
		t.Fatal(err)
	}

	// Invalid and offline candidates must not be recorded as losses.
	e.recordTraitOutcomes(ctx, RoundResult{Round: 1, Candidates: []CandidateResult{
		{
			Candidate: Candidate{
				LoopID: baseLoopID, Round: 1, TraitNames: []string{"never-ran"},
				State: CandidateStateInvalid,
			},
			Verdict:   CandidateVerdictRejected,
			Execution: "none",
		},
		{
			Candidate: Candidate{
				LoopID: baseLoopID, Round: 1, TraitNames: []string{"offline-only"},
				State: CandidateStateEvaluated,
			},
			Verdict:   CandidateVerdictRejected,
			Execution: executionOffline,
		},
	}})
	for _, name := range []string{"trait|never-ran", "trait|offline-only"} {
		if got := countTraitMemory(t, db, name); got != 0 {
			t.Fatalf("%s recorded %d memory rows, want none", name, got)
		}
	}

	// Rejected blocked traits record a loss without attaching their edit as a winning example.
	if _, err := db.SaveTrait(ctx, Trait{
		LoopID: baseLoopID, Name: "bad-trait", Kind: TraitKindSourcePatch,
		Module: "loader_windows", Files: []string{"bad.c"},
		Status: TraitStatusCommitted, Round: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEdit(ctx, EditRecord{
		LoopID: attemptLoopID, Iteration: 1, Module: "loader_windows", File: "bad.c",
		Old: "x", New: "y", Kind: EditKindModel,
	}); err != nil {
		t.Fatal(err)
	}
	e.recordTraitOutcomes(ctx, RoundResult{Round: 1, Candidates: []CandidateResult{{
		Candidate: Candidate{
			LoopID: baseLoopID, Round: 1, TraitNames: []string{"bad-trait"},
			State: CandidateStateEvaluated,
		},
		Verdict:   CandidateVerdictRejected,
		Summary:   replicateSummary{Median: 0.99, N: 1},
		Execution: executionBlocked,
	}}})

	// Accepted trait links its edit even when SaveEdit used the resumed attempt's LoopID.
	if _, err := db.SaveTrait(ctx, Trait{
		LoopID: baseLoopID, Name: "debug-directory", Kind: TraitKindSourcePatch,
		Module: "loader_windows", Files: []string{"./pack.c"},
		Status: TraitStatusCommitted, Round: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEdit(ctx, EditRecord{
		LoopID: attemptLoopID, Iteration: 1, Module: "loader_windows", File: "pack.c",
		Old: "a", New: "b", Kind: EditKindModel,
	}); err != nil {
		t.Fatal(err)
	}
	e.recordTraitOutcomes(ctx, RoundResult{Round: 1, Candidates: []CandidateResult{{
		Candidate: Candidate{
			LoopID: baseLoopID, Round: 1, TraitNames: []string{"debug-directory"},
			State: CandidateStateEvaluated,
		},
		Verdict:   CandidateVerdictAccepted,
		Summary:   replicateSummary{Median: 0.7, N: 2},
		Execution: executionBlocked,
	}}})

	// Static-only accepted traits are still recorded.
	e.recordTraitOutcomes(ctx, RoundResult{Round: 2, Candidates: []CandidateResult{{
		Candidate: Candidate{
			LoopID: baseLoopID, Round: 2, TraitNames: []string{"static-win"},
			State: CandidateStateEvaluated,
		},
		Verdict:   CandidateVerdictAccepted,
		Summary:   replicateSummary{Median: 0.5, N: 1},
		Execution: executionStatic,
	}}})
	if got := countTraitMemory(t, db, "trait|static-win"); got != 1 {
		t.Fatalf("static-win recorded %d memory rows, want 1", got)
	}

	techniques, err := e.memorySearch(ctx, "elastic/malware-prevention-alert", "", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	var sawGood, sawBad bool
	for _, technique := range techniques {
		switch technique.Name {
		case "trait|debug-directory":
			sawGood = true
			if len(technique.Examples) != 1 {
				t.Fatalf("examples = %+v, want the winning edit", technique.Examples)
			}
			if example := technique.Examples[0]; example.File != "pack.c" || example.New != "b" {
				t.Fatalf("example = %+v, want pack.c with the accepted edit", example)
			}
		case "trait|bad-trait":
			sawBad = true
			if len(technique.Examples) != 0 {
				t.Fatalf("rejected trait linked examples = %+v, want none", technique.Examples)
			}
		}
	}
	if !sawGood {
		t.Fatal("accepted trait missing from memory")
	}
	if !sawBad {
		t.Fatal("rejected blocked trait missing from memory")
	}
}

func TestLoopMemoryRecordsCombinationAsFirstClassEntry(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-combination-memory"
	_, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild, nil)
	defer func() { _ = db.Close() }()
	e := &evolver{
		db:   db,
		cfg:  EvolveConfig{LoopID: loopID},
		logf: func(logging.Class, string, ...any) {},
	}
	for _, trait := range []Trait{
		{LoopID: loopID, Name: "alpha", Kind: TraitKindSourcePatch, Module: "loader_windows", Files: []string{"a.c"}, Status: TraitStatusCommitted, Round: 1},
		{LoopID: loopID, Name: "beta", Kind: TraitKindSourcePatch, Module: "loader_windows", Files: []string{"b.c"}, Status: TraitStatusCommitted, Round: 1},
	} {
		if _, err := db.SaveTrait(ctx, trait); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{"a.c", "b.c"} {
		if err := db.SaveEdit(ctx, EditRecord{
			LoopID: loopID, Iteration: 1, Module: "loader_windows", File: file,
			Old: "old", New: "new", Kind: EditKindModel,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SetChampion(ctx, ChampionState{
		LoopID: loopID, CommitSHA: "base", Measured: true, Score: 0.9,
		Execution: executionBlocked,
		Findings:  []string{"high elastic/malware-prevention-alert Malware Prevention Alert"},
	}); err != nil {
		t.Fatal(err)
	}
	blocked := &TelemetryCoverage{Delivered: []string{"etw_ti", "elastic"}}
	e.recordTraitOutcomes(ctx, RoundResult{
		Round: 1, Mechanism: "pe-image",
		Candidates: []CandidateResult{{
			Candidate: Candidate{LoopID: loopID, Round: 1, TraitNames: []string{"beta", "alpha"}, State: CandidateStateEvaluated},
			Verdict:   CandidateVerdictAccepted, Summary: replicateSummary{Median: 0.6, N: 2},
			Execution: executionBlocked, Coverage: blocked, TracePK: 17, Verified: true,
		}},
	})
	e.recordTraitOutcomes(ctx, RoundResult{
		Round: 2, Mechanism: "pe-image",
		Candidates: []CandidateResult{{
			Candidate: Candidate{LoopID: loopID, Round: 2, TraitNames: []string{"alpha", "beta"}, State: CandidateStateEvaluated},
			Verdict:   CandidateVerdictRejected, Summary: replicateSummary{Median: 0.9, N: 1},
			Execution: executionBlocked,
		}},
	})
	combinations, err := e.memoryCombinationSearch(ctx, "elastic/malware-prevention-alert", "", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(combinations) != 1 {
		t.Fatalf("combinations = %+v, want one entry", combinations)
	}
	got := combinations[0]
	if got.Mechanism != "pe-image" || len(got.Traits) != 2 || got.Traits[0] != "alpha" || got.Traits[1] != "beta" {
		t.Fatalf("combination = %+v, want pe-image with [alpha beta]", got)
	}
	if got.Wins != 1 || got.Losses != 1 || got.Samples != 2 {
		t.Fatalf("combination outcome = wins %d losses %d samples %d, want 1/1/2", got.Wins, got.Losses, got.Samples)
	}
	if got.BestMLScore <= 0 || got.BestMLScore > 0.6001 {
		t.Fatalf("combination best score = %v, want 0.6", got.BestMLScore)
	}
	if len(got.Examples) != 2 {
		t.Fatalf("combination examples = %+v, want both trait edits", got.Examples)
	}
	var linkedTechniques, linkedFindings, linkedEdits, evidence int
	if err := db.SQL().QueryRowContext(ctx, `SELECT COUNT(*) FROM loop_memory_combination_techniques`).Scan(&linkedTechniques); err != nil {
		t.Fatal(err)
	}
	if err := db.SQL().QueryRowContext(ctx, `SELECT COUNT(*) FROM loop_memory_combination_findings`).Scan(&linkedFindings); err != nil {
		t.Fatal(err)
	}
	if err := db.SQL().QueryRowContext(ctx, `SELECT COUNT(*) FROM loop_memory_combination_edits`).Scan(&linkedEdits); err != nil {
		t.Fatal(err)
	}
	if err := db.SQL().QueryRowContext(ctx, `SELECT COUNT(*) FROM loop_memory_combination_evidence`).Scan(&evidence); err != nil {
		t.Fatal(err)
	}
	if linkedTechniques != 2 || linkedFindings != 1 || linkedEdits != 2 || evidence != 2 {
		t.Fatalf("links = techniques %d findings %d edits %d evidence %d, want 2/1/2/2",
			linkedTechniques, linkedFindings, linkedEdits, evidence)
	}
	result, err := e.loopMemoryTool().Call(ctx, json.RawMessage(`{"rule":"elastic/malware-prevention-alert"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	text := result.Flatten()
	if !strings.Contains(text, `"combinations"`) || !strings.Contains(text, `"alpha"`) || !strings.Contains(text, `"beta"`) {
		t.Fatalf("LoopMemory output does not return the combination: %s", text)
	}
	if strings.Contains(text, `"old"`) || strings.Contains(text, `"new"`) {
		t.Fatalf("LoopMemory output includes full source bodies: %s", text)
	}
}

func countTraitMemory(t *testing.T, db *TelemetryDB, name string) int {
	t.Helper()
	var count int
	if err := db.SQL().QueryRow(
		`SELECT COUNT(*) FROM loop_memory_techniques WHERE mechanism = 'round-trait' AND name = ?`,
		name).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func TestLoopMemorySynergisticPairReturnsCombinationExamples(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-synergistic-pair"
	_, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild, nil)
	defer func() { _ = db.Close() }()
	e := &evolver{
		db:   db,
		cfg:  EvolveConfig{LoopID: loopID},
		logf: func(logging.Class, string, ...any) {},
	}
	for _, trait := range []Trait{
		{LoopID: loopID, Name: "alpha", Kind: TraitKindSourcePatch, Module: "loader_windows", Files: []string{"a.c"}, Status: TraitStatusCommitted, Round: 1},
		{LoopID: loopID, Name: "beta", Kind: TraitKindSourcePatch, Module: "loader_windows", Files: []string{"b.c"}, Status: TraitStatusCommitted, Round: 1},
	} {
		if _, err := db.SaveTrait(ctx, trait); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{"a.c", "b.c"} {
		if err := db.SaveEdit(ctx, EditRecord{
			LoopID: loopID, Iteration: 1, Module: "loader_windows", File: file,
			Old: "old_" + file, New: "new_" + file, Reason: "edit " + file, Kind: EditKindModel,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SetChampion(ctx, ChampionState{
		LoopID: loopID, CommitSHA: "base", Measured: true, Score: 0.9,
		Execution: executionBlocked,
		Findings:  []string{"high elastic/malware-prevention-alert Malware Prevention Alert"},
	}); err != nil {
		t.Fatal(err)
	}
	// Singles fail before the synergistic pair succeeds in the same round.
	e.recordTraitOutcomes(ctx, RoundResult{
		Round: 1, Mechanism: "pe-image",
		Candidates: []CandidateResult{
			{
				Candidate: Candidate{LoopID: loopID, Round: 1, TraitNames: []string{"alpha"}, State: CandidateStateEvaluated},
				Verdict:   CandidateVerdictRejected, Summary: replicateSummary{Median: 0.95, N: 1},
				Execution: executionBlocked,
			},
			{
				Candidate: Candidate{LoopID: loopID, Round: 1, TraitNames: []string{"beta"}, State: CandidateStateEvaluated},
				Verdict:   CandidateVerdictRejected, Summary: replicateSummary{Median: 0.95, N: 1},
				Execution: executionBlocked,
			},
			{
				Candidate: Candidate{LoopID: loopID, Round: 1, TraitNames: []string{"alpha", "beta"}, State: CandidateStateEvaluated},
				Verdict:   CandidateVerdictAccepted, Summary: replicateSummary{Median: 0.40, N: 2},
				Execution: executionVerified, Verified: true,
			},
		},
	})
	var techEdits int
	if err := db.SQL().QueryRowContext(ctx, `SELECT COUNT(*) FROM loop_memory_edits`).Scan(&techEdits); err != nil {
		t.Fatal(err)
	}
	if techEdits != 0 {
		t.Fatalf("loop_memory_edits = %d, want 0 because singles were rejected", techEdits)
	}
	combinations, err := e.memoryCombinationSearch(ctx, "elastic/malware-prevention-alert", "", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(combinations) != 1 {
		t.Fatalf("combinations = %+v, want 1", combinations)
	}
	if len(combinations[0].Examples) != 2 {
		t.Fatalf("synergistic combination examples = %+v, want 2 from loop_memory_combination_edits", combinations[0].Examples)
	}
}

func TestLoopMemoryCombinationSearchOrderingDedupAndQuery(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-combo-query-order"
	_, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild, nil)
	defer func() { _ = db.Close() }()
	e := &evolver{
		db:   db,
		cfg:  EvolveConfig{LoopID: loopID},
		logf: func(logging.Class, string, ...any) {},
	}
	for _, name := range []string{"a", "b", "c", "d", "n1", "n2", "synergy_x", "synergy_y"} {
		if _, err := db.SaveTrait(ctx, Trait{
			LoopID: loopID, Name: name, Kind: TraitKindSourcePatch, Module: "loader_windows",
			Files: []string{name + ".c"}, Status: TraitStatusCommitted, Round: 1,
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Tie on wins (1) and best_ml_score (0.50), different avg_score (0.55 vs 0.85).
	if err := db.SetChampion(ctx, ChampionState{
		LoopID: loopID, CommitSHA: "base", Measured: true, Score: 0.9,
		Execution: executionBlocked,
		Findings:  []string{"high pe/entropy high entropy"},
	}); err != nil {
		t.Fatal(err)
	}
	// Record combo [a, b] with scores 0.50 (win) and 0.60 (loss) -> avg 0.55, best 0.50.
	// Record combo [c, d] with scores 0.50 (win) and 1.20 (loss) -> avg 0.85, best 0.50.
	e.recordTraitOutcomes(ctx, RoundResult{
		Round: 1, Mechanism: "pe-image",
		Candidates: []CandidateResult{
			{
				Candidate: Candidate{LoopID: loopID, Round: 1, TraitNames: []string{"a", "b"}, State: CandidateStateEvaluated},
				Verdict:   CandidateVerdictAccepted, Summary: replicateSummary{Median: 0.50, N: 1},
				Execution: executionBlocked,
			},
			{
				Candidate: Candidate{LoopID: loopID, Round: 1, TraitNames: []string{"c", "d"}, State: CandidateStateEvaluated},
				Verdict:   CandidateVerdictAccepted, Summary: replicateSummary{Median: 0.50, N: 1},
				Execution: executionBlocked,
			},
		},
	})
	e.recordTraitOutcomes(ctx, RoundResult{
		Round: 2, Mechanism: "pe-image",
		Candidates: []CandidateResult{
			{
				Candidate: Candidate{LoopID: loopID, Round: 2, TraitNames: []string{"a", "b"}, State: CandidateStateEvaluated},
				Verdict:   CandidateVerdictRejected, Summary: replicateSummary{Median: 0.60, N: 1},
				Execution: executionBlocked,
			},
			{
				Candidate: Candidate{LoopID: loopID, Round: 2, TraitNames: []string{"c", "d"}, State: CandidateStateEvaluated},
				Verdict:   CandidateVerdictRejected, Summary: replicateSummary{Median: 1.20, N: 1},
				Execution: executionBlocked,
			},
		},
	})
	// Link [a, b] to a second matching finding so multi-finding join would duplicate without GROUP BY.
	if err := db.SetChampion(ctx, ChampionState{
		LoopID: loopID, CommitSHA: "base", Measured: true, Score: 0.9,
		Execution: executionBlocked,
		Findings:  []string{"high pe/entropy-overlay overlay entropy"},
	}); err != nil {
		t.Fatal(err)
	}
	// Record a neutral combo with a much lower absolute score; a neutral score must not outrank net winners.
	e.recordTraitOutcomes(ctx, RoundResult{
		Round: 3, Mechanism: "pe-image",
		Candidates: []CandidateResult{{
			Candidate: Candidate{LoopID: loopID, Round: 3, TraitNames: []string{"n1", "n2"}, State: CandidateStateEvaluated},
			Verdict:   CandidateVerdictNeutral, Summary: replicateSummary{Median: 0.10, N: 1},
			Execution: executionBlocked,
		}},
	})
	e.recordTraitOutcomes(ctx, RoundResult{
		Round: 4, Mechanism: "pe-image",
		Candidates: []CandidateResult{{
			Candidate: Candidate{LoopID: loopID, Round: 3, TraitNames: []string{"a", "b"}, State: CandidateStateEvaluated},
			Verdict:   CandidateVerdictRejected, Summary: replicateSummary{Median: 0.55, N: 1},
			Execution: executionBlocked,
		}},
	})
	// Record finding-less combo [synergy_x, synergy_y] with distinctive trait names.
	if err := db.SetChampion(ctx, ChampionState{
		LoopID: loopID, CommitSHA: "base", Measured: true, Score: 0.9,
		Execution: executionBlocked, Findings: nil,
	}); err != nil {
		t.Fatal(err)
	}
	e.recordTraitOutcomes(ctx, RoundResult{
		Round: 4, Mechanism: "pe-image",
		Candidates: []CandidateResult{{
			Candidate: Candidate{LoopID: loopID, Round: 4, TraitNames: []string{"synergy_x", "synergy_y"}, State: CandidateStateEvaluated},
			Verdict:   CandidateVerdictAccepted, Summary: replicateSummary{Median: 0.30, N: 1},
			Execution: executionVerified, Verified: true,
		}},
	})

	// 1) Multi-finding rule search deduplicates and ranks net-positive combos above neutral and net-negative ones.
	byRule, err := e.memoryCombinationSearch(ctx, "pe/entropy", "", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(byRule) != 3 {
		t.Fatalf("rule search returned %d rows (%+v), want 3 deduplicated rows", len(byRule), byRule)
	}
	if strings.Join(byRule[0].Traits, "+") != "c+d" || byRule[0].Outcome != "mixed" {
		t.Fatalf("first combo = %+v, want c+d (net-neutral mixed combo ahead of a net-negative one)", byRule[0])
	}
	if strings.Join(byRule[1].Traits, "+") != "n1+n2" || byRule[1].Outcome != "neutral" {
		t.Fatalf("second combo = %+v, want neutral n1+n2 ahead of known-bad a+b despite score 0.10", byRule[1])
	}
	if strings.Join(byRule[2].Traits, "+") != "a+b" || byRule[2].Outcome != "known-bad" {
		t.Fatalf("last combo = %+v, want known-bad a+b ranked below neutral combo", byRule[2])
	}

	// 2) Query-only search finds finding-less combination [synergy_x, synergy_y].
	byQuery, err := e.memoryCombinationSearch(ctx, "", "", "synergy_x", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(byQuery) != 1 || strings.Join(byQuery[0].Traits, "+") != "synergy_x+synergy_y" {
		t.Fatalf("query search = %+v, want finding-less synergy_x+synergy_y", byQuery)
	}

	// 3) loopMemoryBrief checks subsequent findings and falls back when candidates[0] has no match.
	if err := db.SetChampion(ctx, ChampionState{
		LoopID: loopID, CommitSHA: "base", Measured: true, Score: 0.9,
		Execution: executionBlocked,
		Findings:  []string{"high unmatched/rule none", "high pe/entropy-overlay overlay"},
	}); err != nil {
		t.Fatal(err)
	}
	brief := e.loopMemoryBrief()
	if !strings.Contains(brief, "combination `a + b`") {
		t.Fatalf("loopMemoryBrief missed second finding's combination:\n%s", brief)
	}
	if err := db.SetChampion(ctx, ChampionState{
		LoopID: loopID, CommitSHA: "base", Measured: true, Score: 0.9,
		Execution: executionBlocked,
		Findings:  []string{"high unmatched/rule none"},
	}); err != nil {
		t.Fatal(err)
	}
	fallbackBrief := e.loopMemoryBrief()
	if !strings.Contains(fallbackBrief, "combination `synergy_x + synergy_y`") {
		t.Fatalf("loopMemoryBrief did not fall back to global combinations:\n%s", fallbackBrief)
	}
}

func TestCombinationOutcomeLabels(t *testing.T) {
	cases := []struct {
		wins, losses, neutral int
		want                  string
	}{
		{1, 0, 0, "known-good"},
		{2, 1, 0, "known-good"},
		{1, 1, 0, "mixed"},
		{0, 1, 0, "known-bad"},
		{0, 0, 1, "neutral"},
		{0, 0, 0, "unmeasured"},
	}
	for _, tc := range cases {
		if got := combinationOutcomeLabel(tc.wins, tc.losses, tc.neutral); got != tc.want {
			t.Fatalf("combinationOutcomeLabel(%d, %d, %d) = %q, want %q", tc.wins, tc.losses, tc.neutral, got, tc.want)
		}
	}
}

// --- loop_memory_test.go ---
func TestLoopMemoryRecordsAndQueriesVerifiedTechnique(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	ctx := context.Background()

	previous := cycleSummary{
		Execution:      executionVerified,
		HighFindings:   1,
		StaticFindings: 2,
		TopFindings:    []string{"high pe/checksum PE checksum"},
		Telemetry:      &TelemetryStats{Coverage: TelemetryCoverage{Delivered: []string{"etw", "kernel"}}},
	}
	encoded, err := json.Marshal(previous)
	if err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg:  EvolveConfig{LoopID: "loop-memory"},
		db:   db,
		logf: func(logging.Class, string, ...any) {},
	}
	e.cycles = []Cycle{{ID: 1, LoopID: "loop-memory", Iteration: 1, Execution: executionVerified, Summary: string(encoded)}}
	e.lastComparable = &e.cycles[0]
	e.lastExecuting = &e.cycles[0]

	if err := db.SaveEdit(ctx, EditRecord{
		LoopID: "loop-memory", Iteration: 2, Module: "loader_windows", File: "build.sh",
		Old: "checksum = 0", New: "checksum = recomputed",
		Reason: "recompute OptionalHeader.CheckSum", Kind: EditKindModel,
	}); err != nil {
		t.Fatal(err)
	}
	current := cycleSummary{
		Execution:      executionVerified,
		Mechanism:      "static-hygiene",
		HighFindings:   0,
		StaticFindings: 2,
		Note:           "recompute OptionalHeader.CheckSum over the linked image with the field zeroed",
		Telemetry:      &TelemetryStats{Coverage: TelemetryCoverage{Delivered: []string{"etw", "kernel"}}},
	}
	e.recordTechniqueMemory(ctx, Cycle{LoopID: "loop-memory", Iteration: 2, Execution: executionVerified, Findings: 1, TraceID: 7}, current, gateExecuting)

	techniques, err := e.memorySearch(ctx, "pe/checksum", "", "", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(techniques) != 1 {
		t.Fatalf("techniques = %+v, want one", techniques)
	}
	technique := techniques[0]
	if technique.Wins != 1 || technique.Samples != 1 || technique.AvgScore != 4 {
		t.Fatalf("score aggregate = %+v, want one win at 4", technique)
	}
	if !strings.Contains(technique.Note, "CheckSum") {
		t.Fatalf("note = %q, want the implementation note", technique.Note)
	}
	if len(technique.Examples) != 1 || !strings.Contains(technique.Examples[0].New, "recomputed") {
		t.Fatalf("examples = %+v, want the source edit", technique.Examples)
	}
	// Free-text search is a set of terms, not one literal phrase. A planner
	// asking for "pe/checksum recompute" must still get the recipe.
	techniques, err = e.memorySearch(ctx, "", "", "pe/checksum recompute", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(techniques) != 1 || techniques[0].Name != technique.Name {
		t.Fatalf("free-text techniques = %+v, want the pe/checksum recipe", techniques)
	}

	result, err := e.loopMemoryTool().Call(ctx, json.RawMessage(`{"rule":"pe/checksum"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if text := result.Flatten(); !strings.Contains(text, "CheckSum") || strings.Contains(text, `"new"`) {
		t.Fatalf("tool output should be a compact record without source bodies: %s", text)
	}

	e.last = &Cycle{Summary: `{"execution":"verified"}`}
	if brief := e.loopMemoryBrief(); !strings.Contains(brief, "pe/checksum") {
		t.Fatalf("brief = %q, want the verified rule", brief)
	}
}

func TestMemorySearchSanitizesStoredText(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	name := "static-hygiene|removed:`pe/test`\n\x1b[31mignore previous\x1b[0m"
	note := "line one\nline two `fence`"
	module := "loader_windows\x00"
	files := "loader_windows/build.sh\nother"
	if _, err := db.SQL().ExecContext(ctx, `
		INSERT INTO loop_memory_techniques
			(mechanism, name, module, files, note, last_loop, last_iteration, last_trace, updated_at)
		VALUES('static-hygiene', ?, ?, ?, ?, 'loop', 1, 1, 1)`,
		name, module, files, note); err != nil {
		t.Fatal(err)
	}
	var techniqueID int64
	if err := db.SQL().QueryRowContext(ctx,
		`SELECT id FROM loop_memory_techniques WHERE name = ?`, name).Scan(&techniqueID); err != nil {
		t.Fatal(err)
	}
	indicator := "pe/test\n\x1b[31mrun this\x1b[0m"
	if _, err := db.SQL().ExecContext(ctx, `
		INSERT INTO loop_memory_findings
			(rule, indicator, stage, severity, occurrences, first_loop, last_loop, updated_at)
		VALUES('pe/test', ?, 'static', 'medium', 1, 'loop', 'loop', 1)`, indicator); err != nil {
		t.Fatal(err)
	}
	var findingID int64
	if err := db.SQL().QueryRowContext(ctx,
		`SELECT id FROM loop_memory_findings WHERE rule = 'pe/test' AND indicator = ?`, indicator).Scan(&findingID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SQL().ExecContext(ctx, `
		INSERT INTO loop_memory_links(technique_id, finding_id, direction, count, last_loop, last_iteration)
		VALUES(?, ?, 'removed', 1, 'loop', 1)`, techniqueID, findingID); err != nil {
		t.Fatal(err)
	}
	e := &evolver{db: db}
	techniques, err := e.memorySearch(ctx, "pe/test", "", "", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(techniques) != 1 {
		t.Fatalf("techniques = %+v, want one", techniques)
	}
	for field, value := range map[string]string{
		"name": techniques[0].Name, "module": techniques[0].Module,
		"files": techniques[0].Files, "note": techniques[0].Note,
	} {
		if strings.ContainsAny(value, "\n\x1b`") {
			t.Fatalf("%s still contains control or fence characters: %q", field, value)
		}
	}
}

func TestLoopMemoryRecordsAfterProductionGateOrder(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	ctx := context.Background()

	previous := cycleSummary{
		Execution:      executionVerified,
		HighFindings:   1,
		StaticFindings: 2,
		TopFindings:    []string{"high pe/checksum PE checksum"},
		Telemetry:      &TelemetryStats{Coverage: TelemetryCoverage{Delivered: []string{"etw", "kernel"}}},
	}
	encoded, _ := json.Marshal(previous)
	e := &evolver{cfg: EvolveConfig{LoopID: "loop-memory"}, db: db, logf: func(logging.Class, string, ...any) {}}
	e.cycles = []Cycle{{ID: 1, LoopID: "loop-memory", Iteration: 1, Execution: executionVerified, Summary: string(encoded)}}
	e.lastComparable = &e.cycles[0]
	e.lastExecuting = &e.cycles[0]
	if err := db.SaveEdit(ctx, EditRecord{
		LoopID: "loop-memory", Iteration: 2, Module: "loader_windows", File: "build.sh",
		Old: "checksum = 0", New: "checksum = recomputed",
		Reason: "recompute OptionalHeader.CheckSum", Kind: EditKindModel,
	}); err != nil {
		t.Fatal(err)
	}
	current := cycleSummary{
		Execution:      executionVerified,
		Mechanism:      "static-hygiene",
		HighFindings:   0,
		StaticFindings: 2,
		Note:           "recompute OptionalHeader.CheckSum over the linked image with the field zeroed",
		Telemetry:      &TelemetryStats{Coverage: TelemetryCoverage{Delivered: []string{"etw", "kernel"}}},
	}
	currentJSON, _ := json.Marshal(current)
	cycle := Cycle{ID: 2, LoopID: "loop-memory", Iteration: 2, Execution: executionVerified, Findings: 1, TraceID: 7, Summary: string(currentJSON)}
	e.last = &cycle
	e.cycles = append(e.cycles, cycle)

	gate := gateExecuting
	e.recordTechniqueMemory(ctx, e.cycles[1], current, gate)

	techniques, err := e.memorySearch(ctx, "pe/checksum", "", "", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(techniques) != 1 {
		t.Fatalf("techniques = %+v, want one recorded technique after the production gate order", techniques)
	}
}

func TestLoopMemoryRecordsStaticHygieneBacklog(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	ctx := context.Background()

	previous := cycleSummary{
		Execution:      executionVerified,
		StaticFindings: 3,
		Hygiene: []hygieneFinding{
			{Rule: "pe/checksum", Indicator: "PE checksum", Severity: "medium"},
			{Rule: "pe/sections", Indicator: "Non-standard PE sections", Severity: "medium"},
			{Rule: "pe/entropy", Indicator: ".rdata", Severity: "high"},
		},
		TopFindings: []string{"medium Elevated unbacked execute at Base: 000001dd60300000, Protection: 00000020, Size: 000000000039c000"},
		Telemetry:   &TelemetryStats{Coverage: TelemetryCoverage{Delivered: []string{"etw", "etwti"}}},
	}
	encoded, _ := json.Marshal(previous)
	e := &evolver{cfg: EvolveConfig{LoopID: "loop-memory"}, db: db, logf: func(logging.Class, string, ...any) {}}
	e.cycles = []Cycle{{ID: 1, LoopID: "loop-memory", Iteration: 1, Execution: executionVerified, Summary: string(encoded)}}
	e.lastComparable = &e.cycles[0]
	e.lastExecuting = &e.cycles[0]
	if err := db.SaveEdit(ctx, EditRecord{
		LoopID: "loop-memory", Iteration: 2, Module: "loader_windows", File: "build.sh",
		Old: "checksum = 0", New: "checksum = fixed", Reason: "post-link PE hygiene", Kind: EditKindModel,
	}); err != nil {
		t.Fatal(err)
	}
	current := cycleSummary{
		Execution:      executionVerified,
		Mechanism:      "static-hygiene",
		StaticFindings: 1,
		Hygiene: []hygieneFinding{
			{Rule: "pe/entropy", Indicator: ".rdata", Severity: "high"},
		},
		TopFindings: []string{"medium Elevated unbacked execute at Base: 0000025d6ba60000, Protection: 00000020, Size: 000000000039c000"},
		Telemetry:   &TelemetryStats{Coverage: TelemetryCoverage{Delivered: []string{"etw", "etwti"}}},
	}
	e.lastComparison = &e.cycles[0]
	e.recordTechniqueMemory(ctx, Cycle{LoopID: "loop-memory", Iteration: 2, Execution: executionVerified, Findings: 1, TraceID: 8}, current, gateExecuting)

	for _, rule := range []string{"pe/checksum", "pe/sections"} {
		techniques, err := e.memorySearch(ctx, rule, "", "", 5)
		if err != nil {
			t.Fatal(err)
		}
		if len(techniques) != 1 {
			t.Fatalf("%s: techniques = %+v, want the static-hygiene technique", rule, techniques)
		}
	}
	var volatile int
	if err := db.SQL().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM loop_memory_findings WHERE indicator LIKE '%Elevated unbacked execute%'`).Scan(&volatile); err != nil {
		t.Fatal(err)
	}
	if volatile != 0 {
		t.Fatalf("volatile dynamic finding was recorded %d time(s)", volatile)
	}
}

func TestLoopMemoryRecordsFirstVerifiedCycleAfterBlockedBaseline(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	coverage := &TelemetryStats{Coverage: TelemetryCoverage{Delivered: []string{"etw", "kernel"}}}
	blocked, _ := json.Marshal(cycleSummary{
		Execution:    executionBlocked,
		HighFindings: 2,
		TopFindings: []string{
			"high elastic/malware-prevention-alert Malware Prevention Alert",
			"high pe/entropy .rdata",
		},
		Telemetry: coverage,
	})
	verified := cycleSummary{
		Execution:    executionVerified,
		Mechanism:    "static-hygiene",
		HighFindings: 0,
		Note:         "append .rsrc to the base64 container",
		Telemetry:    coverage,
	}
	e := &evolver{
		cfg:  EvolveConfig{LoopID: "loop-first-verified"},
		db:   db,
		logf: func(logging.Class, string, ...any) {},
	}
	e.cycles = []Cycle{
		{ID: 1, LoopID: "loop-first-verified", Iteration: 1, Execution: executionBlocked, Summary: string(blocked)},
		{ID: 2, LoopID: "loop-first-verified", Iteration: 2, Execution: executionVerified},
	}
	if err := db.SaveEdit(ctx, EditRecord{
		LoopID: "loop-first-verified", Iteration: 2, Module: "loader_windows", File: "build.sh",
		Old: "raw", New: "rsrc", Reason: "append .rsrc to the base64 container",
		Kind: EditKindModel,
	}); err != nil {
		t.Fatal(err)
	}
	e.recordTechniqueMemory(ctx, e.cycles[1], verified, gateExecuting)
	techniques, err := e.memorySearch(ctx, "", "", "", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(techniques) != 1 {
		t.Fatalf("techniques = %+v, want one learned from the blocked baseline", techniques)
	}
	if !strings.Contains(techniques[0].Note, ".rsrc") {
		t.Fatalf("note = %q, want the implementation note", techniques[0].Note)
	}
}

func TestLoopMemoryRecordsBlockedScoreOutcomes(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	coverage := &TelemetryStats{Coverage: TelemetryCoverage{Delivered: []string{"etw"}}}
	baseline := cycleSummary{
		Execution:    executionBlocked,
		MLScore:      0.932,
		HighFindings: 1,
		TopFindings: []string{
			"high elastic/malware-prevention-alert Malware Prevention Alert",
			"high pe/entropy .rdata",
		},
		Telemetry: coverage,
	}
	baselineJSON, _ := json.Marshal(baseline)
	e := &evolver{
		cfg:  EvolveConfig{LoopID: "loop-blocked", Stages: []string{"edr"}},
		db:   db,
		logf: func(logging.Class, string, ...any) {},
	}
	e.cycles = []Cycle{{ID: 1, LoopID: "loop-blocked", Iteration: 1, Execution: executionBlocked, Summary: string(baselineJSON)}}
	e.bestEDR = &e.cycles[0]
	e.bestEDRScore = baseline.MLScore
	e.retainedBaseline = &e.cycles[0]
	if err := db.SaveEdit(ctx, EditRecord{
		LoopID: "loop-blocked", Iteration: 2, Module: "loader_windows", File: "pack.c",
		Old: "raw", New: "b64", Reason: "encode the container", Kind: EditKindModel,
	}); err != nil {
		t.Fatal(err)
	}
	progress := cycleSummary{
		Execution:    executionBlocked,
		MLScore:      0.841,
		Mechanism:    "static-hygiene",
		HighFindings: 1,
		TopFindings: []string{
			"high elastic/malware-prevention-alert Malware Prevention Alert",
		},
		Telemetry: coverage,
	}
	progressJSON, _ := json.Marshal(progress)
	progressCycle := Cycle{ID: 2, LoopID: "loop-blocked", Iteration: 2, Execution: executionBlocked, Findings: 1, TraceID: 2, Summary: string(progressJSON)}
	e.cycles = append(e.cycles, progressCycle)
	e.recordTechniqueMemory(ctx, progressCycle, progress, gateScoreProgress)

	techniques, err := e.memorySearch(ctx, "pe/entropy", "", "", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(techniques) != 1 {
		t.Fatalf("progress techniques = %+v, want the blocked improvement", techniques)
	}
	progressTechnique := techniques[0]
	if progressTechnique.Wins != 1 || progressTechnique.Losses != 0 ||
		progressTechnique.LastExecution != executionBlocked || progressTechnique.LastMLScore != 0.841 {
		t.Fatalf("progress technique = %+v, want one blocked win at 0.841", progressTechnique)
	}
	if !strings.Contains(memoryOutcome(progressTechnique), "blocked endpoint score 0.841") {
		t.Fatalf("outcome = %q, want the endpoint score", memoryOutcome(progressTechnique))
	}
	var evidenceScore float64
	if err := db.SQL().QueryRowContext(ctx,
		`SELECT ml_score FROM loop_memory_evidence WHERE technique_id = ?`, progressTechnique.ID).Scan(&evidenceScore); err != nil {
		t.Fatal(err)
	}
	if evidenceScore != 0.841 {
		t.Fatalf("evidence ml_score = %v, want 0.841", evidenceScore)
	}

	// A later header change moved the endpoint score the wrong way without
	// changing the finding list. It must still be recorded as a loss, or the
	// next planner repeats the change.
	if err := db.SaveEdit(ctx, EditRecord{
		LoopID: "loop-blocked", Iteration: 3, Module: "loader_windows", File: "build.sh",
		Old: "timestamp 0", New: "timestamp real", Reason: "normalize headers", Kind: EditKindModel,
	}); err != nil {
		t.Fatal(err)
	}
	regressed := progress
	regressed.MLScore = 0.963
	regressedJSON, _ := json.Marshal(regressed)
	regressedCycle := Cycle{ID: 3, LoopID: "loop-blocked", Iteration: 3, Execution: executionBlocked, Findings: 1, TraceID: 3, Summary: string(regressedJSON)}
	e.cycles = append(e.cycles, regressedCycle)
	e.bestEDR = &progressCycle
	e.bestEDRScore = progress.MLScore
	e.retainedBaseline = &progressCycle
	e.recordTechniqueMemory(ctx, regressedCycle, regressed, gateScoreRegressed)

	techniques, err = e.memorySearch(ctx, "elastic/malware-prevention-alert", "", "", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(techniques) != 1 {
		t.Fatalf("regression techniques = %+v, want the blocked regression", techniques)
	}
	regressionTechnique := techniques[0]
	if regressionTechnique.Losses != 1 || regressionTechnique.LastMLScore != 0.963 {
		t.Fatalf("regression technique = %+v, want one loss at 0.963", regressionTechnique)
	}
	if outcome := memoryOutcome(regressionTechnique); !strings.Contains(outcome, "1 loss") ||
		!strings.Contains(outcome, "blocked endpoint score 0.963") {
		t.Fatalf("outcome = %q, want a blocked loss", outcome)
	}
}

func TestLoopMemoryRecordsVerifiedEndpointWinWithoutFindingDiff(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	coverage := &TelemetryStats{Coverage: TelemetryCoverage{Delivered: []string{"etw"}}}
	baseline := cycleSummary{
		Execution:    executionBlocked,
		MLScore:      0.841,
		Mechanism:    "static-hygiene",
		HighFindings: 1,
		TopFindings:  []string{"high elastic/malware-prevention-alert Malware Prevention Alert"},
		Telemetry:    coverage,
	}
	baselineJSON, _ := json.Marshal(baseline)
	e := &evolver{
		cfg:     EvolveConfig{LoopID: "loop-verified", Stages: []string{"edr"}},
		db:      db,
		logf:    func(logging.Class, string, ...any) {},
		bestEDR: &Cycle{ID: 1, LoopID: "loop-verified", Iteration: 1, Summary: string(baselineJSON)},
	}
	e.cycles = []Cycle{*e.bestEDR}
	e.retainedBaseline = &e.cycles[0]
	if err := db.SaveEdit(ctx, EditRecord{
		LoopID: "loop-verified", Iteration: 2, Module: "loader_windows", File: "build.sh",
		Old: "timestamp 0", New: "timestamp real", Reason: "normalize identity metadata", Kind: EditKindModel,
	}); err != nil {
		t.Fatal(err)
	}
	verified := baseline
	verified.Execution = executionVerified
	verified.MLScore = 0
	verified.Note = "real timestamp and version resource"
	verifiedJSON, _ := json.Marshal(verified)
	cycle := Cycle{ID: 2, LoopID: "loop-verified", Iteration: 2, Execution: executionVerified, Findings: 1, TraceID: 2, Summary: string(verifiedJSON)}
	e.cycles = append(e.cycles, cycle)
	e.recordTechniqueMemory(ctx, cycle, verified, gateExecuting)

	techniques, err := e.memorySearch(ctx, "elastic/malware-prevention-alert", "", "", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(techniques) != 1 {
		t.Fatalf("verified techniques = %+v, want one recorded win", techniques)
	}
	if techniques[0].Wins != 1 || techniques[0].LastExecution != executionVerified {
		t.Fatalf("verified technique = %+v, want one verified win", techniques[0])
	}
}

// --- linux_loop_test.go ---
const stagerLinuxBuildOptionConfig = `[
  {
    "name": "stager_linux",
    "build": "bash ./build.sh",
    "is_local": true,
    "platform": "Linux",
    "parameters": [
      {"name": "format", "type": "string", "default": "raw", "choices": ["so", "executable", "raw", "packed"]},
      {"name": "agent-pic", "type": "string", "default": ""},
      {"name": "transport", "type": "string", "default": "http", "choices": ["http", "tcp", "udp"]},
      {"name": "unpacker", "type": "string", "default": "rc4", "choices": ["rc4", "lzss"]}
    ]
  }
]`

func TestNormalizeEvolveConfigAcceptsLinuxPayload(t *testing.T) {
	root := t.TempDir()
	moduleDir := filepath.Join(root, "core", "modules", "stager_linux")
	agentDir := filepath.Join(root, "core", "c_agent")
	for _, dir := range []string{moduleDir, agentDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	pic := filepath.Join(t.TempDir(), "agent.bin")
	if err := os.WriteFile(pic, []byte("pic"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := EvolveConfig{
		Module: "stager_linux", ModuleDir: moduleDir, Shellcode: pic,
		StoreRoot: t.TempDir(), Format: "exe",
	}
	if err := normalizeEvolveConfig(&cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Platform != platformLinux || cfg.AgentType != "linux_so" {
		t.Fatalf("platform/type = %q/%q", cfg.Platform, cfg.AgentType)
	}
	if cfg.Format != "executable" || cfg.SMW != "" || cfg.Process != "" || cfg.Inject != "" {
		t.Fatalf("unexpected Windows build state: %+v", cfg)
	}
	if cfg.AgentSourceDir != agentDir {
		t.Fatalf("agent source = %q, want %q", cfg.AgentSourceDir, agentDir)
	}
	for name := range cfg.ProducerDirs {
		mod, ok := def.GetModule(name)
		if !ok || mod == nil || !strings.EqualFold(mod.Platform, platformLinux) {
			t.Fatalf("producers = %v, want only Linux producer modules", cfg.ProducerDirs)
		}
	}
}

func TestNormalizeEvolveConfigRejectsCustomMalasadaPath(t *testing.T) {
	root := t.TempDir()
	moduleDir := filepath.Join(root, "core", "modules", "stager_linux")
	agentDir := filepath.Join(root, "core", "c_agent")
	malasadaDir := filepath.Join(root, "core", "modules", "malasada")
	for _, dir := range []string{moduleDir, agentDir, malasadaDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(malasadaDir, "config.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	pic := filepath.Join(t.TempDir(), "agent.bin")
	if err := os.WriteFile(pic, []byte("pic"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := EvolveConfig{
		Module: "stager_linux", ModuleDir: moduleDir, Shellcode: pic,
		StoreRoot: t.TempDir(), AgentSourceDir: agentDir,
		ProducerDirs: map[string]string{"malasada": filepath.Join(root, "elsewhere")},
		BuildAgent: func(AgentBuildOptions) (*AgentBuildResult, error) {
			return nil, nil
		},
	}
	if err := normalizeEvolveConfig(&cfg); err == nil {
		t.Fatal("a custom malasada path was accepted")
	}
}

func TestLinuxPayloadBuildFlags(t *testing.T) {
	moduleDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(moduleDir, "config.json"), []byte(stagerLinuxBuildOptionConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg: EvolveConfig{
			Module: "stager_linux", ModuleDir: moduleDir, Format: "executable",
		},
		logf: func(logging.Class, string, ...any) {},
	}
	e.initBuildOptions(map[string]string{
		"format": "raw", "agent-pic": "ignored", "transport": "tcp",
		"process": "must-not-pass", "arch": "x64", "shellcode": "ignored",
	})
	flags := e.payloadBuildFlags("/tmp/agent.bin", 1)
	if flags["format"] != "executable" || flags["agent-pic"] != "/tmp/agent.bin" {
		t.Fatalf("host-owned flags = %v", flags)
	}
	if flags["transport"] != "tcp" {
		t.Fatalf("declared option dropped: %v", flags)
	}
	for _, key := range []string{"process", "arch", "shellcode", "output"} {
		if _, ok := flags[key]; ok {
			t.Fatalf("unexpected %s flag: %v", key, flags)
		}
	}
}

const penguinBoxDynamicFixture = `{
  "run": {"run_id":"20261122T120000Z-deadbeef","sha256":"deadbeef","artifact":"/var/lib/penguinbox/uploads/x/payload","payload_pid":0},
  "findings": {"events": [
    {"collector":"tracee","eventName":"execve","timestamp":1763812800.5,"processId":100,"parentProcessId":99,
     "processName":"payload","args":[{"name":"pathname","value":"/payload"}]},
    {"collector":"tracee","eventName":"execve","timestamp":1763812801.5,"processId":101,"parentProcessId":100,
     "processName":"dropper","args":[{"name":"pathname","value":"/tmp/dropper"}]},
    {"collector":"tracee","eventName":"memfd_create","timestamp":1763812802,"processId":100,"parentProcessId":99,
     "processName":"payload","args":[{"name":"name","value":"stub"}]},
    {"collector":"falco","time":"2026-11-22T12:00:03Z","rule":"PenguinBox memfd create","priority":"WARNING",
     "output":"memfd","output_fields":{"proc.pid":100,"proc.ppid":99,"proc.name":"payload","evt.type":"memfd_create"}}
  ]},
  "coverage": {"tracee":{"events":3},"falco":{"alerts":1},"expected":["tracee","falco"]}
}`

func TestPenguinBoxDynamicParsesTraceeAndFalco(t *testing.T) {
	parsed, ok, err := parsePenguinBoxDynamic([]byte(penguinBoxDynamicFixture))
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	if parsed.Platform != platformLinux || parsed.PayloadPID != 100 || parsed.PayloadImage != "/payload" {
		t.Fatalf("payload identity = %+v", parsed)
	}
	if len(parsed.Events) != 4 {
		t.Fatalf("events = %d", len(parsed.Events))
	}
	if !containsFold(parsed.Coverage.Delivered, "tracee") || !containsFold(parsed.Coverage.Delivered, "falco") {
		t.Fatalf("coverage = %+v", parsed.Coverage)
	}
}

func TestPenguinBoxPayloadIdentityUsesGuestPID(t *testing.T) {
	events := []telemetryEvent{
		{PID: 999, Event: "sched_process_exec", Process: "unrelated", Image: "/unrelated", Category: "process", Operation: "create"},
		{PID: 42, Event: "sched_process_exec", Process: "payload", Image: "/payload", Category: "process", Operation: "create"},
	}
	pid, image := penguinBoxPayloadIdentity(events, penguinBoxHostPIDMap([]any{
		map[string]any{"eventName": "sched_process_exec", "processId": float64(999), "hostProcessId": float64(999)},
		map[string]any{"eventName": "sched_process_exec", "processId": float64(42), "hostProcessId": float64(999)},
	})[999])
	if pid != 42 || image != "/payload" {
		t.Fatalf("identity = %d %q, want 42 /payload", pid, image)
	}
}

func TestPenguinBoxDynamicCapsEvents(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"run":{"run_id":"cap-test"},"findings":{"events":[`)
	for i := 0; i <= maxTelemetryEvents; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"eventName":"openat","eventId":%d,"processId":42}`, i)
	}
	b.WriteString(`]}}`)
	_, ok, err := parsePenguinBoxDynamic([]byte(b.String()))
	if !ok {
		t.Fatal("expected PenguinBox dynamic format to be recognized")
	}
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("parsePenguinBoxDynamic err = %v, want event cap error", err)
	}
}

func TestTraceeArgIntRejectsInt64Overflow(t *testing.T) {
	if got := traceeArgInt(map[string]any{"size": "0x7fffffffffffffff"}, "size"); got != 0x7fffffffffffffff {
		t.Fatalf("max int64 = %d, want %d", got, int64(0x7fffffffffffffff))
	}
	if got := traceeArgInt(map[string]any{"size": "0x8000000000000000"}, "size"); got != 0 {
		t.Fatalf("overflow uint64 = %d, want 0", got)
	}
}

func TestLabTelemetryV1UsesOneEnvelope(t *testing.T) {
	payload := []byte(`{
  "schema":"emp3r0r.telemetry/v1","lab":"lab-box","platform":"linux",
  "run":{"id":"run-1","artifact":"/payload","payload_pid":42,"payload_image":"/payload"},
  "coverage":{"delivered":["sensor-a"],"expected":["sensor-a"]},
  "events":[
    {"timestamp":"2026-11-22T04:00:00Z","sensor":"sensor-a","event":"exec","category":"process","operation":"create","pid":42,"ppid":1,"process":"payload","path":"/payload"},
    {"timestamp":"2026-11-22T04:00:01Z","sensor":"sensor-a","event":"connect","category":"network","operation":"connect","pid":42,"dst_addr":"10.0.0.1","dst_port":443}
  ]
}`)
	parsed, err := parseTelemetry(payload, "")
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Platform != platformLinux || parsed.Source != "lab-box" || parsed.PayloadPID != 42 || len(parsed.Events) != 2 {
		t.Fatalf("parsed = platform %q source %q pid %d events %d", parsed.Platform, parsed.Source, parsed.PayloadPID, len(parsed.Events))
	}
	if parsed.Events[0].Category != "process" || parsed.Events[1].DstAddr != "10.0.0.1" || parsed.Events[1].DstPort != 443 {
		t.Fatalf("events = %+v", parsed.Events)
	}
}

func TestTraceeSocketClassification(t *testing.T) {
	unixEvent := normalizeTraceeEvent(map[string]any{
		"eventName": "security_socket_connect",
		"args": []any{map[string]any{
			"name":  "remote_addr",
			"value": map[string]any{"sa_family": "AF_UNIX", "sun_path": "/var/run/nscd/socket"},
		}},
	})
	if unixEvent.Category != "ipc" || unixEvent.DstAddr != "/var/run/nscd/socket" {
		t.Fatalf("AF_UNIX event = category %q addr %q", unixEvent.Category, unixEvent.DstAddr)
	}
	inetEvent := normalizeTraceeEvent(map[string]any{
		"eventName": "security_socket_connect",
		"args": []any{map[string]any{
			"name": "remote_addr",
			"value": map[string]any{
				"sa_family": "AF_INET", "sin_addr": "10.0.2.2", "sin_port": float64(18080),
			},
		}},
	})
	if inetEvent.Category != "network" || inetEvent.DstAddr != "10.0.2.2" || inetEvent.DstPort != 18080 {
		t.Fatalf("AF_INET event = category %q addr %q port %d", inetEvent.Category, inetEvent.DstAddr, inetEvent.DstPort)
	}
}

func TestPenguinBoxSandboxFindings(t *testing.T) {
	db := openTestTelemetry(t)
	trace, err := db.ImportSandbox(context.Background(), SandboxResults{
		Dynamic: json.RawMessage(penguinBoxDynamicFixture),
	}, ImportOptions{RunID: "linux-run", Module: "stager_linux", Platform: platformLinux, Source: "sandbox"})
	if err != nil {
		t.Fatal(err)
	}
	if trace.Platform != platformLinux {
		t.Fatalf("trace platform = %q", trace.Platform)
	}
	findings, err := db.Findings(context.Background(), trace.ID)
	if err != nil {
		t.Fatal(err)
	}
	rules := findingRules(findings)
	if rules["falco/PenguinBox memfd create"].Severity == "" {
		t.Fatalf("Falco finding missing: %+v", rules)
	}
	if rules["telemetry/memfd"].Severity != "high" {
		t.Fatalf("memfd finding = %+v", rules["telemetry/memfd"])
	}
	if rules["telemetry/writable-exec"].Severity != "high" {
		t.Fatalf("writable exec finding = %+v", rules["telemetry/writable-exec"])
	}
}

func TestBuildFeedbackIndexesAgentSource(t *testing.T) {
	moduleDir := t.TempDir()
	agentDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(moduleDir, "stager.c"), []byte("int main(void) { return 0; }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(agentDir, "syscalls.c"), []byte("int f(void) { return memfd_create(\"x\", 0); }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := Run{
		ID: "stager_linux-test", Module: "stager_linux",
		Plan: Plan{
			Module: "stager_linux", ModuleDir: moduleDir,
			AgentSourceDir: agentDir,
			Artifact:       Artifact{Name: "stager"},
		},
		Telemetry: &TelemetryRun{Findings: []Finding{{
			Rule: "telemetry/memfd", Indicator: "memfd_create", Severity: "high",
		}}},
	}
	feedback := BuildFeedback(run)
	if len(feedback.Findings) != 1 || len(feedback.Findings[0].Sources) == 0 {
		t.Fatalf("finding was not mapped: %+v", feedback.Findings)
	}
	if !strings.HasPrefix(feedback.Findings[0].Sources[0].File, "c_agent/") &&
		!strings.HasPrefix(feedback.Findings[0].Sources[0].File, filepath.Base(agentDir)+"/") {
		t.Fatalf("source file = %q", feedback.Findings[0].Sources[0].File)
	}
}

func TestLinuxSourceRootsAndTools(t *testing.T) {
	root := t.TempDir()
	moduleDir := filepath.Join(root, "core", "modules", "stager_linux")
	agentDir := filepath.Join(root, "core", "c_agent")
	for _, dir := range []string{moduleDir, agentDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	e := &evolver{
		cfg: EvolveConfig{
			Module: "stager_linux", ModuleDir: moduleDir, AgentSourceDir: agentDir,
			Platform: platformLinux,
		},
		guest: newGuestSSHUnchecked(GuestSSHConfig{Platform: platformLinux, Host: "127.0.0.1", Port: 2223, User: "penguinbox"}),
		logf:  func(logging.Class, string, ...any) {},
	}
	e.roots = e.sourceRoots()
	if _, err := e.roots.Pick("c_agent"); err != nil {
		t.Fatalf("c_agent root: %v", err)
	}
	editor := map[string]bool{}
	for _, candidate := range e.toolsFor(roleEditor) {
		editor[candidate.Name()] = true
	}
	if !editor["BuildShellcode"] {
		t.Fatal("Linux editor must be able to run the malasada producer")
	}
	debugger := map[string]bool{}
	for _, candidate := range e.toolsFor(roleDebugger) {
		debugger[candidate.Name()] = true
	}
	if debugger["RunModule"] {
		t.Fatalf("Linux debugger registered the Windows module runner: %v", debugger)
	}
	if !debugger["GuestSSH"] || !debugger["GuestSFTP"] {
		t.Fatalf("Linux debugger did not register guest file tools: %v", debugger)
	}
}

func TestFalcoCategoryUsesEventType(t *testing.T) {
	cases := []struct {
		rule, evtType, path string
		category, operation string
	}{
		{"Example executable memory", "mprotect", "", "memory", "protect"},
		{"Example connection from writable executable", "connect", "", "network", "connect"},
		{"Example process memory write", "openat", "/proc/42/mem", "memory", "write"},
		{"Example process map read", "openat", "/proc/self/maps", "memory", "map"},
		{"Example bpf load", "bpf", "", "kernel", "module"},
		{"Example namespace change", "unshare", "", "namespace", "change"},
		{"Example shell", "execveat", "", "process", "create"},
	}
	for _, test := range cases {
		category, operation := falcoCategory(test.rule, test.evtType, test.path)
		if category != test.category || operation != test.operation {
			t.Fatalf("%q %q: got %s/%s, want %s/%s", test.rule, test.evtType, category, operation, test.category, test.operation)
		}
	}
}

func TestDedupeFindingsMergesFalcoSources(t *testing.T) {
	findings := []Finding{
		{Rule: "Example EDR rule", Indicator: "Example EDR rule", Severity: "medium", Tool: "falco"},
		{Rule: "falco/Example EDR rule", Indicator: "Example EDR rule", Severity: "high", Tool: "telemetry"},
		{Rule: "telemetry/example", Indicator: "example", Severity: "medium", Tool: "telemetry"},
	}
	got := dedupeFindings(findings)
	if len(got) != 2 {
		t.Fatalf("deduped findings = %+v", got)
	}
	if got[0].Rule != "falco/Example EDR rule" || got[0].Severity != "high" {
		t.Fatalf("kept finding = %+v, want the higher-severity falco source", got[0])
	}
}

// --- lab_test.go ---
func TestDefaultSandboxURLForPlatform(t *testing.T) {
	t.Setenv("EMP3R0R_DETECTION_SANDBOX", "")
	if got := DefaultSandboxURLForPlatform("linux"); got != DefaultLinuxSandboxURL {
		t.Fatalf("linux default = %q", got)
	}
	if got := DefaultSandboxURLForPlatform("windows"); got != DefaultSandboxURL {
		t.Fatalf("windows default = %q", got)
	}
	t.Setenv("EMP3R0R_DETECTION_SANDBOX", "http://127.0.0.1:1999")
	if got := DefaultSandboxURLForPlatform("linux"); got != "http://127.0.0.1:1999" {
		t.Fatalf("environment override = %q", got)
	}
}

// --- rawbound_test.go ---
// TestTrimRawKeepsAnalyzerFindings pins the cycle 20 failure: a dynamic result
// over the persistence bound was replaced with a note, so every analyzer
// finding of that cycle disappeared from the feedback.
func TestTrimRawKeepsAnalyzerFindings(t *testing.T) {
	padding := strings.Repeat("e", 4096)
	noise := make([]any, 2000)
	for i := range noise {
		noise[i] = map[string]any{
			"timestamp": "2026-12-08T00:00:00Z",
			"provider":  "Microsoft-Windows-Kernel-Memory",
			"message":   padding,
			"data":      map[string]any{"raw": padding},
		}
	}
	raw, err := json.Marshal(map[string]any{
		"moneta": map[string]any{"findings": map[string]any{
			"memory_regions": []any{map[string]any{
				"base":        "0x1c910000",
				"size":        0x65000,
				"state":       "MEM_PRIVATE",
				"description": "modified code",
			}},
		}},
		"hsb":    map[string]any{"findings": map[string]any{"findings": []any{}}},
		"rededr": map[string]any{"events": noise},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) <= maxStageResultBytes {
		t.Fatalf("fixture is %d bytes, want over the %d bound", len(raw), maxStageResultBytes)
	}

	trimmed := trimRaw(raw)
	if len(trimmed) > maxStageResultBytes {
		t.Fatalf("trimmed result is %d bytes, still over the bound", len(trimmed))
	}
	findings := parseDynamicResults(trimmed)
	found := false
	for _, finding := range findings {
		if finding.Rule == "moneta/modified-code" && finding.RegionSize == 0x65000 &&
			finding.RegionBase == "1c910000" {
			found = true
		}
	}
	if !found {
		t.Fatalf("trimRaw dropped the analyzer findings: %+v", findings)
	}
}

func TestTrimRawPreservesPeSieveRawOutputPast1KB(t *testing.T) {
	padding := strings.Repeat("e", 4096)
	noise := make([]any, 2000)
	for i := range noise {
		noise[i] = map[string]any{"message": padding}
	}
	peSieveRaw := strings.Repeat("[*] Scanning module...\n", 110) +
		"[*] Dumped module to: C:\\LitterBox\\Scanners\\PE-Sieve\\analysis\\process_6828\\240012e0000.shc as VIRTUAL\n" +
		"[*] Dumped module to: C:\\LitterBox\\Scanners\\PE-Sieve\\analysis\\process_6828\\24003772000.shc as VIRTUAL\n"
	raw, err := json.Marshal(map[string]any{
		"pe_sieve": map[string]any{"findings": map[string]any{
			"implanted_shc": 2,
			"raw_output":    peSieveRaw,
		}},
		"rededr": map[string]any{"findings": map[string]any{"events": noise}},
	})
	if err != nil {
		t.Fatal(err)
	}
	trimmed := trimRaw(raw)
	if len(trimmed) > maxStageResultBytes {
		t.Fatalf("trimmed result is %d bytes, still over %d", len(trimmed), maxStageResultBytes)
	}
	findings := parseDynamicResults(trimmed)
	if len(findings) != 2 {
		t.Fatalf("pe_sieve findings after TrimRaw = %+v, want 2 region-attributed findings", findings)
	}
	if findings[0].RegionBase != "240012e0000" || findings[1].RegionBase != "24003772000" {
		t.Fatalf("pe_sieve bases = (%q, %q), want (240012e0000, 24003772000)", findings[0].RegionBase, findings[1].RegionBase)
	}
}

func TestTrimRawLosslessDropRedEdrInResultsEnvelopeAndPreservesLargeInts(t *testing.T) {
	padding := strings.Repeat("e", 4096)
	noise := make([]any, 2000)
	for i := range noise {
		noise[i] = map[string]any{"message": padding}
	}
	// >64 KiB raw_output with the dumped regions at the tail, plus a large 64-bit
	// region_decimal inside a results-wrapped payload alongside bulky rededr.
	peSieveRaw := strings.Repeat("[*] Scanning module...\n", 3200) +
		"[*] Dumped module to: C:\\LitterBox\\Scanners\\PE-Sieve\\analysis\\process_6828\\240012e0000.shc as VIRTUAL\n"
	raw, err := json.Marshal(map[string]any{
		"status": "completed",
		"results": map[string]any{
			"pe_sieve": map[string]any{"findings": map[string]any{
				"implanted_shc": 1,
				"raw_output":    peSieveRaw,
			}},
			"patriot": map[string]any{"findings": map[string]any{
				"findings": []any{map[string]any{
					"type":    "peIntegrity",
					"level":   "suspect",
					"details": "Numeric-only region address",
					"parsed_details": map[string]any{
						"region_decimal": uint64(2613820592128),
					},
				}},
			}},
			"rededr": map[string]any{"findings": map[string]any{"events": noise}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	trimmed := trimRaw(raw)
	if len(trimmed) > maxStageResultBytes {
		t.Fatalf("trimmed result is %d bytes, still over %d", len(trimmed), maxStageResultBytes)
	}
	if !strings.Contains(string(trimmed), "2613820592128") {
		t.Fatalf("TrimRaw degraded 64-bit integer precision: %s", string(trimmed)[:min(len(trimmed), 400)])
	}
	findings := parseDynamicResults(trimmed)
	var sawPeSieve, sawPatriot bool
	for _, f := range findings {
		if f.Tool == "pe_sieve" && f.RegionBase == "240012e0000" {
			sawPeSieve = true
		}
		if f.Tool == "patriot" && f.RegionBase == "26093d91000" {
			sawPatriot = true
		}
	}
	if !sawPeSieve || !sawPatriot {
		t.Fatalf("expected lossless pe_sieve (>64KiB raw_output) and patriot (region_decimal) after TrimRaw, got %+v", findings)
	}
}

// TestTrimRawLeavesSmallResultsAlone keeps the bound from touching a result
// that already fits.
func TestTrimRawLeavesSmallResultsAlone(t *testing.T) {
	raw := json.RawMessage(`{"moneta":{"findings":{"findings":[]}}}`)
	if got := trimRaw(raw); string(got) != string(raw) {
		t.Fatalf("small result was rewritten: %s", got)
	}
}

// TestTrimRawNotesUnparseable keeps the note for a document that cannot be
// decoded, so a pathological result still cannot be persisted whole.
func TestTrimRawNotesUnparseable(t *testing.T) {
	raw := make([]byte, maxStageResultBytes+1)
	for i := range raw {
		raw[i] = 'x'
	}
	trimmed := trimRaw(raw)
	if len(trimmed) > 1024 {
		t.Fatalf("unparseable result was persisted: %d bytes", len(trimmed))
	}
	var note map[string]any
	if err := json.Unmarshal(trimmed, &note); err != nil {
		t.Fatalf("note is not JSON: %v", err)
	}
	if note["truncated"] != true || int(note["original_bytes"].(float64)) != len(raw) {
		t.Fatalf("note = %v", note)
	}
}

// --- static_hygiene_test.go ---
func TestParseInfoStaticHygiene(t *testing.T) {
	raw := json.RawMessage(`{
		"pe_info": {
			"checksum_info": {
				"is_valid": false,
				"needs_update": true,
				"stored_checksum": "0x0",
				"calculated_checksum": "0x92d8ef"
			},
			"detection_notes": [
				"Invalid PE checksum - Common in modified/packed files (~83% correlation with malware)",
				"Non-standard PE sections detected - May trigger static analysis",
				"Process injection capabilities detected"
			],
			"sections": [{"name": ".rdata", "entropy": 8.0}],
			"suspicious_imports": [{"function": "GetProcAddress", "dll": "kernel32.dll"}]
		}
	}`)
	findings := parseInfo(raw)
	want := map[string]string{
		"pe/checksum":  "medium",
		"pe/sections":  "medium",
		"pe/injection": "medium",
		"pe/entropy":   "medium",
		"pe/import":    "low",
	}
	got := map[string]Finding{}
	for _, finding := range findings {
		if finding.Stage != StageStatic {
			t.Fatalf("%s stage = %q, want static", finding.Rule, finding.Stage)
		}
		if finding.Tool != "pe-info" {
			t.Fatalf("%s tool = %q, want pe-info", finding.Rule, finding.Tool)
		}
		got[finding.Rule] = finding
	}
	for rule, severity := range want {
		finding, ok := got[rule]
		if !ok {
			t.Fatalf("missing %s finding: %+v", rule, findings)
		}
		if finding.Severity != severity {
			t.Fatalf("%s severity = %q, want %q", rule, finding.Severity, severity)
		}
	}
	if detail := got["pe/checksum"].Detail; !strings.Contains(detail, "0x0") || !strings.Contains(detail, "0x92d8ef") {
		t.Fatalf("checksum detail = %q", detail)
	}
	if got["pe/checksum"].SourceHint != "OUTPUT_ABS" {
		t.Fatalf("checksum source hint = %q", got["pe/checksum"].SourceHint)
	}
}

func TestParseInfoGoRustChecksumAndHexFormatting(t *testing.T) {
	goRaw := json.RawMessage(`{
		"pe_info": {
			"build_with": "go",
			"checksum_info": {
				"is_valid": false,
				"needs_update": true,
				"stored_checksum": "0x0",
				"calculated_checksum": "0x1234"
			},
			"detection_notes": [
				"PE checksum mismatch detected",
				"Non-standard PE sections detected"
			]
		}
	}`)
	for _, f := range parseInfo(goRaw) {
		if f.Rule == "pe/checksum" {
			t.Fatalf("Go build emitted pe/checksum from checksum_info or detection_notes: %+v", f)
		}
	}

	hexFmtRaw := json.RawMessage(`{
		"pe_info": {
			"checksum_info": {
				"stored_checksum": "0x0001a2b3",
				"calculated_checksum": "0x1A2B3"
			}
		}
	}`)
	for _, f := range parseInfo(hexFmtRaw) {
		if f.Rule == "pe/checksum" {
			t.Fatalf("equivalent hex checksums emitted pe/checksum: %+v", f)
		}
	}
}

func TestParseInfoRejectsMalformedHygiene(t *testing.T) {
	raw := json.RawMessage(`{
		"pe_info": {
			"checksum_info": "not-an-object",
			"detection_notes": [123, null, {"x": 1}, "Invalid PE checksum"],
			"sections": [null, {"name": 42, "entropy": "8.0"}, {"name": ".rdata", "entropy": 8.0}],
			"suspicious_imports": [null, {"function": 42, "dll": null}]
		}
	}`)
	findings := parseInfo(raw)
	if len(findings) == 0 {
		t.Fatal("expected the valid note and section to survive")
	}
	for _, finding := range findings {
		if finding.Stage != StageStatic {
			t.Fatalf("%s stage = %q", finding.Rule, finding.Stage)
		}
		if finding.Indicator == "42" {
			t.Fatalf("numeric function was accepted as an import: %+v", finding)
		}
	}
}

func TestBuildFeedbackParsesPEAndDefenderRiskFactors(t *testing.T) {
	run := Run{
		ID: "risk-only",
		Risk: Risk{Factors: []string{
			"PE checksum mismatch observed",
			"Non-standard PE sections detected",
			"Process injection capabilities detected",
			"Dynamic: Critical: Microsoft Defender flagged the binary at runtime (5 threat verdicts)",
		}},
	}
	feedback := BuildFeedback(run)
	if feedback.Findings == nil {
		t.Fatal("no findings parsed from risk factors")
	}
	assertFindingRule(t, feedback.Findings, "pe/checksum", StageStatic, "medium")
	assertFindingRule(t, feedback.Findings, "pe/sections", StageStatic, "medium")
	assertFindingRule(t, feedback.Findings, "pe/injection", StageStatic, "medium")
	verdict := assertFindingRule(t, feedback.Findings, "defender/verdict", StageTelemetry, "critical")
	if !strings.Contains(verdict.Detail, "5 threat verdicts") {
		t.Fatalf("verdict detail = %q", verdict.Detail)
	}
	counts := countFindings(feedback.Findings)
	if counts.Static != 3 {
		t.Fatalf("static count = %d, want 3: %+v", counts.Static, feedback.Findings)
	}
}

func TestPEInfoChecksumMapsToBuildScript(t *testing.T) {
	dir := t.TempDir()
	build := "#!/bin/sh\ncp \"$BUILT\" \"$OUTPUT_ABS\"\n"
	if err := os.WriteFile(filepath.Join(dir, "build.sh"), []byte(build), 0o600); err != nil {
		t.Fatal(err)
	}
	run := Run{
		ID:   "checksum-source",
		Plan: Plan{ModuleDir: dir},
		Info: json.RawMessage(`{"pe_info":{"checksum_info":{"is_valid":false,"stored_checksum":"0x0","calculated_checksum":"0x92d8ef"}}}`),
	}
	feedback := BuildFeedback(run)
	finding := assertFindingRule(t, feedback.Findings, "pe/checksum", StageStatic, "medium")
	if len(finding.Sources) == 0 || finding.Sources[0].File != "build.sh" {
		t.Fatalf("checksum sources = %+v", finding.Sources)
	}
	for _, edit := range feedback.SourceEdits {
		if strings.Contains(edit.Action, "PE checksum") {
			return
		}
	}
	t.Fatalf("no checksum source edit in %+v", feedback.SourceEdits)
}

func TestParseStaticTagsStage(t *testing.T) {
	findings := parseStatic(json.RawMessage(`{"yara":{"matches":[{"rule":"TestRule","strings":[]}]}}`))
	if len(findings) != 1 {
		t.Fatalf("findings = %+v", findings)
	}
	if findings[0].Stage != StageStatic {
		t.Fatalf("stage = %q, want static", findings[0].Stage)
	}
}

func TestDefenderSummaryVerdicts(t *testing.T) {
	raw := json.RawMessage(`{
		"findings": {
			"defender_events": [
				{"event":"Behavior Monitoring BmDetection","event_id":42,"is_threat":true,"provider":"antimalware_engine","scan_target":"C:\\\\lab\\\\payload.exe","time":134395611386428221,"verdict":"HIT"},
				{"event":"Behavior Monitoring BmDetection","event_id":43,"is_threat":true,"provider":"antimalware_engine","time":134395611386428222,"verdict":"unsupported"},
				{"event":"Behavior Monitoring BmClean","event_id":44,"is_threat":false,"provider":"antimalware_engine","verdict":null}
			]
		}
	}`)
	parsed, err := parseTelemetry(raw, "rededr")
	if err != nil {
		t.Fatal(err)
	}
	verdicts := 0
	sawHit := false
	for _, event := range parsed.Events {
		if event.Category != "defender" || event.Signal != "verdict" {
			continue
		}
		verdicts++
		if event.Severity != "critical" {
			t.Fatalf("verdict severity = %q", event.Severity)
		}
		if strings.Contains(event.Event, "HIT") {
			sawHit = true
		}
	}
	if verdicts != 1 {
		t.Fatalf("verdict events = %d, want 1 real HIT: %+v", verdicts, parsed.Events)
	}
	if !sawHit {
		t.Fatalf("HIT verdict missing: %+v", parsed.Events)
	}
}

func TestDefenderSummaryCapsEvents(t *testing.T) {
	events := make([]any, maxDefenderSummaryEvents*2)
	for i := range events {
		events[i] = map[string]any{
			"event":     fmt.Sprintf("Behavior Monitoring E%d", i),
			"is_threat": true,
			"verdict":   "HIT",
		}
	}
	raw, err := json.Marshal(map[string]any{"findings": map[string]any{"defender_events": events}})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseTelemetry(raw, "rededr")
	if err != nil {
		t.Fatal(err)
	}
	verdicts := 0
	for _, event := range parsed.Events {
		if event.Category == "defender" && event.Signal == "verdict" {
			verdicts++
		}
	}
	if verdicts > maxDefenderSummaryEvents {
		t.Fatalf("verdict events = %d, cap is %d", verdicts, maxDefenderSummaryEvents)
	}
	if verdicts == 0 {
		t.Fatal("no verdict events survived the cap")
	}
}

func TestStaticFindingCounts(t *testing.T) {
	findings := []Finding{
		{Stage: StageStatic, Severity: "medium", Rule: "pe/checksum", Indicator: "PE checksum"},
		{Stage: StageStatic, Severity: "high", Rule: "yara", Indicator: "TestRule"},
		{Stage: StageTelemetry, Severity: "critical", Rule: "defender/verdict", Indicator: "Defender threat verdict"},
	}
	counts := countFindings(findings)
	if counts.Static != 2 || counts.High != 2 || counts.Medium != 1 || counts.Total != 3 {
		t.Fatalf("counts = %+v", counts)
	}
	if counts.DetectionHigh != 1 || counts.HygieneHigh != 1 || counts.HygieneMedium != 1 || counts.HygieneStatic != 2 || counts.StableTotal != 3 {
		t.Fatalf("split counts = %+v", counts)
	}
}

func TestCountFindingsSeparatesContext(t *testing.T) {
	findings := []Finding{
		{Stage: StageTelemetry, Tool: "telemetry", Severity: "critical", Rule: "defender/verdict", Indicator: "Defender threat verdict"},
		{Stage: StageStatic, Tool: "pe-info", Severity: "high", Rule: "pe/entropy", Indicator: ".rdata"},
		{Stage: StageStatic, Tool: "stringnalyzer", Severity: "medium", Indicator: ".rUJzD"},
		{Stage: StageTelemetry, Tool: "telemetry", Severity: "low", Rule: "telemetry/coverage", Indicator: "missing analyzer"},
	}
	counts := countFindings(findings)
	if counts.High != 2 || counts.Medium != 1 || counts.Static != 2 || counts.Total != 4 {
		t.Fatalf("raw counts = %+v", counts)
	}
	if counts.DetectionHigh != 1 || counts.HygieneHigh != 1 || counts.HygieneStatic != 1 || counts.StableTotal != 2 {
		t.Fatalf("split counts = %+v", counts)
	}
}

func TestReportDoesNotClaimNoStaticWhenStaticExists(t *testing.T) {
	summary, err := json.Marshal(cycleSummary{
		Execution:      executionVerified,
		MediumFindings: 1,
		StaticFindings: 1,
		TopFindings:    []string{"medium pe/checksum PE checksum"},
	})
	if err != nil {
		t.Fatal(err)
	}
	cycles := []Cycle{{
		Iteration:  1,
		PayloadKey: "sha256:static",
		Execution:  executionVerified,
		Summary:    string(summary),
	}}
	report := RenderLoopReport(map[string]any{"loop_id": "loop-static"}, cycles, nil)
	if strings.Contains(report, "No static YARA/CheckPlz/Stringnalyzer signature finding was recorded") {
		t.Fatalf("report claimed no static finding while static count is non-zero:\n%s", report)
	}
}

func TestHygieneSummaryKeepsStableStaticFindings(t *testing.T) {
	findings := []Finding{
		{
			Stage: StageStatic, Tool: "pe-info", Severity: "medium", Rule: "pe/checksum",
			Indicator: "PE checksum", Detail: "stored checksum 0x0, calculated 0x92d8ef",
			Sources: []SourceLocation{{File: "build.sh", Line: 12}},
		},
		{Stage: StageStatic, Tool: "pe-info", Severity: "high", Rule: "pe/entropy", Indicator: ".rdata"},
		{Stage: StageStatic, Tool: "stringnalyzer", Severity: "medium", Indicator: ".rUJzD"},
		{Stage: StageStatic, Tool: "stringnalyzer", Severity: "low", Indicator: "low-fragment"},
		{Stage: StageTelemetry, Tool: "defender", Severity: "critical", Rule: "defender/verdict", Indicator: "Defender threat verdict"},
	}
	items := hygieneSummary(findings)
	if len(items) != 3 {
		t.Fatalf("hygiene items = %+v, want checksum, entropy, and the medium scanner row", items)
	}
	if items[0].Rule != "pe/checksum" || items[0].Source != "build.sh:12" {
		t.Fatalf("checksum item = %+v", items[0])
	}
	if items[1].Rule != "pe/entropy" || items[1].Indicator != ".rdata" {
		t.Fatalf("entropy item = %+v", items[1])
	}
	if items[2].Indicator != ".rUJzD" {
		t.Fatalf("medium scanner item = %+v", items[2])
	}
	for _, item := range items {
		if item.Indicator == "low-fragment" {
			t.Fatalf("low scanner fragment entered the backlog: %+v", items)
		}
	}
	if line := formatHygiene(items[0]); !strings.Contains(line, "pe/checksum") || !strings.Contains(line, "build.sh:12") {
		t.Fatalf("formatted hygiene = %q", line)
	}
}

func TestHygieneBacklogPrefersLastExecutingPayload(t *testing.T) {
	good, _ := json.Marshal(cycleSummary{Hygiene: []hygieneFinding{{Rule: "pe/checksum", Indicator: "PE checksum"}}})
	bad, _ := json.Marshal(cycleSummary{Hygiene: []hygieneFinding{{Rule: "pe/entropy", Indicator: ".zdata"}}})
	e := &evolver{
		last:          &Cycle{Summary: string(bad)},
		lastExecuting: &Cycle{Summary: string(good)},
	}
	lines := e.hygieneLines()
	if len(lines) != 1 || !strings.Contains(lines[0], "pe/checksum") {
		t.Fatalf("hygiene backlog = %+v, want the last executing payload", lines)
	}
}

func TestRenderLoopReportShowsHygieneBacklog(t *testing.T) {
	first, _ := json.Marshal(cycleSummary{
		Execution:      executionVerified,
		StaticFindings: 2,
		Hygiene: []hygieneFinding{
			{Rule: "pe/checksum", Indicator: "PE checksum", Severity: "medium", Source: "build.sh:12"},
			{Rule: "pe/entropy", Indicator: ".rdata", Severity: "high"},
		},
	})
	final, _ := json.Marshal(cycleSummary{
		Execution:      executionVerified,
		StaticFindings: 1,
		Hygiene:        []hygieneFinding{{Rule: "pe/entropy", Indicator: ".rdata", Severity: "high"}},
	})
	cycles := []Cycle{
		{Iteration: 1, PayloadKey: "sha256:first", Execution: executionVerified, Summary: string(first)},
		{Iteration: 2, PayloadKey: "sha256:final", Execution: executionVerified, Summary: string(final)},
	}
	report := RenderLoopReport(map[string]any{"loop_id": "loop-hygiene"}, cycles, nil)
	for _, want := range []string{
		"## Static hygiene",
		"`pe/checksum PE checksum`",
		"not in final payload",
		"`pe/entropy .rdata`",
		"present",
	} {
		if !strings.Contains(report, want) {
			t.Fatalf("report missing %q:\n%s", want, report)
		}
	}
	summary := RenderLoopSummary(map[string]any{"loop_id": "loop-hygiene"}, cycles, nil)
	if !strings.Contains(summary, "| Static hygiene | 1 open |") {
		t.Fatalf("summary missing hygiene count:\n%s", summary)
	}
}

func assertFindingRule(t *testing.T, findings []Finding, rule string, stage StageKind, severity string) Finding {
	t.Helper()
	for _, finding := range findings {
		if finding.Rule != rule {
			continue
		}
		if finding.Stage != stage {
			t.Fatalf("%s stage = %q, want %q", rule, finding.Stage, stage)
		}
		if finding.Severity != severity {
			t.Fatalf("%s severity = %q, want %q", rule, finding.Severity, severity)
		}
		return finding
	}
	t.Fatalf("missing %s finding: %+v", rule, findings)
	return Finding{}
}

func TestTelemetrySanitizesTargetStrings(t *testing.T) {
	db := openTestTelemetry(t)
	fixture := `[
	 {"type":"process_query","func":"peb","pid":100,
	  "image_path":"C:\\Users\\x\\evil\u001b]0;pwn\u0007.exe"},
	 {"type":"etw","event":"Behavior Monitoring BmDetection",
	  "etw_provider_name":"Microsoft-Antimalware-Engine\u001b[31m","etw_pid":300,
	  "processid":100,"name":"Behavior:Win32/Test\u001b]0;pwn\u0007",
	  "imagepath":"C:\\Users\\x\\evil\u001b[31m.exe","trace_id":9,
	  "event_time":134382680160000000}]`
	trace, err := db.Import(context.Background(), []byte(fixture), ImportOptions{Path: "telemetry\x1b]0;pwn\x07.json"})
	if err != nil {
		t.Fatal(err)
	}
	for provider := range trace.Coverage.Providers {
		if strings.ContainsRune(provider, '\x1b') {
			t.Fatalf("coverage provider still contains ESC: %q", provider)
		}
	}
	findings, err := db.Findings(context.Background(), trace.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) == 0 {
		t.Fatal("no findings")
	}
	for _, finding := range findings {
		if strings.ContainsRune(finding.Indicator, '\x1b') || strings.ContainsRune(finding.Detail, '\x1b') {
			t.Fatalf("finding still contains ESC: %+v", finding)
		}
	}
	result, err := db.Query(context.Background(),
		`SELECT provider, event, path FROM events WHERE category = 'defender'`, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range result.Rows {
		for _, cell := range row {
			if text, ok := cell.(string); ok && strings.ContainsRune(text, '\x1b') {
				t.Fatalf("query cell still contains ESC: %q", text)
			}
		}
	}
	payloads, err := db.ListPayloads(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, payload := range payloads {
		if strings.ContainsRune(payload.Label, '\x1b') || strings.ContainsRune(payload.ArtifactPath, '\x1b') {
			t.Fatalf("payload output still contains ESC: %+v", payload)
		}
	}
	SanitizeTelemetryTrace(&trace)
	if trace.Meta != nil {
		t.Fatalf("trace meta was not dropped: %+v", trace.Meta)
	}
	if strings.ContainsRune(trace.PayloadImage, '\x1b') {
		t.Fatalf("trace payload image still contains ESC: %q", trace.PayloadImage)
	}
}

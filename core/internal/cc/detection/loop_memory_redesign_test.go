package detection

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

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
	defer db.Close()

	// Legacy IDs survive and a new score_model row with the same name can be inserted cleanly.
	var legacyID int64
	if err := db.db.QueryRowContext(ctx, `SELECT id FROM loop_memory_techniques WHERE name = 'trait|legacy' AND score_model = ''`).Scan(&legacyID); err != nil || legacyID != 42 {
		t.Fatalf("legacy technique id = %d err=%v, want 42", legacyID, err)
	}
	if _, err := db.db.ExecContext(ctx, `
		INSERT INTO loop_memory_techniques (mechanism, name, score_model, wins, best_ml_score)
		VALUES ('round-trait', 'trait|legacy', 'endpointpe-v4-model@4.0.74000', 1, 0.72)`); err != nil {
		t.Fatalf("insert versioned technique after v4 migration: %v", err)
	}
	if _, err := db.db.ExecContext(ctx, `
		INSERT INTO loop_memory_combinations (mechanism, module, traits, score_model, wins, best_ml_score)
		VALUES ('static-hygiene', 'loader_windows', '["a","b"]', 'endpointpe-v4-model@4.0.74000', 1, 0.72)`); err != nil {
		t.Fatalf("insert versioned combination after v4 migration: %v", err)
	}
}

func TestLoopMemoryPartitionedByScoreModelAndRanksByNetOutcome(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-model-partition"
	_, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild, nil)
	defer db.Close()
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

	// knownBadCombinations must NOT carry losses from 4.0.73000 into 4.0.74000.
	e.setRoundMechanism("static-hygiene")
	bad, err := e.knownBadCombinations(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(bad) != 0 {
		t.Fatalf("knownBadCombinations leaked 4.0.73000 loss into 4.0.74000: %+v", bad)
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
	defer db.Close()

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
			err := c.validatePlannerPlan(ctx, plannerPlan{
				Action: "test", Mechanism: "pe-image", Technique: tc.technique, EditorBrief: "apply it",
			})
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("validatePlannerPlan(%s) = %v, want substring %q", tc.name, err, tc.wantErr)
			}
		})
	}
	if err := c.validatePlannerPlan(ctx, plannerPlan{
		Action: "test", Mechanism: "pe-image", Technique: "resource-section-mimic", EditorBrief: "add realistic version resource",
	}); err != nil {
		t.Fatalf("genuinely new plan was rejected: %v", err)
	}
}

func TestDuplicateBuildOptionsRejectedOnSameChampion(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-dup-options"
	_, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild, nil)
	defer db.Close()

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
	defer db.Close()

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

	// Insert one blocked-only LoopMemory entry and one verified LoopMemory entry on the current model.
	now := time.Now().UnixMilli()
	if _, err := db.db.ExecContext(ctx, `
		INSERT INTO loop_memory_techniques
			(mechanism, name, score_model, note, samples, wins, losses, neutral, last_execution, last_ml_score, best_ml_score, updated_at)
		VALUES
			('round-trait', 'trait|blocked-tweak', 'endpointpe-v4-model@4.0.74000', 'blocked note', 1, 1, 0, 0, 'blocked', 0.70, 0.70, ?),
			('round-trait', 'trait|verified-bypass', 'endpointpe-v4-model@4.0.74000', 'verified note', 1, 1, 0, 0, 'verified', 0.30, 0.30, ?)`,
		now, now); err != nil {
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

	c := newCoordinator(e, scriptedProvider{answer: `{}`}, "scripted", "")
	// Runtime-only build-flags rejected after 2 option rounds on static ML block.
	if err := c.validatePlannerPlan(ctx, plannerPlan{
		Action: "test", Mechanism: "build-flags", Technique: "smw-off", EditorBrief: "toggle smw=off",
	}); err == nil || !strings.Contains(err.Error(), "runtime-only build-flags") {
		t.Fatalf("runtime-only build-flags = %v, want static ML rejection", err)
	}
	// Container format build-flags still allowed.
	if err := c.validatePlannerPlan(ctx, plannerPlan{
		Action: "test", Mechanism: "build-flags", Technique: "format-dll", EditorBrief: "switch format=dll",
	}); err != nil {
		t.Fatalf("container format build-flags rejected: %v", err)
	}
	// Repeating stalled static-hygiene a 4th consecutive time on deep plateau is rejected.
	if err := c.validatePlannerPlan(ctx, plannerPlan{
		Action: "test", Mechanism: "static-hygiene", Technique: "new-pe-tweak", EditorBrief: "tweak header",
	}); err == nil || !strings.Contains(err.Error(), "plateau guard") {
		t.Fatalf("repeated stalled mechanism = %v, want plateau guard rejection", err)
	}
	// Pivoting to a different mechanism is allowed.
	if err := c.validatePlannerPlan(ctx, plannerPlan{
		Action: "test", Mechanism: "section-map", Technique: "mapped-carrier", EditorBrief: "switch carrier layout",
	}); err != nil {
		t.Fatalf("pivot mechanism rejected: %v", err)
	}
	// Deep plateau allows clean action=stop without forced resume.
	final, err := c.stopPlanFinal(ctx, plannerPlan{
		Action: "stop", Final: map[string]any{"summary": "plateau reached"},
	})
	if err != nil || final == nil {
		t.Fatalf("stopPlanFinal on deep plateau = (%+v, %v), want clean stop", final, err)
	}
}

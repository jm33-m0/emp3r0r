package loopmem

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/telemetry"
)

func newMemoryTestStore(t *testing.T, loopID, module string) (*Store, *telemetry.TelemetryDB) {
	t.Helper()
	db, err := telemetry.OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return &Store{DB: db, Cfg: evolvecore.EvolveConfig{LoopID: loopID, Module: module}}, db
}

func TestRecordTraitOutcomesRecordsFullStackModelAndRule(t *testing.T) {
	ctx := context.Background()
	const loopID, module, scoreModel = "loop-stack-memory", "loader_windows", "endpointpe-v4-model@4.0.74000"
	store, db := newMemoryTestStore(t, loopID, module)
	for _, trait := range []model.Trait{
		{LoopID: loopID, Name: "alpha", Kind: "source-patch", Module: module, Files: []string{"a.c"}, Status: "committed", Round: 1, CommitSHA: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		{LoopID: loopID, Name: "beta", Kind: "source-patch", Module: module, Files: []string{"b.c"}, Status: "committed", Round: 2, CommitSHA: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
	} {
		if _, err := db.SaveTrait(ctx, trait); err != nil {
			t.Fatal(err)
		}
	}
	base := model.ChampionState{
		LoopID: loopID, CommitSHA: "base", Traits: []string{"alpha"}, Measured: true,
		Score: 0.72, ScoreModel: scoreModel, Execution: "blocked",
		Findings: []string{"high elastic/malware-prevention-alert Malware Prevention Alert"},
	}
	if err := db.SetChampion(ctx, base); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"a.c", "b.c"} {
		if err := db.SaveEdit(ctx, telemetry.EditRecord{
			LoopID: loopID, Iteration: 2, Module: module, File: file,
			Old: "old " + file, New: "new " + file, Reason: "edit " + file, Kind: "model",
		}); err != nil {
			t.Fatal(err)
		}
	}
	// The round 2 clean win has no endpoint verdict of its own; its recording
	// must inherit the base model, combine with the carried trait, and keep the
	// detection-rule link from the base champion.
	clean := model.ChampionState{
		LoopID: loopID, CommitSHA: "clean", Candidate: 88, Traits: []string{"alpha", "beta"},
		Measured: true, Execution: "verified",
	}
	if err := db.SetChampion(ctx, clean); err != nil {
		t.Fatal(err)
	}
	store.RecordTraitOutcomes(ctx, model.RoundResult{
		Round: 2, Mechanism: "pe-image", Champion: base,
		Candidates: []model.CandidateResult{{
			Candidate: model.Candidate{LoopID: loopID, ID: 88, Round: 2, Name: "beta", TraitNames: []string{"beta"}, State: "evaluated"},
			Verdict:   model.CandidateVerdictAccepted, Execution: "verified", Verified: true,
			Summary: model.ReplicateSummary{N: 2},
		}},
	})
	combos, err := store.MemoryCombinationSearch(ctx, "elastic/malware-prevention-alert", "", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(combos) != 1 {
		t.Fatalf("combinations = %+v, want full winning stack", combos)
	}
	combo := combos[0]
	if strings.Join(combo.Traits, "+") != "alpha+beta" {
		t.Fatalf("combination traits = %v, want [alpha beta]", combo.Traits)
	}
	if combo.ScoreModel != scoreModel || combo.Wins != 1 || combo.LastExecution != "verified" {
		t.Fatalf("combination = %+v, want model %s, win, verified", combo, scoreModel)
	}
	if combo.Commits["alpha"] != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" || combo.Commits["beta"] != "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" {
		t.Fatalf("combination commits = %v, want both trait commits", combo.Commits)
	}
	techs, err := store.MemorySearch(ctx, "elastic/malware-prevention-alert", "", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	gotBeta := false
	for _, tech := range techs {
		if tech.Name == "trait|beta" && tech.Wins == 1 && tech.LastExecution == "verified" && tech.ScoreModel == scoreModel {
			gotBeta = true
		}
	}
	if !gotBeta {
		t.Fatalf("techniques = %+v, want verified trait|beta on %s linked to the rule", techs, scoreModel)
	}
}

func TestMemorySearchIncludesModelIndependentCleanWins(t *testing.T) {
	ctx := context.Background()
	const loopID, module, active = "loop-blank-model", "loader_windows", "endpointpe-v4-model@4.0.74000"
	store, db := newMemoryTestStore(t, loopID, module)
	if err := db.SetChampion(ctx, model.ChampionState{LoopID: loopID, CommitSHA: "base", Measured: true, Score: 0.8, ScoreModel: active, Execution: "blocked"}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SQL().ExecContext(ctx, `
		INSERT INTO loop_memory_techniques
			(mechanism, name, score_model, wins, samples, last_loop, last_iteration, last_execution, updated_at)
		VALUES('round-trait', 'trait|clean-win', '', 1, 1, ?, 2, 'verified', 1)`, loopID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SQL().ExecContext(ctx, `
		INSERT INTO loop_memory_combinations
			(mechanism, module, traits, score_model, wins, samples, last_loop, last_iteration, last_execution, updated_at)
		VALUES('pe-image', ?, '["a","b"]', '', 1, 1, ?, 2, 'verified', 1)`, module, loopID); err != nil {
		t.Fatal(err)
	}
	techs, err := store.MemorySearch(ctx, "", "", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(techs) != 1 || techs[0].Name != "trait|clean-win" || techs[0].StaleModel {
		t.Fatalf("techniques = %+v, want the model-independent clean win", techs)
	}
	combos, err := store.MemoryCombinationSearch(ctx, "", "", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(combos) != 1 || combos[0].StaleModel {
		t.Fatalf("combinations = %+v, want the model-independent clean combination", combos)
	}
}

func TestMemoryLiveSourceRejectsTruncatedExampleAndMissingFile(t *testing.T) {
	dir := t.TempDir()
	header := "/* header */\n" + strings.Repeat("static int filler;\n", 400)
	if err := os.WriteFile(filepath.Join(dir, "pack.c"), []byte(header), 0o600); err != nil {
		t.Fatal(err)
	}
	store := &Store{Cfg: evolvecore.EvolveConfig{Module: "loader_windows", ModuleDir: dir}}
	truncated := evolvecore.MemoryTechnique{
		Files: "pack.c",
		Examples: []evolvecore.MemoryExample{{
			File: "pack.c", New: header[:4000],
		}},
	}
	if store.MemoryTechniqueAlreadyInLiveSource(truncated) {
		t.Fatal("truncated example matched the live source")
	}
	missing := evolvecore.MemoryTechnique{
		Files: "pack.c,interleave.c",
		Examples: []evolvecore.MemoryExample{{
			File: "pack.c", New: header[:40],
		}},
	}
	if store.MemoryTechniqueAlreadyInLiveSource(missing) {
		t.Fatal("trait with a missing declared file reported live")
	}
	present := evolvecore.MemoryTechnique{
		Files: "pack.c",
		Examples: []evolvecore.MemoryExample{{
			File: "pack.c", New: header[:80],
		}},
	}
	if !store.MemoryTechniqueAlreadyInLiveSource(present) {
		t.Fatal("small exact live snippet was not recognized")
	}
}

func TestTraitMemoryLinksOnlyFinalEditPerFile(t *testing.T) {
	ctx := context.Background()
	const loopID, module = "loop-edit-link", "loader_windows"
	store, db := newMemoryTestStore(t, loopID, module)
	if _, err := db.SaveTrait(ctx, model.Trait{
		LoopID: loopID, Name: "alpha", Kind: "source-patch", Module: module,
		Files: []string{"pack.c"}, Status: "committed", Round: 1, CommitSHA: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	}); err != nil {
		t.Fatal(err)
	}
	for _, edit := range []telemetry.EditRecord{
		{LoopID: loopID, Iteration: 1, Module: module, File: "pack.c", Old: "a", New: "attempt-one", Reason: "first attempt", Kind: "model"},
		{LoopID: loopID, Iteration: 1, Module: module, File: "pack.c", Old: "a", New: "final-state", Reason: "final edit", Kind: "model"},
	} {
		if err := db.SaveEdit(ctx, edit); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SetChampion(ctx, model.ChampionState{
		LoopID: loopID, CommitSHA: "base", Measured: true, Score: 0.8, Execution: "blocked",
		Findings: []string{"high elastic/malware-prevention-alert Malware Prevention Alert"},
	}); err != nil {
		t.Fatal(err)
	}
	store.RecordTraitOutcomes(ctx, model.RoundResult{
		Round: 1, Mechanism: "pe-image",
		Candidates: []model.CandidateResult{{
			Candidate: model.Candidate{LoopID: loopID, Round: 1, TraitNames: []string{"alpha"}, State: "evaluated"},
			Verdict:   model.CandidateVerdictAccepted, Execution: "blocked",
			Summary: model.ReplicateSummary{Median: 0.6, N: 1},
		}},
	})
	rows, err := db.SQL().QueryContext(ctx, `
		SELECT e.reason FROM loop_memory_edits me
		JOIN loop_edits e ON e.id = me.edit_id
		JOIN loop_memory_techniques t ON t.id = me.technique_id
		WHERE t.name = 'trait|alpha'`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var reasons []string
	for rows.Next() {
		var reason string
		if err := rows.Scan(&reason); err != nil {
			t.Fatal(err)
		}
		reasons = append(reasons, reason)
	}
	if len(reasons) != 1 || reasons[0] != "final edit" {
		t.Fatalf("linked edits = %v, want only the final edit per file", reasons)
	}
}

func TestBackfillChampionCombinationsRestoresWinningStack(t *testing.T) {
	ctx := context.Background()
	const loopID, module, scoreModel = "loop-backfill-stack", "loader_windows", "endpointpe-v4-model@4.0.74000"
	store, db := newMemoryTestStore(t, loopID, module)
	for _, trait := range []model.Trait{
		{LoopID: loopID, Name: "alpha", Kind: "source-patch", Module: module, Files: []string{"a.c"}, Status: "accepted", Round: 1, CommitSHA: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		{LoopID: loopID, Name: "beta", Kind: "source-patch", Module: module, Files: []string{"b.c"}, Status: "accepted", Round: 2, CommitSHA: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
	} {
		if _, err := db.SaveTrait(ctx, trait); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SetChampion(ctx, model.ChampionState{
		LoopID: loopID, CommitSHA: "clean", Traits: []string{"alpha", "beta"}, Measured: true,
		Execution: "verified",
	}); err != nil {
		t.Fatal(err)
	}
	candidateID, err := db.SaveCandidate(ctx, model.Candidate{
		LoopID: loopID, Name: "beta", Round: 2, TraitNames: []string{"beta"}, State: "evaluated",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, model.CandidateEvaluation{
		CandidateID: candidateID, Replicate: 0, Model: scoreModel,
		Findings: []string{"high elastic/malware-prevention-alert Malware Prevention Alert"},
	}); err != nil {
		t.Fatal(err)
	}
	repaired, err := store.BackfillChampionCombinations(ctx)
	if err != nil || repaired != 1 {
		t.Fatalf("BackfillChampionCombinations = %d, %v; want 1", repaired, err)
	}
	again, err := store.BackfillChampionCombinations(ctx)
	if err != nil || again != 0 {
		t.Fatalf("second BackfillChampionCombinations = %d, %v; want 0", again, err)
	}
	if err := db.SetChampion(ctx, model.ChampionState{
		LoopID: loopID, CommitSHA: "clean", Traits: []string{"alpha", "beta"}, Measured: true,
		ScoreModel: scoreModel, Execution: "verified",
	}); err != nil {
		t.Fatal(err)
	}
	combos, err := store.MemoryCombinationSearch(ctx, "elastic/malware-prevention-alert", "", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(combos) != 1 || strings.Join(combos[0].Traits, "+") != "alpha+beta" || combos[0].Wins != 1 || combos[0].LastExecution != "verified" {
		t.Fatalf("backfilled combinations = %+v, want alpha+beta verified win", combos)
	}
	if combos[0].ScoreModel != "" || combos[0].LastMLScore != 0 ||
		combos[0].Commits["alpha"] != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" || combos[0].Commits["beta"] != "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" {
		t.Fatalf("backfilled combination provenance = %+v", combos[0])
	}
}

func TestRecordTraitOutcomesDoesNotCompareDifferentScoreModels(t *testing.T) {
	ctx := context.Background()
	const loopID, module, baseModel = "loop-cross-model-memory", "loader_windows", "endpointpe-v4-model@4.0.74000"
	store, db := newMemoryTestStore(t, loopID, module)
	if _, err := db.SaveTrait(ctx, model.Trait{
		LoopID: loopID, Name: "debug-directory", Kind: "source-patch", Module: module,
		Files: []string{"pack.c"}, Status: "committed", Round: 4, CommitSHA: strings.Repeat("c", 40),
	}); err != nil {
		t.Fatal(err)
	}
	base := model.ChampionState{
		LoopID: loopID, CommitSHA: "base", Measured: true, Score: 0.715,
		ScoreModel: baseModel, Execution: "blocked",
		Findings: []string{"high elastic/malware-prevention-alert Malware Prevention Alert"},
	}
	if err := db.SetChampion(ctx, base); err != nil {
		t.Fatal(err)
	}
	store.RecordTraitOutcomes(ctx, model.RoundResult{
		Round: 4, Mechanism: "pe-image", Champion: base,
		Candidates: []model.CandidateResult{{
			Candidate: model.Candidate{LoopID: loopID, Round: 4, TraitNames: []string{"debug-directory"}, State: "evaluated"},
			Verdict:   model.CandidateVerdictAccepted, Execution: "verified", Verified: true,
			ScoreModel: "findings/hygiene", Summary: model.ReplicateSummary{Median: 4.0, N: 2},
		}},
	})
	techs, err := store.MemorySearchWithOptions(ctx, "elastic/malware-prevention-alert", "", "", 10, true)
	if err != nil || len(techs) == 0 {
		t.Fatalf("techniques = %+v err=%v", techs, err)
	}
	var got *evolvecore.MemoryTechnique
	for i := range techs {
		if techs[i].Name == "trait|debug-directory" && techs[i].ScoreModel == "findings/hygiene" {
			got = &techs[i]
		}
	}
	if got == nil {
		t.Fatalf("techniques = %+v, want findings/hygiene row", techs)
	}
	if got.LastMLScore != 0 || got.BestMLScore != 0 {
		t.Fatalf("technique ML scores = last %v best %v, want zero for a non-endpoint metric", got.LastMLScore, got.BestMLScore)
	}
	if strings.Contains(got.Note, "vs base 0.715") || strings.Contains(got.Note, "4.000 vs") {
		t.Fatalf("note = %q, must not compare findings/hygiene 4.0 to endpoint 0.715", got.Note)
	}
	if !strings.Contains(got.Note, "no endpoint score") && !strings.Contains(got.Note, "scores not comparable") {
		t.Fatalf("note = %q, want an explicit non-endpoint explanation", got.Note)
	}
}

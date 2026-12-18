package detection

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

func TestChampionRequiresBackfilledBeforeWorkerBriefs(t *testing.T) {
	ctx := t.Context()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const loopID = "loop-requires-early"
	candidateID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Name: "runtime-only", Round: 1, BaseCommit: "base",
		TraitNames: []string{"runtime-trait", "gate-trait"}, State: CandidateStateEvaluated,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: candidateID, Replicate: 1, Model: "endpointpe-v4-model", Score: 0.2,
		Execution: executionOffline, DetectionHigh: false,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetChampion(ctx, ChampionState{
		LoopID: loopID, CommitSHA: "base", Traits: []string{"runtime-trait"},
		Execution: executionBlocked, High: true, Measured: true, Score: 0.9,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SaveTrait(ctx, Trait{
		LoopID: loopID, Name: "gate-trait", Kind: TraitKindSourcePatch,
		Files: []string{"gate.h"}, EffectClass: TraitEffectHygiene,
		Status: TraitStatusCommitted, BaseCommit: "base", CommitSHA: "gate", Branch: "traits/gate",
	}); err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg:  EvolveConfig{LoopID: loopID, Module: "loader_windows", StoreRoot: t.TempDir()},
		db:   db,
		logf: func(logging.Class, string, ...any) {},
	}
	brief := e.championRequirementBrief()
	if !strings.Contains(brief, "gate-trait") || !strings.Contains(brief, "gate.h") {
		t.Fatalf("prerequisite brief = %q, want the trait and its file", brief)
	}
	// Formatting the brief must stay read-only without mutating SQLite.
	stored, ok, err := db.Champion(ctx, loopID)
	if err != nil || !ok {
		t.Fatalf("reload champion: %v", err)
	}
	if len(stored.Requires) != 0 {
		t.Fatalf("championRequirementBrief mutated stored requires = %v, want read-only", stored.Requires)
	}
	// Coordinator sync before worker briefs persists the backfill.
	coord := &coordinator{e: e}
	coord.syncChampionRequires(ctx)
	stored, ok, err = db.Champion(ctx, loopID)
	if err != nil || !ok {
		t.Fatalf("reload champion after sync: %v", err)
	}
	if strings.Join(stored.Requires, ",") != "gate-trait" {
		t.Fatalf("stored champion requires = %v, want gate-trait backfilled before the brief", stored.Requires)
	}
}

func TestValidateTraitSpecsRejectsUnresolvedRequires(t *testing.T) {
	for _, spec := range [][]traitSpec{
		{{Name: "hook", Files: []string{"b.c"}, Requires: []string{"hook"}}},
		{{Name: "hook", Files: []string{"b.c"}, Requires: []string{"missing"}}},
	} {
		if err := validateTraitSpecs(spec); err == nil {
			t.Fatalf("validateTraitSpecs(%+v) accepted an unresolved prerequisite", spec)
		}
	}
}

func TestExecutionRequiresKeepsStaticGateTrait(t *testing.T) {
	base := ChampionState{
		Traits:    []string{"raw-binary-overlay"},
		Execution: executionBlocked,
		High:      true,
	}
	result := RoundResult{Candidates: []CandidateResult{
		{
			Candidate: Candidate{State: CandidateStateEvaluated, TraitNames: []string{"overlay-zero-interleave"}},
			Execution: executionOffline, Summary: replicateSummary{N: 1}, ScoreModel: "endpointpe-v4-model",
		},
		{
			Candidate: Candidate{State: CandidateStateEvaluated, TraitNames: []string{"unscored-crash"}},
			Execution: executionOffline,
		},
		{
			Candidate: Candidate{State: CandidateStateEvaluated, TraitNames: []string{"blocked-trait"}},
			Execution: executionBlocked,
		},
	}}
	got := executionRequires(base, result)
	if strings.Join(got, ",") != "overlay-zero-interleave" {
		t.Fatalf("executionRequires = %v, want only the trait that ran", got)
	}
	if missing := pruneRequires(got, []string{"overlay-zero-interleave"}); len(missing) != 0 {
		t.Fatalf("composed candidate still misses %v", missing)
	}
	if missing := pruneRequires(got, []string{"runtime-trait"}); len(missing) != 1 {
		t.Fatalf("runtime-only candidate = missing %v, want the static-gate prerequisite", missing)
	}
}

func TestKeepDecisionRetainsExecutionPrerequisite(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-requires-keep"
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			return CandidateEvaluation{
				Model: "endpointpe-v4-model", Score: 0.2,
				Execution: executionOffline,
			}, nil
		})
	defer db.Close()
	base := roundTestTraitBase(t, db, loopID)
	result, err := engine.Run(ctx, ChampionState{
		LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.84,
		ScoreModel: "endpointpe-v4-model", Execution: executionBlocked, High: true,
	}, []plannedCandidate{{Name: "alpha", Traits: []string{"alpha"}}})
	if err != nil {
		t.Fatal(err)
	}
	state, err := engine.ApplyDecision(ctx, result, RoundDecision{Champion: 0, Drop: []string{"alpha"}, Rationale: "offline candidate"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(state.Requires, ",") != "alpha" {
		t.Fatalf("kept champion requires = %v, want alpha as the static-gate enabler", state.Requires)
	}
	stored, ok, err := db.Champion(ctx, loopID)
	if err != nil || !ok {
		t.Fatalf("reload champion: %v", err)
	}
	if strings.Join(stored.Requires, ",") != "alpha" {
		t.Fatalf("stored requires = %v, want alpha", stored.Requires)
	}
}

func TestStaleUnmeasuredOfflineRequirementIsCleared(t *testing.T) {
	ctx := t.Context()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const loopID = "loop-stale-requires"
	candidateID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Name: "ovl4-framing-agreement", Round: 5, BaseCommit: "base",
		TraitNames: []string{"ovl4-framing-agreement"}, State: CandidateStateEvaluated,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: candidateID, Replicate: 0, Execution: executionOffline, DetectionHigh: false,
	}); err != nil {
		t.Fatal(err)
	}
	champion := ChampionState{
		LoopID: loopID, CommitSHA: "base", Measured: true, Score: 0.58,
		ScoreModel: "endpointpe-v4-model", Execution: executionBlocked, High: true,
		Requires: []string{"ovl4-framing-agreement"},
	}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg:  EvolveConfig{LoopID: loopID, Module: "loader_windows", StoreRoot: t.TempDir()},
		db:   db,
		logf: func(logging.Class, string, ...any) {},
	}
	reconciled, err := e.backfillChampionRequires(ctx, champion)
	if err != nil {
		t.Fatal(err)
	}
	if len(reconciled.Requires) != 0 {
		t.Fatalf("reconciled Requires = %v, want empty for an unmeasured offline crash", reconciled.Requires)
	}
	stored, ok, err := db.Champion(ctx, loopID)
	if err != nil || !ok {
		t.Fatalf("reload champion: %v", err)
	}
	if len(stored.Requires) != 0 {
		t.Fatalf("stored Requires = %v, want stale requirement cleared", stored.Requires)
	}
}

func TestApplyChampionRequiresForcesComposedCandidate(t *testing.T) {
	champion := ChampionState{Traits: []string{"raw-binary-overlay"}, Requires: []string{"overlay-zero-interleave"}}
	specs := applyChampionRequires(champion, []traitSpec{{Name: "runtime-trait", Files: []string{"selfload.c"}}})
	if len(specs) != 1 || strings.Join(specs[0].Requires, ",") != "overlay-zero-interleave" {
		t.Fatalf("runtime trait requires = %v, want overlay-zero-interleave", specs[0].Requires)
	}
	if err := validateTraitSpecs(specs); err == nil {
		t.Fatal("runtime trait alone was accepted without its execution prerequisite")
	}
	traits := []Trait{{Name: "overlay-zero-interleave"}, {Name: "runtime-trait"}}
	specs = applyChampionRequires(champion, []traitSpec{
		{Name: "overlay-zero-interleave", Files: []string{"overlay.c"}},
		{Name: "runtime-trait", Files: []string{"selfload.c"}},
	})
	planned, _, ok := planRoundEvaluateCandidates(traits, specs, nil)
	if !ok {
		t.Fatal("composed round planning failed")
	}
	names := make([]string, 0, len(planned))
	for _, plan := range planned {
		names = append(names, plan.Name)
	}
	if strings.Join(names, ",") != "overlay-zero-interleave,overlay-zero-interleave+runtime-trait" {
		t.Fatalf("planned = %v, want the static-gate single and the composed pair", names)
	}
}

func TestPlanRoundEvaluateCandidatesHonorsRequires(t *testing.T) {
	traits := []Trait{{Name: "caller"}, {Name: "hook"}}
	specs := []traitSpec{
		{Name: "caller", Files: []string{"a.c"}},
		{Name: "hook", Files: []string{"b.c"}, Requires: []string{"caller"}},
	}
	planned, _, ok := planRoundEvaluateCandidates(traits, specs, nil)
	if !ok {
		t.Fatal("default planning failed")
	}
	names := make([]string, 0, len(planned))
	for _, plan := range planned {
		names = append(names, plan.Name)
	}
	if strings.Join(names, ",") != "caller,caller+hook" {
		t.Fatalf("planned = %v, want caller and caller+hook (no inert hook single)", names)
	}
	if _, failure, ok := planRoundEvaluateCandidates(traits, specs, [][]string{{"hook"}}); ok {
		t.Fatal("explicit candidate missing its prerequisite was accepted")
	} else if !failure.IsError || !strings.Contains(failure.Flatten(), "requires") {
		t.Fatalf("missing-prerequisite failure = %+v, want requires error", failure)
	}
	if planned, _, ok := planRoundEvaluateCandidates(traits, specs, [][]string{{"caller", "hook"}}); !ok || len(planned) != 1 {
		t.Fatalf("explicit pair = %v ok=%v, want one candidate", planned, ok)
	}
}

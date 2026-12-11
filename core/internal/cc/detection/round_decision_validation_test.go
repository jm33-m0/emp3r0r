package detection

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// The champion's carry set holds neutral prerequisites. The planner names them
// in its keep list, so the host must accept them as retained no-ops instead of
// rejecting the whole decision as an unknown trait.
func TestKeepNamesCarriedTraits(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-keep-carry"
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild, nil)
	defer db.Close()
	base := roundTestTraitBase(t, db, loopID)
	champion := ChampionState{
		LoopID: loopID, CommitSHA: base,
		Traits: []string{"kept"},
		Carry:  []string{"carried"},
	}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	state, err := engine.ApplyDecision(ctx, RoundResult{Round: 1, Champion: champion}, RoundDecision{
		Champion: 0, Keep: []string{"kept", "carried"}, Rationale: "keep the champion",
	})
	if err != nil {
		t.Fatalf("keep of carried traits failed: %v", err)
	}
	if !slices.Contains(state.Carry, "carried") || !slices.Contains(state.Traits, "kept") {
		t.Fatalf("state = %+v, want the retained traits and the carry preserved", state)
	}
}

// A drop may name a trait an earlier round already resolved; repeating it must
// not fail the decision.
func TestDropHistoricTraitIsANoOp(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-drop-historic"
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild, nil)
	defer db.Close()
	base := roundTestTraitBase(t, db, loopID)
	if _, err := db.SaveTrait(ctx, Trait{
		LoopID: loopID, Name: "old-trait", Kind: TraitKindSourcePatch,
		Module: "loader_windows", Files: []string{"pack.c"},
		Status: TraitStatusDropped, Round: 1,
	}); err != nil {
		t.Fatal(err)
	}
	champion := ChampionState{LoopID: loopID, CommitSHA: base}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.ApplyDecision(ctx, RoundResult{Round: 2, Champion: champion}, RoundDecision{
		Champion: 0, Drop: []string{"old-trait"}, Rationale: "already dropped",
	}); err != nil {
		t.Fatalf("drop of a historic trait failed: %v", err)
	}
}

// A trait in the retained commit cannot be dropped without a new commit; the
// decision must say so instead of pretending it was removed.
func TestDropRetainedCommitTraitIsRejected(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-drop-commit"
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild, nil)
	defer db.Close()
	base := roundTestTraitBase(t, db, loopID)
	champion := ChampionState{LoopID: loopID, CommitSHA: base, Traits: []string{"kept"}}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	_, err := engine.ApplyDecision(ctx, RoundResult{Round: 1, Champion: champion}, RoundDecision{
		Champion: 0, Drop: []string{"kept"}, Rationale: "try to drop a committed trait",
	})
	if err == nil || !strings.Contains(err.Error(), "retained commit") {
		t.Fatalf("err = %v, want a retained-commit rejection", err)
	}
}

// A test plan without a technique gave the editor "technique=none" and let it
// guess. The plan must be repaired before a round starts.
func TestPlannerPlanRequiresTechnique(t *testing.T) {
	if _, err := parsePlannerPlan(`{"action":"test","mechanism":"pe-image","reason":"x"}`); err == nil {
		t.Fatal("a test plan without a technique was accepted")
	}
	if _, err := parsePlannerPlan(`{"action":"test","mechanism":"pe-image","technique":"none","reason":"x"}`); err == nil {
		t.Fatal("a test plan with technique=none was accepted")
	}
	plan, err := parsePlannerPlan(`{"action":"test","mechanism":"pe-image","technique":"debug-directory","reason":"x"}`)
	if err != nil {
		t.Fatalf("valid plan rejected: %v", err)
	}
	if plan.Technique != "debug-directory" {
		t.Fatalf("technique = %q", plan.Technique)
	}
}

func TestPromoteCarriedTraitRemovesItFromCarryAndAllowsDroppingCarry(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-promote-carry"
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			score := 0.90
			if candidate.Name == "alpha" {
				score = 0.70
			}
			return CandidateEvaluation{
				Model: "endpointpe-v4-model", Score: score, Execution: executionBlocked,
			}, nil
		})
	defer db.Close()
	base := roundTestTraitBase(t, db, loopID)
	origCarry := []string{"alpha", "stale-carry"}
	champion := ChampionState{
		LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.90,
		Execution: executionBlocked,
		Carry:     origCarry,
	}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	result, err := engine.Run(ctx, champion, []plannedCandidate{{Name: "alpha", Traits: []string{"alpha"}}})
	if err != nil {
		t.Fatal(err)
	}
	alpha := findTestCandidate(t, result, "alpha")
	state, err := engine.ApplyDecision(ctx, result, RoundDecision{
		Champion: alpha.Candidate.ID, Keep: []string{"alpha"}, Drop: []string{"stale-carry"}, Rationale: "promote alpha and drop stale carry",
	})
	if err != nil {
		t.Fatalf("ApplyDecision failed: %v", err)
	}
	if !slices.Contains(state.Traits, "alpha") {
		t.Fatalf("state.Traits = %v, want alpha", state.Traits)
	}
	if slices.Contains(state.Carry, "alpha") || slices.Contains(state.Carry, "stale-carry") {
		t.Fatalf("state.Carry = %v, want neither alpha nor stale-carry", state.Carry)
	}
	if !slices.Equal(origCarry, []string{"alpha", "stale-carry"}) {
		t.Fatalf("caller Carry slice was mutated in place: %v", origCarry)
	}
}

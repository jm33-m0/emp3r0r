package detection

import (
	"testing"
)

// The round's own baseline is the champion source rebuilt under the round's
// current global options. When those options differ from the champion's, the
// score is not comparable: promoting the baseline (even after LoadRound) must
// keep the retained measurement and options instead of re-pinning a drifted
// artifact as the reference.
func TestBaselineWithDriftedOptionsKeepsChampionReference(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-baseline-drift"
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild, nil)
	defer db.Close()
	base := roundTestTraitBase(t, db, loopID)
	champion := ChampionState{
		LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.9484,
		Execution: executionBlocked, High: true,
		Findings: []string{"high elastic/malware-prevention-alert Malware Prevention Alert"},
	}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	baselineID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Round: 1, Name: baselineCandidateName, BaseCommit: base,
		State: CandidateStateEvaluated, Verdict: string(CandidateVerdictBaseline),
		ProducerOptions: map[string]string{"link_options": "+optimize +blockparty"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: baselineID, Replicate: 0, Model: "endpointpe-v4-model",
		Score: 0.9948, Execution: executionBlocked, DetectionHigh: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveRound(ctx, RoundRecord{
		LoopID: loopID, Round: 1, Verdict: RoundVerdictEvaluated, Sigma: 0.01, Band: 0.02,
	}); err != nil {
		t.Fatal(err)
	}
	loaded, err := db.LoadRound(ctx, loopID, 1)
	if err != nil {
		t.Fatal(err)
	}
	state, err := engine.ApplyDecision(ctx, loaded, RoundDecision{
		Champion: baselineID, Rationale: "round measured only the baseline",
	})
	if err != nil {
		t.Fatal(err)
	}
	if state.Score != 0.9484 || !state.Measured {
		t.Fatalf("champion = %+v, want the retained 0.9484 measurement", state)
	}
	if len(state.ProducerOptions) != 0 {
		t.Fatalf("champion producer options = %v, want them unchanged", state.ProducerOptions)
	}
	stored, ok, err := db.Champion(ctx, loopID)
	if err != nil || !ok {
		t.Fatalf("stored champion = %v %v", ok, err)
	}
	if stored.Score != 0.9484 || len(stored.ProducerOptions) != 0 {
		t.Fatalf("stored champion = %+v, want the retained measurement and options", stored)
	}
}

// An unmeasured champion must adopt its first baseline measurement even when
// non-empty build or producer options are configured.
func TestBaselineAdoptsFirstMeasurementWithNonEmptyOptions(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-baseline-first-opts"
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild, nil)
	defer db.Close()
	base := roundTestTraitBase(t, db, loopID)
	champion := ChampionState{LoopID: loopID, CommitSHA: base}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	baseline := CandidateResult{
		Candidate: Candidate{
			ID: 10, LoopID: loopID, Round: 1, Name: baselineCandidateName, BaseCommit: base,
			State:           CandidateStateEvaluated,
			ProducerOptions: map[string]string{"link_options": "+optimize"},
		},
		Summary:   replicateSummary{N: 2, Median: 0.85},
		Verdict:   CandidateVerdictBaseline,
		Execution: executionBlocked,
	}
	result := RoundResult{Round: 1, Champion: champion, Candidates: []CandidateResult{baseline}}
	state, err := engine.ApplyDecision(ctx, result, RoundDecision{Champion: 10, Rationale: "initial baseline"})
	if err != nil {
		t.Fatal(err)
	}
	if !state.Measured || state.Score != 0.85 || state.ProducerOptions["link_options"] != "+optimize" {
		t.Fatalf("champion = %+v, want Measured=true Score=0.85 ProducerOptions=+optimize", state)
	}
}

// A round that only re-measured the champion still decides the lifecycle of
// the traits it tested and validates Keep/Drop just like keepChampion.
func TestBaselineDecisionDropsRoundTrait(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-baseline-drop"
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild, nil)
	defer db.Close()
	base := roundTestTraitBase(t, db, loopID)
	champion := ChampionState{
		LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.70,
		Execution: executionBlocked,
	}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SaveTrait(ctx, Trait{
		LoopID: loopID, Name: "anchor", Kind: TraitKindSourcePatch,
		Module: "loader_windows", Files: []string{"pack.c"},
		Status: TraitStatusCommitted, Round: 1,
	}); err != nil {
		t.Fatal(err)
	}
	baseline := CandidateResult{
		Candidate: Candidate{ID: 73, LoopID: loopID, Round: 1, Name: baselineCandidateName, State: CandidateStateEvaluated},
		Summary:   replicateSummary{N: 2, Median: 0.70},
		Verdict:   CandidateVerdictBaseline,
		Execution: executionBlocked,
	}
	anchor := CandidateResult{
		Candidate: Candidate{
			ID: 74, LoopID: loopID, Round: 1, Name: "anchor", TraitNames: []string{"anchor"},
			State: CandidateStateEvaluated,
		},
		Summary:   replicateSummary{N: 2, Median: 0.70},
		Verdict:   CandidateVerdictNeutral,
		Execution: executionBlocked,
	}
	result := RoundResult{Round: 1, Champion: champion, Candidates: []CandidateResult{baseline, anchor}}
	if _, err := engine.ApplyDecision(ctx, result, RoundDecision{
		Champion: 73, Keep: []string{"anchor"}, Rationale: "invalid keep on baseline",
	}); err == nil {
		t.Fatal("expected error when Keep names a non-retained trait on a baseline decision")
	}
	if _, err := engine.ApplyDecision(ctx, result, RoundDecision{
		Champion: 73, Drop: []string{"nonexistent"}, Rationale: "unknown drop",
	}); err == nil {
		t.Fatal("expected error when Drop names an unknown trait on a baseline decision")
	}
	if _, err := engine.ApplyDecision(ctx, result, RoundDecision{
		Champion: 73, Drop: []string{"anchor"}, Rationale: "neutral trait, keep the champion",
	}); err != nil {
		t.Fatal(err)
	}
	traits, err := db.TraitsInLoop(ctx, loopID)
	if err != nil {
		t.Fatal(err)
	}
	for _, trait := range traits {
		if trait.Name != "anchor" {
			continue
		}
		if trait.Status != TraitStatusDropped {
			t.Fatalf("anchor status = %q, want dropped", trait.Status)
		}
		return
	}
	t.Fatal("anchor trait missing after the decision")
}

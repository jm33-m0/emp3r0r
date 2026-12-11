package detection

import (
	"context"
	"encoding/json"
	"testing"
)

func TestExtractRoundScorePriority(t *testing.T) {
	t.Run("edr ml verdict wins over findings", func(t *testing.T) {
		stages := []StageResult{{
			Kind: StageEDR, Status: "completed",
			Raw: json.RawMessage(`{"alerts":[{"severity":"high","raw":{"file":{"Ext":{"malware_classification":{"identifier":"endpointpe-v4-model","score":0.87,"threshold":0.58}}}}}]}`),
		}}
		findings := []Finding{
			{Stage: StageDynamic, Tool: "moneta", Severity: "high", Rule: "moneta/private-exec"},
		}
		model, score, threshold := extractRoundScore(stages, findings)
		if model != "endpointpe-v4-model" || score != 0.87 || threshold != 0.58 {
			t.Fatalf("got (%q, %v, %v), want (endpointpe-v4-model, 0.87, 0.58)", model, score, threshold)
		}
	})

	t.Run("detection findings fallback skips cleanup and noise", func(t *testing.T) {
		findings := []Finding{
			{Stage: StageDynamic, Tool: "falco", Severity: "high", Rule: "falco/memfd"},
			{Stage: StageDynamic, Tool: "tracee", Severity: "medium", Rule: "tracee/ptrace"},
			{Stage: StageEDR, Tool: "elastic", Severity: "medium", Rule: elasticHarnessCleanupFinding},
			{Stage: StageDynamic, Tool: "tracee", Severity: "high", Rule: "tracee/noise", Signal: "noise"},
			{Stage: StageStatic, Tool: "pe-info", Severity: "medium", Rule: "pe/sections"},
		}
		model, score, _ := extractRoundScore(nil, findings)
		if model != scoreModelFindingsDetection || score != 5.5 {
			t.Fatalf("got (%q, %v), want (%q, 5.5)", model, score, scoreModelFindingsDetection)
		}
	})

	t.Run("hygiene findings fallback when detections are zero", func(t *testing.T) {
		findings := []Finding{
			{Stage: StageStatic, Tool: "pe-info", Severity: "medium", Rule: "pe/sections"},
			{Stage: StageStatic, Tool: "pe-info", Severity: "low", Rule: "pe/checksum"},
		}
		model, score, _ := extractRoundScore(nil, findings)
		if model != scoreModelFindingsHygiene || score != 2.0 {
			t.Fatalf("got (%q, %v), want (%q, 2.0)", model, score, scoreModelFindingsHygiene)
		}
	})

	t.Run("clean run returns empty model", func(t *testing.T) {
		model, score, _ := extractRoundScore(nil, nil)
		if model != "" || score != 0 {
			t.Fatalf("got (%q, %v), want empty", model, score)
		}
	})
}

func TestRoundFindingsScoreUsesFindingsBandAndCoverageParity(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-findings-score"
	fullCov := &TelemetryCoverage{
		Delivered: []string{"tracee", "falco"},
		Analyzers: map[string]string{"tracee": "ok", "falco": "ok"},
	}
	degradedCov := &TelemetryCoverage{
		Delivered: []string{"tracee"},
		Analyzers: map[string]string{"tracee": "ok", "falco": "failed"},
	}
	engine, db, rec, root := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			switch candidate.Name {
			case baselineCandidateName:
				return CandidateEvaluation{
					Model: scoreModelFindingsDetection, Score: 8.0,
					Execution: executionBlocked, DetectionHigh: true, Coverage: fullCov,
				}, nil
			case "alpha":
				return CandidateEvaluation{
					Model: scoreModelFindingsDetection, Score: 4.0,
					Execution: executionBlocked, DetectionHigh: true, Coverage: fullCov,
				}, nil
			case "beta":
				return CandidateEvaluation{
					Model: scoreModelFindingsDetection, Score: 7.5,
					Execution: executionBlocked, DetectionHigh: true, Coverage: fullCov,
				}, nil
			default: // gamma: lower score only because falco failed
				return CandidateEvaluation{
					Model: scoreModelFindingsDetection, Score: 4.0,
					Execution: executionBlocked, DetectionHigh: true, Coverage: degradedCov,
				}, nil
			}
		})
	defer db.Close()
	base := roundTestTraitBase(t, db, loopID)
	commitTestTrait(t, ctx, rec, root, db, loopID, base, "beta", "b.c", "b1\n")
	commitTestTrait(t, ctx, rec, root, db, loopID, base, "gamma", "g.c", "g1\n")
	champion := ChampionState{LoopID: loopID, CommitSHA: base}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}

	result, err := engine.Run(ctx, champion, []plannedCandidate{
		{Name: "alpha", Traits: []string{"alpha"}},
		{Name: "beta", Traits: []string{"beta"}},
		{Name: "gamma", Traits: []string{"gamma"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Band < findingsBandFloor {
		t.Fatalf("band = %v, want >= %v for findings score model", result.Band, findingsBandFloor)
	}
	if got := findTestCandidate(t, result, "alpha").Verdict; got != CandidateVerdictAccepted {
		t.Fatalf("alpha verdict = %q, want accepted", got)
	}
	if got := findTestCandidate(t, result, "beta").Verdict; got != CandidateVerdictNeutral {
		t.Fatalf("beta verdict = %q, want neutral (delta 0.5 < findings band 1.0)", got)
	}
	if got := findTestCandidate(t, result, "gamma").Verdict; got != CandidateVerdictNeutral {
		t.Fatalf("gamma verdict = %q, want neutral (missing falco coverage)", got)
	}
}

func TestRoundCrossModelTierTransition(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-tier-transition"
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, _ Candidate, _ string) (CandidateEvaluation, error) {
			return CandidateEvaluation{
				Model: scoreModelFindingsHygiene, Score: 3.0,
				Execution: executionVerified, Verified: true,
			}, nil
		})
	defer db.Close()
	base := roundTestTraitBase(t, db, loopID)
	champion := ChampionState{
		LoopID: loopID, CommitSHA: base, Measured: true,
		Score: 0.80, ScoreModel: "endpointpe-v4-model",
		Execution: executionBlocked, High: true,
	}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}

	result, err := engine.Run(ctx, champion, []plannedCandidate{{Name: "alpha", Traits: []string{"alpha"}}})
	if err != nil {
		t.Fatal(err)
	}
	alpha := findTestCandidate(t, result, "alpha")
	if alpha.Verdict != CandidateVerdictAccepted {
		t.Fatalf("alpha verdict = %q, want accepted on tier drop from ML alert to verified hygiene", alpha.Verdict)
	}
	state, err := engine.ApplyDecision(ctx, result, RoundDecision{
		Champion: alpha.Candidate.ID, Keep: []string{"alpha"}, Rationale: "bypassed ML verdict",
	})
	if err != nil {
		t.Fatal(err)
	}
	if state.ScoreModel != scoreModelFindingsHygiene || state.Score != 3.0 {
		t.Fatalf("promoted champion = model:%q score:%v, want %q / 3.0", state.ScoreModel, state.Score, scoreModelFindingsHygiene)
	}
	stored, ok, err := db.Champion(ctx, loopID)
	if err != nil || !ok {
		t.Fatalf("stored champion = %v %v", ok, err)
	}
	if stored.ScoreModel != scoreModelFindingsHygiene {
		t.Fatalf("stored ScoreModel = %q, want %q", stored.ScoreModel, scoreModelFindingsHygiene)
	}
}

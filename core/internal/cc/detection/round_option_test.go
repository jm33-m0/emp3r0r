package detection

import (
	"context"
	"testing"
)

func TestBuildOptionOnlyRoundMeasuresCandidateAgainstChampion(t *testing.T) {
	for _, tc := range []struct {
		name      string
		score     float64
		decision  bool
		wantScore float64
		wantInj   string
	}{
		{name: "accepted", score: 0.70, decision: true, wantScore: 0.70, wantInj: "ct"},
		{name: "rejected", score: 0.95, decision: false, wantScore: 0.90, wantInj: "self"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			loopID := "loop-option-only-" + tc.name
			engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild,
				func(_ context.Context, _ Candidate, _ string) (CandidateEvaluation, error) {
					return CandidateEvaluation{
						Model: "endpointpe-v4-model", Score: tc.score,
						Execution: executionBlocked,
					}, nil
				})
			defer db.Close()
			base := roundTestTraitBase(t, db, loopID)
			champion := ChampionState{
				LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.90,
				ScoreModel: "endpointpe-v4-model", Execution: executionBlocked,
				BuildOptions: map[string]string{"inject": "self"},
			}
			if err := db.SetChampion(ctx, champion); err != nil {
				t.Fatal(err)
			}
			result, err := engine.Run(ctx, champion, []plannedCandidate{{
				Name:         buildOptionsCandidateName,
				BuildOptions: map[string]string{"inject": "ct"},
			}})
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Candidates) != 1 {
				t.Fatalf("candidates = %d, want one build-options candidate and no duplicate baseline", len(result.Candidates))
			}
			option := result.Candidates[0]
			if option.Candidate.Name != buildOptionsCandidateName || option.Verdict == CandidateVerdictBaseline {
				t.Fatalf("option candidate = %+v, want a classified build-options candidate", option)
			}
			decision := RoundDecision{Champion: 0, Rationale: "keep the better champion"}
			if tc.decision {
				if option.Verdict != CandidateVerdictAccepted {
					t.Fatalf("verdict = %q, want accepted", option.Verdict)
				}
				decision.Champion = option.Candidate.ID
				decision.Rationale = "lower endpoint score"
			} else if option.Verdict != CandidateVerdictRejected {
				t.Fatalf("verdict = %q, want rejected", option.Verdict)
			}
			state, err := engine.ApplyDecision(ctx, result, decision)
			if err != nil {
				t.Fatal(err)
			}
			if state.CommitSHA != base {
				t.Fatalf("commit = %s, want the champion commit %s", state.CommitSHA, base)
			}
			if state.BuildOptions["inject"] != tc.wantInj || state.Score != tc.wantScore {
				t.Fatalf("champion = score %.3f opts %v, want %.3f with inject=%s", state.Score, state.BuildOptions, tc.wantScore, tc.wantInj)
			}
			stored, ok, err := db.Champion(ctx, loopID)
			if err != nil || !ok {
				t.Fatalf("reload champion: %v", err)
			}
			if stored.BuildOptions["inject"] != tc.wantInj || stored.Score != tc.wantScore {
				t.Fatalf("stored champion = score %.3f opts %v, want %.3f with inject=%s", stored.Score, stored.BuildOptions, tc.wantScore, tc.wantInj)
			}
		})
	}
}

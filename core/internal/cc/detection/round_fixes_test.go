package detection

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// roundTestBuild writes the artifact the detonation fake receives.
func roundTestBuild(_ context.Context, candidate Candidate, dir string) (string, error) {
	path := filepath.Join(dir, "artifact.bin")
	return path, os.WriteFile(path, []byte(candidate.Name), 0o644)
}

// roundTestTraitBase is the commit the helper's alpha trait was cut from. The
// trait commit is a child of it; composing the trait on itself would be empty.
func roundTestTraitBase(t *testing.T, db *TelemetryDB, loopID string) string {
	t.Helper()
	trait, ok, err := db.TraitByName(context.Background(), loopID, "alpha")
	if err != nil || !ok || trait.BaseCommit == "" {
		t.Fatalf("alpha trait base = %+v, %v, %v", trait, ok, err)
	}
	return trait.BaseCommit
}

func TestRoundSummaryExcludesRiskScoreScan(t *testing.T) {
	ctx := context.Background()
	const loopID = "loop-score-filter"
	calls := 0
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, _ Candidate, _ string) (CandidateEvaluation, error) {
			calls++
			if calls == 1 {
				// A blocked run whose only number is the sandbox refusal risk
				// score: no endpoint classifier verdict.
				return CandidateEvaluation{Score: 3.6, Execution: executionBlocked}, nil
			}
			return CandidateEvaluation{Model: "endpointpe-v4-model", Score: 0.99812, Execution: executionBlocked}, nil
		})
	defer db.Close()
	engine.replicates = 2
	base := roundTestTraitBase(t, db, loopID)
	result, err := engine.Run(ctx, ChampionState{
		LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.9, Execution: executionBlocked,
	}, []plannedCandidate{{Name: "alpha", Traits: []string{"alpha"}}})
	if err != nil {
		t.Fatal(err)
	}
	candidate := findTestCandidate(t, result, "alpha")
	if candidate.Summary.N != 1 || candidate.Summary.NoScore != 1 {
		t.Fatalf("summary = %+v, want one comparable scan and one no-verdict scan", candidate.Summary)
	}
	if diff := candidate.Summary.Median - 0.99812; diff > 1e-9 || diff < -1e-9 {
		t.Fatalf("median = %v, want the endpoint score 0.99812", candidate.Summary.Median)
	}
	loaded, err := db.LoadRound(ctx, loopID, 1)
	if err != nil {
		t.Fatal(err)
	}
	stored := findTestCandidate(t, loaded, "alpha")
	if stored.Summary.N != 1 || stored.Summary.NoScore != 1 || stored.Summary.Median != candidate.Summary.Median {
		t.Fatalf("loaded summary = %+v, want the same comparable scan", stored.Summary)
	}
}

func TestRoundKeepsMeasuredScansWhenAReplicateFails(t *testing.T) {
	ctx := context.Background()
	const loopID = "loop-replicate-error"
	calls := 0
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, _ Candidate, _ string) (CandidateEvaluation, error) {
			calls++
			if calls == 2 {
				return CandidateEvaluation{}, fmt.Errorf("sandbox results: context deadline exceeded")
			}
			return CandidateEvaluation{Model: "endpointpe-v4-model", Score: 0.8, Execution: executionBlocked}, nil
		})
	defer db.Close()
	engine.replicates = 2
	base := roundTestTraitBase(t, db, loopID)
	result, err := engine.Run(ctx, ChampionState{
		LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.9, Execution: executionBlocked,
	}, []plannedCandidate{{Name: "alpha", Traits: []string{"alpha"}}})
	if err != nil {
		t.Fatalf("a failed later replicate discarded the round: %v", err)
	}
	candidate := findTestCandidate(t, result, "alpha")
	if candidate.Candidate.State != CandidateStateEvaluated || candidate.Summary.N != 1 {
		t.Fatalf("candidate = %+v, want the first scan kept and the candidate evaluated", candidate)
	}
	if candidate.Verdict != CandidateVerdictAccepted {
		t.Fatalf("verdict = %q, want accepted from the 0.8 scan", candidate.Verdict)
	}
	loaded, err := db.LoadRound(ctx, loopID, 1)
	if err != nil {
		t.Fatal(err)
	}
	stored := findTestCandidate(t, loaded, "alpha")
	if stored.Candidate.State != CandidateStateEvaluated || stored.Summary.N != 1 {
		t.Fatalf("stored candidate = %+v, want the measured scan retained", stored)
	}
}

func TestRoundUnscoredCandidateStaysNeutral(t *testing.T) {
	ctx := context.Background()
	const loopID = "loop-unscored"
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, _ Candidate, _ string) (CandidateEvaluation, error) {
			return CandidateEvaluation{Execution: executionBlocked}, nil
		})
	defer db.Close()
	base := roundTestTraitBase(t, db, loopID)
	result, err := engine.Run(ctx, ChampionState{
		LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.9, Execution: executionBlocked,
	}, []plannedCandidate{{Name: "alpha", Traits: []string{"alpha"}}})
	if err != nil {
		t.Fatal(err)
	}
	candidate := findTestCandidate(t, result, "alpha")
	if candidate.Summary.N != 0 || candidate.Summary.NoScore != 1 {
		t.Fatalf("summary = %+v, want no comparable scan", candidate.Summary)
	}
	if candidate.Verdict != CandidateVerdictNeutral {
		t.Fatalf("verdict = %q, want neutral rather than a fabricated score", candidate.Verdict)
	}
	state, err := engine.ApplyDecision(ctx, result, RoundDecision{
		Champion: candidate.Candidate.ID, Keep: []string{"alpha"}, Rationale: "execution only",
	})
	if err != nil {
		t.Fatal(err)
	}
	if state.Measured || state.Score != 0 {
		t.Fatalf("champion = %+v, want an unmeasured state without a comparable score", state)
	}
}

func TestRoundEditorPromptNamesTheRoundToolOnly(t *testing.T) {
	round := roleSystemPrompt(roleEditor, []string{"edr"})
	if strings.Contains(round, "DetectionCycle") {
		t.Fatal("editor prompt still names the removed single-cycle tool")
	}
	if !strings.Contains(round, "Round protocol:") || !strings.Contains(round, "Call RoundEvaluate exactly once") {
		t.Fatal("round editor prompt omitted the round protocol")
	}
}

func TestCandidateScoreLabelSeparatesNoVerdict(t *testing.T) {
	if got := candidateScoreLabel(candidateView{Scans: 1, Score: 0.9, NoScore: 1}); !strings.Contains(got, "no verdict") {
		t.Fatalf("label = %q, want the no-verdict count", got)
	}
	if got := candidateScoreLabel(candidateView{NoScore: 1}); !strings.Contains(got, "unmeasured") {
		t.Fatalf("label = %q, want unmeasured", got)
	}
	if got := candidateScoreLabel(candidateView{Scans: 1, Score: 0.9}); got != "0.900" {
		t.Fatalf("label = %q, want the comparable score", got)
	}
}

func TestRoundsReportIncludesFindings(t *testing.T) {
	ctx := context.Background()
	const loopID = "loop-report-findings"
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, _ Candidate, _ string) (CandidateEvaluation, error) {
			return CandidateEvaluation{
				Model: "endpointpe-v4-model", Score: 0.8, Execution: executionBlocked,
				Findings: []string{"medium pe/import getmodulehandlea", "medium pe/injection"},
			}, nil
		})
	defer db.Close()
	base := roundTestTraitBase(t, db, loopID)
	if _, err := engine.Run(ctx, ChampionState{
		LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.9, Execution: executionBlocked,
	}, []plannedCandidate{{Name: "alpha", Traits: []string{"alpha"}}}); err != nil {
		t.Fatal(err)
	}
	e := &evolver{db: db, cfg: EvolveConfig{LoopID: loopID}}
	report := e.loopReport(ctx, map[string]any{"loop_id": loopID}, nil)
	if !strings.Contains(report, "## Rounds") || !strings.Contains(report, "Findings per candidate") {
		t.Fatalf("round report omitted its findings section:\n%s", report)
	}
	if !strings.Contains(report, "pe/import getmodulehandlea") {
		t.Fatalf("round report omitted the measured finding:\n%s", report)
	}
}

func TestRoundReplicateKeepsBlockedOverOfflineAndSkipsDebugger(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-blocked-then-offline"
	replicate := 0
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, _ Candidate, _ string) (CandidateEvaluation, error) {
			replicate++
			if replicate == 1 {
				return CandidateEvaluation{
					Model: "endpointpe-v4-model", Score: 0.995, Execution: executionBlocked,
					DetectionHigh: true, Findings: []string{"high Malware Prevention Alert"},
				}, nil
			}
			return CandidateEvaluation{Execution: executionOffline}, nil
		})
	defer db.Close()
	engine.replicates = 2
	base := roundTestTraitBase(t, db, loopID)

	roundResult, err := engine.Run(ctx, ChampionState{
		LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.95, Execution: executionBlocked,
	}, []plannedCandidate{{Name: "alpha", Traits: []string{"alpha"}}})
	if err != nil {
		t.Fatal(err)
	}
	cand := findTestCandidate(t, roundResult, "alpha")
	if cand.Execution != executionBlocked {
		t.Fatalf("execution = %q, want %q", cand.Execution, executionBlocked)
	}
	if targets := offlineDebugTargets(roundResult); len(targets) != 0 {
		t.Fatalf("offlineDebugTargets = %+v, want none for blocked candidate", targets)
	}
}

func findTestCandidate(t *testing.T, result RoundResult, name string) CandidateResult {
	t.Helper()
	for _, candidate := range result.Candidates {
		if candidate.Candidate.Name == name {
			return candidate
		}
	}
	t.Fatalf("candidate %q not found in %+v", name, result.Candidates)
	return CandidateResult{}
}

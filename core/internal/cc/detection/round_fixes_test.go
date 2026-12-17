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
					TracePK: 214, ArtifactSHA: "sha-blocked", PayloadKey: "pk-blocked",
				}, nil
			}
			return CandidateEvaluation{
				Execution: executionOffline,
				TracePK:   215, ArtifactSHA: "sha-offline", PayloadKey: "pk-offline",
			}, nil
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
	if cand.TracePK != 214 || cand.ArtifactSHA != "sha-blocked" || cand.PayloadKey != "pk-blocked" {
		t.Fatalf("evidence = (trace=%d sha=%q pk=%q), want replicate 0 (214, sha-blocked, pk-blocked)",
			cand.TracePK, cand.ArtifactSHA, cand.PayloadKey)
	}
	if targets := offlineDebugTargets(roundResult); len(targets) != 0 {
		t.Fatalf("offlineDebugTargets = %+v, want none for blocked candidate", targets)
	}
}

func TestRoundRemeasuresBaselineWhenProducerOptionsDrift(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-option-drift"
	var sawBaseline bool
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			if candidate.ProducerOptions["link_options"] != "+blockparty" {
				t.Errorf("candidate %q producer_options = %v, want +blockparty", candidate.Name, candidate.ProducerOptions)
			}
			score := 0.687
			if len(candidate.TraitNames) == 0 {
				sawBaseline = true
				score = 0.690
			}
			return CandidateEvaluation{
				Model: "endpointpe-v4-model", Score: score, Execution: executionBlocked,
			}, nil
		})
	defer db.Close()
	base := roundTestTraitBase(t, db, loopID)
	champion := ChampionState{
		LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.950, Execution: executionBlocked,
	}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}

	roundResult, err := engine.Run(ctx, champion, []plannedCandidate{{
		Name:            "alpha",
		Traits:          []string{"alpha"},
		ProducerOptions: map[string]string{"link_options": "+blockparty"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !sawBaseline {
		t.Fatal("expected baseline to be re-measured after producer_options drifted")
	}
	alpha := findTestCandidate(t, roundResult, "alpha")
	if alpha.Verdict != CandidateVerdictNeutral {
		t.Fatalf("alpha verdict = %q, want neutral against re-measured 0.690 baseline (not stale 0.950)", alpha.Verdict)
	}
	loaded, err := db.LoadRound(ctx, loopID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Champion.Score != 0.950 || len(loaded.Champion.ProducerOptions) != 0 {
		t.Fatalf("loaded champion = score %.3f opts %v, want retained 0.950 with empty opts",
			loaded.Champion.Score, loaded.Champion.ProducerOptions)
	}
	state, err := engine.ApplyDecision(ctx, loaded, RoundDecision{Champion: 0, Drop: []string{"alpha"}})
	if err != nil {
		t.Fatal(err)
	}
	if state.Score != 0.950 || len(state.ProducerOptions) != 0 {
		t.Fatalf("kept champion = score %.3f opts %v, want retained 0.950 with empty opts",
			state.Score, state.ProducerOptions)
	}
	stored, ok, err := db.Champion(ctx, loopID)
	if err != nil || !ok {
		t.Fatalf("stored champion = %v %v", ok, err)
	}
	if stored.Score != 0.950 || len(stored.ProducerOptions) != 0 {
		t.Fatalf("stored champion = score %.3f opts %v, want retained 0.950 with empty opts",
			stored.Score, stored.ProducerOptions)
	}
}

func TestDriftedWorseBaselineCannotPromoteRegressionOverChampion(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-drifted-worse-baseline"
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			score := 0.953
			if len(candidate.TraitNames) == 0 {
				score = 0.985
			}
			return CandidateEvaluation{
				Model: "endpointpe-v4-model", Score: score, Execution: executionBlocked,
			}, nil
		})
	defer db.Close()
	base := roundTestTraitBase(t, db, loopID)
	champion := ChampionState{
		LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.797, Execution: executionBlocked,
		BuildOptions:    map[string]string{"inject": "self"},
		ProducerOptions: map[string]string{"link_options": "+regdance"},
	}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}

	roundResult, err := engine.Run(ctx, champion, []plannedCandidate{{
		Name:            "alpha",
		Traits:          []string{"alpha"},
		BuildOptions:    map[string]string{"inject": "ct"},
		ProducerOptions: map[string]string{"link_options": "+regdance +mutate"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	alpha := findTestCandidate(t, roundResult, "alpha")
	if alpha.Verdict != CandidateVerdictRejected {
		t.Fatalf("alpha verdict = %q, want rejected (0.953 is worse than retained champion 0.797 despite beating drifted 0.985 baseline)", alpha.Verdict)
	}
	loaded, err := db.LoadRound(ctx, loopID, 1)
	if err != nil {
		t.Fatal(err)
	}
	state, err := engine.ApplyDecision(ctx, loaded, RoundDecision{Champion: 0, Drop: []string{"alpha"}})
	if err != nil {
		t.Fatalf("keep decision should succeed when candidate regressed vs retained champion: %v", err)
	}
	if state.Score != 0.797 || state.BuildOptions["inject"] != "self" || state.ProducerOptions["link_options"] != "+regdance" {
		t.Fatalf("champion = %+v, want retained 0.797 with inject=self and +regdance", state)
	}
}

func TestFailedDriftedBaselineKeepsRetainedChampionReference(t *testing.T) {
	for _, tc := range []struct {
		name  string
		score float64
		want  CandidateVerdict
	}{
		{name: "neutral", score: 0.805, want: CandidateVerdictNeutral},
		{name: "rejected", score: 0.90, want: CandidateVerdictRejected},
		{name: "accepted", score: 0.70, want: CandidateVerdictAccepted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			loopID := "loop-failed-baseline-" + tc.name
			engine, db, _, _ := newRoundTestEngine(t, loopID,
				func(_ context.Context, candidate Candidate, dir string) (string, error) {
					if len(candidate.TraitNames) == 0 {
						return "", fmt.Errorf("champion build failed under drifted options")
					}
					return roundTestBuild(ctx, candidate, dir)
				},
				func(_ context.Context, _ Candidate, _ string) (CandidateEvaluation, error) {
					return CandidateEvaluation{
						Model: "endpointpe-v4-model", Score: tc.score,
						Execution: executionBlocked, DetectionHigh: true,
					}, nil
				})
			defer db.Close()
			base := roundTestTraitBase(t, db, loopID)
			champion := ChampionState{
				LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.80,
				ScoreModel: "endpointpe-v4-model", Execution: executionBlocked, High: true,
				BuildOptions: map[string]string{"format": "exe"},
			}
			if err := db.SetChampion(ctx, champion); err != nil {
				t.Fatal(err)
			}
			result, err := engine.Run(ctx, champion, []plannedCandidate{{
				Name: "alpha", Traits: []string{"alpha"},
				BuildOptions: map[string]string{"format": "service"},
			}})
			if err != nil {
				t.Fatal(err)
			}
			alpha := findTestCandidate(t, result, "alpha")
			if alpha.Verdict != tc.want {
				t.Fatalf("alpha verdict = %q, want %q against retained champion 0.80", alpha.Verdict, tc.want)
			}
			if tc.want == CandidateVerdictAccepted {
				return
			}
			loaded, err := db.LoadRound(ctx, loopID, 1)
			if err != nil {
				t.Fatal(err)
			}
			state, err := engine.ApplyDecision(ctx, loaded, RoundDecision{Champion: 0, Drop: []string{"alpha"}})
			if err != nil {
				t.Fatalf("keep decision should succeed when candidate is not improvement: %v", err)
			}
			if state.Score != 0.80 || state.BuildOptions["format"] != "exe" {
				t.Fatalf("champion = score %.3f opts %v, want retained 0.80 with format=exe", state.Score, state.BuildOptions)
			}
		})
	}
}

func TestSnapshotRoundStateRestoresChampionOptionsNotEditorDrift(t *testing.T) {
	e := &evolver{activeProducer: "crystal_pack"}
	champion := ChampionState{
		Measured:        true,
		BuildOptions:    map[string]string{"inject": "self"},
		ProducerOptions: map[string]string{"link_options": "+regdance"},
	}
	// Simulate editor mutating build and producer options before RoundEvaluate.
	e.replaceBuildOptions(map[string]string{"inject": "ct"})
	e.replaceProducerOptions("crystal_pack", map[string]string{"link_options": "+regdance +mutate"})

	guard := e.snapshotRoundState(sourceRoot{Name: "loader_windows"}, champion)
	e.restoreRoundState(guard)

	if got := e.buildOptionsSnapshot()["inject"]; got != "self" {
		t.Fatalf("build option inject = %q, want self (champion option)", got)
	}
	if got := e.activeProducerOptions()["link_options"]; got != "+regdance" {
		t.Fatalf("producer link_options = %q, want +regdance (champion option)", got)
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

type emptyError struct{}

func (emptyError) Error() string { return "" }

func TestFailedDriftedBaselineWithZeroScoreRetainedChampion(t *testing.T) {
	t.Run("failed baseline preserves zero-score retained champion", func(t *testing.T) {
		ctx := t.Context()
		const loopID = "loop-zero-retained-failed-base"
		engine, db, _, _ := newRoundTestEngine(t, loopID,
			func(_ context.Context, candidate Candidate, dir string) (string, error) {
				if len(candidate.TraitNames) == 0 {
					return "", fmt.Errorf("drifted baseline build failed")
				}
				return roundTestBuild(ctx, candidate, dir)
			},
			func(_ context.Context, _ Candidate, _ string) (CandidateEvaluation, error) {
				return CandidateEvaluation{
					Model: "endpointpe-v4-model", Score: 0.90,
					Execution: executionBlocked, DetectionHigh: true,
				}, nil
			})
		defer db.Close()
		base := roundTestTraitBase(t, db, loopID)
		champion := ChampionState{
			LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.0,
			ScoreModel: "endpointpe-v4-model", Execution: executionVerified, High: false,
			BuildOptions: map[string]string{"format": "exe"},
		}
		if err := db.SetChampion(ctx, champion); err != nil {
			t.Fatal(err)
		}
		result, err := engine.Run(ctx, champion, []plannedCandidate{{
			Name: "alpha", Traits: []string{"alpha"},
			BuildOptions: map[string]string{"format": "service"},
		}})
		if err != nil {
			t.Fatal(err)
		}
		alpha := findTestCandidate(t, result, "alpha")
		if alpha.Verdict != CandidateVerdictRejected {
			t.Fatalf("alpha verdict = %q, want rejected against 0.0 retained champion", alpha.Verdict)
		}
	})

	t.Run("higher drifted baseline still clamps reference to zero retained champion", func(t *testing.T) {
		ctx := t.Context()
		const loopID = "loop-zero-retained-higher-base"
		engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild,
			func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
				score := 0.50
				if len(candidate.TraitNames) > 0 {
					score = 0.30
				}
				return CandidateEvaluation{
					Model: "endpointpe-v4-model", Score: score,
					Execution: executionBlocked, DetectionHigh: false,
				}, nil
			})
		defer db.Close()
		base := roundTestTraitBase(t, db, loopID)
		champion := ChampionState{
			LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.0,
			ScoreModel: "endpointpe-v4-model", Execution: executionVerified, High: false,
			BuildOptions: map[string]string{"format": "exe"},
		}
		if err := db.SetChampion(ctx, champion); err != nil {
			t.Fatal(err)
		}
		result, err := engine.Run(ctx, champion, []plannedCandidate{{
			Name: "alpha", Traits: []string{"alpha"},
			BuildOptions: map[string]string{"format": "service"},
		}})
		if err != nil {
			t.Fatal(err)
		}
		alpha := findTestCandidate(t, result, "alpha")
		if alpha.Verdict != CandidateVerdictRejected {
			t.Fatalf("alpha verdict = %q, want rejected when refScore clamps to 0.0", alpha.Verdict)
		}
	})
}

func TestFailedDriftedBaselineUnscoredCandidates(t *testing.T) {
	cases := []struct {
		name string
		eval CandidateEvaluation
		want CandidateVerdict
	}{
		{
			name: "offline unscored rejected",
			eval: CandidateEvaluation{Execution: executionOffline},
			want: CandidateVerdictRejected,
		},
		{
			name: "fresh high detection unscored rejected",
			eval: CandidateEvaluation{Execution: executionVerified, Verified: true, DetectionHigh: true},
			want: CandidateVerdictRejected,
		},
		{
			name: "clean verified unscored accepted",
			eval: CandidateEvaluation{Execution: executionVerified, Verified: true, DetectionHigh: false},
			want: CandidateVerdictAccepted,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			loopID := "loop-unscored-retained-" + tc.name
			engine, db, _, _ := newRoundTestEngine(t, loopID,
				func(_ context.Context, candidate Candidate, dir string) (string, error) {
					if len(candidate.TraitNames) == 0 {
						return "", fmt.Errorf("drifted baseline build failed")
					}
					return roundTestBuild(ctx, candidate, dir)
				},
				func(_ context.Context, _ Candidate, _ string) (CandidateEvaluation, error) {
					return tc.eval, nil
				})
			defer db.Close()
			engine.requireUsableExecution = true
			base := roundTestTraitBase(t, db, loopID)
			champion := ChampionState{
				LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.80,
				ScoreModel: "endpointpe-v4-model", Execution: executionBlocked, High: false,
				BuildOptions: map[string]string{"format": "exe"},
			}
			if err := db.SetChampion(ctx, champion); err != nil {
				t.Fatal(err)
			}
			result, err := engine.Run(ctx, champion, []plannedCandidate{{
				Name: "alpha", Traits: []string{"alpha"},
				BuildOptions: map[string]string{"format": "service"},
			}})
			if err != nil {
				t.Fatal(err)
			}
			alpha := findTestCandidate(t, result, "alpha")
			if alpha.Verdict != tc.want {
				t.Fatalf("alpha verdict = %q, want %q", alpha.Verdict, tc.want)
			}
		})
	}
}

func TestFailedDriftedBaselineBandUsesRetainedModel(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-retained-band-model"
	engine, db, rec, root := newRoundTestEngine(t, loopID,
		func(_ context.Context, candidate Candidate, dir string) (string, error) {
			if len(candidate.TraitNames) == 0 {
				return "", fmt.Errorf("drifted baseline build failed")
			}
			return roundTestBuild(ctx, candidate, dir)
		},
		func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			if candidate.Name == "alpha" {
				return CandidateEvaluation{
					Model: scoreModelFindingsDetection, Score: 5.0,
					Execution: executionVerified, Verified: true,
				}, nil
			}
			return CandidateEvaluation{
				Model: "endpointpe-v4-model", Score: 0.70,
				Execution: executionBlocked, DetectionHigh: true,
			}, nil
		})
	defer db.Close()
	base := roundTestTraitBase(t, db, loopID)
	commitTestTrait(t, ctx, rec, root, db, loopID, base, "beta", "b.c", "b1\n")
	champion := ChampionState{
		LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.80,
		ScoreModel: "endpointpe-v4-model", Execution: executionBlocked, High: true,
		BuildOptions: map[string]string{"format": "exe"},
	}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	result, err := engine.Run(ctx, champion, []plannedCandidate{
		{Name: "alpha", Traits: []string{"alpha"}, BuildOptions: map[string]string{"format": "service"}},
		{Name: "beta", Traits: []string{"beta"}, BuildOptions: map[string]string{"format": "service"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Band >= 0.5 {
		t.Fatalf("result.Band = %.3f, want ML band floor (~0.02), not findings band floor", result.Band)
	}
	beta := findTestCandidate(t, result, "beta")
	if beta.Verdict != CandidateVerdictAccepted {
		t.Fatalf("beta verdict = %q, want accepted (0.70 vs retained 0.80 with ML band)", beta.Verdict)
	}
}

func TestRoundMechanismPersistsAndEmptyErrorMarksInvalid(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-round-mechanism-persist"
	engine, db, _, _ := newRoundTestEngine(t, loopID,
		func(_ context.Context, candidate Candidate, dir string) (string, error) {
			if candidate.Name == "alpha" {
				return "", emptyError{}
			}
			return roundTestBuild(ctx, candidate, dir)
		},
		func(_ context.Context, _ Candidate, _ string) (CandidateEvaluation, error) {
			return CandidateEvaluation{
				Model: "endpointpe-v4-model", Score: 0.50,
				Execution: executionVerified, Verified: true,
			}, nil
		})
	defer db.Close()
	engine.mechanism = "pe-image"
	base := roundTestTraitBase(t, db, loopID)
	champion := ChampionState{LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.80, ScoreModel: "endpointpe-v4-model"}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	result, err := engine.Run(ctx, champion, []plannedCandidate{{Name: "alpha", Traits: []string{"alpha"}}})
	if err != nil {
		t.Fatal(err)
	}
	alpha := findTestCandidate(t, result, "alpha")
	if alpha.Candidate.State != CandidateStateInvalid || alpha.Verdict != CandidateVerdictRejected {
		t.Fatalf("empty error build produced state=%q verdict=%q, want invalid/rejected", alpha.Candidate.State, alpha.Verdict)
	}
	loaded, err := db.LoadRound(ctx, loopID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Mechanism != "pe-image" {
		t.Fatalf("loaded.Mechanism = %q, want pe-image", loaded.Mechanism)
	}
	if _, err := engine.ApplyDecision(ctx, loaded, RoundDecision{Champion: 0, Drop: []string{"alpha"}}); err != nil {
		t.Fatal(err)
	}
	rounds, err := db.Rounds(ctx, loopID)
	if err != nil || len(rounds) != 1 {
		t.Fatalf("rounds = %+v err=%v", rounds, err)
	}
	if rounds[0].Mechanism != "pe-image" {
		t.Fatalf("persisted round mechanism = %q, want pe-image", rounds[0].Mechanism)
	}
}

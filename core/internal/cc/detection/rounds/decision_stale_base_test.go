package rounds

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/telemetry"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/workspace"
)

func TestApplyDecisionAfterAdoptDebugFixProtectsFixedChampion(t *testing.T) {
	ctx := context.Background()
	storeRoot := t.TempDir()
	modDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modDir, "loader.c"), []byte("int v = 1;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	root := model.SourceRoot{Name: "loader", Dir: modDir, Writable: true}
	rec, err := workspace.NewRecorder(storeRoot, "loop-fix-decision", []model.SourceRoot{root}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.Init(ctx); err != nil {
		t.Fatal(err)
	}
	db, err := telemetry.OpenTelemetryDB(filepath.Join(storeRoot, "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	oldHash, err := rec.ResolveCommit(root, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	oldCommit := oldHash.String()
	// Commit a trait off oldCommit.
	traitDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(traitDir, "loader.c"), []byte("int v = 10;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	traitCommit, err := rec.CommitTrait(ctx, root, "traits/alpha", traitDir, oldCommit, "alpha", []string{"loader.c"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.SaveTrait(ctx, model.Trait{
		LoopID: "loop-fix-decision", Name: "alpha", Kind: model.TraitKindSourcePatch,
		Module: root.Name, Files: []string{"loader.c"}, Status: model.TraitStatusCommitted,
		Round: 1, BaseCommit: oldCommit, CommitSHA: traitCommit, Branch: "traits/alpha",
	}); err != nil {
		t.Fatal(err)
	}

	// Record round 1 measured on oldCommit with baseline (0.90) and accepted alpha (0.50).
	baseID, err := db.SaveCandidate(ctx, model.Candidate{
		LoopID: "loop-fix-decision", Name: model.BaselineCandidateName, Round: 1,
		BaseCommit: oldCommit, State: model.CandidateStateEvaluated, Verdict: string(model.CandidateVerdictBaseline),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, model.CandidateEvaluation{
		CandidateID: baseID, Replicate: 0, Model: "endpointpe-v4-model", Score: 0.90, Execution: model.ExecutionBlocked,
	}); err != nil {
		t.Fatal(err)
	}
	alphaID, err := db.SaveCandidate(ctx, model.Candidate{
		LoopID: "loop-fix-decision", Name: "alpha", Round: 1, BaseCommit: oldCommit,
		TraitNames: []string{"alpha"}, CompositionCommits: []string{traitCommit},
		State: model.CandidateStateEvaluated, Verdict: string(model.CandidateVerdictAccepted),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, model.CandidateEvaluation{
		CandidateID: alphaID, Replicate: 0, Model: "endpointpe-v4-model", Score: 0.50, Execution: model.ExecutionVerified, Verified: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveRound(ctx, model.RoundRecord{
		LoopID: "loop-fix-decision", Round: 1, ChampionBefore: oldCommit, Verdict: model.RoundVerdictEvaluated,
	}); err != nil {
		t.Fatal(err)
	}

	// Simulate AdoptDebugFix advancing champion to fixCommit with Measured=false.
	if err := os.WriteFile(filepath.Join(modDir, "loader.c"), []byte("int v = 2;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fixCommit, changed, err := rec.CommitOnBase(ctx, root, modDir, oldCommit, "debugger crash fix", false)
	if err != nil || !changed {
		t.Fatalf("CommitOnBase failed: changed=%v err=%v", changed, err)
	}
	if err := rec.MoveRef(root, workspace.ChampionBranch, fixCommit); err != nil {
		t.Fatal(err)
	}
	if err := db.SetChampion(ctx, model.ChampionState{
		LoopID: "loop-fix-decision", CommitSHA: fixCommit, Measured: false, Score: 0,
	}); err != nil {
		t.Fatal(err)
	}

	loaded, err := db.LoadRound(ctx, "loop-fix-decision", 1)
	if err != nil {
		t.Fatal(err)
	}
	eng := &Engine{
		LoopID: "loop-fix-decision", Round: 1, Rec: rec, Root: root,
		Store: db, StoreRoot: storeRoot, RequireUsableExecution: true,
	}

	// Promoting alpha (measured on oldCommit) must be rejected once champion moved to fixCommit.
	if _, err := eng.ApplyDecision(ctx, loaded, model.RoundDecision{Champion: alphaID, Keep: []string{"alpha"}}); err == nil || !strings.Contains(err.Error(), "measured against commit") {
		t.Fatalf("promoting stale-base candidate error = %v, want stale-base rejection", err)
	}

	// Keeping champion=0 must succeed without resurrecting oldCommit's 0.90 score.
	next, err := eng.ApplyDecision(ctx, loaded, model.RoundDecision{Champion: 0, Drop: []string{"alpha"}, Rationale: "re-measure crash fix"})
	if err != nil {
		t.Fatalf("keep decision failed: %v", err)
	}
	if next.CommitSHA != fixCommit || next.Measured || next.Score != 0 {
		t.Fatalf("keep decision corrupted fixed champion: %+v", next)
	}
}

func TestApplyDecisionRejectsOfflineCandidatePromotion(t *testing.T) {
	ctx := context.Background()
	eng := &Engine{LoopID: "loop-offline-reject", Round: 1}
	base := model.ChampionState{
		LoopID:    "loop-offline-reject",
		CommitSHA: "base-sha",
		Measured:  true,
		Score:     0.5,
		Execution: model.ExecutionVerified,
	}
	for _, tc := range []struct {
		name      string
		candidate model.Candidate
		verdict   model.CandidateVerdict
	}{
		{
			name:      "trait candidate offline neutral",
			candidate: model.Candidate{ID: 1, Name: "alpha", TraitNames: []string{"alpha"}, BaseCommit: "base-sha"},
			verdict:   model.CandidateVerdictNeutral,
		},
		{
			name:      "option candidate offline accepted",
			candidate: model.Candidate{ID: 2, Name: model.BuildOptionsCandidateName, BaseCommit: "base-sha"},
			verdict:   model.CandidateVerdictAccepted,
		},
		{
			name:      "baseline candidate offline neutral",
			candidate: model.Candidate{ID: 3, Name: model.BaselineCandidateName, BaseCommit: "base-sha"},
			verdict:   model.CandidateVerdictNeutral,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := model.RoundResult{
				Round:    1,
				Champion: base,
				Candidates: []model.CandidateResult{{
					Candidate: tc.candidate,
					Verdict:   tc.verdict,
					Execution: model.ExecutionOffline,
				}},
			}
			if _, err := eng.ApplyDecision(ctx, result, model.RoundDecision{Champion: tc.candidate.ID}); err == nil || !strings.Contains(err.Error(), "execution=offline") {
				t.Fatalf("ApplyDecision(offline) = %v, want execution=offline rejection", err)
			}
		})
	}
}

func TestDebugReplicateWorthRepairTreatsNonVerifiedChampionAsUnmeasured(t *testing.T) {
	cleanOfflineRun := model.CandidateReplicate{
		Execution:     model.ExecutionOffline,
		DetectionHigh: false,
		Model:         "endpointpe-v4-model",
		Score:         0.8,
	}
	for _, exec := range []string{model.ExecutionOffline, model.ExecutionBlocked, model.ExecutionUnverified, ""} {
		champion := model.ChampionState{
			Measured:   true,
			Score:      0.1,
			ScoreModel: "endpointpe-v4-model",
			High:       false,
			Execution:  exec,
		}
		if !debugReplicateWorthRepair(cleanOfflineRun, champion, 0.02) {
			t.Fatalf("debugReplicateWorthRepair returned false for non-verified champion execution=%q", exec)
		}
	}
	verifiedChampion := model.ChampionState{
		Measured:   true,
		Score:      0.1,
		ScoreModel: "endpointpe-v4-model",
		High:       false,
		Execution:  model.ExecutionVerified,
	}
	if debugReplicateWorthRepair(cleanOfflineRun, verifiedChampion, 0.02) {
		t.Fatal("debugReplicateWorthRepair returned true for clean verified champion with much better score")
	}
}

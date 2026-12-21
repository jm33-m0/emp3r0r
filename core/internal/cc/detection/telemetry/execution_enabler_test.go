package telemetry

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

func TestExecutionEnablerExcludesDroppedAndFindingsOnlyTraits(t *testing.T) {
	ctx := context.Background()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	const loopID = "loop-enabler-stale"
	if _, err := db.SaveTrait(ctx, model.Trait{
		LoopID: loopID, Name: "dropped-gate", Kind: model.TraitKindSourcePatch,
		Status: model.TraitStatusDropped, Round: 3,
	}); err != nil {
		t.Fatal(err)
	}
	dropped, err := db.SaveCandidate(ctx, model.Candidate{
		LoopID: loopID, Name: "dropped-gate+debug-directory", Round: 3,
		BaseCommit: "base", TraitNames: []string{"dropped-gate", "debug-directory"},
		State: model.CandidateStateEvaluated,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, model.CandidateEvaluation{
		CandidateID: dropped, Replicate: 0, Model: "endpointpe-v4-model", Score: 0.2,
		Execution: model.ExecutionOffline, DetectionHigh: false,
	}); err != nil {
		t.Fatal(err)
	}

	hygiene, err := db.SaveCandidate(ctx, model.Candidate{
		LoopID: loopID, Name: "hygiene-gate", Round: 3,
		BaseCommit: "base", TraitNames: []string{"hygiene-gate"},
		State: model.CandidateStateEvaluated,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, model.CandidateEvaluation{
		CandidateID: hygiene, Replicate: 0, Model: model.ScoreModelFindingsHygiene, Score: 4,
		Execution: model.ExecutionOffline, DetectionHigh: false,
	}); err != nil {
		t.Fatal(err)
	}

	got, err := db.ExecutionEnablerTraitsFor(ctx, loopID, []string{"debug-directory"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("ExecutionEnablerTraitsFor = %v, want none for dropped/findings-only candidates", got)
	}

	real, err := db.SaveCandidate(ctx, model.Candidate{
		LoopID: loopID, Name: "real-gate", Round: 4,
		BaseCommit: "base", TraitNames: []string{"real-gate"},
		State: model.CandidateStateEvaluated,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, model.CandidateEvaluation{
		CandidateID: real, Replicate: 0, Model: "endpointpe-v4-model", Score: 0.2,
		Execution: model.ExecutionOffline, DetectionHigh: false,
	}); err != nil {
		t.Fatal(err)
	}
	got, err = db.ExecutionEnablerTraitsFor(ctx, loopID, []string{"debug-directory"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != "real-gate" {
		t.Fatalf("ExecutionEnablerTraitsFor = %v, want [real-gate]", got)
	}
}

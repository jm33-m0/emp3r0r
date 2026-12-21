package telemetry

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

func TestLoadRoundDoesNotResurrectStaleBaselineAfterCommitAdvance(t *testing.T) {
	ctx := context.Background()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	loopID := "loop-stale-baseline"
	oldCommit := "1111111111111111111111111111111111111111"
	fixCommit := "2222222222222222222222222222222222222222"

	// Round 1 measured baseline on oldCommit.
	candID, err := db.SaveCandidate(ctx, model.Candidate{
		LoopID:     loopID,
		Name:       model.BaselineCandidateName,
		Round:      1,
		BaseCommit: oldCommit,
		State:      model.CandidateStateEvaluated,
		Verdict:    string(model.CandidateVerdictBaseline),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, model.CandidateEvaluation{
		CandidateID: candID,
		Replicate:   0,
		Model:       "endpointpe-v4-model",
		Score:       0.92,
		Execution:   model.ExecutionBlocked,
		Findings:    []string{"high elastic/malware"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveRound(ctx, model.RoundRecord{
		LoopID:         loopID,
		Round:          1,
		ChampionBefore: oldCommit,
		Verdict:        model.RoundVerdictEvaluated,
	}); err != nil {
		t.Fatal(err)
	}

	// AdoptDebugFix advanced champion to fixCommit and cleared Measured/Score.
	if err := db.SetChampion(ctx, model.ChampionState{
		LoopID:    loopID,
		CommitSHA: fixCommit,
		Measured:  false,
		Score:     0,
	}); err != nil {
		t.Fatal(err)
	}

	loaded, err := db.LoadRound(ctx, loopID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Champion.CommitSHA != fixCommit {
		t.Fatalf("Champion.CommitSHA = %s, want %s", loaded.Champion.CommitSHA, fixCommit)
	}
	if loaded.Champion.Measured || loaded.Champion.Score != 0 || len(loaded.Champion.Findings) != 0 {
		t.Fatalf("LoadRound resurrected stale C_old baseline onto C_fix: %+v", loaded.Champion)
	}
}

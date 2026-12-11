package detection

import (
	"testing"

	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

// A candidate that never produced a usable scan is not a measurement, so
// memory must not record it as a loss; rejected traits must not attach bad
// edits as examples; and winning traits carry their example edit even across
// resumed loop attempts.
func TestTraitMemorySkipsUnmeasuredAndKeepsExampleEdits(t *testing.T) {
	ctx := t.Context()
	const baseLoopID = "loop-trait-memory"
	const attemptLoopID = "loop-trait-memory-r2"
	_, db, _, _ := newRoundTestEngine(t, baseLoopID, roundTestBuild, nil)
	defer db.Close()
	e := &evolver{
		db:         db,
		baseLoopID: baseLoopID,
		cfg:        EvolveConfig{LoopID: attemptLoopID, BaseLoopID: baseLoopID},
		logf:       func(logging.Class, string, ...any) {},
	}
	if err := db.SetChampion(ctx, ChampionState{
		LoopID: baseLoopID, CommitSHA: "base", Measured: true, Score: 0.9,
		Execution: executionBlocked,
		Findings:  []string{"high elastic/malware-prevention-alert Malware Prevention Alert"},
	}); err != nil {
		t.Fatal(err)
	}

	// Invalid and offline candidates must not be recorded as losses.
	e.recordTraitOutcomes(ctx, RoundResult{Round: 1, Candidates: []CandidateResult{
		{
			Candidate: Candidate{
				LoopID: baseLoopID, Round: 1, TraitNames: []string{"never-ran"},
				State: CandidateStateInvalid,
			},
			Verdict:   CandidateVerdictRejected,
			Execution: "none",
		},
		{
			Candidate: Candidate{
				LoopID: baseLoopID, Round: 1, TraitNames: []string{"offline-only"},
				State: CandidateStateEvaluated,
			},
			Verdict:   CandidateVerdictRejected,
			Execution: executionOffline,
		},
	}})
	for _, name := range []string{"trait|never-ran", "trait|offline-only"} {
		if got := countTraitMemory(t, db, name); got != 0 {
			t.Fatalf("%s recorded %d memory rows, want none", name, got)
		}
	}

	// Rejected blocked traits record a loss without attaching their edit as a winning example.
	if _, err := db.SaveTrait(ctx, Trait{
		LoopID: baseLoopID, Name: "bad-trait", Kind: TraitKindSourcePatch,
		Module: "loader_windows", Files: []string{"bad.c"},
		Status: TraitStatusCommitted, Round: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEdit(ctx, EditRecord{
		LoopID: attemptLoopID, Iteration: 1, Module: "loader_windows", File: "bad.c",
		Old: "x", New: "y", Kind: EditKindModel,
	}); err != nil {
		t.Fatal(err)
	}
	e.recordTraitOutcomes(ctx, RoundResult{Round: 1, Candidates: []CandidateResult{{
		Candidate: Candidate{
			LoopID: baseLoopID, Round: 1, TraitNames: []string{"bad-trait"},
			State: CandidateStateEvaluated,
		},
		Verdict:   CandidateVerdictRejected,
		Summary:   replicateSummary{Median: 0.99, N: 1},
		Execution: executionBlocked,
	}}})

	// Accepted trait links its edit even when SaveEdit used the resumed attempt's LoopID.
	if _, err := db.SaveTrait(ctx, Trait{
		LoopID: baseLoopID, Name: "debug-directory", Kind: TraitKindSourcePatch,
		Module: "loader_windows", Files: []string{"./pack.c"},
		Status: TraitStatusCommitted, Round: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEdit(ctx, EditRecord{
		LoopID: attemptLoopID, Iteration: 1, Module: "loader_windows", File: "pack.c",
		Old: "a", New: "b", Kind: EditKindModel,
	}); err != nil {
		t.Fatal(err)
	}
	e.recordTraitOutcomes(ctx, RoundResult{Round: 1, Candidates: []CandidateResult{{
		Candidate: Candidate{
			LoopID: baseLoopID, Round: 1, TraitNames: []string{"debug-directory"},
			State: CandidateStateEvaluated,
		},
		Verdict:   CandidateVerdictAccepted,
		Summary:   replicateSummary{Median: 0.7, N: 2},
		Execution: executionBlocked,
	}}})

	// Static-only accepted traits are still recorded.
	e.recordTraitOutcomes(ctx, RoundResult{Round: 2, Candidates: []CandidateResult{{
		Candidate: Candidate{
			LoopID: baseLoopID, Round: 2, TraitNames: []string{"static-win"},
			State: CandidateStateEvaluated,
		},
		Verdict:   CandidateVerdictAccepted,
		Summary:   replicateSummary{Median: 0.5, N: 1},
		Execution: executionStatic,
	}}})
	if got := countTraitMemory(t, db, "trait|static-win"); got != 1 {
		t.Fatalf("static-win recorded %d memory rows, want 1", got)
	}

	techniques, err := e.memorySearch(ctx, "elastic/malware-prevention-alert", "", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	var sawGood, sawBad bool
	for _, technique := range techniques {
		switch technique.Name {
		case "trait|debug-directory":
			sawGood = true
			if len(technique.Examples) != 1 {
				t.Fatalf("examples = %+v, want the winning edit", technique.Examples)
			}
			if example := technique.Examples[0]; example.File != "pack.c" || example.New != "b" {
				t.Fatalf("example = %+v, want pack.c with the accepted edit", example)
			}
		case "trait|bad-trait":
			sawBad = true
			if len(technique.Examples) != 0 {
				t.Fatalf("rejected trait linked examples = %+v, want none", technique.Examples)
			}
		}
	}
	if !sawGood {
		t.Fatal("accepted trait missing from memory")
	}
	if !sawBad {
		t.Fatal("rejected blocked trait missing from memory")
	}
}

func countTraitMemory(t *testing.T, db *TelemetryDB, name string) int {
	t.Helper()
	var count int
	if err := db.db.QueryRow(
		`SELECT COUNT(*) FROM loop_memory_techniques WHERE mechanism = 'round-trait' AND name = ?`,
		name).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

package detection

import (
	"encoding/json"
	"strings"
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

func TestLoopMemoryRecordsCombinationAsFirstClassEntry(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-combination-memory"
	_, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild, nil)
	defer db.Close()
	e := &evolver{
		db:   db,
		cfg:  EvolveConfig{LoopID: loopID},
		logf: func(logging.Class, string, ...any) {},
	}
	for _, trait := range []Trait{
		{LoopID: loopID, Name: "alpha", Kind: TraitKindSourcePatch, Module: "loader_windows", Files: []string{"a.c"}, Status: TraitStatusCommitted, Round: 1},
		{LoopID: loopID, Name: "beta", Kind: TraitKindSourcePatch, Module: "loader_windows", Files: []string{"b.c"}, Status: TraitStatusCommitted, Round: 1},
	} {
		if _, err := db.SaveTrait(ctx, trait); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{"a.c", "b.c"} {
		if err := db.SaveEdit(ctx, EditRecord{
			LoopID: loopID, Iteration: 1, Module: "loader_windows", File: file,
			Old: "old", New: "new", Kind: EditKindModel,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SetChampion(ctx, ChampionState{
		LoopID: loopID, CommitSHA: "base", Measured: true, Score: 0.9,
		Execution: executionBlocked,
		Findings:  []string{"high elastic/malware-prevention-alert Malware Prevention Alert"},
	}); err != nil {
		t.Fatal(err)
	}
	blocked := &TelemetryCoverage{Delivered: []string{"etw_ti", "elastic"}}
	e.recordTraitOutcomes(ctx, RoundResult{
		Round: 1, Mechanism: "pe-image",
		Candidates: []CandidateResult{{
			Candidate: Candidate{LoopID: loopID, Round: 1, TraitNames: []string{"beta", "alpha"}, State: CandidateStateEvaluated},
			Verdict:   CandidateVerdictAccepted, Summary: replicateSummary{Median: 0.6, N: 2},
			Execution: executionBlocked, Coverage: blocked, TracePK: 17, Verified: true,
		}},
	})
	e.recordTraitOutcomes(ctx, RoundResult{
		Round: 2, Mechanism: "pe-image",
		Candidates: []CandidateResult{{
			Candidate: Candidate{LoopID: loopID, Round: 2, TraitNames: []string{"alpha", "beta"}, State: CandidateStateEvaluated},
			Verdict:   CandidateVerdictRejected, Summary: replicateSummary{Median: 0.9, N: 1},
			Execution: executionBlocked,
		}},
	})
	combinations, err := e.memoryCombinationSearch(ctx, "elastic/malware-prevention-alert", "", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(combinations) != 1 {
		t.Fatalf("combinations = %+v, want one entry", combinations)
	}
	got := combinations[0]
	if got.Mechanism != "pe-image" || len(got.Traits) != 2 || got.Traits[0] != "alpha" || got.Traits[1] != "beta" {
		t.Fatalf("combination = %+v, want pe-image with [alpha beta]", got)
	}
	if got.Wins != 1 || got.Losses != 1 || got.Samples != 2 {
		t.Fatalf("combination outcome = wins %d losses %d samples %d, want 1/1/2", got.Wins, got.Losses, got.Samples)
	}
	if got.BestMLScore <= 0 || got.BestMLScore > 0.6001 {
		t.Fatalf("combination best score = %v, want 0.6", got.BestMLScore)
	}
	if len(got.Examples) != 2 {
		t.Fatalf("combination examples = %+v, want both trait edits", got.Examples)
	}
	var linkedTechniques, linkedFindings, linkedEdits, evidence int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM loop_memory_combination_techniques`).Scan(&linkedTechniques); err != nil {
		t.Fatal(err)
	}
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM loop_memory_combination_findings`).Scan(&linkedFindings); err != nil {
		t.Fatal(err)
	}
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM loop_memory_combination_edits`).Scan(&linkedEdits); err != nil {
		t.Fatal(err)
	}
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM loop_memory_combination_evidence`).Scan(&evidence); err != nil {
		t.Fatal(err)
	}
	if linkedTechniques != 2 || linkedFindings != 1 || linkedEdits != 2 || evidence != 2 {
		t.Fatalf("links = techniques %d findings %d edits %d evidence %d, want 2/1/2/2",
			linkedTechniques, linkedFindings, linkedEdits, evidence)
	}
	result, err := e.loopMemoryTool().Call(ctx, json.RawMessage(`{"rule":"elastic/malware-prevention-alert"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	text := result.Flatten()
	if !strings.Contains(text, `"combinations"`) || !strings.Contains(text, `"alpha"`) || !strings.Contains(text, `"beta"`) {
		t.Fatalf("LoopMemory output does not return the combination: %s", text)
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

func TestLoopMemorySynergisticPairReturnsCombinationExamples(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-synergistic-pair"
	_, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild, nil)
	defer db.Close()
	e := &evolver{
		db:   db,
		cfg:  EvolveConfig{LoopID: loopID},
		logf: func(logging.Class, string, ...any) {},
	}
	for _, trait := range []Trait{
		{LoopID: loopID, Name: "alpha", Kind: TraitKindSourcePatch, Module: "loader_windows", Files: []string{"a.c"}, Status: TraitStatusCommitted, Round: 1},
		{LoopID: loopID, Name: "beta", Kind: TraitKindSourcePatch, Module: "loader_windows", Files: []string{"b.c"}, Status: TraitStatusCommitted, Round: 1},
	} {
		if _, err := db.SaveTrait(ctx, trait); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{"a.c", "b.c"} {
		if err := db.SaveEdit(ctx, EditRecord{
			LoopID: loopID, Iteration: 1, Module: "loader_windows", File: file,
			Old: "old_" + file, New: "new_" + file, Reason: "edit " + file, Kind: EditKindModel,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SetChampion(ctx, ChampionState{
		LoopID: loopID, CommitSHA: "base", Measured: true, Score: 0.9,
		Execution: executionBlocked,
		Findings:  []string{"high elastic/malware-prevention-alert Malware Prevention Alert"},
	}); err != nil {
		t.Fatal(err)
	}
	// Singles fail before the synergistic pair succeeds in the same round.
	e.recordTraitOutcomes(ctx, RoundResult{
		Round: 1, Mechanism: "pe-image",
		Candidates: []CandidateResult{
			{
				Candidate: Candidate{LoopID: loopID, Round: 1, TraitNames: []string{"alpha"}, State: CandidateStateEvaluated},
				Verdict:   CandidateVerdictRejected, Summary: replicateSummary{Median: 0.95, N: 1},
				Execution: executionBlocked,
			},
			{
				Candidate: Candidate{LoopID: loopID, Round: 1, TraitNames: []string{"beta"}, State: CandidateStateEvaluated},
				Verdict:   CandidateVerdictRejected, Summary: replicateSummary{Median: 0.95, N: 1},
				Execution: executionBlocked,
			},
			{
				Candidate: Candidate{LoopID: loopID, Round: 1, TraitNames: []string{"alpha", "beta"}, State: CandidateStateEvaluated},
				Verdict:   CandidateVerdictAccepted, Summary: replicateSummary{Median: 0.40, N: 2},
				Execution: executionVerified, Verified: true,
			},
		},
	})
	var techEdits int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM loop_memory_edits`).Scan(&techEdits); err != nil {
		t.Fatal(err)
	}
	if techEdits != 0 {
		t.Fatalf("loop_memory_edits = %d, want 0 because singles were rejected", techEdits)
	}
	combinations, err := e.memoryCombinationSearch(ctx, "elastic/malware-prevention-alert", "", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(combinations) != 1 {
		t.Fatalf("combinations = %+v, want 1", combinations)
	}
	if len(combinations[0].Examples) != 2 {
		t.Fatalf("synergistic combination examples = %+v, want 2 from loop_memory_combination_edits", combinations[0].Examples)
	}
}

func TestLoopMemoryCombinationSearchOrderingDedupAndQuery(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-combo-query-order"
	_, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild, nil)
	defer db.Close()
	e := &evolver{
		db:   db,
		cfg:  EvolveConfig{LoopID: loopID},
		logf: func(logging.Class, string, ...any) {},
	}
	for _, name := range []string{"a", "b", "c", "d", "n1", "n2", "synergy_x", "synergy_y"} {
		if _, err := db.SaveTrait(ctx, Trait{
			LoopID: loopID, Name: name, Kind: TraitKindSourcePatch, Module: "loader_windows",
			Files: []string{name + ".c"}, Status: TraitStatusCommitted, Round: 1,
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Tie on wins (1) and best_ml_score (0.50), different avg_score (0.55 vs 0.85).
	if err := db.SetChampion(ctx, ChampionState{
		LoopID: loopID, CommitSHA: "base", Measured: true, Score: 0.9,
		Execution: executionBlocked,
		Findings:  []string{"high pe/entropy high entropy"},
	}); err != nil {
		t.Fatal(err)
	}
	// Record combo [a, b] with scores 0.50 (win) and 0.60 (loss) -> avg 0.55, best 0.50.
	// Record combo [c, d] with scores 0.50 (win) and 1.20 (loss) -> avg 0.85, best 0.50.
	e.recordTraitOutcomes(ctx, RoundResult{
		Round: 1, Mechanism: "pe-image",
		Candidates: []CandidateResult{
			{
				Candidate: Candidate{LoopID: loopID, Round: 1, TraitNames: []string{"a", "b"}, State: CandidateStateEvaluated},
				Verdict:   CandidateVerdictAccepted, Summary: replicateSummary{Median: 0.50, N: 1},
				Execution: executionBlocked,
			},
			{
				Candidate: Candidate{LoopID: loopID, Round: 1, TraitNames: []string{"c", "d"}, State: CandidateStateEvaluated},
				Verdict:   CandidateVerdictAccepted, Summary: replicateSummary{Median: 0.50, N: 1},
				Execution: executionBlocked,
			},
		},
	})
	e.recordTraitOutcomes(ctx, RoundResult{
		Round: 2, Mechanism: "pe-image",
		Candidates: []CandidateResult{
			{
				Candidate: Candidate{LoopID: loopID, Round: 2, TraitNames: []string{"a", "b"}, State: CandidateStateEvaluated},
				Verdict:   CandidateVerdictRejected, Summary: replicateSummary{Median: 0.60, N: 1},
				Execution: executionBlocked,
			},
			{
				Candidate: Candidate{LoopID: loopID, Round: 2, TraitNames: []string{"c", "d"}, State: CandidateStateEvaluated},
				Verdict:   CandidateVerdictRejected, Summary: replicateSummary{Median: 1.20, N: 1},
				Execution: executionBlocked,
			},
		},
	})
	// Link [a, b] to a second matching finding so multi-finding join would duplicate without GROUP BY.
	if err := db.SetChampion(ctx, ChampionState{
		LoopID: loopID, CommitSHA: "base", Measured: true, Score: 0.9,
		Execution: executionBlocked,
		Findings:  []string{"high pe/entropy-overlay overlay entropy"},
	}); err != nil {
		t.Fatal(err)
	}
	// Record a neutral combo with a much lower absolute score; a neutral score must not outrank net winners.
	e.recordTraitOutcomes(ctx, RoundResult{
		Round: 3, Mechanism: "pe-image",
		Candidates: []CandidateResult{{
			Candidate: Candidate{LoopID: loopID, Round: 3, TraitNames: []string{"n1", "n2"}, State: CandidateStateEvaluated},
			Verdict:   CandidateVerdictNeutral, Summary: replicateSummary{Median: 0.10, N: 1},
			Execution: executionBlocked,
		}},
	})
	e.recordTraitOutcomes(ctx, RoundResult{
		Round: 4, Mechanism: "pe-image",
		Candidates: []CandidateResult{{
			Candidate: Candidate{LoopID: loopID, Round: 3, TraitNames: []string{"a", "b"}, State: CandidateStateEvaluated},
			Verdict:   CandidateVerdictRejected, Summary: replicateSummary{Median: 0.55, N: 1},
			Execution: executionBlocked,
		}},
	})
	// Record finding-less combo [synergy_x, synergy_y] with distinctive trait names.
	if err := db.SetChampion(ctx, ChampionState{
		LoopID: loopID, CommitSHA: "base", Measured: true, Score: 0.9,
		Execution: executionBlocked, Findings: nil,
	}); err != nil {
		t.Fatal(err)
	}
	e.recordTraitOutcomes(ctx, RoundResult{
		Round: 4, Mechanism: "pe-image",
		Candidates: []CandidateResult{{
			Candidate: Candidate{LoopID: loopID, Round: 4, TraitNames: []string{"synergy_x", "synergy_y"}, State: CandidateStateEvaluated},
			Verdict:   CandidateVerdictAccepted, Summary: replicateSummary{Median: 0.30, N: 1},
			Execution: executionVerified, Verified: true,
		}},
	})

	// 1) Multi-finding rule search deduplicates and ranks net-positive combos above neutral and net-negative ones.
	byRule, err := e.memoryCombinationSearch(ctx, "pe/entropy", "", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(byRule) != 3 {
		t.Fatalf("rule search returned %d rows (%+v), want 3 deduplicated rows", len(byRule), byRule)
	}
	if strings.Join(byRule[0].Traits, "+") != "c+d" || byRule[0].Outcome != "mixed" {
		t.Fatalf("first combo = %+v, want c+d (net-neutral mixed combo ahead of a net-negative one)", byRule[0])
	}
	if strings.Join(byRule[1].Traits, "+") != "n1+n2" || byRule[1].Outcome != "neutral" {
		t.Fatalf("second combo = %+v, want neutral n1+n2 ahead of known-bad a+b despite score 0.10", byRule[1])
	}
	if strings.Join(byRule[2].Traits, "+") != "a+b" || byRule[2].Outcome != "known-bad" {
		t.Fatalf("last combo = %+v, want known-bad a+b ranked below neutral combo", byRule[2])
	}

	// 2) Query-only search finds finding-less combination [synergy_x, synergy_y].
	byQuery, err := e.memoryCombinationSearch(ctx, "", "", "synergy_x", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(byQuery) != 1 || strings.Join(byQuery[0].Traits, "+") != "synergy_x+synergy_y" {
		t.Fatalf("query search = %+v, want finding-less synergy_x+synergy_y", byQuery)
	}

	// 3) loopMemoryBrief checks subsequent findings and falls back when candidates[0] has no match.
	if err := db.SetChampion(ctx, ChampionState{
		LoopID: loopID, CommitSHA: "base", Measured: true, Score: 0.9,
		Execution: executionBlocked,
		Findings:  []string{"high unmatched/rule none", "high pe/entropy-overlay overlay"},
	}); err != nil {
		t.Fatal(err)
	}
	brief := e.loopMemoryBrief()
	if !strings.Contains(brief, "combination `a + b`") {
		t.Fatalf("loopMemoryBrief missed second finding's combination:\n%s", brief)
	}
	if err := db.SetChampion(ctx, ChampionState{
		LoopID: loopID, CommitSHA: "base", Measured: true, Score: 0.9,
		Execution: executionBlocked,
		Findings:  []string{"high unmatched/rule none"},
	}); err != nil {
		t.Fatal(err)
	}
	fallbackBrief := e.loopMemoryBrief()
	if !strings.Contains(fallbackBrief, "combination `synergy_x + synergy_y`") {
		t.Fatalf("loopMemoryBrief did not fall back to global combinations:\n%s", fallbackBrief)
	}
}

func TestCombinationOutcomeLabels(t *testing.T) {
	cases := []struct {
		wins, losses, neutral int
		want                  string
	}{
		{1, 0, 0, "known-good"},
		{2, 1, 0, "known-good"},
		{1, 1, 0, "mixed"},
		{0, 1, 0, "known-bad"},
		{0, 0, 1, "neutral"},
		{0, 0, 0, "unmeasured"},
	}
	for _, tc := range cases {
		if got := combinationOutcomeLabel(tc.wins, tc.losses, tc.neutral); got != tc.want {
			t.Fatalf("combinationOutcomeLabel(%d, %d, %d) = %q, want %q", tc.wins, tc.losses, tc.neutral, got, tc.want)
		}
	}
}

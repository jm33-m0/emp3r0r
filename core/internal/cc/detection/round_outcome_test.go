package detection

import (
	"context"
	"strings"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

// A keep decision re-derived from the round's own candidates must not erase the
// reference or the traits the retained champion carries. The live loop lost
// b64-overlay-container and its 0.804 measurement this way, then planned the
// next round as if the champion had never been measured.
func TestKeepDecisionPreservesRetainedChampion(t *testing.T) {
	ctx := context.Background()
	const loopID = "loop-keep-traits"
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			score := 0.90
			if candidate.Name == "alpha" {
				score = 0.98
			}
			return CandidateEvaluation{
				Model: "endpointpe-v4-model", Score: score, Execution: executionBlocked,
				Findings: []string{"high elastic/malware-prevention-alert Malware Prevention Alert"},
			}, nil
		})
	defer db.Close()
	base := roundTestTraitBase(t, db, loopID)
	champion := ChampionState{
		LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.804,
		Execution: executionBlocked, Traits: []string{"retained-trait"}, High: true,
	}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	result, err := engine.Run(ctx, champion, []plannedCandidate{{Name: "alpha", Traits: []string{"alpha"}}})
	if err != nil {
		t.Fatal(err)
	}
	if candidate := findTestCandidate(t, result, "alpha"); candidate.Verdict != CandidateVerdictRejected {
		t.Fatalf("verdict = %q, want rejected from the higher score", candidate.Verdict)
	}
	// RoundDecision rebuilds the round from the database, not from memory.
	loaded, err := db.LoadRound(ctx, loopID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Champion.Traits) != 1 || loaded.Champion.Traits[0] != "retained-trait" {
		t.Fatalf("loaded champion traits = %v, want the retained trait", loaded.Champion.Traits)
	}
	if !loaded.Champion.Measured || loaded.Champion.Score != 0.804 {
		t.Fatalf("loaded champion = %+v, want the retained measurement", loaded.Champion)
	}
	// The planner lists the champion's own trait as a keep; that is a no-op,
	// not an unknown trait.
	if _, err := engine.ApplyDecision(ctx, loaded, RoundDecision{
		Champion: 0, Keep: []string{"retained-trait"}, Drop: []string{"alpha"},
		Rationale: "the candidate regressed",
	}); err != nil {
		t.Fatalf("keep of the champion's own trait failed: %v", err)
	}
	stored, ok, err := db.Champion(ctx, loopID)
	if err != nil || !ok {
		t.Fatalf("champion = %v %v", ok, err)
	}
	if len(stored.Traits) != 1 || stored.Traits[0] != "retained-trait" {
		t.Fatalf("champion traits after keep = %v, want the retained trait preserved", stored.Traits)
	}
	if !stored.Measured || stored.Score != 0.804 || !stored.High {
		t.Fatalf("champion = %+v, want the retained measurement and detection state intact", stored)
	}
}

// The brief names what this loop already proved, so a rejected technique is not
// re-proposed just because the model has no memory of testing it.
func TestTraitOutcomeBriefNamesKnownGoodAndKnownBad(t *testing.T) {
	ctx := context.Background()
	const loopID = "loop-outcomes-brief"
	scores := map[string]float64{"alpha": 0.70, "beta": 0.99}
	engine, db, rec, root := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			score := 0.90
			if value, ok := scores[candidate.Name]; ok {
				score = value
			}
			return CandidateEvaluation{
				Model: "endpointpe-v4-model", Score: score, Execution: executionBlocked,
				Findings: []string{"high elastic/malware-prevention-alert Malware Prevention Alert"},
			}, nil
		})
	defer db.Close()
	champion := ChampionState{
		LoopID: loopID, CommitSHA: roundTestTraitBase(t, db, loopID), Measured: true, Score: 0.90,
		Execution: executionBlocked,
		Findings:  []string{"high elastic/malware-prevention-alert Malware Prevention Alert"},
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
		t.Fatalf("verdict = %q, want accepted from the lower score", alpha.Verdict)
	}
	e := &evolver{db: db, cfg: EvolveConfig{LoopID: loopID}, logf: func(logging.Class, string, ...any) {}}
	state, err := engine.ApplyDecision(ctx, result, RoundDecision{
		Champion: alpha.Candidate.ID, Keep: []string{"alpha"}, Rationale: "score dropped",
	})
	if err != nil {
		t.Fatal(err)
	}
	e.recordTraitOutcomes(ctx, result)

	// A second round tests a worse trait so the brief has a known-bad entry.
	commitTestTrait(t, ctx, rec, root, db, loopID, state.CommitSHA, "beta", "b.c", "b1\n")
	engine.round = 2
	engine.replicates = 1
	result2, err := engine.Run(ctx, state, []plannedCandidate{{Name: "beta", Traits: []string{"beta"}}})
	if err != nil {
		t.Fatal(err)
	}
	beta := findTestCandidate(t, result2, "beta")
	if beta.Verdict != CandidateVerdictRejected {
		t.Fatalf("beta verdict = %q, want rejected", beta.Verdict)
	}
	if _, err := engine.ApplyDecision(ctx, result2, RoundDecision{
		Champion: 0, Drop: []string{"beta"}, Rationale: "beta regressed",
	}); err != nil {
		t.Fatal(err)
	}
	e.recordTraitOutcomes(ctx, result2)

	brief := e.traitOutcomeBrief()
	if !strings.Contains(brief, "Known good") || !strings.Contains(brief, "`alpha`") {
		t.Fatalf("brief = %q, want the accepted trait under known good", brief)
	}
	if !strings.Contains(brief, "Known bad") || !strings.Contains(brief, "`beta`") {
		t.Fatalf("brief = %q, want the rejected trait under known bad", brief)
	}
	if !strings.Contains(brief, "0.700") || !strings.Contains(brief, "0.990") {
		t.Fatalf("brief = %q, want both measured scores", brief)
	}
	for name, want := range map[string]struct {
		wins, losses int
		score        float64
	}{"alpha": {wins: 1, score: 0.70}, "beta": {losses: 1, score: 0.99}} {
		techniques, err := e.memorySearch(ctx, "elastic/malware-prevention-alert", "", name, 10)
		if err != nil {
			t.Fatal(err)
		}
		var found *memoryTechnique
		for i := range techniques {
			if techniques[i].Name == "trait|"+name {
				found = &techniques[i]
				break
			}
		}
		if found == nil {
			t.Fatalf("%s is not in the rule-scoped memory: %+v", name, techniques)
		}
		if found.Wins != want.wins || found.Losses != want.losses {
			t.Fatalf("%s memory = wins %d losses %d, want %d/%d", name, found.Wins, found.Losses, want.wins, want.losses)
		}
		if found.LastMLScore != want.score {
			t.Fatalf("%s memory score = %v, want %v", name, found.LastMLScore, want.score)
		}
	}
}

// A decision made from a reloaded round must see the band the host classified
// with. LoadRound used to leave it zero, and the planner read "band 0.000" for
// a round whose candidates were judged against the replicate spread.
func TestLoadedRoundKeepsAcceptanceBand(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-band-reload"
	calls := map[string]int{}
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			calls[candidate.Name]++
			score := 0.90
			if calls[candidate.Name]%2 == 0 {
				score = 0.99
			}
			return CandidateEvaluation{
				Model: "endpointpe-v4-model", Score: score, Execution: executionBlocked,
			}, nil
		})
	defer db.Close()
	engine.replicates = 2
	champion := ChampionState{
		LoopID: loopID, CommitSHA: roundTestTraitBase(t, db, loopID),
		Measured: true, Score: 0.90, Execution: executionBlocked,
	}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	result, err := engine.Run(ctx, champion, []plannedCandidate{{Name: "alpha", Traits: []string{"alpha"}}})
	if err != nil {
		t.Fatal(err)
	}
	if result.Band <= 0.02 {
		t.Fatalf("band = %v, want the replicate-spread band", result.Band)
	}
	loaded, err := db.LoadRound(ctx, loopID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Band != result.Band || loaded.Sigma != result.Sigma {
		t.Fatalf("reloaded band=%v sigma=%v, want band=%v sigma=%v",
			loaded.Band, loaded.Sigma, result.Band, result.Sigma)
	}
	if view := roundViewOf(loaded); view.Band != result.Band {
		t.Fatalf("round view band = %v, want %v", view.Band, result.Band)
	}
}

// Keeping the champion cannot discard a candidate the host classified as
// progress: that verdict is the round's only evidence.
func TestKeepDecisionRefusesAcceptedImprovement(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-keep-accepted"
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			score := 0.90
			if candidate.Name == "alpha" {
				score = 0.70
			}
			return CandidateEvaluation{
				Model: "endpointpe-v4-model", Score: score, Execution: executionBlocked,
				Findings: []string{"high elastic/malware-prevention-alert Malware Prevention Alert"},
			}, nil
		})
	defer db.Close()
	champion := ChampionState{
		LoopID: loopID, CommitSHA: roundTestTraitBase(t, db, loopID),
		Measured: true, Score: 0.90, Execution: executionBlocked,
		Findings: []string{"high elastic/malware-prevention-alert Malware Prevention Alert"},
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
		t.Fatalf("verdict = %q, want accepted", alpha.Verdict)
	}
	loaded, err := db.LoadRound(ctx, loopID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.ApplyDecision(ctx, loaded, RoundDecision{
		Champion: 0, Drop: []string{"alpha"}, Rationale: "keep the champion",
	}); err == nil {
		t.Fatal("a keep decision discarded a measured improvement; want an error")
	}
	state, err := engine.ApplyDecision(ctx, loaded, RoundDecision{
		Champion: alpha.Candidate.ID, Keep: []string{"alpha"}, Rationale: "promote",
	})
	if err != nil {
		t.Fatal(err)
	}
	if state.Score != 0.70 || len(state.Traits) != 1 || state.Traits[0] != "alpha" {
		t.Fatalf("champion = %+v, want alpha at 0.70", state)
	}
}

// Memory records the measurement, not the decision: the retained champion's
// trait must not collect a win per round.
func TestTraitMemoryDoesNotCreditRetention(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-memory-retention"
	engine, db, rec, root := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			score := 0.90
			if candidate.Name == "alpha" {
				score = 0.70
			}
			return CandidateEvaluation{
				Model: "endpointpe-v4-model", Score: score, Execution: executionBlocked,
				Findings: []string{"high elastic/malware-prevention-alert Malware Prevention Alert"},
			}, nil
		})
	defer db.Close()
	champion := ChampionState{
		LoopID: loopID, CommitSHA: roundTestTraitBase(t, db, loopID),
		Measured: true, Score: 0.90, Execution: executionBlocked,
		Findings: []string{"high elastic/malware-prevention-alert Malware Prevention Alert"},
	}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	result, err := engine.Run(ctx, champion, []plannedCandidate{{Name: "alpha", Traits: []string{"alpha"}}})
	if err != nil {
		t.Fatal(err)
	}
	alpha := findTestCandidate(t, result, "alpha")
	state, err := engine.ApplyDecision(ctx, result, RoundDecision{
		Champion: alpha.Candidate.ID, Keep: []string{"alpha"}, Rationale: "improvement",
	})
	if err != nil {
		t.Fatal(err)
	}
	e := &evolver{db: db, cfg: EvolveConfig{LoopID: loopID}, logf: func(logging.Class, string, ...any) {}}
	e.recordTraitOutcomes(ctx, result)

	commitTestTrait(t, ctx, rec, root, db, loopID, state.CommitSHA, "beta", "b.c", "b1\n")
	engine.round = 2
	engine.replicates = 1
	result2, err := engine.Run(ctx, state, []plannedCandidate{{Name: "beta", Traits: []string{"beta"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.ApplyDecision(ctx, result2, RoundDecision{
		Champion: 0, Drop: []string{"beta"}, Rationale: "beta regressed",
	}); err != nil {
		t.Fatal(err)
	}
	e.recordTraitOutcomes(ctx, result2)

	techniques, err := e.memorySearch(ctx, "", "", "trait|alpha", 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, technique := range techniques {
		if technique.Name != "trait|alpha" {
			continue
		}
		if technique.Wins != 1 || technique.Samples != 1 {
			t.Fatalf("alpha memory = %d wins in %d runs, want its one measurement", technique.Wins, technique.Samples)
		}
		return
	}
	t.Fatalf("trait|alpha is missing from memory: %+v", techniques)
}

// A trait the planner drops after the host measured it as progress is a win in
// memory and stays known-good in the brief; it is not "worse than the champion".
func TestDroppedImprovementStaysKnownGood(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-dropped-improvement"
	engine, db, rec, root := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			score := map[string]float64{"gamma": 0.60, "delta": 0.65}[candidate.Name]
			if score == 0 {
				score = 0.90
			}
			return CandidateEvaluation{
				Model: "endpointpe-v4-model", Score: score, Execution: executionBlocked,
				Findings: []string{"high elastic/malware-prevention-alert Malware Prevention Alert"},
			}, nil
		})
	defer db.Close()
	base := roundTestTraitBase(t, db, loopID)
	commitTestTrait(t, ctx, rec, root, db, loopID, base, "gamma", "g.c", "g1\n")
	commitTestTrait(t, ctx, rec, root, db, loopID, base, "delta", "d.c", "d1\n")
	champion := ChampionState{
		LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.90, Execution: executionBlocked,
		Findings: []string{"high elastic/malware-prevention-alert Malware Prevention Alert"},
	}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	result, err := engine.Run(ctx, champion, []plannedCandidate{
		{Name: "gamma", Traits: []string{"gamma"}},
		{Name: "delta", Traits: []string{"delta"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	delta := findTestCandidate(t, result, "delta")
	if _, err := engine.ApplyDecision(ctx, result, RoundDecision{
		Champion: delta.Candidate.ID, Keep: []string{"delta"}, Rationale: "prefer delta",
	}); err != nil {
		t.Fatal(err)
	}
	e := &evolver{db: db, cfg: EvolveConfig{LoopID: loopID}, logf: func(logging.Class, string, ...any) {}}
	e.recordTraitOutcomes(ctx, result)

	techniques, err := e.memorySearch(ctx, "", "", "trait|gamma", 10)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, technique := range techniques {
		if technique.Name == "trait|gamma" {
			found = true
			if technique.Wins != 1 || technique.Losses != 0 {
				t.Fatalf("gamma memory = %d wins/%d losses, want its measured win", technique.Wins, technique.Losses)
			}
		}
	}
	if !found {
		t.Fatalf("trait|gamma is missing from memory: %+v", techniques)
	}
	brief := e.traitOutcomeBrief()
	if !strings.Contains(brief, "`gamma`") {
		t.Fatalf("brief = %q, want the measured improvement named", brief)
	}
	if strings.Contains(brief, "worse than the champion") {
		t.Fatalf("brief = %q, want no claim that an improvement scored worse", brief)
	}
}

// A decision rewrites the round row. The measured band must survive that save,
// otherwise a decided round stores sigma=0/band=0 and any later view reports a
// gate the host never applied.
func TestRoundDecisionKeepsAcceptanceBand(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-band-decision"
	calls := map[string]int{}
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			calls[candidate.Name]++
			score := 0.90
			if calls[candidate.Name]%2 == 0 {
				score = 0.99
			}
			return CandidateEvaluation{
				Model: "endpointpe-v4-model", Score: score, Execution: executionBlocked,
			}, nil
		})
	defer db.Close()
	engine.replicates = 2
	champion := ChampionState{
		LoopID: loopID, CommitSHA: roundTestTraitBase(t, db, loopID),
		Measured: true, Score: 0.90, Execution: executionBlocked,
	}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	result, err := engine.Run(ctx, champion, []plannedCandidate{{Name: "alpha", Traits: []string{"alpha"}}})
	if err != nil {
		t.Fatal(err)
	}
	if result.Band <= 0.02 {
		t.Fatalf("band = %v, want the replicate-spread band", result.Band)
	}
	alpha := findTestCandidate(t, result, "alpha")
	if _, err := engine.ApplyDecision(ctx, result, RoundDecision{
		Champion: alpha.Candidate.ID, Keep: []string{"alpha"}, Rationale: "hold the measurement",
	}); err != nil {
		t.Fatal(err)
	}
	rounds, err := db.Rounds(ctx, loopID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rounds) != 1 || rounds[0].Band != result.Band || rounds[0].Sigma != result.Sigma {
		t.Fatalf("stored round band=%v sigma=%v, want band=%v sigma=%v",
			rounds[0].Band, rounds[0].Sigma, result.Band, result.Sigma)
	}
}

// A move decision composes the candidate on the champion commit, so keeping a
// retained trait is a no-op and the new champion carries both trait sets.
func TestMoveDecisionKeepsRetainedTraits(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-move-retained"
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			score := 0.90
			if candidate.Name == "alpha" {
				score = 0.70
			}
			return CandidateEvaluation{
				Model: "endpointpe-v4-model", Score: score, Execution: executionBlocked,
			}, nil
		})
	defer db.Close()
	champion := ChampionState{
		LoopID: loopID, CommitSHA: roundTestTraitBase(t, db, loopID),
		Measured: true, Score: 0.90, Execution: executionBlocked,
		Traits: []string{"retained-trait"},
	}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Run(ctx, champion, []plannedCandidate{{Name: "alpha", Traits: []string{"alpha"}}}); err != nil {
		t.Fatal(err)
	}
	loaded, err := db.LoadRound(ctx, loopID, 1)
	if err != nil {
		t.Fatal(err)
	}
	alpha := findTestCandidate(t, loaded, "alpha")
	state, err := engine.ApplyDecision(ctx, loaded, RoundDecision{
		Champion: alpha.Candidate.ID, Keep: []string{"retained-trait", "alpha"}, Rationale: "promote",
	})
	if err != nil {
		t.Fatalf("keep of the champion's own trait failed on a move decision: %v", err)
	}
	if len(state.Traits) != 2 || state.Traits[0] != "retained-trait" || state.Traits[1] != "alpha" {
		t.Fatalf("champion traits = %v, want retained-trait and alpha", state.Traits)
	}
	stored, ok, err := db.Champion(ctx, loopID)
	if err != nil || !ok {
		t.Fatalf("champion = %v %v", ok, err)
	}
	if len(stored.Traits) != 2 || stored.Traits[0] != "retained-trait" || stored.Traits[1] != "alpha" {
		t.Fatalf("stored champion traits = %v, want retained-trait and alpha", stored.Traits)
	}
}

func TestRecordTraitOutcomesCreditsNeutralSinglesInWinningPair(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-pair-memory"
	engine, db, rec, root := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			score := 0.90
			if candidate.Name == "pair" {
				score = 0.60
			}
			return CandidateEvaluation{
				Model: "endpointpe-v4-model", Score: score, Execution: executionBlocked,
				Findings: []string{"high elastic/malware-prevention-alert Malware Prevention Alert"},
			}, nil
		})
	defer db.Close()
	base := roundTestTraitBase(t, db, loopID)
	commitTestTrait(t, ctx, rec, root, db, loopID, base, "beta", "b.c", "b1\n")
	champion := ChampionState{
		LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.90, Execution: executionBlocked,
		Findings: []string{"high elastic/malware-prevention-alert Malware Prevention Alert"},
	}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	result, err := engine.Run(ctx, champion, []plannedCandidate{
		{Name: "alpha", Traits: []string{"alpha"}},
		{Name: "beta", Traits: []string{"beta"}},
		{Name: "pair", Traits: []string{"alpha", "beta"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	e := &evolver{db: db, cfg: EvolveConfig{LoopID: loopID}, logf: func(logging.Class, string, ...any) {}}
	e.recordTraitOutcomes(ctx, result)

	for _, name := range []string{"trait|alpha", "trait|beta"} {
		techniques, err := e.memorySearch(ctx, "", "", name, 10)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, tech := range techniques {
			if tech.Name == name {
				found = true
				if tech.Wins != 0 || tech.Losses != 0 || tech.Neutral != 1 {
					t.Fatalf("%s = %d wins/%d losses/%d neutral, want 0/0/1 (neutral single, not pair win)", name, tech.Wins, tech.Losses, tech.Neutral)
				}
			}
		}
		if !found {
			t.Fatalf("%s missing from loop memory after winning pair: %+v", name, techniques)
		}
	}
	combinations, err := e.memoryCombinationSearch(ctx, "", "", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(combinations) != 1 {
		t.Fatalf("combinations = %+v, want the winning pair", combinations)
	}
	combo := combinations[0]
	if len(combo.Traits) != 2 || combo.Traits[0] != "alpha" || combo.Traits[1] != "beta" {
		t.Fatalf("combination traits = %v, want [alpha beta]", combo.Traits)
	}
	if combo.Wins != 1 || combo.Losses != 0 {
		t.Fatalf("combination = %d wins/%d losses, want 1/0", combo.Wins, combo.Losses)
	}
	brief := e.traitOutcomeBrief()
	if !strings.Contains(brief, "Known good combinations") ||
		!strings.Contains(brief, "`alpha + beta`") || !strings.Contains(brief, "0.600") {
		t.Fatalf("brief = %q, want the winning combination with its score", brief)
	}
}

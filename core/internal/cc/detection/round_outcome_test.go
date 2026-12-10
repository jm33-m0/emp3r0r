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
	state, err := engine.ApplyDecision(ctx, result, RoundDecision{
		Champion: alpha.Candidate.ID, Keep: []string{"alpha"}, Rationale: "score dropped",
	})
	if err != nil {
		t.Fatal(err)
	}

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
	e := &evolver{db: db, cfg: EvolveConfig{LoopID: loopID}, logf: func(logging.Class, string, ...any) {}}
	e.recordTraitOutcomes(ctx)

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

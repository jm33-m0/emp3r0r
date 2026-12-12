package detection

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	git "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
)

func commitTestTrait(t *testing.T, ctx context.Context, rec *gitRecorder, root sourceRoot,
	db *TelemetryDB, loopID, baseSHA, name, file, body string,
) Trait {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "wt")
	if err := rec.MaterializeCommit(ctx, root, baseSHA, dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, file), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	commit, err := rec.CommitTrait(ctx, root, "traits/"+name, dir, baseSHA,
		traitCommitMessage(name, name), []string{file})
	if err != nil {
		t.Fatal(err)
	}
	trait := Trait{
		LoopID:     loopID,
		Name:       name,
		Kind:       TraitKindSourcePatch,
		Files:      []string{file},
		Status:     TraitStatusCommitted,
		BaseCommit: baseSHA,
		CommitSHA:  commit,
		Branch:     "traits/" + name,
	}
	id, err := db.SaveTrait(ctx, trait)
	if err != nil {
		t.Fatal(err)
	}
	trait.ID = id
	return trait
}

func TestRoundComposesNeutralSinglesIntoWinningPair(t *testing.T) {
	ctx := context.Background()
	rec, root := newTraitTestRecorder(t)
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	head, err := rec.resolveCommit(root, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	const loopID = "loop-round"
	baseSHA := head.String()
	commitTestTrait(t, ctx, rec, root, db, loopID, baseSHA, "alpha", "a.c", "a1\n")
	commitTestTrait(t, ctx, rec, root, db, loopID, baseSHA, "beta", "b.c", "b1\n")
	engine := &roundEngine{
		loopID:     loopID,
		round:      1,
		rec:        rec,
		root:       root,
		store:      db,
		storeRoot:  t.TempDir(),
		replicates: 2,
		build: func(_ context.Context, candidate Candidate, dir string) (string, error) {
			path := filepath.Join(dir, "artifact.bin")
			if err := os.WriteFile(path, []byte(candidate.Name+":"+candidate.TreeSHA), 0o644); err != nil {
				return "", err
			}
			return path, nil
		},
		detonate: func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			score := map[string]float64{"champion": 0.84, "alpha": 0.845, "beta": 0.84, "ab": 0.70}[candidate.Name]
			return CandidateEvaluation{Model: "endpointpe-v4-model", Score: score, Execution: executionOffline}, nil
		},
	}
	result, err := engine.Run(ctx, ChampionState{LoopID: loopID}, []plannedCandidate{
		{Name: "alpha", Traits: []string{"alpha"}},
		{Name: "beta", Traits: []string{"beta"}},
		{Name: "ab", Traits: []string{"alpha", "beta"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Candidates) != 4 {
		t.Fatalf("candidates = %d, want a baseline plus three", len(result.Candidates))
	}
	verdicts := map[string]CandidateVerdict{}
	var abID int64
	for _, candidate := range result.Candidates {
		verdicts[candidate.Candidate.Name] = candidate.Verdict
		if candidate.Candidate.Name == "ab" {
			abID = candidate.Candidate.ID
		}
	}
	if verdicts["alpha"] != CandidateVerdictNeutral || verdicts["beta"] != CandidateVerdictNeutral {
		t.Fatalf("single traits = alpha %q beta %q, want neutral", verdicts["alpha"], verdicts["beta"])
	}
	if verdicts["ab"] != CandidateVerdictAccepted {
		t.Fatalf("pair verdict = %q, want accepted", verdicts["ab"])
	}
	if abID == 0 {
		t.Fatal("pair candidate was not persisted")
	}
	state, err := engine.ApplyDecision(ctx, result, RoundDecision{
		Champion:  abID,
		Keep:      []string{"alpha", "beta"},
		Rationale: "the composed pair removes the block",
	})
	if err != nil {
		t.Fatal(err)
	}
	if state.CommitSHA == baseSHA {
		t.Fatal("champion did not move")
	}
	repo, err := git.PlainOpen(rec.workTree(root))
	if err != nil {
		t.Fatal(err)
	}
	commit, err := repo.CommitObject(plumbing.NewHash(state.CommitSHA))
	if err != nil {
		t.Fatal(err)
	}
	if commit.NumParents() != 3 {
		t.Fatalf("champion parents = %d, want champion plus two traits", commit.NumParents())
	}
	dir := filepath.Join(t.TempDir(), "champion")
	if err := rec.MaterializeCommit(ctx, root, state.CommitSHA, dir); err != nil {
		t.Fatal(err)
	}
	for file, want := range map[string]string{"a.c": "a1\n", "b.c": "b1\n"} {
		body, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			t.Fatal(err)
		}
		if string(body) != want {
			t.Fatalf("%s = %q, want %q", file, body, want)
		}
	}
	stored, ok, err := db.Champion(ctx, loopID)
	if err != nil || !ok {
		t.Fatalf("champion = %v %v", ok, err)
	}
	if stored.CommitSHA != state.CommitSHA || stored.Score != 0.70 {
		t.Fatalf("stored champion = %+v", stored)
	}
	for _, name := range []string{"alpha", "beta"} {
		trait, ok, err := db.TraitByName(ctx, loopID, name)
		if err != nil || !ok {
			t.Fatalf("trait %s = %v %v", name, ok, err)
		}
		if trait.Status != TraitStatusAccepted {
			t.Fatalf("trait %s status = %q, want accepted", name, trait.Status)
		}
	}
	e := &evolver{cfg: EvolveConfig{LoopID: loopID}, db: db}
	report := e.loopReport(ctx, map[string]any{"loop_id": loopID}, nil)
	for _, want := range []string{"## Rounds", "alpha+beta", "accepted", "## Traits", "`alpha`"} {
		if !strings.Contains(report, want) {
			t.Fatalf("report is missing %q: %s", want, report)
		}
	}
	summary := e.loopSummary(ctx, map[string]any{"loop_id": loopID}, nil)
	if !strings.Contains(summary, "| Rounds | 1 |") {
		t.Fatalf("summary = %q", summary)
	}
}

func TestRoundMarksConflictingCandidateInvalid(t *testing.T) {
	ctx := context.Background()
	rec, root := newTraitTestRecorder(t)
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	head, err := rec.resolveCommit(root, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	const loopID = "loop-conflict"
	baseSHA := head.String()
	commitTestTrait(t, ctx, rec, root, db, loopID, baseSHA, "alpha", "a.c", "a1\n")
	commitTestTrait(t, ctx, rec, root, db, loopID, baseSHA, "gamma", "a.c", "a2\n")
	engine := &roundEngine{
		loopID:     loopID,
		round:      1,
		rec:        rec,
		root:       root,
		store:      db,
		storeRoot:  t.TempDir(),
		replicates: 1,
		build: func(_ context.Context, candidate Candidate, dir string) (string, error) {
			path := filepath.Join(dir, "artifact.bin")
			return path, os.WriteFile(path, []byte(candidate.Name), 0o644)
		},
		detonate: func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			return CandidateEvaluation{Model: "endpointpe-v4-model", Score: 0.80, Execution: executionOffline}, nil
		},
	}
	result, err := engine.Run(ctx, ChampionState{LoopID: loopID}, []plannedCandidate{
		{Name: "conflict", Traits: []string{"alpha", "gamma"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var conflict CandidateResult
	for _, candidate := range result.Candidates {
		if candidate.Candidate.Name == "conflict" {
			conflict = candidate
		}
	}
	if len(conflict.Conflicts) != 1 {
		t.Fatalf("conflicts = %v, want one", conflict.Conflicts)
	}
	if conflict.Verdict != CandidateVerdictRejected || conflict.Candidate.State != CandidateStateInvalid {
		t.Fatalf("conflict verdict = %q state = %q", conflict.Verdict, conflict.Candidate.State)
	}
	if _, err := engine.ApplyDecision(ctx, result, RoundDecision{Champion: conflict.Candidate.ID}); err == nil {
		t.Fatal("champion moved to an invalid candidate")
	}
}

func TestRoundKeepsAChampionHighFromRejectingProgress(t *testing.T) {
	ctx := context.Background()
	rec, root := newTraitTestRecorder(t)
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	head, err := rec.resolveCommit(root, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	const loopID = "loop-high"
	baseSHA := head.String()
	commitTestTrait(t, ctx, rec, root, db, loopID, baseSHA, "alpha", "a.c", "a1\n")
	engine := &roundEngine{
		loopID:     loopID,
		round:      1,
		rec:        rec,
		root:       root,
		store:      db,
		storeRoot:  t.TempDir(),
		replicates: 1,
		build: func(_ context.Context, candidate Candidate, dir string) (string, error) {
			path := filepath.Join(dir, "artifact.bin")
			return path, os.WriteFile(path, []byte(candidate.Name), 0o644)
		},
		detonate: func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			score := 0.80
			if candidate.Name == "champion" {
				score = 0.90
			}
			return CandidateEvaluation{Model: "endpointpe-v4-model", Score: score, Execution: executionOffline, DetectionHigh: true}, nil
		},
	}
	result, err := engine.Run(ctx, ChampionState{LoopID: loopID}, []plannedCandidate{
		{Name: "alpha", Traits: []string{"alpha"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range result.Candidates {
		if candidate.Candidate.Name != "alpha" {
			continue
		}
		if candidate.Verdict != CandidateVerdictAccepted {
			t.Fatalf("alpha verdict = %q, want accepted: the champion's own high must not reject progress", candidate.Verdict)
		}
		if candidate.NewDetectionHigh {
			t.Fatal("a candidate inherited the champion's high as a new high")
		}
	}
}

func TestRoundObjectiveUsesChampion(t *testing.T) {
	ctx := context.Background()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const loopID = "loop-objective"
	e := &evolver{cfg: EvolveConfig{LoopID: loopID, Stages: []string{"dynamic"}}, db: db}
	if objective := e.roundObjective(); !strings.Contains(objective, "RoundEvaluate") {
		t.Fatalf("fresh objective = %q, want a first-round instruction", objective)
	}
	if !e.roundNeedsMoreWork(ctx) {
		t.Fatal("a loop with no measured champion does not need work")
	}
	if err := db.SetChampion(ctx, ChampionState{LoopID: loopID, CommitSHA: "commit-base"}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveRound(ctx, RoundRecord{LoopID: loopID, Round: 1, Verdict: "evaluated"}); err != nil {
		t.Fatal(err)
	}
	if objective := e.roundObjective(); !strings.Contains(objective, "Decide round 1") {
		t.Fatalf("undecided objective = %q, want the decision", objective)
	}
	if !e.roundNeedsMoreWork(ctx) {
		t.Fatal("an undecided round does not need work")
	}
	if err := db.SaveRound(ctx, RoundRecord{LoopID: loopID, Round: 1, Verdict: "accepted"}); err != nil {
		t.Fatal(err)
	}
	champion := ChampionState{
		LoopID: loopID, CommitSHA: "commit-a", Measured: true, Score: 0.70, High: true,
		Findings: []string{"high endpointpe-v4-model score 0.90"}, Execution: executionBlocked,
	}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	if objective := e.roundObjective(); !strings.Contains(objective, "Remove the detection") || !strings.Contains(objective, "endpointpe-v4-model") {
		t.Fatalf("detection objective = %q", objective)
	}
	champion.Measured = false
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	if objective := e.roundObjective(); !strings.Contains(objective, "no measured artifact") {
		t.Fatalf("unmeasured objective = %q", objective)
	}
	if brief := e.championBrief(ctx); !strings.Contains(brief, "has not detonated successfully") {
		t.Fatalf("unmeasured brief = %q", brief)
	}
	// A verified champion with no endpoint verdict is neither a build failure
	// nor an execution failure: the payload ran and no alert fired.
	champion.Execution = executionVerified
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	if objective := e.roundObjective(); !strings.Contains(objective, "payload verified") || strings.Contains(objective, "no measured artifact") {
		t.Fatalf("verified high objective = %q", objective)
	}
	champion.High = false
	champion.Findings = nil
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	if objective := e.roundObjective(); !strings.Contains(objective, "Stop") || strings.Contains(objective, "no measured artifact") {
		t.Fatalf("verified clean objective = %q", objective)
	}
	if brief := e.championBrief(ctx); !strings.Contains(brief, "execution verified") || strings.Contains(brief, "has not detonated") {
		t.Fatalf("verified brief = %q", brief)
	}
	if e.roundNeedsMoreWork(ctx) {
		t.Fatal("a verified champion with no detection and no finding still demands work")
	}
	// The analyzer's sandbox-cleanup correlation is baseline, not payload
	// behavior: it must not keep the loop alive.
	champion.Findings = []string{"medium elastic/process-termination-followed-by-deletion Process Termination followed by Deletion"}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	if objective := e.roundObjective(); !strings.Contains(objective, "Stop") {
		t.Fatalf("cleanup-only objective = %q", objective)
	}
	if e.roundNeedsMoreWork(ctx) {
		t.Fatal("a harness cleanup alert still demands work")
	}
	champion.Findings = []string{"medium pe/imports missing"}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	if objective := e.roundObjective(); !strings.Contains(objective, "Reduce the remaining findings") {
		t.Fatalf("verified residual objective = %q", objective)
	}
	if !e.roundNeedsMoreWork(ctx) {
		t.Fatal("a real medium finding does not demand work")
	}
	champion.Execution = executionBlocked
	champion.High = true
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	champion.Measured = true
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	if !e.roundNeedsMoreWork(ctx) {
		t.Fatal("a champion with a detection high does not need work")
	}
	champion.High = false
	champion.Findings = []string{"medium pe/imports missing"}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	if objective := e.roundObjective(); !strings.Contains(objective, "Reduce the remaining findings") {
		t.Fatalf("residual objective = %q", objective)
	}
	if !e.roundNeedsMoreWork(ctx) {
		t.Fatal("a champion with a reducible finding does not need work")
	}
	champion.Findings = nil
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	if objective := e.roundObjective(); !strings.Contains(objective, "Stop") {
		t.Fatalf("clean objective = %q", objective)
	}
	if e.roundNeedsMoreWork(ctx) {
		t.Fatal("a clean champion still demands work")
	}
}

func TestRoundRejectsAStaticScoreFromAnUnexecutedCandidate(t *testing.T) {
	ctx := context.Background()
	rec, root := newTraitTestRecorder(t)
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	head, err := rec.resolveCommit(root, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	const loopID = "loop-offline"
	baseSHA := head.String()
	commitTestTrait(t, ctx, rec, root, db, loopID, baseSHA, "alpha", "a.c", "a1\n")
	engine := &roundEngine{
		loopID:                 loopID,
		round:                  1,
		rec:                    rec,
		root:                   root,
		store:                  db,
		storeRoot:              t.TempDir(),
		replicates:             1,
		requireUsableExecution: true,
		build: func(_ context.Context, candidate Candidate, dir string) (string, error) {
			path := filepath.Join(dir, "artifact.bin")
			return path, os.WriteFile(path, []byte(candidate.Name), 0o644)
		},
		detonate: func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			score := 0.50
			if candidate.Name == "champion" {
				score = 0.90
			}
			return CandidateEvaluation{Model: "endpointpe-v4-model", Score: score, Execution: executionOffline}, nil
		},
	}
	result, err := engine.Run(ctx, ChampionState{LoopID: loopID}, []plannedCandidate{
		{Name: "alpha", Traits: []string{"alpha"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range result.Candidates {
		if candidate.Candidate.Name == "alpha" && candidate.Verdict != CandidateVerdictRejected {
			t.Fatalf("alpha verdict = %q, want rejected: it never executed", candidate.Verdict)
		}
	}
}

func newRoundTestEngine(t *testing.T, loopID string, build candidateBuildFunc, detonate candidateDetonateFunc) (*roundEngine, *TelemetryDB, *gitRecorder, sourceRoot) {
	t.Helper()
	rec, root := newTraitTestRecorder(t)
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	head, err := rec.resolveCommit(root, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	commitTestTrait(t, context.Background(), rec, root, db, loopID, head.String(), "alpha", "a.c", "a1\n")
	engine := &roundEngine{
		loopID:                 loopID,
		round:                  1,
		rec:                    rec,
		root:                   root,
		store:                  db,
		storeRoot:              t.TempDir(),
		replicates:             1,
		requireUsableExecution: true,
		build:                  build,
		detonate:               detonate,
	}
	return engine, db, rec, root
}

// A check-in is evidence, not a verdict: a verified candidate must still lose
// when its measured score is above the champion plus the band.
func TestRoundVerifiedCandidateLosesOnWorseScore(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-score-gate-verified"
	engine, db, rec, root := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			score := 0.95
			if candidate.Name == "beta" {
				score = 0.76
			}
			return CandidateEvaluation{
				Model: "endpointpe-v4-model", Score: score,
				Execution: executionVerified, Verified: true,
			}, nil
		})
	defer db.Close()
	base := roundTestTraitBase(t, db, loopID)
	commitTestTrait(t, ctx, rec, root, db, loopID, base, "beta", "b.c", "b1\n")
	result, err := engine.Run(ctx, ChampionState{
		LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.84,
		ScoreModel: "endpointpe-v4-model", Execution: executionVerified,
	}, []plannedCandidate{
		{Name: "alpha", Traits: []string{"alpha"}},
		{Name: "beta", Traits: []string{"beta"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := findTestCandidate(t, result, "alpha").Verdict; got != CandidateVerdictRejected {
		t.Fatalf("alpha verdict = %q, want rejected: a verified check-in must not override a worse score", got)
	}
	if got := findTestCandidate(t, result, "beta").Verdict; got != CandidateVerdictAccepted {
		t.Fatalf("beta verdict = %q, want accepted from the lower score", got)
	}
}

// One replicate can lose the endpoint ML verdict while another keeps it. The
// gate must use one model; averaging a findings score with a classifier
// probability fabricated the 1.157 champion that accepted a worse ML sample.
func TestRoundDoesNotAverageMixedScoreModels(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-mixed-score-models"
	calls := 0
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, _ Candidate, _ string) (CandidateEvaluation, error) {
			calls++
			if calls == 1 {
				return CandidateEvaluation{
					Model: scoreModelFindingsDetection, Score: 1.5,
					Execution: executionBlocked,
				}, nil
			}
			return CandidateEvaluation{
				Model: "endpointpe-v4-model", Score: 0.8143,
				Execution: executionBlocked,
			}, nil
		})
	defer db.Close()
	engine.replicates = 2
	base := roundTestTraitBase(t, db, loopID)
	result, err := engine.Run(ctx, ChampionState{
		LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.7832,
		ScoreModel: "endpointpe-v4-model", Execution: executionBlocked, High: true,
	}, []plannedCandidate{{Name: "alpha", Traits: []string{"alpha"}}})
	if err != nil {
		t.Fatal(err)
	}
	candidate := findTestCandidate(t, result, "alpha")
	if candidate.ScoreModel != "endpointpe-v4-model" || candidate.Summary.N != 1 || candidate.Summary.NoScore != 1 {
		t.Fatalf("summary = model:%q %+v, want one endpoint scan and one dropped findings scan",
			candidate.ScoreModel, candidate.Summary)
	}
	if candidate.Summary.Median != 0.8143 {
		t.Fatalf("median = %v, want the endpoint scan 0.8143", candidate.Summary.Median)
	}
	if candidate.Verdict != CandidateVerdictRejected {
		t.Fatalf("verdict = %q, want rejected: the endpoint score 0.8143 is above champion 0.7832", candidate.Verdict)
	}
}

func TestRoundSandboxFailureKeepsTraitCommitted(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-sandbox-failure"
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, _ Candidate, _ string) (CandidateEvaluation, error) {
			return CandidateEvaluation{}, fmt.Errorf("%w: sandbox planned no runnable stage", ErrSandboxUnreachable)
		})
	defer db.Close()
	base := roundTestTraitBase(t, db, loopID)
	_, err := engine.Run(ctx, ChampionState{
		LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.84,
		ScoreModel: "endpointpe-v4-model", Execution: executionBlocked,
	}, []plannedCandidate{{Name: "alpha", Traits: []string{"alpha"}}})
	if !errors.Is(err, ErrSandboxUnreachable) {
		t.Fatalf("round error = %v, want ErrSandboxUnreachable", err)
	}
	trait, ok, err := db.TraitByName(ctx, loopID, "alpha")
	if err != nil || !ok {
		t.Fatalf("trait alpha = %+v, %v", ok, err)
	}
	if trait.Status != TraitStatusCommitted {
		t.Fatalf("trait status = %q, want %q: an unreachable sandbox did not measure the trait",
			trait.Status, TraitStatusCommitted)
	}
}

func TestRoundInvalidChampionAcceptsTheFirstBlockedCandidate(t *testing.T) {
	ctx := context.Background()
	engine, db, _, _ := newRoundTestEngine(t, "loop-invalid-champion",
		func(_ context.Context, candidate Candidate, dir string) (string, error) {
			if candidate.Name == "champion" {
				return "", fmt.Errorf("PE preflight failed: no resource directory")
			}
			path := filepath.Join(dir, "artifact.bin")
			return path, os.WriteFile(path, []byte("candidate"), 0o644)
		},
		func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			return CandidateEvaluation{Model: "endpointpe-v4-model", Score: 0.919, Execution: executionBlocked, DetectionHigh: true}, nil
		})
	defer db.Close()
	result, err := engine.Run(ctx, ChampionState{LoopID: "loop-invalid-champion"}, []plannedCandidate{
		{Name: "alpha", Traits: []string{"alpha"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var baseline, candidate *CandidateResult
	for i := range result.Candidates {
		if len(result.Candidates[i].Candidate.TraitNames) == 0 {
			baseline = &result.Candidates[i]
		} else {
			candidate = &result.Candidates[i]
		}
	}
	if baseline == nil || baseline.Verdict != CandidateVerdictInvalid || baseline.Candidate.Reason == "" {
		t.Fatalf("baseline = %+v, want invalid with a reason", baseline)
	}
	if candidate == nil || candidate.Verdict != CandidateVerdictAccepted {
		t.Fatalf("candidate verdict = %v, want accepted: the first measured candidate must become the reference", candidate)
	}
	view := roundViewOf(result)
	if view.ChampionMeasured {
		t.Fatal("an unmeasured champion was reported as measured")
	}
	if view.Candidates[0].State != CandidateStateInvalid || view.Candidates[0].Reason == "" {
		t.Fatalf("view = %+v, want the invalid state and reason", view.Candidates[0])
	}
	loaded, err := db.LoadRound(ctx, "loop-invalid-champion", 1)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Champion.Measured || loaded.Candidates[0].Verdict != CandidateVerdictInvalid || loaded.Candidates[0].Candidate.Reason == "" {
		t.Fatalf("loaded round = %+v, want an unmeasured champion and the invalid reason", loaded)
	}
	if _, err := engine.ApplyDecision(ctx, loaded, RoundDecision{Champion: 0, Drop: []string{"alpha"}}); err != nil {
		t.Fatalf("keep decision on an unmeasured champion: %v", err)
	}
	trait, ok, err := db.TraitByName(ctx, "loop-invalid-champion", "alpha")
	if err != nil || !ok || trait.Status != TraitStatusDropped {
		t.Fatalf("trait = %+v %v %v, want dropped", trait, ok, err)
	}
}

func TestRoundAcceptsBlockedScoreProgress(t *testing.T) {
	ctx := context.Background()
	engine, db, _, _ := newRoundTestEngine(t, "loop-blocked-progress",
		func(_ context.Context, candidate Candidate, dir string) (string, error) {
			path := filepath.Join(dir, "artifact.bin")
			return path, os.WriteFile(path, []byte(candidate.Name), 0o644)
		},
		func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			score := 0.70
			if candidate.Name == "champion" {
				score = 0.90
			}
			return CandidateEvaluation{Model: "endpointpe-v4-model", Score: score, Execution: executionBlocked, DetectionHigh: true}, nil
		})
	defer db.Close()
	result, err := engine.Run(ctx, ChampionState{LoopID: "loop-blocked-progress"}, []plannedCandidate{
		{Name: "alpha", Traits: []string{"alpha"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !result.Champion.Measured {
		t.Fatal("the blocked champion measurement did not become the reference")
	}
	loaded, err := db.LoadRound(ctx, "loop-blocked-progress", 1)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.Champion.Measured || loaded.Champion.Score != 0.90 {
		t.Fatalf("loaded champion = %+v, want the measured reference", loaded.Champion)
	}
	for _, candidate := range result.Candidates {
		if candidate.Candidate.Name != "alpha" {
			continue
		}
		if candidate.Verdict != CandidateVerdictAccepted {
			t.Fatalf("blocked candidate verdict = %q, want accepted: a lower score is progress", candidate.Verdict)
		}
	}
}

func TestKeepDecisionPersistsBaselineAndDropsRoundTraits(t *testing.T) {
	ctx := context.Background()
	engine, db, _, _ := newRoundTestEngine(t, "loop-keep",
		func(_ context.Context, candidate Candidate, dir string) (string, error) {
			path := filepath.Join(dir, "artifact.bin")
			return path, os.WriteFile(path, []byte(candidate.Name), 0o644)
		},
		func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			score := 0.90
			if candidate.Name == "alpha" {
				score = 0.95
			}
			return CandidateEvaluation{Model: "endpointpe-v4-model", Score: score, Execution: executionBlocked, DetectionHigh: true}, nil
		})
	defer db.Close()
	result, err := engine.Run(ctx, ChampionState{LoopID: "loop-keep"}, []plannedCandidate{
		{Name: "alpha", Traits: []string{"alpha"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	state, err := engine.ApplyDecision(ctx, result, RoundDecision{Champion: 0, Drop: []string{"alpha"}, Rationale: "no progress"})
	if err != nil {
		t.Fatal(err)
	}
	if !state.Measured || state.Score != 0.90 {
		t.Fatalf("kept champion = %+v, want the measured baseline score", state)
	}
	stored, ok, err := db.Champion(ctx, "loop-keep")
	if err != nil || !ok || !stored.Measured || stored.Score != 0.90 {
		t.Fatalf("stored champion = %+v %v %v", stored, ok, err)
	}
	trait, ok, err := db.TraitByName(ctx, "loop-keep", "alpha")
	if err != nil || !ok {
		t.Fatalf("trait = %v %v", ok, err)
	}
	if trait.Status != TraitStatusDropped {
		t.Fatalf("trait status = %q, want dropped", trait.Status)
	}
}

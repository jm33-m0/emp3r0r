package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"

	"github.com/Autumn-27/norma/llm"
	git "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/rounds"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/workspace"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

// --- round_baseline_options_test.go ---
// The round's own baseline is the champion source rebuilt under the round's
// current global options. When those options differ from the champion's, the
// score is not comparable: promoting the baseline (even after LoadRound) must
// keep the retained measurement and options instead of re-pinning a drifted
// artifact as the reference.
func TestBaselineWithDriftedOptionsKeepsChampionReference(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-baseline-drift"
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild, nil)
	defer func() { _ = db.Close() }()
	base := roundTestTraitBase(t, db, loopID)
	champion := ChampionState{
		LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.9484,
		Execution: executionBlocked, High: true,
		Findings: []string{"high elastic/malware-prevention-alert Malware Prevention Alert"},
	}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	baselineID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Round: 1, Name: baselineCandidateName, BaseCommit: base,
		State: CandidateStateEvaluated, Verdict: string(CandidateVerdictBaseline),
		ProducerOptions: map[string]string{"link_options": "+optimize +blockparty"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: baselineID, Replicate: 0, Model: "endpointpe-v4-model",
		Score: 0.9948, Execution: executionBlocked, DetectionHigh: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveRound(ctx, RoundRecord{
		LoopID: loopID, Round: 1, Verdict: RoundVerdictEvaluated, Sigma: 0.01, Band: 0.02,
	}); err != nil {
		t.Fatal(err)
	}
	loaded, err := db.LoadRound(ctx, loopID, 1)
	if err != nil {
		t.Fatal(err)
	}
	state, err := engine.ApplyDecision(ctx, loaded, RoundDecision{
		Champion: baselineID, Rationale: "round measured only the baseline",
	})
	if err != nil {
		t.Fatal(err)
	}
	if state.Score != 0.9484 || !state.Measured {
		t.Fatalf("champion = %+v, want the retained 0.9484 measurement", state)
	}
	if len(state.ProducerOptions) != 0 {
		t.Fatalf("champion producer options = %v, want them unchanged", state.ProducerOptions)
	}
	stored, ok, err := db.Champion(ctx, loopID)
	if err != nil || !ok {
		t.Fatalf("stored champion = %v %v", ok, err)
	}
	if stored.Score != 0.9484 || len(stored.ProducerOptions) != 0 {
		t.Fatalf("stored champion = %+v, want the retained measurement and options", stored)
	}
}

// An unmeasured champion must adopt its first baseline measurement even when
// non-empty build or producer options are configured.
func TestBaselineAdoptsFirstMeasurementWithNonEmptyOptions(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-baseline-first-opts"
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild, nil)
	defer func() { _ = db.Close() }()
	base := roundTestTraitBase(t, db, loopID)
	champion := ChampionState{LoopID: loopID, CommitSHA: base}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	baseline := CandidateResult{
		Candidate: Candidate{
			ID: 10, LoopID: loopID, Round: 1, Name: baselineCandidateName, BaseCommit: base,
			State:           CandidateStateEvaluated,
			ProducerOptions: map[string]string{"link_options": "+optimize"},
		},
		Summary:   replicateSummary{N: 2, Median: 0.85},
		Verdict:   CandidateVerdictBaseline,
		Execution: executionBlocked,
	}
	result := RoundResult{Round: 1, Champion: champion, Candidates: []CandidateResult{baseline}}
	state, err := engine.ApplyDecision(ctx, result, RoundDecision{Champion: 10, Rationale: "initial baseline"})
	if err != nil {
		t.Fatal(err)
	}
	if !state.Measured || state.Score != 0.85 || state.ProducerOptions["link_options"] != "+optimize" {
		t.Fatalf("champion = %+v, want Measured=true Score=0.85 ProducerOptions=+optimize", state)
	}
}

// A round that only re-measured the champion still decides the lifecycle of
// the traits it tested and validates Keep/Drop just like keepChampion.
func TestBaselineDecisionDropsRoundTrait(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-baseline-drop"
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild, nil)
	defer func() { _ = db.Close() }()
	base := roundTestTraitBase(t, db, loopID)
	champion := ChampionState{
		LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.70,
		Execution: executionBlocked,
	}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SaveTrait(ctx, Trait{
		LoopID: loopID, Name: "anchor", Kind: TraitKindSourcePatch,
		Module: "loader_windows", Files: []string{"pack.c"},
		Status: TraitStatusCommitted, Round: 1,
	}); err != nil {
		t.Fatal(err)
	}
	baseline := CandidateResult{
		Candidate: Candidate{ID: 73, LoopID: loopID, Round: 1, Name: baselineCandidateName, State: CandidateStateEvaluated},
		Summary:   replicateSummary{N: 2, Median: 0.70},
		Verdict:   CandidateVerdictBaseline,
		Execution: executionBlocked,
	}
	anchor := CandidateResult{
		Candidate: Candidate{
			ID: 74, LoopID: loopID, Round: 1, Name: "anchor", TraitNames: []string{"anchor"},
			State: CandidateStateEvaluated,
		},
		Summary:   replicateSummary{N: 2, Median: 0.70},
		Verdict:   CandidateVerdictNeutral,
		Execution: executionBlocked,
	}
	result := RoundResult{Round: 1, Champion: champion, Candidates: []CandidateResult{baseline, anchor}}
	if _, err := engine.ApplyDecision(ctx, result, RoundDecision{
		Champion: 73, Keep: []string{"anchor"}, Rationale: "invalid keep on baseline",
	}); err == nil {
		t.Fatal("expected error when Keep names a non-retained trait on a baseline decision")
	}
	if _, err := engine.ApplyDecision(ctx, result, RoundDecision{
		Champion: 73, Drop: []string{"nonexistent"}, Rationale: "unknown drop",
	}); err == nil {
		t.Fatal("expected error when Drop names an unknown trait on a baseline decision")
	}
	if _, err := engine.ApplyDecision(ctx, result, RoundDecision{
		Champion: 73, Drop: []string{"anchor"}, Rationale: "neutral trait, keep the champion",
	}); err != nil {
		t.Fatal(err)
	}
	traits, err := db.TraitsInLoop(ctx, loopID)
	if err != nil {
		t.Fatal(err)
	}
	for _, trait := range traits {
		if trait.Name != "anchor" {
			continue
		}
		if trait.Status != TraitStatusDropped {
			t.Fatalf("anchor status = %q, want dropped", trait.Status)
		}
		return
	}
	t.Fatal("anchor trait missing after the decision")
}

// --- round_bridge_test.go ---
func TestExtractTraitsCommitsOneTraitPerDeclaredFile(t *testing.T) {
	ctx := context.Background()
	rec, root := newTraitTestRecorder(t)
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	head, err := rec.ResolveCommit(root, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	baseSHA := head.String()
	live := filepath.Join(t.TempDir(), "live")
	if err := rec.MaterializeCommit(ctx, root, baseSHA, live); err != nil {
		t.Fatal(err)
	}
	for file, body := range map[string]string{"a.c": "a1\n", "b.c": "b1\n"} {
		if err := os.WriteFile(filepath.Join(live, file), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	traits, err := (traitExtraction{
		Rec: rec, Root: root, Store: db, LoopID: "loop-extract", Round: 1,
		BaseSHA: baseSHA, LiveDir: live, StoreRoot: t.TempDir(),
	}).Extract(ctx, []traitSpec{
		{Name: "alpha", Kind: TraitKindSourcePatch, Files: []string{"a.c"}, Note: "alpha"},
		{Name: "beta", Kind: TraitKindSourcePatch, Files: []string{"b.c"}, Note: "beta"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(traits) != 2 {
		t.Fatalf("traits = %d, want two", len(traits))
	}
	if traits[0].CommitSHA == traits[1].CommitSHA || traits[0].CommitSHA == baseSHA {
		t.Fatalf("trait commits are not distinct: %+v", traits)
	}
	for _, trait := range traits {
		dir := filepath.Join(t.TempDir(), "trait")
		if err := rec.MaterializeCommit(ctx, root, trait.CommitSHA, dir); err != nil {
			t.Fatal(err)
		}
		body, err := os.ReadFile(filepath.Join(dir, trait.Files[0]))
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]string{"alpha": "a1\n", "beta": "b1\n"}[trait.Name]
		if string(body) != want {
			t.Fatalf("%s = %q, want %q", trait.Name, body, want)
		}
	}
	planned := planRoundCandidates(traits)
	if len(planned) != 3 {
		t.Fatalf("planned = %v, want two singles and one pair", planned)
	}
	names := []string{planned[0].Name, planned[1].Name, planned[2].Name}
	if strings.Join(names, ",") != "alpha,beta,alpha+beta" {
		t.Fatalf("planned = %v", names)
	}
	// A dropped trait may be re-declared: its source was never merged.
	if err := db.SetTraitStatus(ctx, "loop-extract", "alpha", TraitStatusDropped); err != nil {
		t.Fatal(err)
	}
	if _, err := (traitExtraction{
		Rec: rec, Root: root, Store: db, LoopID: "loop-extract", Round: 2,
		BaseSHA: baseSHA, LiveDir: live, StoreRoot: t.TempDir(),
	}).Extract(ctx, []traitSpec{
		{Name: "alpha", Kind: TraitKindSourcePatch, Files: []string{"a.c", "b.c"}},
	}); err != nil {
		t.Fatalf("re-declaring a dropped trait failed: %v", err)
	}
	// An accepted trait is part of the champion; its name is not reusable.
	if err := db.SetTraitStatus(ctx, "loop-extract", "alpha", TraitStatusAccepted); err != nil {
		t.Fatal(err)
	}
	_, err = (traitExtraction{
		Rec: rec, Root: root, Store: db, LoopID: "loop-extract", Round: 3,
		BaseSHA: baseSHA, LiveDir: live, StoreRoot: t.TempDir(),
	}).Extract(ctx, []traitSpec{
		{Name: "alpha", Kind: TraitKindSourcePatch, Files: []string{"a.c", "b.c"}},
	})
	if err == nil || !strings.Contains(err.Error(), "retained champion") {
		t.Fatalf("err = %v, want an accepted-name rejection", err)
	}
}

func TestExtractTraitsRejectsUndeclaredEdits(t *testing.T) {
	ctx := context.Background()
	rec, root := newTraitTestRecorder(t)
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	head, err := rec.ResolveCommit(root, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	baseSHA := head.String()
	live := filepath.Join(t.TempDir(), "live")
	if err := rec.MaterializeCommit(ctx, root, baseSHA, live); err != nil {
		t.Fatal(err)
	}
	for file, body := range map[string]string{"a.c": "a1\n", "b.c": "b1\n"} {
		if err := os.WriteFile(filepath.Join(live, file), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	_, err = (traitExtraction{
		Rec: rec, Root: root, Store: db, LoopID: "loop-extract", Round: 1,
		BaseSHA: baseSHA, LiveDir: live, StoreRoot: t.TempDir(),
	}).Extract(ctx, []traitSpec{{Name: "alpha", Kind: TraitKindSourcePatch, Files: []string{"a.c"}}})
	if err == nil || !strings.Contains(err.Error(), "b.c") {
		t.Fatalf("err = %v, want an undeclared b.c", err)
	}
}

func TestValidateTraitSpecsRejectsOverlap(t *testing.T) {
	err := validateTraitSpecs([]traitSpec{
		{Name: "alpha", Files: []string{"a.c"}},
		{Name: "beta", Files: []string{"./a.c"}},
	})
	if err == nil || !strings.Contains(err.Error(), "belongs to one trait") {
		t.Fatalf("err = %v, want an overlap", err)
	}
}

func TestExtractTraitsNamesTheRootThatOwnsAnUnmeasurableFile(t *testing.T) {
	ctx := context.Background()
	rec, root := newTraitTestRecorder(t)
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	head, err := rec.ResolveCommit(root, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	live := filepath.Join(t.TempDir(), "live")
	if err := rec.MaterializeCommit(ctx, root, head.String(), live); err != nil {
		t.Fatal(err)
	}
	// No file changed, so the round has nothing to attribute to the trait.
	_, err = (traitExtraction{
		Rec: rec, Root: root, Store: db, LoopID: "loop-extract", Round: 1,
		BaseSHA: head.String(), LiveDir: live, StoreRoot: t.TempDir(),
		RootHint: func(rel string) string {
			if rel == "a.c" {
				return "producer"
			}
			return ""
		},
	}).Extract(ctx, []traitSpec{{Name: "alpha", Files: []string{"a.c"}}})
	if err == nil || !strings.Contains(err.Error(), "owns no changed file") {
		t.Fatalf("err = %v, want an unmeasurable-trait rejection", err)
	}
	if !strings.Contains(err.Error(), "producer source root") {
		t.Fatalf("err = %v, want the owning root named", err)
	}
}

func TestForeignRootForFindsTheProducerRoot(t *testing.T) {
	payloadDir := t.TempDir()
	producerDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(producerDir, "config.json"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	roots, err := newSourceRoots("payload",
		sourceRoot{Name: "payload", Dir: payloadDir, Writable: true},
		sourceRoot{Name: "producer", Dir: producerDir, Writable: true},
	)
	if err != nil {
		t.Fatal(err)
	}
	e := &evolver{roots: roots}
	payload := sourceRoot{Name: "payload", Dir: payloadDir}
	if got := e.foreignRootFor(payload, "config.json"); got != "producer" {
		t.Fatalf("foreignRootFor(config.json) = %q, want producer", got)
	}
	if got := e.foreignRootFor(payload, "producer/config.json"); got != "producer" {
		t.Fatalf("foreignRootFor(producer/config.json) = %q, want producer", got)
	}
	if got := e.foreignRootFor(payload, "missing.c"); got != "" {
		t.Fatalf("foreignRootFor(missing.c) = %q, want empty", got)
	}
}

// --- round_decision_validation_test.go ---
// The champion's carry set holds neutral prerequisites. The planner names them
// in its keep list, so the host must accept them as retained no-ops instead of
// rejecting the whole decision as an unknown trait.
func TestKeepNamesCarriedTraits(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-keep-carry"
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild, nil)
	defer func() { _ = db.Close() }()
	base := roundTestTraitBase(t, db, loopID)
	champion := ChampionState{
		LoopID: loopID, CommitSHA: base,
		Traits:   []string{"kept"},
		Carry:    []string{"carried"},
		Requires: []string{"required"},
	}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	state, err := engine.ApplyDecision(ctx, RoundResult{Round: 1, Champion: champion}, RoundDecision{
		Champion: 0, Keep: []string{"kept", "carried", "required"}, Rationale: "keep the champion",
	})
	if err != nil {
		t.Fatalf("keep of carried traits failed: %v", err)
	}
	if !slices.Contains(state.Carry, "carried") || !slices.Contains(state.Traits, "kept") ||
		!slices.Contains(state.Requires, "required") {
		t.Fatalf("state = %+v, want the retained traits, carry, and requirement preserved", state)
	}
}

// A drop may name a trait an earlier round already resolved; repeating it must
// not fail the decision.
func TestDropHistoricTraitIsANoOp(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-drop-historic"
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild, nil)
	defer func() { _ = db.Close() }()
	base := roundTestTraitBase(t, db, loopID)
	if _, err := db.SaveTrait(ctx, Trait{
		LoopID: loopID, Name: "old-trait", Kind: TraitKindSourcePatch,
		Module: "loader_windows", Files: []string{"pack.c"},
		Status: TraitStatusDropped, Round: 1,
	}); err != nil {
		t.Fatal(err)
	}
	champion := ChampionState{LoopID: loopID, CommitSHA: base}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.ApplyDecision(ctx, RoundResult{Round: 2, Champion: champion}, RoundDecision{
		Champion: 0, Drop: []string{"old-trait"}, Rationale: "already dropped",
	}); err != nil {
		t.Fatalf("drop of a historic trait failed: %v", err)
	}
}

// A trait in the retained commit cannot be dropped without a new commit; the
// decision must say so instead of pretending it was removed.
func TestDropRetainedCommitTraitIsRejected(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-drop-commit"
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild, nil)
	defer func() { _ = db.Close() }()
	base := roundTestTraitBase(t, db, loopID)
	champion := ChampionState{LoopID: loopID, CommitSHA: base, Traits: []string{"kept"}}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	_, err := engine.ApplyDecision(ctx, RoundResult{Round: 1, Champion: champion}, RoundDecision{
		Champion: 0, Drop: []string{"kept"}, Rationale: "try to drop a committed trait",
	})
	if err == nil || !strings.Contains(err.Error(), "retained commit") {
		t.Fatalf("err = %v, want a retained-commit rejection", err)
	}
}

// A test plan without a technique gave the editor "technique=none" and let it
// guess. The plan must be repaired before a round starts.
func TestPlannerPlanRequiresTechnique(t *testing.T) {
	if _, err := parsePlannerPlan(`{"action":"test","mechanism":"pe-image","reason":"x"}`); err == nil {
		t.Fatal("a test plan without a technique was accepted")
	}
	if _, err := parsePlannerPlan(`{"action":"test","mechanism":"pe-image","technique":"none","reason":"x"}`); err == nil {
		t.Fatal("a test plan with technique=none was accepted")
	}
	plan, err := parsePlannerPlan(`{"action":"test","mechanism":"pe-image","technique":"debug-directory","reason":"x"}`)
	if err != nil {
		t.Fatalf("valid plan rejected: %v", err)
	}
	if plan.Technique != "debug-directory" {
		t.Fatalf("technique = %q", plan.Technique)
	}
}

func TestPromoteCarriedTraitRemovesItFromCarryAndAllowsDroppingCarry(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-promote-carry"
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
	defer func() { _ = db.Close() }()
	base := roundTestTraitBase(t, db, loopID)
	origCarry := []string{"alpha", "stale-carry"}
	champion := ChampionState{
		LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.90,
		Execution: executionBlocked,
		Carry:     origCarry,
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
		Champion: alpha.Candidate.ID, Keep: []string{"alpha"}, Drop: []string{"stale-carry"}, Rationale: "promote alpha and drop stale carry",
	})
	if err != nil {
		t.Fatalf("ApplyDecision failed: %v", err)
	}
	if !slices.Contains(state.Traits, "alpha") {
		t.Fatalf("state.Traits = %v, want alpha", state.Traits)
	}
	if slices.Contains(state.Carry, "alpha") || slices.Contains(state.Carry, "stale-carry") {
		t.Fatalf("state.Carry = %v, want neither alpha nor stale-carry", state.Carry)
	}
	if !slices.Equal(origCarry, []string{"alpha", "stale-carry"}) {
		t.Fatalf("caller Carry slice was mutated in place: %v", origCarry)
	}
}

// --- round_evolve_test.go ---
func TestBuildRoundCandidateSwapsAndRestoresLiveSource(t *testing.T) {
	ctx := context.Background()
	store := t.TempDir()
	live := filepath.Join(store, "live")
	if err := os.MkdirAll(live, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"a.c": "a0\n", "b.c": "b0\n", "data.bin": "keep"} {
		if err := os.WriteFile(filepath.Join(live, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	candidate := filepath.Join(store, "candidate")
	if err := os.MkdirAll(candidate, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"a.c": "a1\n", "b.c": "b0\n"} {
		if err := os.WriteFile(filepath.Join(candidate, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	shellcode := filepath.Join(store, "shellcode.bin")
	shellBody := bytes.Repeat([]byte{0x90}, 40<<10)
	if err := os.WriteFile(shellcode, shellBody, 0o644); err != nil {
		t.Fatal(err)
	}
	artifactPath := filepath.Join(store, "artifact.bin")
	db, err := OpenTelemetryDB(filepath.Join(store, "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	const loopID = "loop-build"
	if err := db.SetChampion(ctx, ChampionState{LoopID: loopID, CommitSHA: "commit"}); err != nil {
		t.Fatal(err)
	}
	roots, err := newSourceRoots("mod", sourceRoot{Name: "mod", Dir: live, Writable: true})
	if err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg:   EvolveConfig{Module: "mod", ModuleDir: live, StoreRoot: store, LoopID: loopID},
		db:    db,
		roots: roots,

		loop: &Loop{Store: NewStore(store)},
		logf: func(logging.Class, string, ...any) {}, artifactState: artifactState{shellcode: shellcode},
	}
	sawCandidate := false
	e.cfg.Build = func(dir string, _ map[string]string) (string, error) {
		if dir != live {
			return "", fmt.Errorf("build dir = %s, want the live tree", dir)
		}
		a, _ := os.ReadFile(filepath.Join(live, "a.c"))
		b, _ := os.ReadFile(filepath.Join(live, "b.c"))
		if string(a) != "a1\n" || string(b) != "b0\n" {
			return "", fmt.Errorf("build saw a=%q b=%q", a, b)
		}
		if _, err := os.Stat(filepath.Join(live, "data.bin")); err != nil {
			return "", fmt.Errorf("non-source file was removed: %w", err)
		}
		sawCandidate = true
		if err := os.WriteFile(artifactPath, shellBody, 0o644); err != nil {
			return "", err
		}
		return generatedPayloadMarker + artifactPath + fmt.Sprintf(" (%d bytes)\n", len(shellBody)), nil
	}
	built, err := e.buildRoundCandidate(ctx, Candidate{Name: "alpha"}, candidate)
	if err != nil {
		t.Fatal(err)
	}
	if !sawCandidate {
		t.Fatal("the build did not run against the candidate tree")
	}
	if built != artifactPath {
		t.Fatalf("artifact = %q, want %q", built, artifactPath)
	}
	for name, want := range map[string]string{"a.c": "a0\n", "b.c": "b0\n"} {
		body, err := os.ReadFile(filepath.Join(live, name))
		if err != nil {
			t.Fatal(err)
		}
		if string(body) != want {
			t.Fatalf("%s = %q after the build, want %q", name, body, want)
		}
	}
	if _, err := os.Stat(filepath.Join(live, "data.bin")); err != nil {
		t.Fatalf("non-source file was not preserved: %v", err)
	}
}

// --- round_fixes_test.go ---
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
	defer func() { _ = db.Close() }()
	engine.Replicates = 2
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
	defer func() { _ = db.Close() }()
	engine.Replicates = 2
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
	defer func() { _ = db.Close() }()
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
	defer func() { _ = db.Close() }()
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

func TestRoundReplicateKeepsBlockedOverOfflineAndRoutesDebugger(t *testing.T) {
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
	defer func() { _ = db.Close() }()
	engine.Replicates = 2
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
	targets := offlineDebugTargets(roundResult)
	if len(targets) != 1 {
		t.Fatalf("offlineDebugTargets = %+v, want the offline replicate behind the blocked one", targets)
	}
	want := targets[0]
	if want.CandidateID != cand.Candidate.ID || want.Execution != executionOffline ||
		want.TracePK != 215 || want.ArtifactSHA != "sha-offline" || want.PayloadKey != "pk-offline" {
		t.Fatalf("offline target = %+v, want candidate %d replicate 1 (215, sha-offline, pk-offline)",
			want, cand.Candidate.ID)
	}
	if !strings.HasSuffix(want.Artifact, "-rep1.bin") && !strings.HasSuffix(want.Artifact, ".rep1.bin") {
		t.Fatalf("offline target artifact = %q, want preserved replicate 1 artifact", want.Artifact)
	}
	if body, err := os.ReadFile(want.Artifact); err != nil || string(body) != "alpha" {
		t.Fatalf("preserved offline artifact = %q err=%v, want candidate bytes", body, err)
	}
}

func TestRoundMixedReplicatesStayBlockedAndUnverified(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-mixed-clean-blocked"
	replicate := 0
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, _ Candidate, _ string) (CandidateEvaluation, error) {
			replicate++
			if replicate == 1 {
				return CandidateEvaluation{
					Execution: executionVerified, Verified: true, DetectionHigh: false,
					TracePK: 229, ArtifactSHA: "sha-clean", PayloadKey: "pk-clean",
				}, nil
			}
			return CandidateEvaluation{
				Model: "endpointpe-v4-model", Score: 0.589,
				Execution: executionBlocked, DetectionHigh: true,
				Findings: []string{"high Malware Prevention Alert"},
				TracePK:  230, ArtifactSHA: "sha-blocked", PayloadKey: "pk-blocked",
			}, nil
		})
	defer func() { _ = db.Close() }()
	engine.Replicates = 2
	base := roundTestTraitBase(t, db, loopID)

	result, err := engine.Run(ctx, ChampionState{
		LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.776,
		ScoreModel: "endpointpe-v4-model", Execution: executionBlocked, High: true,
	}, []plannedCandidate{{Name: "alpha", Traits: []string{"alpha"}}})
	if err != nil {
		t.Fatal(err)
	}
	candidate := findTestCandidate(t, result, "alpha")
	if candidate.Execution != executionBlocked {
		t.Fatalf("execution = %q, want %q from the blocked replicate", candidate.Execution, executionBlocked)
	}
	if candidate.Verified {
		t.Fatal("candidate with one blocked replicate must not be reported as verified")
	}
	if candidate.Summary.N != 1 || candidate.Summary.NoScore != 1 || candidate.Summary.Median != 0.589 {
		t.Fatalf("summary = %+v, want the blocked endpoint score and one no-verdict replicate", candidate.Summary)
	}
	if candidate.TracePK != 230 || candidate.ArtifactSHA != "sha-blocked" || candidate.PayloadKey != "pk-blocked" {
		t.Fatalf("evidence = (trace=%d sha=%q pk=%q), want the blocked replicate evidence",
			candidate.TracePK, candidate.ArtifactSHA, candidate.PayloadKey)
	}
	loaded, err := db.LoadRound(ctx, loopID, 1)
	if err != nil {
		t.Fatal(err)
	}
	stored := findTestCandidate(t, loaded, "alpha")
	if stored.Execution != executionBlocked || stored.Verified {
		t.Fatalf("loaded candidate = execution %q verified %v, want blocked and unverified",
			stored.Execution, stored.Verified)
	}
	if stored.Summary.Median != 0.589 || stored.Summary.N != 1 || stored.Summary.NoScore != 1 {
		t.Fatalf("loaded summary = %+v, want the same mixed-replicate summary", stored.Summary)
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
	defer func() { _ = db.Close() }()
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
	defer func() { _ = db.Close() }()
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
			defer func() { _ = db.Close() }()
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

func TestEditorSnapshotRestoresForeignRootEdits(t *testing.T) {
	payloadDir, foreignDir := t.TempDir(), t.TempDir()
	header := filepath.Join(foreignDir, "src", "pe_identity.h")
	if err := os.MkdirAll(filepath.Dir(header), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(header, []byte("#define BASE 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	roots, err := newSourceRoots("loader_windows",
		sourceRoot{Name: "loader_windows", Dir: payloadDir, Writable: true},
		sourceRoot{Name: "c_agent", Dir: foreignDir, Writable: true})
	if err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		roots: roots,
		cfg: EvolveConfig{
			Module: "loader_windows", ModuleDir: payloadDir,
			StoreRoot: t.TempDir(), LoopID: "loop-foreign-snapshot",
		},
		logf: func(logging.Class, string, ...any) {},
	}
	payload, err := roots.Pick("loader_windows")
	if err != nil {
		t.Fatal(err)
	}
	outer := e.snapshotForeignRoots(payload)
	if err := os.WriteFile(header, []byte("#define LEAKED 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	inner := e.snapshotForeignRoots(payload)
	if err := os.WriteFile(header, []byte("#define LEAKED 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.restoreForeignRoots(inner)
	got, err := os.ReadFile(header)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "#define LEAKED 1\n" {
		t.Fatalf("foreign header after inner restore = %q, want inner snapshot", got)
	}
	e.restoreForeignRoots(outer)
	got, err = os.ReadFile(header)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "#define BASE 1\n" {
		t.Fatalf("foreign header after outer restore = %q, want original source", got)
	}
}

func TestSnapshotRoundStateRestoresChampionOptionsNotEditorDrift(t *testing.T) {
	e := &evolver{artifactState: artifactState{activeProducer: "crystal_pack"}}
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
		defer func() { _ = db.Close() }()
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
		defer func() { _ = db.Close() }()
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
			name: "offline unscored inconclusive",
			eval: CandidateEvaluation{Execution: executionOffline},
			want: CandidateVerdictNeutral,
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
			defer func() { _ = db.Close() }()
			engine.RequireUsableExecution = true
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
	defer func() { _ = db.Close() }()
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
	if result.Band >= findingsBandFloor {
		t.Fatalf("result.Band = %.3f, want ML band floor (~0.02), not findings band floor (%.2f)", result.Band, findingsBandFloor)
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
	defer func() { _ = db.Close() }()
	engine.Mechanism = "pe-image"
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

// --- round_identity_test.go ---
// Every detonation must build under a new agent identity. The C2 pins the
// first key per UUID, so a second process with a fresh runtime key would be
// rejected and the candidate scored offline.
func TestEachDetonationBuildsUnderAFreshIdentity(t *testing.T) {
	ctx := context.Background()
	const loopID = "loop-fresh-identity"
	prepared := 0
	built := 0
	var artifacts []string
	engine, db, _, _ := newRoundTestEngine(t, loopID,
		func(_ context.Context, candidate Candidate, dir string) (string, error) {
			built++
			if strings.TrimSpace(candidate.AgentUUID) == "" {
				t.Fatalf("build %d ran without an agent identity", built)
			}
			path := filepath.Join(dir, "artifact-"+candidate.AgentUUID+".bin")
			return path, os.WriteFile(path, []byte(candidate.AgentUUID), 0o600)
		},
		func(_ context.Context, _ Candidate, artifact string) (CandidateEvaluation, error) {
			artifacts = append(artifacts, artifact)
			return CandidateEvaluation{Model: "endpointpe-v4-model", Score: 0.4, Execution: executionBlocked}, nil
		})
	defer func() { _ = db.Close() }()
	engine.Replicates = 2
	engine.Prepare = func(context.Context) (CandidateIdentity, error) {
		prepared++
		return CandidateIdentity{AgentUUID: fmt.Sprintf("agent-%d", prepared), ShellcodeSHA: fmt.Sprintf("sha256:%d", prepared)}, nil
	}
	if _, err := engine.Run(ctx, ChampionState{LoopID: loopID}, []plannedCandidate{
		{Name: "alpha", Traits: []string{"alpha"}},
	}); err != nil {
		t.Fatal(err)
	}
	// One baseline candidate and one trait candidate, two runs each.
	if prepared != 4 || built != 4 {
		t.Fatalf("prepare=%d build=%d, want four of each", prepared, built)
	}
	seen := map[string]bool{}
	for _, artifact := range artifacts {
		if seen[artifact] {
			t.Fatalf("artifact %s was detonated twice", artifact)
		}
		seen[artifact] = true
	}
}

func TestEnsureFreshAgentRefusesReuseWithoutBuilder(t *testing.T) {
	e := &evolver{artifactState: artifactState{shellcode: "agent.bin"}, verifyState: verifyState{expectedAgentUUID: "uuid-1"}}
	e.testedShellcodes.Store("agent.bin", struct{}{})
	e.testedAgentUUIDs.Store("uuid-1", struct{}{})
	err := e.ensureFreshAgent(context.Background())
	if err == nil || !strings.Contains(err.Error(), "no agent builder") {
		t.Fatalf("ensureFreshAgent error = %v, want a refusal to reuse the identity", err)
	}
	fresh := &evolver{artifactState: artifactState{shellcode: "fresh.bin"}, verifyState: verifyState{expectedAgentUUID: "uuid-2"}}
	if err := fresh.ensureFreshAgent(context.Background()); err != nil {
		t.Fatalf("fresh identity was rejected: %v", err)
	}
}

// --- round_option_test.go ---
func TestBuildOptionOnlyRoundMeasuresCandidateAgainstChampion(t *testing.T) {
	for _, tc := range []struct {
		name      string
		score     float64
		decision  bool
		wantScore float64
		wantInj   string
	}{
		{name: "accepted", score: 0.70, decision: true, wantScore: 0.70, wantInj: "ct"},
		{name: "rejected", score: 0.95, decision: false, wantScore: 0.90, wantInj: "self"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			loopID := "loop-option-only-" + tc.name
			engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild,
				func(_ context.Context, _ Candidate, _ string) (CandidateEvaluation, error) {
					return CandidateEvaluation{
						Model: "endpointpe-v4-model", Score: tc.score,
						Execution: executionBlocked,
					}, nil
				})
			defer func() { _ = db.Close() }()
			base := roundTestTraitBase(t, db, loopID)
			champion := ChampionState{
				LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.90,
				ScoreModel: "endpointpe-v4-model", Execution: executionBlocked,
				BuildOptions: map[string]string{"inject": "self"},
			}
			if err := db.SetChampion(ctx, champion); err != nil {
				t.Fatal(err)
			}
			result, err := engine.Run(ctx, champion, []plannedCandidate{{
				Name:         buildOptionsCandidateName,
				BuildOptions: map[string]string{"inject": "ct"},
			}})
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Candidates) != 1 {
				t.Fatalf("candidates = %d, want one build-options candidate and no duplicate baseline", len(result.Candidates))
			}
			option := result.Candidates[0]
			if option.Candidate.Name != buildOptionsCandidateName || option.Verdict == CandidateVerdictBaseline {
				t.Fatalf("option candidate = %+v, want a classified build-options candidate", option)
			}
			decision := RoundDecision{Champion: 0, Rationale: "keep the better champion"}
			if tc.decision {
				if option.Verdict != CandidateVerdictAccepted {
					t.Fatalf("verdict = %q, want accepted", option.Verdict)
				}
				decision.Champion = option.Candidate.ID
				decision.Rationale = "lower endpoint score"
			} else if option.Verdict != CandidateVerdictRejected {
				t.Fatalf("verdict = %q, want rejected", option.Verdict)
			}
			state, err := engine.ApplyDecision(ctx, result, decision)
			if err != nil {
				t.Fatal(err)
			}
			if state.CommitSHA != base {
				t.Fatalf("commit = %s, want the champion commit %s", state.CommitSHA, base)
			}
			if state.BuildOptions["inject"] != tc.wantInj || state.Score != tc.wantScore {
				t.Fatalf("champion = score %.3f opts %v, want %.3f with inject=%s", state.Score, state.BuildOptions, tc.wantScore, tc.wantInj)
			}
			stored, ok, err := db.Champion(ctx, loopID)
			if err != nil || !ok {
				t.Fatalf("reload champion: %v", err)
			}
			if stored.BuildOptions["inject"] != tc.wantInj || stored.Score != tc.wantScore {
				t.Fatalf("stored champion = score %.3f opts %v, want %.3f with inject=%s", stored.Score, stored.BuildOptions, tc.wantScore, tc.wantInj)
			}
		})
	}
}

// --- round_outcome_test.go ---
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
	defer func() { _ = db.Close() }()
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
	defer func() { _ = db.Close() }()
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
	engine.Round = 2
	engine.Replicates = 1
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
	if !strings.Contains(brief, "commit ") {
		t.Fatalf("brief = %q, want trait commit references", brief)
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
		if found.CommitSHA == "" || found.CommitLoop == "" {
			t.Fatalf("%s memory has no commit provenance: %+v", name, found)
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
	defer func() { _ = db.Close() }()
	engine.Replicates = 2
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
	defer func() { _ = db.Close() }()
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
	defer func() { _ = db.Close() }()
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
	engine.Round = 2
	engine.Replicates = 1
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
	defer func() { _ = db.Close() }()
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
	defer func() { _ = db.Close() }()
	engine.Replicates = 2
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
	defer func() { _ = db.Close() }()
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
	defer func() { _ = db.Close() }()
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
	if len(combo.Commits) != 2 || combo.Commits["alpha"] == "" || combo.Commits["beta"] == "" {
		t.Fatalf("combination commits = %v, want both trait commits", combo.Commits)
	}
	if combo.CommitLoops["alpha"] == "" || combo.CommitLoops["beta"] == "" {
		t.Fatalf("combination commit loops = %v, want both owning loops", combo.CommitLoops)
	}
	brief := e.traitOutcomeBrief()
	if !strings.Contains(brief, "Known good combinations") ||
		!strings.Contains(brief, "`alpha + beta`") || !strings.Contains(brief, "0.600") ||
		!strings.Contains(brief, "commits ") {
		t.Fatalf("brief = %q, want the winning combination with its score and commits", brief)
	}
}

// --- round_report_test.go ---
// The round report must name the winning edits, list analyzer findings when
// there are any, and state scanner coverage so a zero finding count is not read
// as a clean process.
func TestRoundReportListsWinningEditsAndCoverage(t *testing.T) {
	ctx := t.Context()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	const loopID = "loop-round-report"
	if err := db.SaveRound(ctx, RoundRecord{
		LoopID: loopID, Round: 1, Verdict: "accepted", Decision: "promote trait-a", ChampionCandidate: 2,
	}); err != nil {
		t.Fatal(err)
	}
	baselineID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Name: "champion", Round: 1, State: CandidateStateEvaluated,
		Verdict: "baseline", BaseCommit: "base",
	})
	if err != nil {
		t.Fatal(err)
	}
	candidateID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Name: "trait-a", Round: 1, TraitNames: []string{"trait-a"},
		State: CandidateStateEvaluated, Verdict: "accepted", BaseCommit: "base",
	})
	if err != nil {
		t.Fatal(err)
	}
	champion := ChampionState{
		LoopID: loopID, CommitSHA: "deadbeefcafe", Candidate: candidateID,
		Traits: []string{"trait-a"}, Execution: executionVerified,
		Findings: []string{"medium elastic/process-termination-followed-by-deletion Process Termination followed by Deletion"},
	}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: baselineID, Replicate: 0, Model: "endpointpe-v4-model",
		Score: 0.9946, Threshold: 0.58, Execution: executionBlocked, DetectionHigh: true,
		Findings: []string{"high elastic/malware-prevention-alert Malware Prevention Alert"},
	}); err != nil {
		t.Fatal(err)
	}
	coverage := &TelemetryCoverage{
		Delivered: []string{"rededr"},
		Expected:  []string{"rededr", "moneta"},
		Missing:   []string{"moneta: disabled"},
		Analyzers: map[string]string{"rededr": "ok", "moneta": "failed: disabled"},
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: candidateID, Replicate: 0, Execution: executionVerified, Verified: true,
		Findings: []string{
			"medium elastic/process-termination-followed-by-deletion Process Termination followed by Deletion",
			"medium pe/sections Non-standard PE sections",
		},
		Coverage: coverage,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SaveTrait(ctx, Trait{
		LoopID: loopID, Name: "trait-a", Kind: TraitKindSourcePatch, Files: []string{"pack.c"},
		Status: TraitStatusAccepted, Round: 1, CommitSHA: "abc123",
		Note: "Add the x64 exception directory",
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEdit(ctx, EditRecord{
		LoopID: loopID, Iteration: 1, Module: "loader_windows", File: "pack.c",
		Reason: "Add the pdata exception directory", Kind: EditKindModel,
	}); err != nil {
		t.Fatal(err)
	}
	edits, err := db.LoopEdits(ctx, loopID)
	if err != nil {
		t.Fatal(err)
	}
	e := &evolver{db: db, cfg: EvolveConfig{LoopID: loopID, Platform: platformWindows}}
	answer := map[string]any{"loop_id": loopID, "summary": "the loader evades the endpoint verdict"}

	report := e.loopReport(ctx, answer, edits)
	for _, want := range []string{
		"## Detection and bypass",
		"**Bypassed by:** `trait-a`",
		"## Winning edits",
		"### `trait-a` (round 1)",
		"Add the pdata exception directory",
		"### LitterBox analyzer findings (final payload)",
		"pe/sections",
		"## Scanner coverage",
		"No memory scanner",
	} {
		if !strings.Contains(report, want) {
			t.Fatalf("report missing %q:\n%s", want, report)
		}
	}
	if strings.Contains(report, "No cycle completed") {
		t.Fatalf("round report fell back to the cycle template:\n%s", report)
	}

	summary := e.loopSummary(ctx, answer, edits)
	for _, want := range []string{
		"| Winning edits | `trait-a` |",
		"| LitterBox findings | 1 recorded |",
		"| Scanner coverage | incomplete (1 missing) |",
		"No memory scanner",
	} {
		if !strings.Contains(summary, want) {
			t.Fatalf("summary missing %q:\n%s", want, summary)
		}
	}
}

func TestCoverageHasMemoryScannerRejectsNonDeliveredStatuses(t *testing.T) {
	cases := []struct {
		status string
		want   bool
	}{
		{"ok", true},
		{"completed", true},
		{"failed: disabled", false},
		{"disabled", false},
		{"skipped", false},
		{"timeout", false},
		{"error: exit 1", false},
		{"", false},
	}
	for _, tc := range cases {
		cov := &TelemetryCoverage{Analyzers: map[string]string{"moneta": tc.status}}
		if got := coverageHasMemoryScanner(cov); got != tc.want {
			t.Errorf("coverageHasMemoryScanner(moneta=%q) = %v, want %v", tc.status, got, tc.want)
		}
	}
}

func TestTraitOwnsFileDistinguishesSubdirs(t *testing.T) {
	trait := Trait{Files: []string{"src/util.c"}}
	if !traitOwnsFile(trait, "src/util.c") {
		t.Fatal("expected exact relative path match")
	}
	if !traitOwnsFile(trait, "util.c") {
		t.Fatal("expected basename fallback when query omits directory")
	}
	if traitOwnsFile(trait, "test/util.c") {
		t.Fatal("different directory with same basename should not match")
	}
}

func TestRenderRoundDetectionHighAvoidsBypassWording(t *testing.T) {
	ctx := t.Context()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	const loopID = "loop-high-no-bypass"
	if err := db.SaveRound(ctx, RoundRecord{
		LoopID: loopID, Round: 1, Verdict: "accepted", Decision: "promote trait-a", ChampionCandidate: 2,
	}); err != nil {
		t.Fatal(err)
	}
	baselineID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Name: "champion", Round: 1, State: CandidateStateEvaluated,
		Verdict: "baseline", BaseCommit: "base",
	})
	if err != nil {
		t.Fatal(err)
	}
	candidateID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Name: "trait-a", Round: 1, TraitNames: []string{"trait-a"},
		State: CandidateStateEvaluated, Verdict: "accepted", BaseCommit: "base",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetChampion(ctx, ChampionState{
		LoopID: loopID, CommitSHA: "deadbeefcafe", Candidate: candidateID,
		Traits: []string{"trait-a"}, Execution: executionBlocked, High: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: baselineID, Replicate: 0, Model: "endpointpe-v4-model",
		Score: 0.99, Threshold: 0.58, Execution: executionBlocked, DetectionHigh: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: candidateID, Replicate: 0, Model: "endpointpe-v4-model",
		Score: 0.75, Threshold: 0.58, Execution: executionBlocked, DetectionHigh: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SaveTrait(ctx, Trait{
		LoopID: loopID, Name: "trait-a", Kind: TraitKindSourcePatch, Files: []string{"pack.c"},
		Status: TraitStatusAccepted, Round: 1, CommitSHA: "abc123",
	}); err != nil {
		t.Fatal(err)
	}
	e := &evolver{db: db, cfg: EvolveConfig{LoopID: loopID, Platform: platformWindows}}
	report := e.loopReport(ctx, map[string]any{"loop_id": loopID}, nil)
	if strings.Contains(report, "**Bypassed by:**") || strings.Contains(report, "- Bypass:") {
		t.Fatalf("report claimed a bypass while DetectionHigh is true:\n%s", report)
	}
	if !strings.Contains(report, "**Accepted score-reducing traits:**") ||
		!strings.Contains(report, "- Accepted score-reducing traits:") {
		t.Fatalf("report missing score-reducing traits wording:\n%s", report)
	}
}

// --- rounds_test.go ---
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
	defer func() { _ = db.Close() }()
	head, err := rec.ResolveCommit(root, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	const loopID = "loop-round"
	baseSHA := head.String()
	commitTestTrait(t, ctx, rec, root, db, loopID, baseSHA, "alpha", "a.c", "a1\n")
	commitTestTrait(t, ctx, rec, root, db, loopID, baseSHA, "beta", "b.c", "b1\n")
	engine := &roundEngine{
		LoopID:     loopID,
		Round:      1,
		Rec:        rec,
		Root:       root,
		Store:      db,
		StoreRoot:  t.TempDir(),
		Replicates: 2,
		Build: func(_ context.Context, candidate Candidate, dir string) (string, error) {
			path := filepath.Join(dir, "artifact.bin")
			if err := os.WriteFile(path, []byte(candidate.Name+":"+candidate.TreeSHA), 0o644); err != nil {
				return "", err
			}
			return path, nil
		},
		Detonate: func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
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
	repo, err := git.PlainOpen(rec.WorkTree(root))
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
	defer func() { _ = db.Close() }()
	head, err := rec.ResolveCommit(root, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	const loopID = "loop-conflict"
	baseSHA := head.String()
	commitTestTrait(t, ctx, rec, root, db, loopID, baseSHA, "alpha", "a.c", "a1\n")
	commitTestTrait(t, ctx, rec, root, db, loopID, baseSHA, "gamma", "a.c", "a2\n")
	engine := &roundEngine{
		LoopID:     loopID,
		Round:      1,
		Rec:        rec,
		Root:       root,
		Store:      db,
		StoreRoot:  t.TempDir(),
		Replicates: 1,
		Build: func(_ context.Context, candidate Candidate, dir string) (string, error) {
			path := filepath.Join(dir, "artifact.bin")
			return path, os.WriteFile(path, []byte(candidate.Name), 0o644)
		},
		Detonate: func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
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
	defer func() { _ = db.Close() }()
	head, err := rec.ResolveCommit(root, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	const loopID = "loop-high"
	baseSHA := head.String()
	commitTestTrait(t, ctx, rec, root, db, loopID, baseSHA, "alpha", "a.c", "a1\n")
	engine := &roundEngine{
		LoopID:     loopID,
		Round:      1,
		Rec:        rec,
		Root:       root,
		Store:      db,
		StoreRoot:  t.TempDir(),
		Replicates: 1,
		Build: func(_ context.Context, candidate Candidate, dir string) (string, error) {
			path := filepath.Join(dir, "artifact.bin")
			return path, os.WriteFile(path, []byte(candidate.Name), 0o644)
		},
		Detonate: func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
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

func TestValidatePlannerPlanRequiresDecisionForUndecidedRound(t *testing.T) {
	ctx := context.Background()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	const loopID = "loop-undecided-plan"
	e := &evolver{cfg: EvolveConfig{LoopID: loopID, Stages: []string{"dynamic"}}, db: db, logf: func(logging.Class, string, ...any) {}}
	if err := db.SetChampion(ctx, ChampionState{LoopID: loopID, CommitSHA: "commit-base"}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveRound(ctx, RoundRecord{LoopID: loopID, Round: 1, Verdict: "evaluated"}); err != nil {
		t.Fatal(err)
	}
	c := newCoordinator(e, scriptedProvider{answer: `{}`}, "scripted", "")
	testPlan := plannerPlan{Action: "test", Mechanism: "build-options", Technique: "build-options-only", EditorBrief: "change verify-ms"}
	if err := c.ValidatePlannerPlan(ctx, testPlan); err == nil || !strings.Contains(err.Error(), "RoundDecision") || !strings.Contains(err.Error(), "before planning another round") {
		t.Fatalf("ValidatePlannerPlan(test) on undecided round = %v, want RoundDecision rejection", err)
	}
	stopPlan := plannerPlan{Action: "stop", Final: map[string]any{"summary": "done"}}
	if err := c.ValidatePlannerPlan(ctx, stopPlan); err == nil || !strings.Contains(err.Error(), "RoundDecision") || !strings.Contains(err.Error(), "before stopping") {
		t.Fatalf("ValidatePlannerPlan(stop) on undecided round = %v, want RoundDecision rejection before stopping", err)
	}
	if err := db.SaveRound(ctx, RoundRecord{LoopID: loopID, Round: 1, Verdict: "accepted"}); err != nil {
		t.Fatal(err)
	}
	if err := c.ValidatePlannerPlan(ctx, testPlan); err != nil {
		t.Fatalf("ValidatePlannerPlan(test) after decision = %v, want acceptance", err)
	}
	if err := c.ValidatePlannerPlan(ctx, stopPlan); err != nil {
		t.Fatalf("ValidatePlannerPlan(stop) after decision = %v, want acceptance", err)
	}
}

func TestPlanRetriesUndecidedRoundEvenAtIterationLimit(t *testing.T) {
	ctx := context.Background()
	storeRoot := t.TempDir()
	moduleDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(moduleDir, "a.c"), []byte("int x = 1;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := OpenTelemetryDB(filepath.Join(storeRoot, "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	const loopID = "loop-final-undecided"
	roots, err := newSourceRoots("mod", sourceRoot{Name: "mod", Dir: moduleDir, Writable: true})
	if err != nil {
		t.Fatal(err)
	}
	modRoot := model.SourceRoot{Name: "mod", Dir: moduleDir, Writable: true}
	rec, err := workspace.NewRecorder(storeRoot, loopID, []model.SourceRoot{modRoot}, func(logging.Class, string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.Init(ctx); err != nil {
		t.Fatal(err)
	}
	baseHash, err := rec.ResolveCommit(modRoot, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	baseSHA := baseHash.String()
	if err := db.SetChampion(ctx, ChampionState{LoopID: loopID, Module: "mod", CommitSHA: baseSHA, Measured: true, Score: 0.5, ScoreModel: "ml"}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveRound(ctx, RoundRecord{LoopID: loopID, Round: 1, Verdict: RoundVerdictEvaluated}); err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: loopID, Module: "mod", ModuleDir: moduleDir, StoreRoot: storeRoot,
			Stages: []string{"dynamic"}, Iterations: 1, Turns: 12,
			RetryBase: time.Millisecond, ToolIdleTimeout: time.Hour, SessionTimeout: time.Hour,
		},
		db: db, roots: roots, git: rec,
		logf: func(logging.Class, string, ...any) {},
	}
	// Simulate the final measured round: usedRounds() == Iterations == 1.
	e.iter.Store(1)

	stopJSON := `{"action":"stop","reason":"budget exhausted","final":{"summary":"final round decided"}}`
	provider := &roleScriptProvider{scripts: map[string][]llm.Message{
		"planner": {
			// Turn 1: forgets RoundDecision; Stop hook blocks inside ws.run.
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(stopJSON)}},
			// Turn 2: still forgets RoundDecision; ws.run ends, ValidatePlannerPlan rejects,
			// and Plan() MUST retry even though usedRounds() == Iterations.
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(stopJSON)}},
			// Turn 3 (retry attempt 1): calls RoundDecision to keep current champion.
			toolUseMessage("decide-1", model.ToolRoundDecision, map[string]any{
				"champion": 0, "rationale": "keep current champion on final round",
			}),
			// Turn 4: returns valid stop JSON.
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(stopJSON)}},
		},
	}}
	c := newCoordinator(e, provider, "scripted", "")
	plan, err := c.Plan(ctx)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if plan.syntheticFinal {
		t.Fatalf("Plan aborted with syntheticFinal instead of retrying undecided final round: %+v", plan.Final)
	}
	if plan.Action != "stop" {
		t.Fatalf("plan.Action = %q, want stop", plan.Action)
	}
	if round, ok, err := db.UndecidedRound(ctx, loopID); err != nil || ok {
		t.Fatalf("UndecidedRound after Plan = (%d, %v, %v), want none", round, ok, err)
	}
}

func TestRoundObjectiveUsesChampion(t *testing.T) {
	ctx := context.Background()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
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
	if !e.roundObjectiveMet(ctx) {
		t.Fatal("a clean verified champion did not report the objective met")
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
	if !e.roundObjectiveMet(ctx) {
		t.Fatal("a cleanup-only alert blocked the clean objective state")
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
	if e.roundObjectiveMet(ctx) {
		t.Fatal("a reducible finding reported the objective met")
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

func TestCoordinatorStopsTestPlanAfterCleanVerifiedChampion(t *testing.T) {
	ctx := context.Background()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	const loopID = "loop-objective-met"
	if err := db.SetChampion(ctx, ChampionState{
		LoopID: loopID, CommitSHA: "commit-clean", Execution: executionVerified,
	}); err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg:  EvolveConfig{LoopID: loopID, Iterations: 10},
		db:   db,
		logf: func(logging.Class, string, ...any) {},
	}
	c := &coordinator{e: e}
	final, err := c.DispatchPlan(ctx, plannerPlan{
		Action: "test", Mechanism: "pe-image", Technique: "debug-directory",
		EditorBrief: "add a debug directory after the clean champion",
	})
	if err != nil {
		t.Fatal(err)
	}
	if final == nil {
		t.Fatal("a test plan after a clean verified champion was not stopped")
	}
	summary, _ := final["summary"].(string)
	if !strings.Contains(summary, "clean verified result") && !strings.Contains(summary, "no detection high") {
		t.Fatalf("objective-met final summary = %q", summary)
	}
}

func TestRoundMarksUnexecutedScoredCandidateInconclusive(t *testing.T) {
	ctx := context.Background()
	rec, root := newTraitTestRecorder(t)
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	head, err := rec.ResolveCommit(root, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	const loopID = "loop-offline"
	baseSHA := head.String()
	commitTestTrait(t, ctx, rec, root, db, loopID, baseSHA, "alpha", "a.c", "a1\n")
	engine := &roundEngine{
		LoopID:                 loopID,
		Round:                  1,
		Rec:                    rec,
		Root:                   root,
		Store:                  db,
		StoreRoot:              t.TempDir(),
		Replicates:             1,
		RequireUsableExecution: true,
		Build: func(_ context.Context, candidate Candidate, dir string) (string, error) {
			path := filepath.Join(dir, "artifact.bin")
			return path, os.WriteFile(path, []byte(candidate.Name), 0o644)
		},
		Detonate: func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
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
		if candidate.Candidate.Name == "alpha" && candidate.Verdict != CandidateVerdictNeutral {
			t.Fatalf("alpha verdict = %q, want neutral: it never executed and has no champion reference", candidate.Verdict)
		}
	}
}

func TestOfflineVerdictKeepsBetterEDRResultForDebugger(t *testing.T) {
	ctx := context.Background()
	loopID := "loop-offline-compare"
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, _ Candidate, _ string) (CandidateEvaluation, error) {
			return CandidateEvaluation{
				Model: "endpointpe-v4-model", Score: 0.9, Execution: executionBlocked,
			}, nil
		})
	defer func() { _ = db.Close() }()
	base := roundTestTraitBase(t, db, loopID)
	engine.Detonate = func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
		switch candidate.Name {
		case "alpha":
			return CandidateEvaluation{
				Model: scoreModelFindingsHygiene, Score: 4.0, Execution: executionOffline,
			}, nil
		default:
			return CandidateEvaluation{
				Model: "endpointpe-v4-model", Score: 0.95, Execution: executionOffline, DetectionHigh: true,
			}, nil
		}
	}
	champion := ChampionState{
		LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.80,
		ScoreModel: "endpointpe-v4-model", Execution: executionBlocked, High: true,
	}
	result, err := engine.Run(ctx, champion, []plannedCandidate{
		{Name: "alpha", Traits: []string{"alpha"}},
		{Name: "beta", Traits: []string{"alpha"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := findTestCandidate(t, result, "alpha").Verdict; got != CandidateVerdictNeutral {
		t.Fatalf("alpha verdict = %q, want neutral for clean offline result", got)
	}
	if got := findTestCandidate(t, result, "beta").Verdict; got != CandidateVerdictRejected {
		t.Fatalf("beta verdict = %q, want rejected for worse offline result", got)
	}
	targets := offlineDebugTargets(result)
	if len(targets) != 1 || targets[0].Name != "alpha" {
		t.Fatalf("offlineDebugTargets = %+v, want only the better offline candidate alpha", targets)
	}
}

func newRoundTestEngine(t *testing.T, loopID string, build candidateBuildFunc, detonate candidateDetonateFunc) (*roundEngine, *TelemetryDB, *gitRecorder, sourceRoot) {
	t.Helper()
	rec, root := newTraitTestRecorder(t)
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	head, err := rec.ResolveCommit(root, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	commitTestTrait(t, context.Background(), rec, root, db, loopID, head.String(), "alpha", "a.c", "a1\n")
	engine := &roundEngine{
		LoopID:                 loopID,
		Round:                  1,
		Rec:                    rec,
		Root:                   root,
		Store:                  db,
		StoreRoot:              t.TempDir(),
		Replicates:             1,
		RequireUsableExecution: true,
		Build:                  build,
		Detonate:               detonate,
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
	defer func() { _ = db.Close() }()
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
	defer func() { _ = db.Close() }()
	engine.Replicates = 2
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
	loaded, err := db.LoadRound(ctx, loopID, 1)
	if err != nil {
		t.Fatal(err)
	}
	stored := findTestCandidate(t, loaded, "alpha")
	if stored.ScoreModel != "endpointpe-v4-model" || stored.Summary.N != 1 || stored.Summary.NoScore != 1 || stored.Summary.Median != 0.8143 {
		t.Fatalf("loaded summary = model:%q %+v, want only the endpoint scan retained",
			stored.ScoreModel, stored.Summary)
	}
}

func TestRoundSandboxFailureKeepsTraitCommitted(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-sandbox-failure"
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, _ Candidate, _ string) (CandidateEvaluation, error) {
			return CandidateEvaluation{}, fmt.Errorf("%w: sandbox planned no runnable stage", ErrSandboxUnreachable)
		})
	defer func() { _ = db.Close() }()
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
	defer func() { _ = db.Close() }()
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
	defer func() { _ = db.Close() }()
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
	defer func() { _ = db.Close() }()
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

// --- trait_requires_test.go ---
func TestChampionRequiresBackfilledBeforeWorkerBriefs(t *testing.T) {
	ctx := t.Context()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	const loopID = "loop-requires-early"
	candidateID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Name: "runtime-only", Round: 1, BaseCommit: "base",
		TraitNames: []string{"runtime-trait", "gate-trait"}, State: CandidateStateEvaluated,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: candidateID, Replicate: 1, Model: "endpointpe-v4-model", Score: 0.2,
		Execution: executionOffline, DetectionHigh: false,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetChampion(ctx, ChampionState{
		LoopID: loopID, CommitSHA: "base", Traits: []string{"runtime-trait"},
		Execution: executionBlocked, High: true, Measured: true, Score: 0.9,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SaveTrait(ctx, Trait{
		LoopID: loopID, Name: "gate-trait", Kind: TraitKindSourcePatch,
		Files: []string{"gate.h"}, EffectClass: TraitEffectHygiene,
		Status: TraitStatusCommitted, BaseCommit: "base", CommitSHA: "gate", Branch: "traits/gate",
	}); err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg:  EvolveConfig{LoopID: loopID, Module: "loader_windows", StoreRoot: t.TempDir()},
		db:   db,
		logf: func(logging.Class, string, ...any) {},
	}
	brief := e.championRequirementBrief()
	if !strings.Contains(brief, "gate-trait") || !strings.Contains(brief, "gate.h") {
		t.Fatalf("prerequisite brief = %q, want the trait and its file", brief)
	}
	// Formatting the brief must stay read-only without mutating SQLite.
	stored, ok, err := db.Champion(ctx, loopID)
	if err != nil || !ok {
		t.Fatalf("reload champion: %v", err)
	}
	if len(stored.Requires) != 0 {
		t.Fatalf("championRequirementBrief mutated stored requires = %v, want read-only", stored.Requires)
	}
	// Coordinator sync before worker briefs persists the backfill.
	coord := &coordinator{e: e}
	coord.SyncChampionRequires(ctx)
	stored, ok, err = db.Champion(ctx, loopID)
	if err != nil || !ok {
		t.Fatalf("reload champion after sync: %v", err)
	}
	if strings.Join(stored.Requires, ",") != "gate-trait" {
		t.Fatalf("stored champion requires = %v, want gate-trait backfilled before the brief", stored.Requires)
	}
}

func TestValidateTraitSpecsRejectsUnresolvedRequires(t *testing.T) {
	for _, spec := range [][]traitSpec{
		{{Name: "hook", Files: []string{"b.c"}, Requires: []string{"hook"}}},
		{{Name: "hook", Files: []string{"b.c"}, Requires: []string{"missing"}}},
	} {
		if err := validateTraitSpecs(spec); err == nil {
			t.Fatalf("validateTraitSpecs(%+v) accepted an unresolved prerequisite", spec)
		}
	}
}

func TestExecutionRequiresKeepsStaticGateTrait(t *testing.T) {
	base := ChampionState{
		Traits:    []string{"raw-binary-overlay"},
		Execution: executionBlocked,
		High:      true,
	}
	result := RoundResult{Candidates: []CandidateResult{
		{
			Candidate: Candidate{State: CandidateStateEvaluated, TraitNames: []string{"overlay-zero-interleave"}},
			Execution: executionOffline, Summary: replicateSummary{N: 1}, ScoreModel: "endpointpe-v4-model",
		},
		{
			Candidate: Candidate{State: CandidateStateEvaluated, TraitNames: []string{"unscored-crash"}},
			Execution: executionOffline,
		},
		{
			Candidate: Candidate{State: CandidateStateEvaluated, TraitNames: []string{"hygiene-only-gate"}},
			Execution: executionOffline, Summary: replicateSummary{N: 1}, ScoreModel: scoreModelFindingsHygiene,
		},
		{
			Candidate: Candidate{State: CandidateStateEvaluated, TraitNames: []string{"blocked-trait"}},
			Execution: executionBlocked,
		},
	}}
	got := executionRequires(base, result)
	if strings.Join(got, ",") != "overlay-zero-interleave" {
		t.Fatalf("executionRequires = %v, want only the trait that ran", got)
	}
	if missing := pruneRequires(got, []string{"overlay-zero-interleave"}); len(missing) != 0 {
		t.Fatalf("composed candidate still misses %v", missing)
	}
	if missing := pruneRequires(got, []string{"runtime-trait"}); len(missing) != 1 {
		t.Fatalf("runtime-only candidate = missing %v, want the static-gate prerequisite", missing)
	}
}

func TestKeepDecisionRetainsExecutionPrerequisite(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-requires-keep"
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			return CandidateEvaluation{
				Model: "endpointpe-v4-model", Score: 0.2,
				Execution: executionOffline,
			}, nil
		})
	defer func() { _ = db.Close() }()
	base := roundTestTraitBase(t, db, loopID)
	result, err := engine.Run(ctx, ChampionState{
		LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.84,
		ScoreModel: "endpointpe-v4-model", Execution: executionBlocked, High: true,
	}, []plannedCandidate{{Name: "alpha", Traits: []string{"alpha"}}})
	if err != nil {
		t.Fatal(err)
	}
	state, err := engine.ApplyDecision(ctx, result, RoundDecision{Champion: 0, Drop: []string{"alpha"}, Rationale: "offline candidate"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(state.Requires, ",") != "alpha" {
		t.Fatalf("kept champion requires = %v, want alpha as the static-gate enabler", state.Requires)
	}
	stored, ok, err := db.Champion(ctx, loopID)
	if err != nil || !ok {
		t.Fatalf("reload champion: %v", err)
	}
	if strings.Join(stored.Requires, ",") != "alpha" {
		t.Fatalf("stored requires = %v, want alpha", stored.Requires)
	}
}

func TestStaleUnmeasuredOfflineRequirementIsCleared(t *testing.T) {
	ctx := t.Context()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	const loopID = "loop-stale-requires"
	candidateID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Name: "ovl4-framing-agreement", Round: 5, BaseCommit: "base",
		TraitNames: []string{"ovl4-framing-agreement"}, State: CandidateStateEvaluated,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: candidateID, Replicate: 0, Execution: executionOffline, DetectionHigh: false,
	}); err != nil {
		t.Fatal(err)
	}
	champion := ChampionState{
		LoopID: loopID, CommitSHA: "base", Measured: true, Score: 0.58,
		ScoreModel: "endpointpe-v4-model", Execution: executionBlocked, High: true,
		Requires: []string{"ovl4-framing-agreement"},
	}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg:  EvolveConfig{LoopID: loopID, Module: "loader_windows", StoreRoot: t.TempDir()},
		db:   db,
		logf: func(logging.Class, string, ...any) {},
	}
	reconciled, err := e.backfillChampionRequires(ctx, champion)
	if err != nil {
		t.Fatal(err)
	}
	if len(reconciled.Requires) != 0 {
		t.Fatalf("reconciled Requires = %v, want empty for an unmeasured offline crash", reconciled.Requires)
	}
	stored, ok, err := db.Champion(ctx, loopID)
	if err != nil || !ok {
		t.Fatalf("reload champion: %v", err)
	}
	if len(stored.Requires) != 0 {
		t.Fatalf("stored Requires = %v, want stale requirement cleared", stored.Requires)
	}
}

func TestApplyChampionRequiresForcesComposedCandidate(t *testing.T) {
	champion := ChampionState{Traits: []string{"raw-binary-overlay"}, Requires: []string{"overlay-zero-interleave"}}
	specs := applyChampionRequires(champion, []traitSpec{{Name: "runtime-trait", Files: []string{"selfload.c"}}})
	if len(specs) != 1 || strings.Join(specs[0].Requires, ",") != "overlay-zero-interleave" {
		t.Fatalf("runtime trait requires = %v, want overlay-zero-interleave", specs[0].Requires)
	}
	if err := validateTraitSpecs(specs); err == nil {
		t.Fatal("runtime trait alone was accepted without its execution prerequisite")
	}
	traits := []Trait{{Name: "overlay-zero-interleave"}, {Name: "runtime-trait"}}
	specs = applyChampionRequires(champion, []traitSpec{
		{Name: "overlay-zero-interleave", Files: []string{"overlay.c"}},
		{Name: "runtime-trait", Files: []string{"selfload.c"}},
	})
	planned, _, ok := planRoundEvaluateCandidates(traits, specs, nil)
	if !ok {
		t.Fatal("composed round planning failed")
	}
	names := make([]string, 0, len(planned))
	for _, plan := range planned {
		names = append(names, plan.Name)
	}
	if strings.Join(names, ",") != "overlay-zero-interleave,overlay-zero-interleave+runtime-trait" {
		t.Fatalf("planned = %v, want the static-gate single and the composed pair", names)
	}
}

func TestPlanRoundEvaluateCandidatesHonorsRequires(t *testing.T) {
	traits := []Trait{{Name: "caller"}, {Name: "hook"}}
	specs := []traitSpec{
		{Name: "caller", Files: []string{"a.c"}},
		{Name: "hook", Files: []string{"b.c"}, Requires: []string{"caller"}},
	}
	planned, _, ok := planRoundEvaluateCandidates(traits, specs, nil)
	if !ok {
		t.Fatal("default planning failed")
	}
	names := make([]string, 0, len(planned))
	for _, plan := range planned {
		names = append(names, plan.Name)
	}
	if strings.Join(names, ",") != "caller,caller+hook" {
		t.Fatalf("planned = %v, want caller and caller+hook (no inert hook single)", names)
	}
	if _, failure, ok := planRoundEvaluateCandidates(traits, specs, [][]string{{"hook"}}); ok {
		t.Fatal("explicit candidate missing its prerequisite was accepted")
	} else if !failure.IsError || !strings.Contains(failure.Flatten(), "requires") {
		t.Fatalf("missing-prerequisite failure = %+v, want requires error", failure)
	}
	if planned, _, ok := planRoundEvaluateCandidates(traits, specs, [][]string{{"caller", "hook"}}); !ok || len(planned) != 1 {
		t.Fatalf("explicit pair = %v ok=%v, want one candidate", planned, ok)
	}
}

func TestRoundFindingsScoreUsesFindingsBandAndCoverageParity(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-findings-score"
	fullCov := &model.TelemetryCoverage{
		Delivered: []string{"tracee", "falco"},
		Analyzers: map[string]string{"tracee": "ok", "falco": "ok"},
	}
	degradedCov := &model.TelemetryCoverage{
		Delivered: []string{"tracee"},
		Analyzers: map[string]string{"tracee": "ok", "falco": "failed"},
	}
	engine, db, rec, root := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			switch candidate.Name {
			case baselineCandidateName:
				return model.CandidateEvaluation{
					Model: scoreModelFindingsDetection, Score: 0.60,
					Execution: model.ExecutionBlocked, DetectionHigh: true, Coverage: fullCov,
				}, nil
			case "alpha":
				return model.CandidateEvaluation{
					Model: scoreModelFindingsDetection, Score: 0.30,
					Execution: model.ExecutionBlocked, DetectionHigh: true, Coverage: fullCov,
				}, nil
			case "beta":
				return model.CandidateEvaluation{
					Model: scoreModelFindingsDetection, Score: 0.56,
					Execution: model.ExecutionBlocked, DetectionHigh: true, Coverage: fullCov,
				}, nil
			default: // gamma: lower score only because falco failed
				return model.CandidateEvaluation{
					Model: scoreModelFindingsDetection, Score: 0.30,
					Execution: model.ExecutionBlocked, DetectionHigh: true, Coverage: degradedCov,
				}, nil
			}
		})
	defer func() { _ = db.Close() }()
	base := roundTestTraitBase(t, db, loopID)
	commitTestTrait(t, ctx, rec, root, db, loopID, base, "beta", "b.c", "b1\n")
	commitTestTrait(t, ctx, rec, root, db, loopID, base, "gamma", "g.c", "g1\n")
	champion := model.ChampionState{LoopID: loopID, CommitSHA: base}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}

	result, err := engine.Run(ctx, champion, []plannedCandidate{
		{Name: "alpha", Traits: []string{"alpha"}},
		{Name: "beta", Traits: []string{"beta"}},
		{Name: "gamma", Traits: []string{"gamma"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Band < findingsBandFloor {
		t.Fatalf("band = %v, want >= %v for findings score model", result.Band, findingsBandFloor)
	}
	if got := findTestCandidate(t, result, "alpha").Verdict; got != model.CandidateVerdictAccepted {
		t.Fatalf("alpha verdict = %q, want accepted", got)
	}
	if got := findTestCandidate(t, result, "beta").Verdict; got != model.CandidateVerdictNeutral {
		t.Fatalf("beta verdict = %q, want neutral (delta 0.04 < findings band %.2f)", got, findingsBandFloor)
	}
	if got := findTestCandidate(t, result, "gamma").Verdict; got != model.CandidateVerdictNeutral {
		t.Fatalf("gamma verdict = %q, want neutral (missing falco coverage)", got)
	}
}

func TestRoundFindingsScoreAcceptsHighConfidenceImprovement(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-findings-high-conf"
	cov := &model.TelemetryCoverage{
		Delivered: []string{"defender", "telemetry", "moneta"},
		Analyzers: map[string]string{"defender": "ok", "telemetry": "ok", "moneta": "ok"},
	}
	engine, db, rec, root := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			score := 0.94
			switch candidate.Name {
			case "alpha":
				score = 0.84
			case "beta":
				score = 0.89
			case "gamma":
				score = 0.935
			}
			return model.CandidateEvaluation{
				Model: scoreModelFindingsDetection, Score: score,
				Execution: model.ExecutionBlocked, DetectionHigh: true, Coverage: cov,
			}, nil
		})
	defer func() { _ = db.Close() }()
	base := roundTestTraitBase(t, db, loopID)
	commitTestTrait(t, ctx, rec, root, db, loopID, base, "beta", "b.c", "b1\n")
	commitTestTrait(t, ctx, rec, root, db, loopID, base, "gamma", "g.c", "g1\n")
	champion := model.ChampionState{LoopID: loopID, CommitSHA: base}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	result, err := engine.Run(ctx, champion, []plannedCandidate{
		{Name: "alpha", Traits: []string{"alpha"}},
		{Name: "beta", Traits: []string{"beta"}},
		{Name: "gamma", Traits: []string{"gamma"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Band != model.TraitNoiseFloor {
		t.Fatalf("band at 0.94 = %.4f, want %v", result.Band, model.TraitNoiseFloor)
	}
	if got := findTestCandidate(t, result, "alpha").Verdict; got != model.CandidateVerdictAccepted {
		t.Fatalf("alpha (0.94 -> 0.84) verdict = %q, want accepted", got)
	}
	if got := findTestCandidate(t, result, "beta").Verdict; got != model.CandidateVerdictAccepted {
		t.Fatalf("beta (0.94 -> 0.89) verdict = %q, want accepted", got)
	}
	if got := findTestCandidate(t, result, "gamma").Verdict; got != model.CandidateVerdictNeutral {
		t.Fatalf("gamma (0.94 -> 0.935) verdict = %q, want neutral", got)
	}
}

func TestRoundEDRSigmaNotPollutedByOtherScoreModel(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-edr-sigma-isolation"
	calls := map[string]int{}
	engine, db, rec, root := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			calls[candidate.Name]++
			n := calls[candidate.Name]
			switch candidate.Name {
			case baselineCandidateName:
				return model.CandidateEvaluation{
					Model: "endpointpe-v4-model", Score: 0.94,
					Execution: model.ExecutionBlocked, DetectionHigh: true,
				}, nil
			case "alpha":
				return model.CandidateEvaluation{
					Model: "endpointpe-v4-model", Score: 0.84,
					Execution: model.ExecutionBlocked, DetectionHigh: true,
				}, nil
			default: // beta bypassed ML onto findings/detection with wide replicate jitter
				score := 0.85
				if n == 2 {
					score = 0.45
				}
				return model.CandidateEvaluation{
					Model: scoreModelFindingsDetection, Score: score,
					Execution: model.ExecutionVerified, Verified: true,
				}, nil
			}
		})
	defer func() { _ = db.Close() }()
	engine.Replicates = 2
	base := roundTestTraitBase(t, db, loopID)
	commitTestTrait(t, ctx, rec, root, db, loopID, base, "beta", "b.c", "b1\n")
	champion := model.ChampionState{LoopID: loopID, CommitSHA: base}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	result, err := engine.Run(ctx, champion, []plannedCandidate{
		{Name: "alpha", Traits: []string{"alpha"}},
		{Name: "beta", Traits: []string{"beta"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Band != model.TraitNoiseFloor {
		t.Fatalf("EDR ML band = %.4f (sigma=%.4f), want %v unpolluted by findings/detection sibling",
			result.Band, result.Sigma, model.TraitNoiseFloor)
	}
	if got := findTestCandidate(t, result, "alpha").Verdict; got != model.CandidateVerdictAccepted {
		t.Fatalf("alpha (0.94 -> 0.84 EDR ML) verdict = %q, want accepted", got)
	}
}

func TestRoundNoisySiblingDoesNotBlockDeterministicImprovement(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-noisy-sibling-band"
	calls := map[string]int{}
	engine, db, rec, root := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			calls[candidate.Name]++
			n := calls[candidate.Name]
			switch candidate.Name {
			case baselineCandidateName:
				return model.CandidateEvaluation{
					Model: scoreModelFindingsDetection, Score: 0.682,
					Execution: model.ExecutionVerified, Verified: true, DetectionHigh: true,
				}, nil
			case "alpha": // deterministic -0.113 win
				return model.CandidateEvaluation{
					Model: scoreModelFindingsDetection, Score: 0.569,
					Execution: model.ExecutionVerified, Verified: true, DetectionHigh: true,
				}, nil
			case "beta": // flaky sibling spiking from intermittent HSB critical
				score := 0.569
				if n == 2 {
					score = 0.923
				}
				return model.CandidateEvaluation{
					Model: scoreModelFindingsDetection, Score: score,
					Execution: model.ExecutionVerified, Verified: true, DetectionHigh: true,
				}, nil
			default: // gamma: own spread (0.50, 0.70 -> median 0.60, sigma 0.10, band 0.141) must still stay neutral
				score := 0.500
				if n == 2 {
					score = 0.700
				}
				return model.CandidateEvaluation{
					Model: scoreModelFindingsDetection, Score: score,
					Execution: model.ExecutionVerified, Verified: true, DetectionHigh: true,
				}, nil
			}
		})
	defer func() { _ = db.Close() }()
	engine.Replicates = 2
	base := roundTestTraitBase(t, db, loopID)
	commitTestTrait(t, ctx, rec, root, db, loopID, base, "beta", "b.c", "b1\n")
	commitTestTrait(t, ctx, rec, root, db, loopID, base, "gamma", "g.c", "g1\n")
	champion := model.ChampionState{LoopID: loopID, CommitSHA: base}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	result, err := engine.Run(ctx, champion, []plannedCandidate{
		{Name: "alpha", Traits: []string{"alpha"}},
		{Name: "beta", Traits: []string{"beta"}},
		{Name: "gamma", Traits: []string{"gamma"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Sigma != 0 || result.Band != findingsBandFloor {
		t.Fatalf("round sigma=%.4f band=%.4f, want sigma=0 band=%v", result.Sigma, result.Band, findingsBandFloor)
	}
	if got := findTestCandidate(t, result, "alpha").Verdict; got != model.CandidateVerdictAccepted {
		t.Fatalf("deterministic alpha (0.682 -> 0.569) verdict = %q, want accepted", got)
	}
	if got := findTestCandidate(t, result, "beta").Verdict; got != model.CandidateVerdictNeutral {
		t.Fatalf("noisy beta (0.569/0.923) verdict = %q, want neutral", got)
	}
	if got := findTestCandidate(t, result, "gamma").Verdict; got != model.CandidateVerdictNeutral {
		t.Fatalf("flaky gamma (0.500/0.700, own band 0.141) verdict = %q, want neutral", got)
	}
}

func TestRoundCrossModelTierTransition(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-tier-transition"
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, _ Candidate, _ string) (CandidateEvaluation, error) {
			return model.CandidateEvaluation{
				Model: scoreModelFindingsHygiene, Score: 3.0,
				Execution: model.ExecutionVerified, Verified: true,
			}, nil
		})
	defer func() { _ = db.Close() }()
	base := roundTestTraitBase(t, db, loopID)
	champion := model.ChampionState{
		LoopID: loopID, CommitSHA: base, Measured: true,
		Score: 0.80, ScoreModel: "endpointpe-v4-model",
		Execution: model.ExecutionBlocked, High: true,
	}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}

	result, err := engine.Run(ctx, champion, []plannedCandidate{{Name: "alpha", Traits: []string{"alpha"}}})
	if err != nil {
		t.Fatal(err)
	}
	alpha := findTestCandidate(t, result, "alpha")
	if alpha.Verdict != model.CandidateVerdictAccepted {
		t.Fatalf("alpha verdict = %q, want accepted on the tier drop from an ML alert to hygiene findings", alpha.Verdict)
	}
	state, err := engine.ApplyDecision(ctx, result, RoundDecision{
		Champion: alpha.Candidate.ID, Keep: []string{"alpha"}, Rationale: "bypassed ML verdict",
	})
	if err != nil {
		t.Fatal(err)
	}
	if state.ScoreModel != scoreModelFindingsHygiene || state.Score != 3.0 {
		t.Fatalf("promoted champion = model:%q score:%v, want %q / 3.0", state.ScoreModel, state.Score, scoreModelFindingsHygiene)
	}
	stored, ok, err := db.Champion(ctx, loopID)
	if err != nil || !ok {
		t.Fatalf("stored champion = %v %v", ok, err)
	}
	if stored.ScoreModel != scoreModelFindingsHygiene {
		t.Fatalf("stored ScoreModel = %q, want %q", stored.ScoreModel, scoreModelFindingsHygiene)
	}
}

func TestRoundCleanCandidateAccepted(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-clean-accepted"
	fullCov := &model.TelemetryCoverage{
		Delivered: []string{"rededr", "elastic"},
		Analyzers: map[string]string{"rededr": "ok", "elastic": "ok"},
	}
	degradedCov := &model.TelemetryCoverage{
		Delivered: []string{"rededr"},
		Analyzers: map[string]string{"rededr": "ok", "elastic": "failed"},
	}
	engine, db, rec, root := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			switch candidate.Name {
			case baselineCandidateName:
				return model.CandidateEvaluation{
					Model: "endpointpe-v4-model", Score: 0.85,
					Execution: model.ExecutionBlocked, DetectionHigh: true, Coverage: fullCov,
				}, nil
			case "alpha":
				// Clean verified run: zero ML verdicts, zero findings, preserved coverage.
				return model.CandidateEvaluation{
					Execution: model.ExecutionVerified, Verified: true,
					DetectionHigh: false, Coverage: fullCov,
				}, nil
			case "beta":
				// Verified run that still triggered an unscored high detection.
				return model.CandidateEvaluation{
					Execution: model.ExecutionVerified, Verified: true,
					DetectionHigh: true, Coverage: fullCov,
				}, nil
			default: // gamma: zero findings only because elastic failed
				return model.CandidateEvaluation{
					Execution: model.ExecutionVerified, Verified: true,
					DetectionHigh: false, Coverage: degradedCov,
				}, nil
			}
		})
	defer func() { _ = db.Close() }()
	base := roundTestTraitBase(t, db, loopID)
	commitTestTrait(t, ctx, rec, root, db, loopID, base, "beta", "b.c", "b1\n")
	commitTestTrait(t, ctx, rec, root, db, loopID, base, "gamma", "g.c", "g1\n")
	champion := model.ChampionState{LoopID: loopID, CommitSHA: base}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}

	result, err := engine.Run(ctx, champion, []plannedCandidate{
		{Name: "alpha", Traits: []string{"alpha"}},
		{Name: "beta", Traits: []string{"beta"}},
		{Name: "gamma", Traits: []string{"gamma"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := findTestCandidate(t, result, "alpha").Verdict; got != model.CandidateVerdictAccepted {
		t.Fatalf("alpha verdict = %q, want accepted for clean verified candidate", got)
	}
	if got := findTestCandidate(t, result, "beta").Verdict; got != model.CandidateVerdictNeutral {
		t.Fatalf("beta verdict = %q, want neutral when detection high persists", got)
	}
	if got := findTestCandidate(t, result, "gamma").Verdict; got != model.CandidateVerdictNeutral {
		t.Fatalf("gamma verdict = %q, want neutral when scanner coverage degraded", got)
	}
}

func TestRoundReplicateDegradedCoverageNotMasked(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-replicate-coverage"
	fullCov := &model.TelemetryCoverage{
		Delivered: []string{"tracee", "falco"},
		Analyzers: map[string]string{"tracee": "ok", "falco": "ok"},
	}
	degradedCov := &model.TelemetryCoverage{
		Delivered: []string{"tracee"},
		Analyzers: map[string]string{"tracee": "ok", "falco": "failed"},
	}
	calls := map[string]int{}
	engine, db, rec, root := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			calls[candidate.Name]++
			n := calls[candidate.Name]
			switch candidate.Name {
			case baselineCandidateName:
				return model.CandidateEvaluation{
					Model: scoreModelFindingsDetection, Score: 8.0,
					Execution: model.ExecutionBlocked, DetectionHigh: true, Coverage: fullCov,
				}, nil
			case "alpha":
				// Replicate 1 full (8.0), replicate 2 degraded (4.0) -> median 6.0.
				if n == 1 {
					return model.CandidateEvaluation{
						Model: scoreModelFindingsDetection, Score: 8.0,
						Execution: model.ExecutionBlocked, DetectionHigh: true, Coverage: fullCov,
					}, nil
				}
				return model.CandidateEvaluation{
					Model: scoreModelFindingsDetection, Score: 4.0,
					Execution: model.ExecutionBlocked, DetectionHigh: true, Coverage: degradedCov,
				}, nil
			case "beta":
				// Replicate 1 degraded (4.0), replicate 2 full (8.0) -> median 6.0.
				if n == 1 {
					return model.CandidateEvaluation{
						Model: scoreModelFindingsDetection, Score: 4.0,
						Execution: model.ExecutionBlocked, DetectionHigh: true, Coverage: degradedCov,
					}, nil
				}
				return model.CandidateEvaluation{
					Model: scoreModelFindingsDetection, Score: 8.0,
					Execution: model.ExecutionBlocked, DetectionHigh: true, Coverage: fullCov,
				}, nil
			default: // gamma: both replicates full (4.0)
				return model.CandidateEvaluation{
					Model: scoreModelFindingsDetection, Score: 4.0,
					Execution: model.ExecutionBlocked, DetectionHigh: true, Coverage: fullCov,
				}, nil
			}
		})
	defer func() { _ = db.Close() }()
	engine.Replicates = 2
	base := roundTestTraitBase(t, db, loopID)
	commitTestTrait(t, ctx, rec, root, db, loopID, base, "beta", "b.c", "b1\n")
	commitTestTrait(t, ctx, rec, root, db, loopID, base, "gamma", "g.c", "g1\n")
	champion := model.ChampionState{LoopID: loopID, CommitSHA: base}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}

	result, err := engine.Run(ctx, champion, []plannedCandidate{
		{Name: "alpha", Traits: []string{"alpha"}},
		{Name: "beta", Traits: []string{"beta"}},
		{Name: "gamma", Traits: []string{"gamma"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := findTestCandidate(t, result, "alpha").Verdict; got != model.CandidateVerdictNeutral {
		t.Fatalf("alpha verdict = %q, want neutral when replicate 2 lost falco", got)
	}
	if got := findTestCandidate(t, result, "beta").Verdict; got != model.CandidateVerdictNeutral {
		t.Fatalf("beta verdict = %q, want neutral when replicate 1 lost falco", got)
	}
	if got := findTestCandidate(t, result, "gamma").Verdict; got != model.CandidateVerdictAccepted {
		t.Fatalf("gamma verdict = %q, want accepted when both replicates kept full coverage", got)
	}
}

func TestCreateRunnablePlanChecksConfiguredStagesAndUsesRetryBase(t *testing.T) {
	var probes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health":
			probes.Add(1)
			_, _ = w.Write([]byte(`{"status":"ok","scanners":{"static":{"yara":true},"dynamic":{}}}`))
		case "/api/edr/profiles":
			// EDR profiles fail to probe on every attempt.
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	artifact := filepath.Join(t.TempDir(), "test.exe")
	if err := os.WriteFile(artifact, []byte("MZ\x90\x00test"), 0o644); err != nil {
		t.Fatal(err)
	}
	loop, err := NewLoop(LoopConfig{SandboxURL: srv.URL, StoreRoot: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		loop: loop,
		cfg: EvolveConfig{
			Module:    "loader_windows",
			Platform:  platformWindows,
			Stages:    []string{"static", "edr"},
			RetryBase: time.Millisecond,
		},
	}
	start := time.Now()
	_, err = e.createRunnablePlan(t.Context(), Request{
		Module: "loader_windows", Platform: platformWindows, ArtifactPath: artifact,
	}, true, false, true)
	elapsed := time.Since(start)
	if !errors.Is(err, ErrSandboxUnreachable) {
		t.Fatalf("err = %v, want ErrSandboxUnreachable when EDR stage is not runnable", err)
	}
	if probes.Load() != planProbeAttempts {
		t.Fatalf("probes = %d, want %d retries", probes.Load(), planProbeAttempts)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("createRunnablePlan took %v, want fast RetryBase backoff", elapsed)
	}
}

func TestAgentOnlyModulePipelineAndBuildPayload(t *testing.T) {
	modDir := t.TempDir()
	manifest := `[{"name":"agent_only","build":"bash ./build.sh","is_local":true,"parameters":[{"name":"output","type":"string"}]}]`
	if err := os.WriteFile(filepath.Join(modDir, "config.json"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	artifactPath := filepath.Join(t.TempDir(), "agent.bin")
	if err := os.WriteFile(artifactPath, []byte("raw-agent-payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg: EvolveConfig{
			Module:    "agent_only",
			ModuleDir: modDir,
			Platform:  platformLinux,
			Stages:    []string{"dynamic"},
			Build: func(_ string, values map[string]string) (string, error) {
				if _, has := values["shellcode"]; has {
					t.Errorf("unexpected shellcode flag passed to agent-only module")
				}
				if _, has := values["agent-pic"]; has {
					t.Errorf("unexpected agent-pic flag passed to agent-only module")
				}
				return "[+] generated payload: " + artifactPath + " (17 bytes)\n", nil
			},
		},
		logf: func(logging.Class, string, ...any) {},
	}

	pipeRes, err := e.pipelineTool().Call(t.Context(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	var pipeOut map[string]any
	if err := json.Unmarshal([]byte(pipeRes.Flatten()), &pipeOut); err != nil {
		t.Fatalf("unmarshal pipeline output: %v", err)
	}
	carrier, _ := pipeOut["carrier"].(map[string]any)
	if runnable, _ := carrier["runnable"].(bool); !runnable {
		t.Fatalf("carrier = %v, want runnable=true for agent-only module without shellcode", carrier)
	}

	buildRes, err := e.buildPayloadTool().Call(t.Context(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	buildText := buildRes.Flatten()
	if buildRes.IsError || strings.Contains(buildText, "no active shellcode") {
		t.Fatalf("buildPayloadTool failed on agent-only module: %+v (%s)", buildRes, buildText)
	}
	var buildOut map[string]any
	if err := json.Unmarshal([]byte(buildText), &buildOut); err != nil {
		t.Fatalf("unmarshal buildPayload output: %v (%s)", err, buildText)
	}
	if runnable, _ := buildOut["runnable"].(bool); !runnable {
		t.Fatalf("buildPayload output = %v, want runnable=true", buildOut)
	}
}

func TestRoundAdaptiveExecTimeoutKeepsOfflineAndBlockedOnDefault(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-adaptive-default"
	type detCall struct {
		name     string
		extended bool
	}
	var calls []detCall
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild,
		func(dctx context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			calls = append(calls, detCall{
				name:     candidate.Name,
				extended: rounds.ExtendedExecTimeout(dctx),
			})
			exec := executionOffline
			if candidate.Name == baselineCandidateName {
				exec = executionBlocked
			}
			return CandidateEvaluation{
				Model: "endpointpe-v4-model", Score: 0.90, Execution: exec,
			}, nil
		})
	defer func() { _ = db.Close() }()
	engine.Replicates = 2
	base := roundTestTraitBase(t, db, loopID)
	if _, err := engine.Run(ctx, ChampionState{
		LoopID: loopID, CommitSHA: base, Execution: executionBlocked,
	}, []plannedCandidate{{Name: "alpha", Traits: []string{"alpha"}}}); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 4 {
		t.Fatalf("detonations = %d, want 4 (2 baseline + 2 alpha): %+v", len(calls), calls)
	}
	for i, c := range calls {
		if c.extended {
			t.Fatalf("call %d (%s) requested extended timeout, want default for blocked/offline", i, c.name)
		}
	}
}

func TestRoundAdaptiveExecTimeoutPromotesOnlineCandidateWithFreshIdentity(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-adaptive-promote"
	type detCall struct {
		uuid     string
		extended bool
	}
	var calls []detCall
	var seq atomic.Int32
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild,
		func(dctx context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			ext := rounds.ExtendedExecTimeout(dctx)
			calls = append(calls, detCall{uuid: candidate.AgentUUID, extended: ext})
			if !ext {
				// Screening checked in online with runtime probes deferred.
				return CandidateEvaluation{
					Model: "endpointpe-v4-model", Score: 0.82, Execution: executionVerified, Verified: false,
				}, nil
			}
			return CandidateEvaluation{
				Model: "endpointpe-v4-model", Score: 0.78, Execution: executionVerified, Verified: true,
			}, nil
		})
	defer func() { _ = db.Close() }()
	engine.Replicates = 2
	engine.Prepare = func(_ context.Context) (rounds.CandidateIdentity, error) {
		n := seq.Add(1)
		return rounds.CandidateIdentity{
			AgentUUID:    fmt.Sprintf("uuid-%d", n),
			ShellcodeSHA: fmt.Sprintf("sha-%d", n),
		}, nil
	}
	base := roundTestTraitBase(t, db, loopID)
	result, err := engine.Run(ctx, ChampionState{
		LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.90, Execution: executionBlocked,
	}, []plannedCandidate{{Name: "alpha", Traits: []string{"alpha"}}})
	if err != nil {
		t.Fatal(err)
	}
	// Replicate 0 screens (false), promotes immediately (true) with rotated UUID;
	// replicate 1 starts directly on extended (true) with another rotated UUID.
	if len(calls) != 3 {
		t.Fatalf("detonations = %+v, want 3 (screen, promoted rep0, extended rep1)", calls)
	}
	if calls[0].extended || !calls[1].extended || !calls[2].extended {
		t.Fatalf("extended flags = %+v, want [false, true, true]", calls)
	}
	if calls[0].uuid == calls[1].uuid || calls[1].uuid == calls[2].uuid || calls[0].uuid == "" {
		t.Fatalf("uuids did not rotate across screen/promotion/replicate: %+v", calls)
	}
	alpha := findTestCandidate(t, result, "alpha")
	if alpha.Summary.N != 2 || !alpha.Verified {
		t.Fatalf("alpha = %+v, want 2 verified extended replicates", alpha)
	}
	if diff := alpha.Summary.Median - 0.78; diff > 1e-9 || diff < -1e-9 {
		t.Fatalf("median = %v, want 0.78 from extended evaluations (screening replaced)", alpha.Summary.Median)
	}
}

func TestRoundAdaptiveExecTimeoutVerifiedChampionBaselineStartsExtended(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-adaptive-verified-base"
	seen := map[string][]bool{}
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild,
		func(dctx context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			seen[candidate.Name] = append(seen[candidate.Name], rounds.ExtendedExecTimeout(dctx))
			if candidate.Name == baselineCandidateName {
				return CandidateEvaluation{
					Model: "endpointpe-v4-model", Score: 0.85, Execution: executionVerified, Verified: true,
				}, nil
			}
			return CandidateEvaluation{
				Model: "endpointpe-v4-model", Score: 0.88, Execution: executionOffline,
			}, nil
		})
	defer func() { _ = db.Close() }()
	engine.Replicates = 1
	base := roundTestTraitBase(t, db, loopID)
	if _, err := engine.Run(ctx, ChampionState{
		LoopID: loopID, CommitSHA: base, Execution: executionVerified,
	}, []plannedCandidate{{Name: "alpha", Traits: []string{"alpha"}}}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(seen[baselineCandidateName], []bool{true}) {
		t.Fatalf("baseline extended flags = %v, want [true]", seen[baselineCandidateName])
	}
	if !slices.Equal(seen["alpha"], []bool{false}) {
		t.Fatalf("alpha extended flags = %v, want [false]", seen["alpha"])
	}
}

func TestRoundAcceptsImprovedCandidateWithPartialRuntimeProbes(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-partial-runtime-accepted"
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			if candidate.Name == baselineCandidateName {
				return CandidateEvaluation{
					Model:          scoreModelFindingsDetection,
					Score:          0.722,
					MemoryScore:    0.640,
					Execution:      executionVerified,
					Verified:       true,
					RuntimeSummary: "11/12 (partial: reconnect/pwd)",
				}, nil
			}
			return CandidateEvaluation{
				Model:          scoreModelFindingsDetection,
				Score:          0.612,
				MemoryScore:    0.640,
				Execution:      executionVerified,
				Verified:       true,
				RuntimeSummary: "11/12 (partial: reconnect/pwd)",
				Runtime: &model.RuntimeVerification{
					Verified: false,
					Message:  "reconnect/pwd: sandbox window ended",
					Checks: []model.RuntimeCheckResult{
						{Kind: model.RuntimeCheckBuiltin, Name: "pwd", OK: true},
						{Kind: model.RuntimeCheckReconnect, Name: "pwd", OK: false, Error: "agent offline"},
					},
				},
			}, nil
		})
	defer func() { _ = db.Close() }()
	engine.Replicates = 1
	engine.RequireUsableExecution = true
	base := roundTestTraitBase(t, db, loopID)
	result, err := engine.Run(ctx, ChampionState{
		LoopID: loopID, CommitSHA: base,
	}, []plannedCandidate{{Name: "alpha", Traits: []string{"alpha"}}})
	if err != nil {
		t.Fatal(err)
	}
	alpha := findTestCandidate(t, result, "alpha")
	if alpha.Verdict != CandidateVerdictAccepted {
		t.Fatalf("alpha verdict = %q, want accepted even when runtime probes are partial (11/12)", alpha.Verdict)
	}
	if !alpha.Verified || alpha.MemoryScore != 0.640 || alpha.RuntimeSummary != "11/12 (partial: reconnect/pwd)" {
		t.Fatalf("alpha metadata = verified:%v mem:%.3f runtime:%q", alpha.Verified, alpha.MemoryScore, alpha.RuntimeSummary)
	}
	loaded, err := db.LoadRound(ctx, loopID, 1)
	if err != nil {
		t.Fatal(err)
	}
	reloaded := findTestCandidate(t, loaded, "alpha")
	if reloaded.MemoryScore != 0.640 || reloaded.RuntimeSummary != "11/12 (partial: reconnect/pwd)" {
		t.Fatalf("persisted round lost metadata: mem=%.3f runtime=%q", reloaded.MemoryScore, reloaded.RuntimeSummary)
	}
}

func TestMemoryHighDoesNotSetDetectionHighOrRejectRealWorldProgress(t *testing.T) {
	findings := []model.Finding{
		{Stage: model.StageDynamic, Tool: "moneta", Severity: "high", Rule: "moneta/private-rwx", RegionBase: "0x1000"},
		{Stage: model.StageDynamic, Tool: "pe_sieve", Severity: "high", Rule: "pe_sieve/implanted-shc", RegionBase: "0x1000"},
	}
	counts := analysis.CountFindings(findings)
	if counts.DetectionHigh != 0 {
		t.Fatalf("DetectionHigh = %d, want 0 for memory-scanner-only highs", counts.DetectionHigh)
	}
	if counts.MemoryHigh != 2 {
		t.Fatalf("MemoryHigh = %d, want 2", counts.MemoryHigh)
	}
}

func TestRoundObjectiveLabelsMemoryAndLowResiduals(t *testing.T) {
	ctx := t.Context()
	for _, tc := range []struct {
		name       string
		scoreModel string
		findings   []string
		wantSubstr string
	}{
		{
			name:       "memory",
			scoreModel: model.ScoreModelFindingsMemory,
			findings:   []string{"high moneta/private-rwx 0x1000"},
			wantSubstr: "deep memory-scanner residuals",
		},
		{
			name:       "low-reducible",
			scoreModel: model.ScoreModelFindingsLow,
			findings:   []string{"medium telemetry/self-alloc"},
			wantSubstr: "residual low-severity findings",
		},
		{
			name:       "low-only-stops",
			scoreModel: model.ScoreModelFindingsLow,
			findings:   []string{"low telemetry/self-alloc"},
			wantSubstr: "Stop:",
		},
		{
			name:       "hygiene",
			scoreModel: model.ScoreModelFindingsHygiene,
			findings:   []string{"medium pe/checksum PE checksum"},
			wantSubstr: "static residuals",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := openTestTelemetry(t)
			loopID := "loop-obj-" + tc.name
			if err := db.SetChampion(ctx, ChampionState{
				LoopID:     loopID,
				CommitSHA:  "abc1234",
				Measured:   true,
				Score:      0.55,
				ScoreModel: tc.scoreModel,
				Execution:  executionVerified,
				Findings:   tc.findings,
			}); err != nil {
				t.Fatal(err)
			}
			e := &evolver{
				cfg: EvolveConfig{LoopID: loopID},
				db:  db,
			}
			got := e.roundObjective()
			if !strings.Contains(got, tc.wantSubstr) {
				t.Fatalf("roundObjective(%s) = %q, want substring %q", tc.scoreModel, got, tc.wantSubstr)
			}
		})
	}
}

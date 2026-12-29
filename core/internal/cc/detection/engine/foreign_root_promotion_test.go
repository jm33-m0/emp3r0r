package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/gitstore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/prompts"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/rounds"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

func TestForeignRootPromotionPersistsAgentEditsAndAvoidsOptionPoisoning(t *testing.T) {
	ctx := t.Context()
	const (
		loopID = "loop-foreign-promotion"
		module = "loader_windows"
	)

	storeRoot := t.TempDir()
	modDir := filepath.Join(t.TempDir(), module)
	agentDir := filepath.Join(t.TempDir(), "c_agent")
	if err := os.MkdirAll(modDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(agentDir, "src"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeTraitFile(t, modDir, "loader.c", "int loader_v = 1;\n")
	writeTraitFile(t, agentDir, "src/sleepmask.c", "/* ekko baseline */\n")

	modRoot := model.SourceRoot{Name: module, Dir: modDir, Writable: true}
	agentRoot := model.SourceRoot{Name: "c_agent", Dir: agentDir, Writable: true}
	roots, err := newSourceRoots(module, modRoot, agentRoot)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := gitstore.NewRecorder(storeRoot, loopID, []model.SourceRoot{modRoot, agentRoot}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.Init(ctx); err != nil {
		t.Fatal(err)
	}
	baseModHash, err := rec.ResolveCommit(modRoot, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.MoveRef(modRoot, gitstore.ChampionBranch, baseModHash.String()); err != nil {
		t.Fatal(err)
	}
	baseAgentHash, err := rec.ResolveCommit(agentRoot, "HEAD")
	if err != nil {
		t.Fatal(err)
	}

	db, err := OpenTelemetryDB(filepath.Join(storeRoot, "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	champOpts := map[string]string{"format": "exe", "inject": "self", "smw": "on"}
	champion := ChampionState{
		LoopID: loopID, Module: module, CommitSHA: baseModHash.String(),
		Measured: true, Score: 0.815, ScoreModel: "findings/detection",
		Execution: executionVerified, High: true,
		BuildOptions: champOpts,
	}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}

	e := &evolver{
		db:    db,
		git:   rec,
		roots: roots,
		cfg: EvolveConfig{
			LoopID:         loopID,
			Module:         module,
			ModuleDir:      modDir,
			AgentSourceDir: agentDir,
			StoreRoot:      storeRoot,
			Platform:       platformWindows,
		},
		logf: func(logging.Class, string, ...any) {},
	}
	e.replaceBuildOptions(champOpts)

	// --- Round 2: editor fixes c_agent/src/sleepmask.c (accepted, score drops 0.815 -> 0.569) ---
	outer2 := e.snapshotForeignRoots(modRoot)
	const fixedSleepmask = "/* context-free sleep */\n"
	writeTraitFile(t, agentDir, "src/sleepmask.c", fixedSleepmask)
	e.agentSourceDirty.Store(true)

	planned2, failure, ok := e.prepareRoundCandidates(ctx, 2, modRoot, champion, roundEvaluateArgs{})
	if !ok {
		t.Fatalf("prepareRoundCandidates round 2 failed: %v", failure.Flatten())
	}
	if len(planned2) != 1 || planned2[0].Name != model.ExternalSourceCandidateName {
		t.Fatalf("round 2 planned = %+v, want single %q candidate", planned2, model.ExternalSourceCandidateName)
	}

	cand2ID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Round: 2, Name: model.ExternalSourceCandidateName,
		BaseCommit: baseModHash.String(), BuildOptions: champOpts,
		State: CandidateStateEvaluated, Verdict: string(CandidateVerdictAccepted),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: cand2ID, Replicate: 0, TracePK: optionTracePK(t, db, "r2-sleep", module),
		Model: "findings/detection", Score: 0.569, Execution: executionVerified, Verified: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveRound(ctx, RoundRecord{
		LoopID: loopID, Round: 2, Mechanism: "other", Verdict: model.RoundVerdictEvaluated,
		ChampionBefore: baseModHash.String(), Band: 0.06,
	}); err != nil {
		t.Fatal(err)
	}
	recorded2, err := e.recordRoundForeignCommits(ctx, 2, modRoot)
	if err != nil {
		t.Fatalf("recordRoundForeignCommits round 2: %v", err)
	}
	if len(recorded2) != 1 || recorded2[0] != "c_agent" {
		t.Fatalf("recorded round 2 foreign roots = %v, want [c_agent]", recorded2)
	}

	// Simulate Editor() returning before RoundDecision (reverts live c_agent to pre-round state).
	e.restoreForeignRoots(outer2)
	if got := readFileString(t, filepath.Join(agentDir, "src/sleepmask.c")); got != "/* ekko baseline */\n" {
		t.Fatalf("c_agent after Editor exit = %q, want baseline while round undecided", got)
	}
	e.agentSourceDirty.Store(false)

	// Planner promotes cand2ID via RoundDecision.
	decTool := e.roundDecisionTool()
	rawDec2, _ := json.Marshal(map[string]any{"champion": cand2ID, "rationale": "sleepmask fix dropped score to 0.569"})
	res2, err := decTool.Call(ctx, rawDec2, nil)
	if err != nil || res2.IsError {
		t.Fatalf("RoundDecision round 2 failed: err=%v res=%s", err, res2.Flatten())
	}

	if got := readFileString(t, filepath.Join(agentDir, "src/sleepmask.c")); got != fixedSleepmask {
		t.Fatalf("live c_agent after promoting round 2 = %q, want %q", got, fixedSleepmask)
	}
	if !e.agentSourceDirty.Load() {
		t.Fatal("expected agentSourceDirty=true after promoting c_agent change")
	}
	promotedAgentHash, err := rec.ResolveCommit(agentRoot, gitstore.ChampionBranch)
	if err != nil {
		t.Fatalf("resolve c_agent champion ref: %v", err)
	}
	if promotedAgentHash == baseAgentHash {
		t.Fatal("c_agent champion ref did not advance after promotion")
	}

	// Simulate loop resume calling restoreLiveChampion: promoted c_agent must persist.
	writeTraitFile(t, agentDir, "src/sleepmask.c", "/* stray edit */\n")
	if err := e.restoreLiveChampion(ctx); err != nil {
		t.Fatalf("restoreLiveChampion: %v", err)
	}
	if got := readFileString(t, filepath.Join(agentDir, "src/sleepmask.c")); got != fixedSleepmask {
		t.Fatalf("c_agent after restoreLiveChampion = %q, want promoted %q", got, fixedSleepmask)
	}

	// Stale agentSourceDirty left over from restoring the promoted champion must
	// not let a no-op round bypass validation or misclassify a pure build-options
	// round as external-source.
	e.sessionPayloadUpdated.Store(false)
	e.agentSourceDirty.Store(true)
	if err := e.validateOptionOnlyRound(ctx); err == nil {
		t.Fatal("validateOptionOnlyRound allowed a no-op round when agentSourceDirty was set from champion restore")
	}
	altOpts := map[string]string{"format": "exe", "inject": "self", "smw": "off"}
	e.replaceBuildOptions(altOpts)
	if err := e.validateOptionOnlyRound(ctx); err != nil {
		t.Fatalf("validateOptionOnlyRound rejected pure build-options change: %v", err)
	}
	champAfterPromo, _, err := db.Champion(ctx, loopID)
	if err != nil {
		t.Fatal(err)
	}
	optPlan, optFail, optOK := e.prepareRoundCandidates(ctx, 3, modRoot, champAfterPromo, roundEvaluateArgs{})
	if !optOK {
		t.Fatalf("prepareRoundCandidates pure build-options failed: %v", optFail.Flatten())
	}
	if len(optPlan) != 1 || optPlan[0].Name != model.BuildOptionsCandidateName {
		t.Fatalf("pure build-options round planned = %+v, want %q", optPlan, model.BuildOptionsCandidateName)
	}
	e.replaceBuildOptions(champOpts)

	// --- Round 3: rejected c_agent edit must revert to Round 2's promoted c_agent and not poison OptionOutcomes ---
	e.agentSourceDirty.Store(false)
	outer3 := e.snapshotForeignRoots(modRoot)
	writeTraitFile(t, agentDir, "src/sleepmask.c", "/* broken round 3 */\n")
	e.agentSourceDirty.Store(true)

	champ2, _, err := db.Champion(ctx, loopID)
	if err != nil {
		t.Fatal(err)
	}
	planned3, failure3, ok3 := e.prepareRoundCandidates(ctx, 3, modRoot, champ2, roundEvaluateArgs{})
	if !ok3 {
		t.Fatalf("prepareRoundCandidates round 3 failed: %v", failure3.Flatten())
	}
	if len(planned3) != 1 || planned3[0].Name != model.ExternalSourceCandidateName {
		t.Fatalf("round 3 planned = %+v, want %q", planned3, model.ExternalSourceCandidateName)
	}
	cand3ID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Round: 3, Name: model.ExternalSourceCandidateName,
		BaseCommit: baseModHash.String(), BuildOptions: champOpts,
		State: CandidateStateEvaluated, Verdict: string(CandidateVerdictRejected),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: cand3ID, Replicate: 0, TracePK: optionTracePK(t, db, "r3-bad", module),
		Model: "findings/detection", Score: 0.943, Execution: executionVerified, Verified: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveRound(ctx, RoundRecord{
		LoopID: loopID, Round: 3, Mechanism: "other", Verdict: model.RoundVerdictEvaluated,
		ChampionBefore: baseModHash.String(), Band: 0.06,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.recordRoundForeignCommits(ctx, 3, modRoot); err != nil {
		t.Fatalf("recordRoundForeignCommits round 3: %v", err)
	}

	// Simulate BuildBeacon clearing dirty flag before Editor() reverts foreign root.
	e.agentSourceDirty.Store(false)
	e.restoreForeignRoots(outer3)
	if !e.agentSourceDirty.Load() {
		t.Fatal("expected restoreForeignRoots to set agentSourceDirty=true when reverting agent source")
	}

	rawDec3, _ := json.Marshal(map[string]any{"champion": 0, "rationale": "regression 0.943 vs 0.569"})
	res3, err := decTool.Call(ctx, rawDec3, nil)
	if err != nil || res3.IsError {
		t.Fatalf("RoundDecision round 3 failed: err=%v res=%s", err, res3.Flatten())
	}

	if got := readFileString(t, filepath.Join(agentDir, "src/sleepmask.c")); got != fixedSleepmask {
		t.Fatalf("c_agent after rejecting round 3 = %q, want promoted round 2 %q", got, fixedSleepmask)
	}
	afterRejectHash, err := rec.ResolveCommit(agentRoot, gitstore.ChampionBranch)
	if err != nil {
		t.Fatal(err)
	}
	if afterRejectHash != promotedAgentHash {
		t.Fatalf("c_agent champion ref moved on rejection: got %s, want %s", afterRejectHash, promotedAgentHash)
	}

	// External-source rounds must not poison OptionOutcomes as rejected build-options sets.
	if bad, ok := e.memory().KnownBadOptionOutcome(ctx, champOpts, nil); ok {
		t.Fatalf("KnownBadOptionOutcome falsely flagged champion options %v due to external-source round: %+v", champOpts, bad)
	}

	// Verify model helper invariants for ExternalSourceCandidateName.
	extCand := Candidate{Name: model.ExternalSourceCandidateName}
	if model.IsBaselineCandidate(extCand) {
		t.Fatal("external-source candidate misclassified as baseline")
	}
	if !model.IsExternalSourceCandidate(extCand) {
		t.Fatal("external-source candidate not recognized by IsExternalSourceCandidate")
	}
	if _, ok := rounds.RoundBaseline(model.RoundResult{Candidates: []model.CandidateResult{{Candidate: extCand}}}); ok {
		t.Fatal("RoundBaseline matched external-source candidate")
	}
}

func TestMultiRootCAgentTraitsComposeIsolateAndPromoteSelectively(t *testing.T) {
	ctx := t.Context()
	const (
		loopID = "loop-cagent-traits"
		module = "loader_windows"
	)

	storeRoot := t.TempDir()
	modDir := filepath.Join(t.TempDir(), "modules", module)
	// c_agent intentionally lives outside modules/ (like --agent-source-dir).
	agentDir := filepath.Join(t.TempDir(), "c_agent")
	if err := os.MkdirAll(modDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestSourceFile(t, modDir, "loader.c", "int loader_v = 1;\n")
	writeTestSourceFile(t, agentDir, "mk/config.mk", "SLEEPMASK ?= ekko\n")
	writeTestSourceFile(t, agentDir, "src/platform/windows/sleepmask.c", "/* ekko enabled */\n")
	writeTestSourceFile(t, agentDir, "src/platform/windows/syscall.c", "/* spoofed thread */\n")

	modRoot := model.SourceRoot{Name: module, Dir: modDir, Writable: true}
	agentRoot := model.SourceRoot{Name: "c_agent", Dir: agentDir, Writable: true}
	roots, err := newSourceRoots(module, modRoot, agentRoot)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := gitstore.NewRecorder(storeRoot, loopID, []model.SourceRoot{modRoot, agentRoot}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.Init(ctx); err != nil {
		t.Fatal(err)
	}
	baseModHash, err := rec.ResolveCommit(modRoot, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.MoveRef(modRoot, gitstore.ChampionBranch, baseModHash.String()); err != nil {
		t.Fatal(err)
	}

	db, err := OpenTelemetryDB(filepath.Join(storeRoot, "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	e := &evolver{
		db:    db,
		git:   rec,
		roots: roots,
		cfg: EvolveConfig{
			LoopID:         loopID,
			Module:         module,
			ModuleDir:      modDir,
			AgentSourceDir: agentDir,
			StoreRoot:      storeRoot,
			Platform:       platformWindows,
		},
		logf: func(logging.Class, string, ...any) {},
	}
	champion := ChampionState{
		LoopID: loopID, Module: module, CommitSHA: baseModHash.String(),
		Measured: false,
	}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}

	// Edit c_agent files across two independent traits (matching run.log).
	writeTraitFile(t, agentDir, "mk/config.mk", "SLEEPMASK ?= none\n")
	writeTraitFile(t, agentDir, "src/platform/windows/sleepmask.c", "/* noop sleepmask */\n")
	writeTraitFile(t, agentDir, "src/platform/windows/syscall.c", "/* direct thread */\n")

	// Mix root-relative paths (from run.log) and exact absolute paths in c_agent.
	args := roundEvaluateArgs{
		Traits: []rounds.TraitSpec{
			{
				Name:        "sleepmask-none",
				Kind:        model.TraitKindSourcePatch,
				Files:       []string{"mk/config.mk", filepath.Join(agentDir, "src/platform/windows/sleepmask.c")},
				EffectClass: model.TraitEffectDetection,
				Note:        "disable ekko sleepmask",
			},
			{
				Name:        "no-thread-context-spoof",
				Kind:        model.TraitKindSourcePatch,
				Files:       []string{"src/platform/windows/syscall.c"},
				EffectClass: model.TraitEffectDetection,
				Note:        "disable suspended-create thread spoofing",
			},
		},
		Candidates: [][]string{
			{"sleepmask-none"},
			{"no-thread-context-spoof"},
			{"sleepmask-none", "no-thread-context-spoof"},
		},
	}
	args.Traits = e.normalizeTraitFiles(args.Traits)
	if err := e.validateTraitFilePaths(args.Traits); err != nil {
		t.Fatalf("validateTraitFilePaths failed: %v", err)
	}
	if failure, ok := e.validateLiveTraitsBeforeBuild(ctx, args); !ok {
		t.Fatalf("validateLiveTraitsBeforeBuild failed: %s", failure.Flatten())
	}

	planned, failure, ok := e.prepareRoundCandidates(ctx, 1, modRoot, champion, args)
	if !ok {
		t.Fatalf("prepareRoundCandidates failed: %s", failure.Flatten())
	}
	if len(planned) != 3 {
		t.Fatalf("planned = %d, want 3 candidates", len(planned))
	}

	// Verify both traits were committed in c_agent shadow repo with Module="c_agent".
	for _, name := range []string{"sleepmask-none", "no-thread-context-spoof"} {
		tr, found, err := db.TraitByName(ctx, loopID, name)
		if err != nil || !found {
			t.Fatalf("trait %q missing: found=%v err=%v", name, found, err)
		}
		if tr.Module != "c_agent" {
			t.Fatalf("trait %q module = %q, want c_agent", name, tr.Module)
		}
	}

	// Run rounds.Engine with SwapRoots and verify each candidate (and baseline!)
	// observes the exact isolated c_agent tree on disk during build.
	seenByCandidate := map[string]struct {
		sleepmask string
		syscall   string
	}{}
	engine, err := e.roundEngine(1)
	if err != nil {
		t.Fatal(err)
	}
	engine.Replicates = 1
	engine.Prepare = func(ctx context.Context) (rounds.CandidateIdentity, error) {
		return rounds.CandidateIdentity{AgentUUID: "u", ShellcodeSHA: "sha"}, nil
	}
	engine.Build = func(ctx context.Context, cand model.Candidate, dir string) (string, error) {
		seenByCandidate[cand.Name] = struct {
			sleepmask string
			syscall   string
		}{
			sleepmask: readFileString(t, filepath.Join(agentDir, "src/platform/windows/sleepmask.c")),
			syscall:   readFileString(t, filepath.Join(agentDir, "src/platform/windows/syscall.c")),
		}
		out := filepath.Join(t.TempDir(), cand.Name+".exe")
		if err := os.WriteFile(out, []byte("PE"), 0o600); err != nil {
			return "", err
		}
		return out, nil
	}
	scores := map[string]float64{
		model.BaselineCandidateName:              0.85,
		"sleepmask-none":                         0.35,
		"no-thread-context-spoof":                0.82,
		"sleepmask-none+no-thread-context-spoof": 0.50,
	}
	engine.Detonate = func(ctx context.Context, cand model.Candidate, artifact string) (model.CandidateEvaluation, error) {
		return model.CandidateEvaluation{
			Artifact:  artifact,
			TracePK:   optionTracePK(t, db, "multi-"+cand.Name, module),
			Model:     "findings/detection",
			Score:     scores[cand.Name],
			Execution: executionVerified,
			Verified:  true,
		}, nil
	}

	res, err := engine.Run(ctx, champion, planned)
	if err != nil {
		t.Fatalf("engine.Run failed: %v", err)
	}
	if got := seenByCandidate[model.BaselineCandidateName]; got.sleepmask != "/* ekko enabled */\n" || got.syscall != "/* spoofed thread */\n" {
		t.Fatalf("baseline saw contaminated c_agent tree: %+v", got)
	}
	if got := seenByCandidate["sleepmask-none"]; got.sleepmask != "/* noop sleepmask */\n" || got.syscall != "/* spoofed thread */\n" {
		t.Fatalf("sleepmask-none candidate saw wrong c_agent tree: %+v", got)
	}
	if got := seenByCandidate["no-thread-context-spoof"]; got.sleepmask != "/* ekko enabled */\n" || got.syscall != "/* direct thread */\n" {
		t.Fatalf("no-thread-context-spoof candidate saw wrong c_agent tree: %+v", got)
	}
	if got := seenByCandidate["sleepmask-none+no-thread-context-spoof"]; got.sleepmask != "/* noop sleepmask */\n" || got.syscall != "/* direct thread */\n" {
		t.Fatalf("pair candidate saw wrong c_agent tree: %+v", got)
	}

	// Promote ONLY sleepmask-none via RoundDecision: c_agent champion must contain
	// sleepmask-none and NOT no-thread-context-spoof, and loader_windows CommitSHA stays unchanged.
	var winID int64
	for _, c := range res.Candidates {
		if c.Candidate.Name == "sleepmask-none" {
			winID = c.Candidate.ID
			break
		}
	}
	if winID == 0 {
		t.Fatal("sleepmask-none candidate ID not found")
	}
	decTool := e.roundDecisionTool()
	rawDec, _ := json.Marshal(map[string]any{
		"champion":  winID,
		"keep":      []string{"sleepmask-none"},
		"drop":      []string{"no-thread-context-spoof"},
		"rationale": "sleepmask-none dropped score from 0.85 to 0.35",
	})
	decRes, err := decTool.Call(ctx, rawDec, nil)
	if err != nil || decRes.IsError {
		t.Fatalf("RoundDecision failed: err=%v res=%s", err, decRes.Flatten())
	}

	// Verify live c_agent on disk has sleepmask-none promoted and syscall.c reverted.
	if got := readFileString(t, filepath.Join(agentDir, "mk/config.mk")); got != "SLEEPMASK ?= none\n" {
		t.Fatalf("live mk/config.mk = %q, want promoted SLEEPMASK ?= none", got)
	}
	if got := readFileString(t, filepath.Join(agentDir, "src/platform/windows/sleepmask.c")); got != "/* noop sleepmask */\n" {
		t.Fatalf("live sleepmask.c = %q, want promoted noop", got)
	}
	if got := readFileString(t, filepath.Join(agentDir, "src/platform/windows/syscall.c")); got != "/* spoofed thread */\n" {
		t.Fatalf("live syscall.c = %q, want reverted baseline", got)
	}
	champAfter, _, err := db.Champion(ctx, loopID)
	if err != nil {
		t.Fatal(err)
	}
	if champAfter.CommitSHA != baseModHash.String() {
		t.Fatalf("payload module CommitSHA changed on pure c_agent promotion: got %s, want %s", champAfter.CommitSHA, baseModHash.String())
	}
}

func TestMultiRootMixedLoaderAndAgentTraitsPromoteAtomically(t *testing.T) {
	ctx := t.Context()
	const (
		loopID = "loop-mixed-traits"
		module = "loader_windows"
	)

	storeRoot := t.TempDir()
	modDir := filepath.Join(t.TempDir(), module)
	agentDir := filepath.Join(t.TempDir(), "c_agent")
	writeTestSourceFile(t, modDir, "loader.c", "int loader_v = 1;\n")
	writeTestSourceFile(t, agentDir, "agent.c", "int agent_v = 1;\n")

	modRoot := model.SourceRoot{Name: module, Dir: modDir, Writable: true}
	agentRoot := model.SourceRoot{Name: "c_agent", Dir: agentDir, Writable: true}
	roots, err := newSourceRoots(module, modRoot, agentRoot)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := gitstore.NewRecorder(storeRoot, loopID, []model.SourceRoot{modRoot, agentRoot}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.Init(ctx); err != nil {
		t.Fatal(err)
	}
	baseModHash, _ := rec.ResolveCommit(modRoot, "HEAD")
	baseAgentHash, _ := rec.ResolveCommit(agentRoot, "HEAD")
	_ = rec.MoveRef(modRoot, gitstore.ChampionBranch, baseModHash.String())

	db, err := OpenTelemetryDB(filepath.Join(storeRoot, "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	e := &evolver{
		db:    db,
		git:   rec,
		roots: roots,
		cfg: EvolveConfig{
			LoopID: loopID, Module: module, ModuleDir: modDir,
			AgentSourceDir: agentDir, StoreRoot: storeRoot, Platform: platformWindows,
		},
		logf: func(logging.Class, string, ...any) {},
	}
	champion := ChampionState{
		LoopID: loopID, Module: module, CommitSHA: baseModHash.String(),
		Measured: true, Score: 0.90, ScoreModel: "findings/detection",
		Execution: executionVerified, High: true,
	}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}

	writeTraitFile(t, modDir, "loader.c", "int loader_v = 2;\n")
	writeTraitFile(t, agentDir, "agent.c", "int agent_v = 2;\n")

	args := roundEvaluateArgs{
		Traits: []rounds.TraitSpec{
			{Name: "loader-fix", Files: []string{filepath.Join(modDir, "loader.c")}, Note: "loader patch"},
			{Name: "agent-fix", Files: []string{filepath.Join(agentDir, "agent.c")}, Note: "agent patch"},
		},
		Candidates: [][]string{{"loader-fix", "agent-fix"}},
	}
	args.Traits = e.normalizeTraitFiles(args.Traits)
	planned, failure, ok := e.prepareRoundCandidates(ctx, 1, modRoot, champion, args)
	if !ok {
		t.Fatalf("prepareRoundCandidates failed: %s", failure.Flatten())
	}

	engine, err := e.roundEngine(1)
	if err != nil {
		t.Fatal(err)
	}
	engine.Replicates = 1
	engine.Prepare = func(ctx context.Context) (rounds.CandidateIdentity, error) {
		return rounds.CandidateIdentity{AgentUUID: "u-mixed", ShellcodeSHA: "sha-mixed"}, nil
	}
	engine.Build = func(ctx context.Context, cand model.Candidate, dir string) (string, error) {
		out := filepath.Join(t.TempDir(), "out.exe")
		_ = os.WriteFile(out, []byte("PE"), 0o600)
		return out, nil
	}
	engine.Detonate = func(ctx context.Context, cand model.Candidate, artifact string) (model.CandidateEvaluation, error) {
		return model.CandidateEvaluation{
			Artifact: artifact, TracePK: optionTracePK(t, db, "mixed-pair", module),
			Model: "findings/detection", Score: 0.20, Execution: executionVerified, Verified: true,
		}, nil
	}
	res, err := engine.Run(ctx, champion, planned)
	if err != nil {
		t.Fatalf("engine.Run failed: %v", err)
	}
	pairID := res.Candidates[0].Candidate.ID

	// Revert live trees before RoundDecision to confirm restoreLiveChampion materializes both.
	writeTestSourceFile(t, modDir, "loader.c", "int loader_v = 1;\n")
	writeTestSourceFile(t, agentDir, "agent.c", "int agent_v = 1;\n")

	decTool := e.roundDecisionTool()
	rawDec, _ := json.Marshal(map[string]any{
		"champion": pairID, "keep": []string{"loader-fix", "agent-fix"}, "rationale": "pair dropped score to 0.20",
	})
	decRes, err := decTool.Call(ctx, rawDec, nil)
	if err != nil || decRes.IsError {
		t.Fatalf("RoundDecision failed: err=%v res=%s", err, decRes.Flatten())
	}
	if got := readFileString(t, filepath.Join(modDir, "loader.c")); got != "int loader_v = 2;\n" {
		t.Fatalf("live loader.c = %q, want promoted v2", got)
	}
	if got := readFileString(t, filepath.Join(agentDir, "agent.c")); got != "int agent_v = 2;\n" {
		t.Fatalf("live agent.c = %q, want promoted v2", got)
	}
	newModHash, _ := rec.ResolveCommit(modRoot, gitstore.ChampionBranch)
	newAgentHash, _ := rec.ResolveCommit(agentRoot, gitstore.ChampionBranch)
	if newModHash == baseModHash || newAgentHash == baseAgentHash {
		t.Fatalf("expected both champion refs to advance: mod=%s->%s agent=%s->%s", baseModHash, newModHash, baseAgentHash, newAgentHash)
	}
}

func TestForeignRootAuditEdgeCasesAndFastFailBeforeBuild(t *testing.T) {
	ctx := t.Context()
	const (
		loopID = "loop-foreign-audit"
		module = "loader_windows"
	)

	storeRoot := t.TempDir()
	modDir := filepath.Join(t.TempDir(), module)
	agentDir := filepath.Join(t.TempDir(), "c_agent")
	prodDir := filepath.Join(t.TempDir(), "crystal_pack")
	roDir := filepath.Join(t.TempDir(), "readonly_ref")
	writeTestSourceFile(t, modDir, "loader.c", "int v = 1;\n")
	writeTestSourceFile(t, agentDir, "agent.c", "int a = 1;\n")
	writeTestSourceFile(t, prodDir, "pack.spec", "spec v1\n")
	writeTestSourceFile(t, roDir, "ref.h", "int ref = 1;\n")

	modRoot := model.SourceRoot{Name: module, Dir: modDir, Writable: true}
	agentRoot := model.SourceRoot{Name: "c_agent", Dir: agentDir, Writable: true}
	prodRoot := model.SourceRoot{Name: "crystal_pack", Dir: prodDir, Writable: true}
	roRoot := model.SourceRoot{Name: "readonly_ref", Dir: roDir, Writable: false}
	roots, err := newSourceRoots(module, modRoot, agentRoot, prodRoot, roRoot)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := gitstore.NewRecorder(storeRoot, loopID, []model.SourceRoot{modRoot, agentRoot, prodRoot}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.Init(ctx); err != nil {
		t.Fatal(err)
	}
	baseModHash, _ := rec.ResolveCommit(modRoot, "HEAD")
	_ = rec.MoveRef(modRoot, gitstore.ChampionBranch, baseModHash.String())

	db, err := OpenTelemetryDB(filepath.Join(storeRoot, "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	buildCalls := 0
	e := &evolver{
		db:             db,
		git:            rec,
		roots:          roots,
		activeProducer: "crystal_pack",
		cfg: EvolveConfig{
			LoopID: loopID, Module: module, ModuleDir: modDir,
			AgentSourceDir: agentDir,
			ProducerDirs:   map[string]string{"crystal_pack": prodDir},
			StoreRoot:      storeRoot, Platform: platformWindows,
			Iterations: 5,
			Build: func(string, map[string]string) (string, error) {
				buildCalls++
				return "", fmt.Errorf("build should not have run")
			},
		},
		logf: func(logging.Class, string, ...any) {},
	}
	champOpts := map[string]string{"format": "exe", "inject": "self", "smw": "on"}
	e.replaceBuildOptions(champOpts)
	if err := db.SetChampion(ctx, ChampionState{
		LoopID: loopID, Module: module, CommitSHA: baseModHash.String(),
		Measured: true, Score: 0.90, ScoreModel: "elastic_ml",
		Execution: executionBlocked, High: true, BuildOptions: champOpts,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Invalid/undeclared trait fails fast BEFORE calling Build.
	writeTraitFile(t, agentDir, "agent.c", "int a = 2;\n")
	rawEval, _ := json.Marshal(map[string]any{
		"traits": []map[string]any{{"name": "wrong-file", "files": []string{"loader.c"}}},
	})
	evalRes, err := e.roundEvaluateRun(ctx, rawEval, nil)
	if err != nil || !evalRes.IsError {
		t.Fatalf("expected undeclared c_agent edit rejection, got err=%v res=%s", err, evalRes.Flatten())
	}
	if buildCalls != 0 {
		t.Fatalf("executeRoundEvaluate called Build %d times before rejecting invalid traits", buildCalls)
	}

	// 2. Read-only root absolute path is rejected cleanly before Build.
	rawRO, _ := json.Marshal(map[string]any{
		"traits": []map[string]any{{"name": "ro-edit", "files": []string{filepath.Join(roDir, "ref.h")}}},
	})
	roRes, err := e.roundEvaluateRun(ctx, rawRO, nil)
	if err != nil || !roRes.IsError || !strings.Contains(roRes.Flatten(), "read-only") {
		t.Fatalf("expected read-only rejection, got err=%v res=%s", err, roRes.Flatten())
	}
	if buildCalls != 0 {
		t.Fatalf("read-only trait triggered Build %d times", buildCalls)
	}

	// 3. Static-ML runtimeOnlyBuildOptionChange check allows c_agent edit + runtime option.
	e.replaceBuildOptions(map[string]string{"format": "exe", "inject": "self", "smw": "off"})
	if err := e.validateOptionOnlyRound(ctx); err != nil {
		t.Fatalf("validateOptionOnlyRound rejected c_agent edit + smw=off on ML-blocked champion: %v", err)
	}
	e.replaceBuildOptions(champOpts)

	// 4. Stale rounds-foreign/<round> ref is deleted when retried round does not modify that root.
	if recorded, err := e.recordRoundForeignCommits(ctx, 4, modRoot); err != nil || len(recorded) != 1 || recorded[0] != "c_agent" {
		t.Fatalf("recordRoundForeignCommits first attempt = (%v, %v), want [c_agent]", recorded, err)
	}
	writeTraitFile(t, agentDir, "agent.c", "int a = 1;\n")
	if recorded, err := e.recordRoundForeignCommits(ctx, 4, modRoot); err != nil || len(recorded) != 0 {
		t.Fatalf("recordRoundForeignCommits retry with reverted c_agent = (%v, %v), want []", recorded, err)
	}
	if _, err := rec.ResolveCommit(agentRoot, roundForeignBranch(4)); err == nil {
		t.Fatal("stale rounds-foreign/4 ref survived unchanged retry")
	}

	// 5. Producer root change during restoreForeignRoots / restoreLiveForeignChampions marks agentNeedsWrap.
	outer := e.snapshotForeignRoots(modRoot)
	writeTraitFile(t, prodDir, "pack.spec", "spec v2\n")
	e.agentNeedsWrap.Store(false)
	e.restoreForeignRoots(outer)
	if !e.agentNeedsWrap.Load() {
		t.Fatal("expected restoreForeignRoots reverting producer root to set agentNeedsWrap=true")
	}
	writeTraitFile(t, prodDir, "pack.spec", "spec v3\n")
	e.agentNeedsWrap.Store(false)
	if err := e.restoreLiveForeignChampions(ctx, modRoot); err != nil {
		t.Fatalf("restoreLiveForeignChampions: %v", err)
	}
	if !e.agentNeedsWrap.Load() {
		t.Fatal("expected restoreLiveForeignChampions restoring producer root to set agentNeedsWrap=true")
	}

	// 6. Prompts no longer falsely claim agent/producer edits cannot be composed or measured.
	if strings.Contains(prompts.RoundEditorRules, "cannot be measured this round") {
		t.Fatal("RoundEditorRules still claims agent/producer edits cannot be measured")
	}
	if strings.Contains(prompts.RoundPlannerRules, "cannot be composed as a trait") {
		t.Fatal("RoundPlannerRules still claims agent/producer edits cannot be composed as a trait")
	}
}

func writeTestSourceFile(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(full), err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
}

func readFileString(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

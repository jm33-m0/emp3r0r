package engine

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/hook"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/tool"
	git "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/gitstore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/rounds"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

func TestAdoptDebugFixCommitsOntoChampionMovesRefAndBlocksStaleRoundPromotion(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-debug-adopt-e2e"
	rec, root := newTraitTestRecorder(t)
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	baseHash, err := rec.ResolveCommit(root, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	baseSHA := baseHash.String()
	if err := rec.MoveRef(root, gitstore.ChampionBranch, baseSHA); err != nil {
		t.Fatal(err)
	}

	// Advance HEAD to a drifted commit so HEAD != champion.CommitSHA.
	writeTraitFile(t, root.Dir, "a.c", "drifted-head\n")
	driftedSHA, err := rec.Commit(ctx, root, "drifted head commit")
	if err != nil {
		t.Fatal(err)
	}
	if driftedSHA == baseSHA {
		t.Fatal("expected drifted HEAD to differ from champion base")
	}

	// Record a round evaluated against baseSHA (C_old) with a baseline and a passing candidate.
	if err := db.SaveRound(ctx, RoundRecord{
		LoopID: loopID, Round: 1, ChampionBefore: baseSHA, Verdict: RoundVerdictEvaluated,
	}); err != nil {
		t.Fatal(err)
	}
	oldBaseID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Round: 1, Name: baselineCandidateName, BaseCommit: baseSHA,
		State: CandidateStateEvaluated, Verdict: string(CandidateVerdictBaseline),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: oldBaseID, Replicate: 0, Execution: executionVerified,
		Model: "ml", Score: 0.9, Verified: true,
	}); err != nil {
		t.Fatal(err)
	}
	oldCandID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Round: 1, Name: "cand-on-old-base", BaseCommit: baseSHA,
		TraitNames: []string{"old-trait"}, CompositionCommits: []string{driftedSHA},
		State: CandidateStateEvaluated, Verdict: string(CandidateVerdictAccepted),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: oldCandID, Replicate: 0, Execution: executionVerified,
		Model: "ml", Score: 0.2, Verified: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetChampion(ctx, ChampionState{
		LoopID: loopID, CommitSHA: baseSHA, Candidate: oldBaseID, Measured: true,
		Score: 0.9, ScoreModel: "ml", Execution: executionVerified, Findings: []string{"f1"}, High: true,
		Traits: []string{"t0"}, Requires: []string{"req0"},
	}); err != nil {
		t.Fatal(err)
	}

	e := &evolver{
		cfg:   EvolveConfig{LoopID: loopID, Module: root.Name, ModuleDir: root.Dir, StoreRoot: t.TempDir()},
		db:    db,
		git:   rec,
		roots: &sourceRoots{Names: []string{root.Name}, Roots: map[string]sourceRoot{root.Name: root}},
		logf:  func(logging.Class, string, ...any) {},
	}
	writeTraitFile(t, root.Dir, "a.c", "crash-fix\n")
	if err := e.adoptDebugFix(ctx, "fix crash"); err != nil {
		t.Fatalf("adoptDebugFix: %v", err)
	}

	champion, ok, err := db.Champion(ctx, loopID)
	if err != nil || !ok {
		t.Fatalf("reload champion: ok=%v err=%v", ok, err)
	}
	if champion.CommitSHA == baseSHA || champion.CommitSHA == driftedSHA {
		t.Fatalf("champion commit = %s, want fresh fix commit distinct from base=%s and drifted=%s", champion.CommitSHA, baseSHA, driftedSHA)
	}
	if champion.Candidate != 0 || champion.Measured || champion.Score != 0 || champion.ScoreModel != "" ||
		champion.Execution != "" || len(champion.Findings) != 0 || champion.High || len(champion.Requires) != 0 {
		t.Fatalf("champion stale measurement fields not cleared: %+v", champion)
	}

	// Verify commit parent is C_old (baseSHA), NOT drifted HEAD, and refs/heads/champion moved to C_fix.
	repo, err := git.PlainOpen(rec.WorkTree(root))
	if err != nil {
		t.Fatal(err)
	}
	commitObj, err := repo.CommitObject(plumbing.NewHash(champion.CommitSHA))
	if err != nil {
		t.Fatal(err)
	}
	if commitObj.NumParents() != 1 {
		t.Fatalf("fix commit has %d parents, want 1", commitObj.NumParents())
	}
	parent, err := commitObj.Parent(0)
	if err != nil {
		t.Fatal(err)
	}
	if parent.Hash.String() != baseSHA {
		t.Fatalf("fix commit parent = %s, want champion base %s (not drifted HEAD %s)", parent.Hash, baseSHA, driftedSHA)
	}
	champRef, err := repo.Reference(plumbing.NewBranchReferenceName(gitstore.ChampionBranch), true)
	if err != nil {
		t.Fatal(err)
	}
	if champRef.Hash().String() != champion.CommitSHA {
		t.Fatalf("refs/heads/champion = %s, want %s", champRef.Hash(), champion.CommitSHA)
	}

	// LoadRound + ApplyDecision with champion=0 must NOT resurrect oldBaseID's score onto C_fix.
	loaded, err := db.LoadRound(ctx, loopID, 1)
	if err != nil {
		t.Fatalf("LoadRound: %v", err)
	}
	if loaded.Champion.CommitSHA != champion.CommitSHA || loaded.Champion.Measured {
		t.Fatalf("LoadRound resurrected stale champion baseline: %+v", loaded.Champion)
	}
	if len(loaded.Candidates) == 0 || model.BaselineComparable(champion, loaded.Candidates[0].Candidate) {
		t.Fatalf("stale baseline reported comparable to new champion %s: %+v", champion.CommitSHA, loaded.Candidates)
	}
	eng := &rounds.Engine{LoopID: loopID, Round: 1, Rec: rec, Root: root, Store: db, StoreRoot: e.cfg.StoreRoot}
	kept, err := eng.ApplyDecision(ctx, loaded, RoundDecision{Champion: 0, Rationale: "keep debug fix"})
	if err != nil {
		t.Fatalf("ApplyDecision(keep): %v", err)
	}
	if kept.CommitSHA != champion.CommitSHA || kept.Measured || kept.Score != 0 || kept.Candidate != 0 {
		t.Fatalf("keep decision resurrected stale baseline: %+v", kept)
	}

	// Promoting a candidate built on C_old must be rejected after C_fix advanced the champion.
	if _, err := eng.ApplyDecision(ctx, loaded, RoundDecision{Champion: oldCandID, Rationale: "promote stale candidate"}); err == nil {
		t.Fatal("ApplyDecision promoted a candidate built on the pre-debug-fix champion commit")
	}
}

func TestAdoptDebugFixCommitsNonModuleWritableRootAndInvalidatesChampion(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-debug-multiroot"
	modDir := t.TempDir()
	agentDir := t.TempDir()
	writeTraitFile(t, modDir, "loader.c", "loader v0\n")
	writeTraitFile(t, agentDir, "agent.c", "agent v0\n")

	modRoot := sourceRoot{Name: "mod", Dir: modDir, Writable: true}
	agentRoot := sourceRoot{Name: "c_agent", Dir: agentDir, Writable: true}
	rec, err := gitstore.NewRecorder(t.TempDir(), loopID, []sourceRoot{modRoot, agentRoot}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.Init(ctx); err != nil {
		t.Fatal(err)
	}
	modBase, err := rec.ResolveCommit(modRoot, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	agentBase, err := rec.ResolveCommit(agentRoot, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.MoveRef(modRoot, gitstore.ChampionBranch, modBase.String()); err != nil {
		t.Fatal(err)
	}
	if err := rec.MoveRef(agentRoot, gitstore.ChampionBranch, agentBase.String()); err != nil {
		t.Fatal(err)
	}

	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := db.SetChampion(ctx, ChampionState{
		LoopID: loopID, CommitSHA: modBase.String(), Candidate: 99, Measured: true,
		Score: 0.77, ScoreModel: "ml", Execution: executionVerified,
	}); err != nil {
		t.Fatal(err)
	}
	trees, err := newSourceRoots("mod", modRoot, agentRoot)
	if err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg:   EvolveConfig{LoopID: loopID, Module: "mod", ModuleDir: modDir, StoreRoot: t.TempDir()},
		db:    db,
		git:   rec,
		roots: trees,
		logf:  func(logging.Class, string, ...any) {},
	}

	// Edit ONLY the non-module writable root (c_agent), leaving mod untouched.
	writeTraitFile(t, agentDir, "agent.c", "agent crash fix\n")
	if err := e.adoptDebugFix(ctx, "fix c_agent crash"); err != nil {
		t.Fatalf("adoptDebugFix(c_agent only): %v", err)
	}

	champion, ok, err := db.Champion(ctx, loopID)
	if err != nil || !ok {
		t.Fatalf("champion: ok=%v err=%v", ok, err)
	}
	if champion.CommitSHA == modBase.String() {
		t.Fatalf("primary champion CommitSHA did not advance after non-module crash fix: %s", champion.CommitSHA)
	}
	if champion.Measured || champion.Score != 0 || champion.Candidate != 0 {
		t.Fatalf("stale champion score was not invalidated: %+v", champion)
	}

	// Verify c_agent champion branch contains the fix.
	outAgent := t.TempDir()
	if err := rec.MaterializeCommit(ctx, agentRoot, gitstore.ChampionBranch, outAgent); err != nil {
		t.Fatalf("materialize c_agent champion: %v", err)
	}
	if body, err := os.ReadFile(filepath.Join(outAgent, "agent.c")); err != nil || string(body) != "agent crash fix\n" {
		t.Fatalf("c_agent champion agent.c = %q err=%v", body, err)
	}
}

type failingAfterEditProvider struct {
	modDir   string
	agentDir string
	err      error
	cancel   context.CancelFunc
}

func (p *failingAfterEditProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		_ = os.WriteFile(filepath.Join(p.modDir, "a.c"), []byte("unverified-dirty-mod\n"), 0o600)
		_ = os.WriteFile(filepath.Join(p.agentDir, "agent.c"), []byte("unverified-dirty-agent\n"), 0o600)
		if p.cancel != nil {
			p.cancel()
		}
		yield(llm.StreamEvent{}, p.err)
	}
}

func (p *failingAfterEditProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, p.err
}

func TestCoordinatorDebugRollsBackAllWritableRootsOnFailure(t *testing.T) {
	cases := []struct {
		name     string
		provider func(modDir, agentDir string, cancel context.CancelFunc) llm.Provider
	}{
		{
			name: "worker error",
			provider: func(modDir, agentDir string, _ context.CancelFunc) llm.Provider {
				return &failingAfterEditProvider{modDir: modDir, agentDir: agentDir, err: errors.New("provider failure")}
			},
		},
		{
			name: "context cancelled",
			provider: func(modDir, agentDir string, cancel context.CancelFunc) llm.Provider {
				return &failingAfterEditProvider{modDir: modDir, agentDir: agentDir, err: context.Canceled, cancel: cancel}
			},
		},
		{
			name: "validation rejected after edits",
			provider: func(modDir, agentDir string, _ context.CancelFunc) llm.Provider {
				return &mutatingScriptedProvider{
					modDir:   modDir,
					agentDir: agentDir,
					answer:   `{"cause":"crashed","evidence":["e"],"debugger_evidence":{"kind":"no_process","tool":"powershell","command":"Get-Process"},"source_fix_required":true,"editor_brief":"claimed fix without DebugRun"}`,
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			modDir := t.TempDir()
			agentDir := t.TempDir()
			writeTraitFile(t, modDir, "a.c", "clean-mod\n")
			writeTraitFile(t, agentDir, "agent.c", "clean-agent\n")
			modRoot := sourceRoot{Name: "mod", Dir: modDir, Writable: true}
			agentRoot := sourceRoot{Name: "c_agent", Dir: agentDir, Writable: true}
			trees, err := newSourceRoots("mod", modRoot, agentRoot)
			if err != nil {
				t.Fatal(err)
			}
			db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = db.Close() }()

			e := &evolver{
				cfg: EvolveConfig{
					LoopID: "loop-rollback", Module: "mod", ModuleDir: modDir, StoreRoot: t.TempDir(),
					Platform: platformWindows, DebuggerTurns: 2, RetryBase: time.Millisecond,
					ToolIdleTimeout: time.Minute, SessionTimeout: time.Minute,
					Guest: &GuestSSHConfig{Host: "127.0.0.1", Port: 2222, User: "sandbox", ExcludePath: guestStageDir},
				},
				db:    db,
				roots: trees,
				guest: &fakeGuestRunner{},
				logf:  func(logging.Class, string, ...any) {},
			}
			c := newCoordinator(e, tc.provider(modDir, agentDir, cancel), "scripted", "")
			_, err = c.Debug(ctx, debugRequest{Trigger: "offline", Targets: []debugTarget{{Name: "cand", Artifact: "/tmp/a.exe"}}})
			if err == nil {
				t.Fatal("expected Debug to fail")
			}
			if got, err := os.ReadFile(filepath.Join(modDir, "a.c")); err != nil || string(got) != "clean-mod\n" {
				t.Fatalf("mod/a.c after failed Debug = %q err=%v, want clean-mod", got, err)
			}
			if got, err := os.ReadFile(filepath.Join(agentDir, "agent.c")); err != nil || string(got) != "clean-agent\n" {
				t.Fatalf("c_agent/agent.c after failed Debug = %q err=%v, want clean-agent", got, err)
			}
		})
	}
}

type mutatingScriptedProvider struct {
	modDir   string
	agentDir string
	answer   string
}

func (p *mutatingScriptedProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	_ = os.WriteFile(filepath.Join(p.modDir, "a.c"), []byte("dirty-mod\n"), 0o600)
	_ = os.WriteFile(filepath.Join(p.agentDir, "agent.c"), []byte("dirty-agent\n"), 0o600)
	return scriptedProvider{answer: p.answer}.Stream(ctx, req)
}

func (p *mutatingScriptedProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return scriptedProvider{answer: p.answer}.Complete(ctx, req)
}

type countingProvider struct {
	calls  atomic.Int32
	answer string
}

func (p *countingProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.calls.Add(1)
	return scriptedProvider{answer: p.answer}.Stream(ctx, req)
}

func (p *countingProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls.Add(1)
	return scriptedProvider{answer: p.answer}.Complete(ctx, req)
}

func TestRoleDebugEditorLabelModelProviderAndBuildCounters(t *testing.T) {
	if got := roleDebugEditor.Label(); got != "debug-editor" {
		t.Fatalf("roleDebugEditor.Label() = %q, want debug-editor", got)
	}

	// ModelFor falls back: debug-editor -> editor -> default model.
	c1 := &coordinator{e: &evolver{cfg: EvolveConfig{
		WorkerModels: map[string]string{"debug-editor": "m-dbg-edit", "editor": "m-edit"},
	}}, Model: "m-default"}
	if got := c1.ModelFor(roleDebugEditor); got != "m-dbg-edit" {
		t.Fatalf("ModelFor(debug-editor explicit) = %q, want m-dbg-edit", got)
	}
	c2 := &coordinator{e: &evolver{cfg: EvolveConfig{
		WorkerModels: map[string]string{"editor": "m-edit"},
	}}, Model: "m-default"}
	if got := c2.ModelFor(roleDebugEditor); got != "m-edit" {
		t.Fatalf("ModelFor(debug-editor fallback to editor) = %q, want m-edit", got)
	}
	c3 := &coordinator{e: &evolver{cfg: EvolveConfig{}}, Model: "m-default"}
	if got := c3.ModelFor(roleDebugEditor); got != "m-default" {
		t.Fatalf("ModelFor(debug-editor fallback to default) = %q, want m-default", got)
	}

	// debugAgentTool resolves providerForRole(roleDebugEditor), not roleEditor.
	var gotRole evolveRole
	debugEditorProv := &countingProvider{answer: `{"summary":"fixed","files":["a.c"],"artifact":"out.exe","prediction":"ok"}`}
	editorProv := &countingProvider{answer: `{"summary":"wrong"}`}
	dir := t.TempDir()
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop-prov", Module: "mod", ModuleDir: dir, StoreRoot: t.TempDir(),
			EditorTurns: 2, RetryBase: time.Millisecond, ToolIdleTimeout: time.Minute, SessionTimeout: time.Minute,
			Provider: editorProv,
		},
		roots: mustRoots(t, dir),
		providerForRole: func(role evolveRole) llm.Provider {
			gotRole = role
			if role == roleDebugEditor {
				return debugEditorProv
			}
			return editorProv
		},
		logf: func(logging.Class, string, ...any) {},
	}
	agentTool := e.debugAgentTool()
	if gotRole != roleDebugEditor {
		t.Fatalf("debugAgentTool requested provider for role %q, want %q", gotRole, roleDebugEditor)
	}
	res, err := agentTool.Call(t.Context(), json.RawMessage(`{"agent_type":"editor","prompt":"fix crash"}`), &tool.ToolContext{})
	if err != nil || res.IsError {
		t.Fatalf("debugAgentTool: err=%v res=%s", err, res.Flatten())
	}
	if debugEditorProv.calls.Load() == 0 {
		t.Fatal("debugAgentTool did not call the debug-editor provider")
	}
	if editorProv.calls.Load() != 0 {
		t.Fatalf("debugAgentTool unexpectedly called the editor provider %d times", editorProv.calls.Load())
	}

	// A second Agent invocation gets a fresh crash-fix editor subagent and
	// must not inherit the previous invocation's exhausted read budget.
	e.workerBudgetFor(roleDebugEditor).readOnlyCalls.Store(editorReadBudget)
	var resetTotalCalls, resetReadCalls atomic.Int32
	resetDecision := e.evolveRolesPreToolUseHook(roleDebugger, 0, 0, &resetTotalCalls, &resetReadCalls)(t.Context(), hook.Event{
		ToolName: "Agent",
		Input:    json.RawMessage(`{"agent_type":"editor","prompt":"second attempt"}`),
	})
	if resetDecision.Decision == "block" {
		t.Fatalf("Agent editor invocation was blocked: %+v", resetDecision)
	}
	if got := e.workerBudgetFor(roleDebugEditor).readOnlyCalls.Load(); got != 0 {
		t.Fatalf("debug-editor read budget after Agent retry = %d, want 0", got)
	}

	// PostToolUse hook counts BuildPayload, BuildBeacon, and BuildShellcode during debug editing.
	var readCalls atomic.Int32
	for _, toolName := range []string{
		evolvecore.ToolBuildPayload,
		evolvecore.ToolBuildBeacon,
		evolvecore.ToolBuildShellcode,
	} {
		before := e.debuggerBuilds.Load()
		_ = e.evolveRolesPostToolUseHook(roleDebugEditor, &readCalls)(t.Context(), hook.Event{
			ToolName: toolName,
		})
		if e.debuggerBuilds.Load() != before+1 {
			t.Fatalf("debuggerBuilds did not increment for %s (before=%d after=%d)", toolName, before, e.debuggerBuilds.Load())
		}
	}
}

func TestNilEvolverMethodsDoNotPanic(t *testing.T) {
	var e *evolver
	if err := e.adoptDebugFix(t.Context(), "test"); err != nil {
		t.Fatalf("nil adoptDebugFix = %v, want nil", err)
	}
	if got := e.memory().ActiveScoreModel(t.Context()); got != "" {
		t.Fatalf("nil memory().ActiveScoreModel = %q, want empty", got)
	}
	_ = e.peValidationPolicy()
	_ = e.platform()
}

func TestAfterRoundClearsStaleLastDiagnosis(t *testing.T) {
	ctx := t.Context()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := db.SaveRound(ctx, RoundRecord{LoopID: "loop-clear", Round: 14, Verdict: RoundVerdictEvaluated}); err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg:   EvolveConfig{LoopID: "loop-clear", Module: "mod", ModuleDir: t.TempDir(), StoreRoot: t.TempDir(), DebuggerPolicy: debuggerPolicyCandidate},
		db:    db,
		guest: &fakeGuestRunner{},
		logf:  func(logging.Class, string, ...any) {},
	}
	c := newCoordinator(e, scriptedProvider{answer: `{}`}, "scripted", "")
	c.LastDiagnosis = &debugDiagnosis{
		Cause:             "stale round 13 overlay bug",
		SourceFixRequired: true,
		EditorBrief:       "old overlay_read.c brief",
	}

	// Round 14 finished cleanly with no offline targets; AfterRound must clear
	// the stale round 13 diagnosis so later planner/editor briefs never see it.
	if err := c.AfterRound(ctx); err != nil {
		t.Fatalf("AfterRound: %v", err)
	}
	if c.LastDiagnosis != nil {
		t.Fatalf("LastDiagnosis survived a clean subsequent round: %+v", c.LastDiagnosis)
	}
	if brief := c.PlannerBrief(ctx); strings.Contains(brief, "stale round 13 overlay bug") {
		t.Fatalf("PlannerBrief still contains stale diagnosis:\n%s", brief)
	}
}

func TestRoundToolsInspectFeedbackComparePayloadsAndSignatureArtifact(t *testing.T) {
	ctx := t.Context()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	const (
		loopID    = "loop-tools-round"
		commitSHA = "ee96933f8b92dace12852a689db543316d3536f7"
		shaA      = "1111111111111111111111111111111111111111111111111111111111111111"
		shaB      = "2222222222222222222222222222222222222222222222222222222222222222"
	)
	artDir := t.TempDir()
	artA := filepath.Join(artDir, "a.dll")
	artB := filepath.Join(artDir, "b.dll")
	if err := os.WriteFile(artA, []byte("MZ-a"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(artB, []byte("MZ-b"), 0o600); err != nil {
		t.Fatal(err)
	}
	fixA := `[{"type":"meta","func":"init","trace_id":1,"targets":["a.dll"],"event_time":10},{"type":"process_query","func":"peb","id":1,"pid":10,"image_path":"C:\\a.dll","trace_id":1,"event_time":11}]`
	fixB := `[{"type":"meta","func":"init","trace_id":2,"targets":["b.dll"],"event_time":20},{"type":"process_query","func":"peb","id":2,"pid":20,"image_path":"C:\\b.dll","trace_id":2,"event_time":21}]`
	trA, err := db.Import(ctx, []byte(fixA), ImportOptions{RunID: "run-a", Module: "mod", Path: artA, ArtifactSHA256: shaA})
	if err != nil {
		t.Fatal(err)
	}
	trB, err := db.Import(ctx, []byte(fixB), ImportOptions{RunID: "run-b", Module: "mod", Path: artB, ArtifactSHA256: shaB})
	if err != nil {
		t.Fatal(err)
	}
	candA, err := db.SaveCandidate(ctx, Candidate{LoopID: loopID, Round: 15, Name: "cand-a", State: CandidateStateEvaluated, Verdict: string(CandidateVerdictAccepted)})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{CandidateID: candA, Replicate: 0, ArtifactSHA: "sha256:" + shaA, TracePK: trA.ID, Model: "ml", Score: 0.59, Execution: executionBlocked}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetChampion(ctx, ChampionState{LoopID: loopID, CommitSHA: commitSHA, Candidate: candA, Measured: true, Score: 0.59}); err != nil {
		t.Fatal(err)
	}
	candB, err := db.SaveCandidate(ctx, Candidate{LoopID: loopID, Round: 17, Name: "cand-b", State: CandidateStateEvaluated, Verdict: string(CandidateVerdictNeutral)})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{CandidateID: candB, Replicate: 0, ArtifactSHA: "sha256:" + shaB, TracePK: trB.ID, Model: "ml", Score: 0.58, Execution: executionBlocked}); err != nil {
		t.Fatal(err)
	}

	e := &evolver{
		cfg:  EvolveConfig{LoopID: loopID, Module: "mod", ModuleDir: t.TempDir(), StoreRoot: t.TempDir()},
		db:   db,
		logf: func(logging.Class, string, ...any) {},
	}
	e.iter.Store(17)

	// 1. InspectFeedback works with 0 rows in loop_feedback using a short git commit SHA.
	res, err := e.inspectFeedbackTool().Call(ctx, json.RawMessage(`{"payload_key":"sha256:`+commitSHA[:12]+`"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("InspectFeedback(commitSHA) failed: err=%v res=%s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), `"payload_key":"sha256:`+shaA+`"`) {
		t.Fatalf("InspectFeedback output = %s, want payload_key sha256:%s", res.Flatten(), shaA)
	}

	// 2. ComparePayloads accepts commit SHA and candidate ID seamlessly.
	res, err = e.comparePayloadsTool().Call(ctx, json.RawMessage(`{"from":"`+commitSHA[:12]+`","to":"2"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("ComparePayloads(commitSHA, candID) failed: err=%v res=%s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), shaA) || !strings.Contains(res.Flatten(), shaB) {
		t.Fatalf("ComparePayloads output missing resolved payloads: %s", res.Flatten())
	}

	// 3. signatureArtifact resolves round 17's artifact with 0 rows in loop_builds.
	gotArt, err := e.signatureArtifact(ctx)
	if err != nil || gotArt != artB {
		t.Fatalf("signatureArtifact = (%q, %v), want (%q, nil)", gotArt, err, artB)
	}
}

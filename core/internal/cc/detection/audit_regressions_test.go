package detection

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/builder"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

func TestRoundDecisionOnlyClearsRequiredDebugFixOnVerifiedPromotion(t *testing.T) {
	ctx := t.Context()

	cases := []struct {
		name           string
		baseExecution  string
		candExecution  string
		candVerified   bool
		candScore      float64
		chooseBaseline bool
		chooseKeep     bool
		wantCleared    bool
	}{
		{
			name:          "keep blocked champion keeps fix required",
			baseExecution: executionBlocked,
			candExecution: executionOffline,
			candScore:     0.90,
			chooseKeep:    true,
			wantCleared:   false,
		},
		{
			name:          "keep verified champion keeps fix required",
			baseExecution: executionVerified,
			candExecution: executionOffline,
			candScore:     0.90,
			chooseKeep:    true,
			wantCleared:   false,
		},
		{
			name:           "choosing baseline keeps fix required",
			baseExecution:  executionVerified,
			candExecution:  executionVerified,
			candVerified:   true,
			candScore:      0.85,
			chooseBaseline: true,
			wantCleared:    false,
		},
		{
			name:          "promoting blocked candidate keeps fix required",
			baseExecution: executionBlocked,
			candExecution: executionBlocked,
			candScore:     0.40,
			wantCleared:   false,
		},
		{
			name:          "promoting verified candidate clears fix required",
			baseExecution: executionBlocked,
			candExecution: executionVerified,
			candVerified:  true,
			candScore:     0.40,
			wantCleared:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			loopID := "loop-debug-clear-" + sanitizeName(tc.name)
			engine, db, rec, root := newRoundTestEngine(t, loopID, roundTestBuild,
				func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
					if isBaselineCandidate(candidate) {
						return CandidateEvaluation{
							Model: "endpointpe-v4-model", Score: 0.85,
							Execution: tc.baseExecution, Verified: tc.baseExecution == executionVerified,
						}, nil
					}
					return CandidateEvaluation{
						Model: "endpointpe-v4-model", Score: tc.candScore,
						Execution: tc.candExecution, Verified: tc.candVerified,
					}, nil
				})
			defer db.Close()
			base := roundTestTraitBase(t, db, loopID)
			baseChamp := ChampionState{
				LoopID: loopID, CommitSHA: base, Measured: !tc.chooseBaseline,
				Score: 0.85, ScoreModel: "endpointpe-v4-model", Execution: tc.baseExecution,
			}
			if tc.chooseBaseline {
				baseChamp.Score = 0
				baseChamp.ScoreModel = ""
			}
			if err := db.SetChampion(ctx, baseChamp); err != nil {
				t.Fatal(err)
			}
			result, err := engine.Run(ctx, baseChamp, []plannedCandidate{{Name: "alpha", Traits: []string{"alpha"}}})
			if err != nil {
				t.Fatal(err)
			}
			var chosenID int64
			switch {
			case tc.chooseKeep:
				chosenID = 0
			case tc.chooseBaseline:
				for _, c := range result.Candidates {
					if isBaselineCandidate(c.Candidate) {
						chosenID = c.Candidate.ID
						break
					}
				}
			default:
				for _, c := range result.Candidates {
					if !isBaselineCandidate(c.Candidate) {
						chosenID = c.Candidate.ID
						break
					}
				}
			}
			e := &evolver{
				cfg: EvolveConfig{
					LoopID: loopID, Module: root.Name, ModuleDir: root.Dir, StoreRoot: engine.storeRoot,
					Stages: []string{"edr"},
				},
				db:    db,
				git:   rec,
				roots: &sourceRoots{names: []string{root.Name}, roots: map[string]sourceRoot{root.Name: root}},
				logf:  func(logging.Class, string, ...any) {},
			}
			e.setRequiredDebugFix(&debuggerFixRequirement{Cause: "access violation", EditorBrief: "fix loader"})
			raw, err := json.Marshal(map[string]any{"champion": chosenID, "rationale": "decision"})
			if err != nil {
				t.Fatal(err)
			}
			res, err := e.roundDecisionTool().Call(ctx, raw, nil)
			if err != nil || res.IsError {
				t.Fatalf("RoundDecision failed: err=%v res=%+v", err, res)
			}
			gotCleared := e.requiredDebugFix() == nil
			if gotCleared != tc.wantCleared {
				t.Fatalf("requiredDebugFix cleared = %v, want %v", gotCleared, tc.wantCleared)
			}
		})
	}
}

func TestExecutionEnablerPrefersSmallestSetAndRejectsAnyDetectionHigh(t *testing.T) {
	ctx := t.Context()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const loopID = "loop-enabler-smallest"

	// Older single-trait enabler.
	singleID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Name: "gate-small", Round: 1, BaseCommit: "base",
		TraitNames: []string{"gate-small"}, State: CandidateStateEvaluated,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: singleID, Replicate: 0, Model: "endpointpe-v4-model", Score: 0.25,
		Execution: executionOffline, DetectionHigh: false,
	}); err != nil {
		t.Fatal(err)
	}

	// Newer pair enabler (higher c.id) must not overwrite the smaller single.
	pairID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Name: "gate-small+bad-trait", Round: 2, BaseCommit: "base",
		TraitNames: []string{"gate-small", "bad-trait"}, State: CandidateStateEvaluated,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: pairID, Replicate: 0, Model: "endpointpe-v4-model", Score: 0.30,
		Execution: executionOffline, DetectionHigh: false,
	}); err != nil {
		t.Fatal(err)
	}

	// Newer single with one clean replicate and one detection_high replicate must be excluded.
	mixedHighID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Name: "flaky-high", Round: 3, BaseCommit: "base",
		TraitNames: []string{"flaky-high"}, State: CandidateStateEvaluated,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: mixedHighID, Replicate: 0, Model: "endpointpe-v4-model", Score: 0.10,
		Execution: executionVerified, Verified: true, DetectionHigh: false,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: mixedHighID, Replicate: 1, Model: "endpointpe-v4-model", Score: 0.90,
		Execution: executionVerified, Verified: true, DetectionHigh: true,
	}); err != nil {
		t.Fatal(err)
	}

	got, err := db.ExecutionEnablerTraits(ctx, loopID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "gate-small" {
		t.Fatalf("ExecutionEnablerTraits = %v, want [gate-small]", got)
	}

	e := &evolver{
		cfg:  EvolveConfig{LoopID: loopID, StoreRoot: t.TempDir()},
		db:   db,
		logf: func(logging.Class, string, ...any) {},
	}
	blocked := ChampionState{
		LoopID: loopID, CommitSHA: "base", Execution: executionBlocked, High: true,
		Requires: []string{"gate-small"},
	}
	if err := db.SetChampion(ctx, blocked); err != nil {
		t.Fatal(err)
	}
	backfilled, err := e.backfillChampionRequires(ctx, blocked)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(backfilled.Requires, ",") != "gate-small" {
		t.Fatalf("backfillChampionRequires = %v, want [gate-small]", backfilled.Requires)
	}
	if brief := e.championRequirementBrief(); !strings.Contains(brief, "gate-small") || strings.Contains(brief, "bad-trait") {
		t.Fatalf("championRequirementBrief = %q, want only gate-small", brief)
	}

	// Non-blocked, non-verified champion retains its existing pruned prerequisites.
	offlineChamp := ChampionState{
		LoopID: loopID, CommitSHA: "base", Execution: executionOffline,
		Traits: []string{"carried"}, Requires: []string{"carried", "gate-small"},
	}
	if err := db.SetChampion(ctx, offlineChamp); err != nil {
		t.Fatal(err)
	}
	retained, err := e.backfillChampionRequires(ctx, offlineChamp)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(retained.Requires, ",") != "gate-small" {
		t.Fatalf("non-blocked backfillChampionRequires = %v, want [gate-small]", retained.Requires)
	}
	if brief := e.championRequirementBrief(); !strings.Contains(brief, "gate-small") {
		t.Fatalf("non-blocked championRequirementBrief = %q, want gate-small", brief)
	}
}

func TestCombinationSearchRanksScoredAheadOfUnscored(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-combo-null-order"
	_, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild, nil)
	defer db.Close()
	e := &evolver{
		db:   db,
		cfg:  EvolveConfig{LoopID: loopID},
		logf: func(logging.Class, string, ...any) {},
	}
	now := time.Now().UnixMilli()
	// Insert unscored combination (best_ml_score=0, avg_score=0) and scored combination
	// with identical wins/losses/neutral.
	for _, row := range []struct {
		traits  string
		bestML  float64
		avg     float64
		updated int64
	}{
		{`["unscored_a","unscored_b"]`, 0, 0, now + 100},
		{`["scored_a","scored_b"]`, 0.35, 0.40, now},
		{`["avg_unscored_a","avg_unscored_b"]`, 0.35, 0, now + 200},
	} {
		if _, err := db.db.ExecContext(ctx, `
			INSERT INTO loop_memory_combinations
				(mechanism, module, traits, note, samples, wins, losses, neutral,
				 avg_score, best_score, last_score, last_loop, last_iteration,
				 last_execution, last_ml_score, best_ml_score, updated_at)
			VALUES('pe-image', 'loader_windows', ?, 'note', 1, 1, 0, 0, ?, ?, ?, ?, 1, 'blocked', ?, ?, ?)`,
			row.traits, row.avg, row.bestML, row.bestML, loopID, row.bestML, row.bestML, row.updated); err != nil {
			t.Fatal(err)
		}
	}
	got, err := e.memoryCombinationSearch(ctx, "", "pe-image", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d combinations, want 3", len(got))
	}
	wantOrder := []string{"scored_a+scored_b", "avg_unscored_a+avg_unscored_b", "unscored_a+unscored_b"}
	for i, want := range wantOrder {
		if gotKey := strings.Join(got[i].Traits, "+"); gotKey != want {
			t.Fatalf("rank %d = %s, want %s (full order: %+v)", i, gotKey, want, got)
		}
	}
}

func TestCoordinatorDebugBoundsRetriesAndStopsOnExhaustedToolBudget(t *testing.T) {
	t.Run("bounds repeated invalid debugger answers", func(t *testing.T) {
		ctx := t.Context()
		guest := &fakeGuestRunner{}
		e := &evolver{
			cfg: EvolveConfig{
				LoopID: "loop-debug-bound", StoreRoot: t.TempDir(),
				DebuggerPolicy: debuggerPolicyCandidate, RetryBase: time.Millisecond,
				Guest: &GuestSSHConfig{Host: "127.0.0.1", Port: 2222, User: "litterbox", ExcludePath: guestStageDir},
			},
			guest: guest,
			logf:  func(logging.Class, string, ...any) {},
		}
		var calls atomic.Int32
		provider := &countingScriptProvider{
			calls: &calls,
			reply: "not valid json",
		}
		c := newCoordinator(e, provider, "scripted", "")
		_, err := c.debug(ctx, debugRequest{
			Trigger: "round 1 offline",
			Targets: []debugTarget{{CandidateID: 1, Name: "c1", Execution: executionOffline, Artifact: "/tmp/c1.exe"}},
		})
		if err == nil {
			t.Fatal("debug succeeded on invalid JSON")
		}
		// Each attempt gets an initial turn plus one Stop-hook JSON repair turn.
		wantCalls := int32((maxDebugRetries + 1) * 2)
		if got := calls.Load(); got != wantCalls {
			t.Fatalf("debugger calls = %d, want %d (bounded by maxDebugRetries)", got, wantCalls)
		}
	})

	t.Run("stops retrying when tool budget is exhausted with no guest evidence", func(t *testing.T) {
		ctx := t.Context()
		guest := &fakeGuestRunner{}
		e := &evolver{
			cfg: EvolveConfig{
				LoopID: "loop-debug-budget", StoreRoot: t.TempDir(),
				DebuggerPolicy: debuggerPolicyCandidate, DebuggerToolBudget: 1,
				RetryBase: time.Millisecond,
				Guest:     &GuestSSHConfig{Host: "127.0.0.1", Port: 2222, User: "litterbox", ExcludePath: guestStageDir},
			},
			guest: guest,
			logf:  func(logging.Class, string, ...any) {},
		}
		var calls atomic.Int32
		provider := &sequenceScriptProvider{
			calls: &calls,
			messages: []llm.Message{
				toolUseMessage("t1", e.pipelineTool().Name(), map[string]any{}),
				{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(
					`{"cause":"crashed","evidence":["no process"],"debugger_evidence":{"kind":"no_process","tool":"powershell","command":"Get-Process candidate"},"guest_actions":[],"agent_online_after":false,"source_fix_required":false,"confidence":"low"}`,
				)}},
			},
		}
		c := newCoordinator(e, provider, "scripted", "")
		_, err := c.debug(ctx, debugRequest{
			Trigger: "round 1 offline",
			Targets: []debugTarget{{CandidateID: 1, Name: "c1", Execution: executionOffline, Artifact: "/tmp/c1.exe"}},
		})
		if err == nil {
			t.Fatal("debug accepted diagnosis without guest evidence")
		}
		// 2 provider calls for attempt 0 (tool call + answer); no extra retry turn after budget exhaustion.
		if got := calls.Load(); got != 2 {
			t.Fatalf("debugger model calls = %d, want 2 (stopped immediately when tool budget exhausted)", got)
		}
	})
}

func TestRequiredDebugFixBudgetExhaustedAndPlanFailureFinal(t *testing.T) {
	ctx := t.Context()

	// Exhausted round budget must allow action=stop even while requiredDebugFix is active.
	e := &evolver{
		cfg:  EvolveConfig{Module: "loader_windows", Iterations: 2, RetryBase: time.Millisecond},
		logf: func(logging.Class, string, ...any) {},
	}
	e.iter.Store(2)
	e.setRequiredDebugFix(&debuggerFixRequirement{Cause: "crash", EditorBrief: "fix loader"})
	c := newCoordinator(e, scriptedProvider{answer: `{}`}, "scripted", "")
	if err := c.validateRequiredDebugFixPlan(plannerPlan{
		Action: "stop", Final: map[string]any{"summary": "budget exhausted"},
	}); err != nil {
		t.Fatalf("stop with exhausted round budget was rejected: %v", err)
	}

	// Synthetic planFailureFinal must not be rejected by dispatchPlan into extra planner sessions.
	e2 := &evolver{
		cfg:  EvolveConfig{Module: "loader_windows", Iterations: 5, RetryBase: time.Millisecond},
		logf: func(logging.Class, string, ...any) {},
	}
	e2.setRequiredDebugFix(&debuggerFixRequirement{Cause: "crash", EditorBrief: "fix loader"})
	var calls atomic.Int32
	c2 := newCoordinator(e2, &countingScriptProvider{calls: &calls, reply: "not json"}, "scripted", "")
	final, err := c2.run(ctx)
	if err != nil {
		t.Fatalf("coordinator run: %v", err)
	}
	if c2.plans != 1 {
		t.Fatalf("coordinator plans = %d, want 1 (synthetic planFailureFinal must not re-enter planning)", c2.plans)
	}
	if calls.Load() != int32((maxPlanRetries+1)*2) {
		t.Fatalf("planner calls = %d, want %d (single planner session)", calls.Load(), (maxPlanRetries+1)*2)
	}
	if _, ok := final["parse_error"]; !ok {
		t.Fatalf("final lost planFailureFinal parse_error: %+v", final)
	}
}

func TestPICOSMWInvalidationAndSpoofProviderForPlan(t *testing.T) {
	ctx := t.Context()
	storeRoot := t.TempDir()
	pico1 := filepath.Join(storeRoot, "pico1.bin")
	if err := os.WriteFile(pico1, make([]byte, minAgentShellcodeBytes+16), 0o600); err != nil {
		t.Fatal(err)
	}
	var builtSpoofs []string
	buildCount := 0
	cfg := EvolveConfig{
		Platform:                  platformWindows,
		AgentArch:                 "amd64",
		AgentRuntime:              "c",
		AgentKind:                 builder.BeaconKindPICO,
		AgentType:                 builder.PayloadTypeWindowsPICO,
		Shellcode:                 pico1,
		InitialAgentArtifact:      pico1,
		InitialShellcodeGenerated: true,
		ExpectedAgentUUID:         "uuid-init",
		StoreRoot:                 storeRoot,
		SMW:                       "on",
		Logf:                      func(logging.Class, string, ...any) {},
		BuildAgent: func(opts AgentBuildOptions) (*AgentBuildResult, error) {
			buildCount++
			builtSpoofs = append(builtSpoofs, opts.Spoof)
			path := filepath.Join(storeRoot, fmt.Sprintf("pico-rot-%d.bin", buildCount))
			if err := os.WriteFile(path, make([]byte, minAgentShellcodeBytes+16), 0o600); err != nil {
				return nil, err
			}
			return &AgentBuildResult{
				ArtifactPath:  path,
				ShellcodePath: path,
				AgentUUID:     fmt.Sprintf("uuid-%d", buildCount),
			}, nil
		},
	}
	e := newEvolverFromConfig(cfg, &Loop{})
	// Unspent PICO with matching smw=on must be reused without rebuilding.
	if err := e.ensureFreshAgent(ctx); err != nil {
		t.Fatalf("ensureFreshAgent (matching smw): %v", err)
	}
	if len(builtSpoofs) != 0 {
		t.Fatalf("rebuilt PICO unexpectedly when smw did not change: %v", builtSpoofs)
	}
	// Toggling smw=off must invalidate the unspent PICO and rebuild with Spoof="none".
	e.buildOpts.Store("smw", "off")
	if err := e.ensureFreshAgent(ctx); err != nil {
		t.Fatalf("ensureFreshAgent (smw=off): %v", err)
	}
	if !reflect.DeepEqual(builtSpoofs, []string{"none"}) {
		t.Fatalf("built spoofs after smw=off = %v, want [none]", builtSpoofs)
	}
	// Calling again without changing smw must reuse the rebuilt PICO.
	if err := e.ensureFreshAgent(ctx); err != nil {
		t.Fatalf("ensureFreshAgent (steady smw=off): %v", err)
	}
	if len(builtSpoofs) != 1 {
		t.Fatalf("unexpected extra rebuild: %v", builtSpoofs)
	}
	// Restoring champion options with smw=on must invalidate and rebuild with Spoof="smw".
	e.replaceBuildOptions(map[string]string{"smw": "on"})
	if err := e.ensureFreshAgent(ctx); err != nil {
		t.Fatalf("ensureFreshAgent (restore smw=on): %v", err)
	}
	if !reflect.DeepEqual(builtSpoofs, []string{"none", "smw"}) {
		t.Fatalf("built spoofs after restore = %v, want [none smw]", builtSpoofs)
	}

	// AgentSpoofProvider respects explicit platform/arch arguments.
	if got := AgentSpoofProvider(platformWindows, "386", "on"); got != "" {
		t.Fatalf("AgentSpoofProvider(windows, 386, on) = %q, want empty", got)
	}
	if got := AgentSpoofProvider(platformWindows, "amd64", "off"); got != "none" {
		t.Fatalf("AgentSpoofProvider(windows, amd64, off) = %q, want none", got)
	}
}

func TestSandboxRetriesBoundedInterruptibleAndRotateUUID(t *testing.T) {
	t.Run("waitSandbox bounds attempts on broken sandbox", func(t *testing.T) {
		var probes atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			probes.Add(1)
			http.Error(w, "down", http.StatusServiceUnavailable)
		}))
		defer srv.Close()
		loop, err := NewLoop(LoopConfig{SandboxURL: srv.URL, StoreRoot: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		e := &evolver{
			cfg:  EvolveConfig{Platform: platformWindows, RetryBase: time.Millisecond},
			loop: loop,
			logf: func(logging.Class, string, ...any) {},
		}
		_, err = e.waitSandbox(t.Context())
		if !errors.Is(err, ErrSandboxUnreachable) {
			t.Fatalf("waitSandbox err = %v, want ErrSandboxUnreachable", err)
		}
		if probes.Load() < int32(maxSandboxWaitAttempts) {
			t.Fatalf("probes = %d, want at least %d", probes.Load(), maxSandboxWaitAttempts)
		}
	})

	t.Run("retrySandboxOperation bounds attempts", func(t *testing.T) {
		e := &evolver{
			cfg:  EvolveConfig{RetryBase: time.Millisecond},
			logf: func(logging.Class, string, ...any) {},
		}
		attempts := 0
		err := e.retrySandboxOperation(t.Context(), "measure test", func() error {
			attempts++
			return &SandboxHTTPError{Status: http.StatusServiceUnavailable, Body: "down"}
		})
		if !errors.Is(err, ErrSandboxUnreachable) {
			t.Fatalf("retry err = %v, want ErrSandboxUnreachable", err)
		}
		if attempts != maxSandboxRetries {
			t.Fatalf("attempts = %d, want %d", attempts, maxSandboxRetries)
		}
	})

	t.Run("operator prompt interrupts sandbox backoff promptly", func(t *testing.T) {
		queue := NewOperatorPromptQueue()
		e := &evolver{
			cfg:             EvolveConfig{RetryBase: 10 * time.Second},
			operatorPrompts: queue,
			logf:            func(logging.Class, string, ...any) {},
		}
		go func() {
			time.Sleep(50 * time.Millisecond)
			_, _ = queue.Add("stop retrying and check status")
		}()
		start := time.Now()
		err := e.retrySandboxOperation(t.Context(), "measure test", func() error {
			return &SandboxHTTPError{Status: http.StatusServiceUnavailable, Body: "down"}
		})
		if !errors.Is(err, ErrSandboxUnreachable) {
			t.Fatalf("retry err = %v, want ErrSandboxUnreachable", err)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("operator prompt took %s to interrupt sandbox retry, want <2s", elapsed)
		}
		// Ensure queue.Drain still sees the queued prompt (token was not lost).
		if drained := queue.Drain(); len(drained) != 1 {
			t.Fatalf("drained prompts = %v, want 1", drained)
		}
	})

	t.Run("retrying replicate rotates spent UUID and rebuilds artifact", func(t *testing.T) {
		ctx := t.Context()
		const loopID = "loop-tofu-retry"
		var (
			prepareCount int
			detonateArgs []string
			seenUUIDs    []string
		)
		engine, db, _, _ := newRoundTestEngine(t, loopID,
			func(_ context.Context, candidate Candidate, _ string) (string, error) {
				path := filepath.Join(t.TempDir(), candidate.AgentUUID+".exe")
				if err := os.WriteFile(path, []byte("artifact-"+candidate.AgentUUID), 0o600); err != nil {
					return "", err
				}
				return path, nil
			},
			func(_ context.Context, candidate Candidate, artifact string) (CandidateEvaluation, error) {
				detonateArgs = append(detonateArgs, filepath.Base(artifact))
				seenUUIDs = append(seenUUIDs, candidate.AgentUUID)
				if len(detonateArgs) == 1 {
					return CandidateEvaluation{}, &SandboxHTTPError{
						Method: http.MethodGet, Path: "/api/results/edr/elastic/x",
						Status: http.StatusServiceUnavailable, Body: "transient 503 after check-in",
					}
				}
				return CandidateEvaluation{
					Model: "endpointpe-v4-model", Score: 0.30,
					Execution: executionVerified, Verified: true,
				}, nil
			})
		defer db.Close()
		engine.replicates = 1
		engine.prepare = func(context.Context) (CandidateIdentity, error) {
			prepareCount++
			return CandidateIdentity{
				AgentUUID:    fmt.Sprintf("uuid-%d", prepareCount),
				ShellcodeSHA: fmt.Sprintf("sha-%d", prepareCount),
			}, nil
		}
		e := &evolver{
			cfg:  EvolveConfig{RetryBase: time.Millisecond},
			logf: func(logging.Class, string, ...any) {},
		}
		engine.retry = e.retrySandboxOperation

		base := roundTestTraitBase(t, db, loopID)
		champ := ChampionState{
			LoopID: loopID, CommitSHA: base, Measured: true,
			Score: 0.85, ScoreModel: "endpointpe-v4-model", Execution: executionBlocked,
		}
		if err := db.SetChampion(ctx, champ); err != nil {
			t.Fatal(err)
		}
		res, err := engine.Run(ctx, champ, []plannedCandidate{{Name: "alpha", Traits: []string{"alpha"}}})
		if err != nil {
			t.Fatalf("engine.Run: %v", err)
		}
		if len(seenUUIDs) != 2 || seenUUIDs[0] == seenUUIDs[1] {
			t.Fatalf("detonated UUIDs = %v, want two distinct UUIDs across retry", seenUUIDs)
		}
		if len(detonateArgs) != 2 || detonateArgs[0] == detonateArgs[1] {
			t.Fatalf("detonated artifacts = %v, want rebuilt artifact on retry", detonateArgs)
		}
		if len(res.Candidates) != 1 || res.Candidates[0].Execution != executionVerified {
			t.Fatalf("candidate result = %+v, want verified after retry", res.Candidates)
		}
	})
}

func TestDebuggerFixSourceFlagAndExternalCrashFixes(t *testing.T) {
	// source_fix_required=false with non-empty editor_brief must NOT set requiredDebugFix.
	if req := debuggerFixFromDiagnosis(&debugDiagnosis{
		Cause:             "guest service needed restart",
		SourceFixRequired: false,
		EditorBrief:       "keep the existing loader",
	}); req != nil {
		t.Fatalf("debuggerFixFromDiagnosis with source_fix_required=false = %+v, want nil", req)
	}
	if req := debuggerFixFromDiagnosis(&debugDiagnosis{
		Cause:             "null deref",
		SourceFixRequired: true,
		EditorBrief:       "fix null check",
	}); req == nil {
		t.Fatal("debuggerFixFromDiagnosis with source_fix_required=true = nil, want requirement")
	}

	// External crash fixes (agent/producer mechanism, agentSourceDirty, sessionPayloadUpdated,
	// or PICO smw toggle) must be allowed with no payload-module traits.
	for _, tc := range []struct {
		name  string
		setup func(*evolver)
	}{
		{name: "agent mechanism", setup: func(e *evolver) { e.setRoundMechanism("agent") }},
		{name: "producer mechanism", setup: func(e *evolver) { e.setRoundMechanism("producer") }},
		{name: "dirty agent source", setup: func(e *evolver) { e.agentSourceDirty.Store(true) }},
		{name: "rebuilt beacon/shellcode", setup: func(e *evolver) { e.sessionPayloadUpdated.Store(true) }},
		{name: "stale PICO smw toggle", setup: func(e *evolver) {
			e.cfg.Platform = platformWindows
			e.cfg.AgentKind = builder.BeaconKindPICO
			e.shellcodeGenerated = true
			e.setActiveAgentSpoof("smw")
			e.buildOpts.Store("smw", "off")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := &evolver{logf: func(logging.Class, string, ...any) {}}
			e.setRequiredDebugFix(&debuggerFixRequirement{Cause: "c_agent crash", EditorBrief: "fix c_agent"})
			tc.setup(e)
			if err := e.validateRequiredDebugFixRound(roundEvaluateArgs{}); err != nil {
				t.Fatalf("validateRequiredDebugFixRound rejected %s: %v", tc.name, err)
			}
		})
	}
}

func TestObserveArtifactDoesNotPassDLLArgsForEXEWhenFormatOptionDiverges(t *testing.T) {
	var mu sync.Mutex
	var gotArgs []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/health":
			fmt.Fprint(w, `{"scanners":{"rows":[{"group":"dynamic","name":"rededr","status":"ok","enabled":true,"exists":true}]},"edr_agents":{"agents":[]},"issues":[]}`)
		case r.URL.Path == "/api/edr/profiles":
			fmt.Fprint(w, `{"profiles":[]}`)
		case r.URL.Path == "/upload":
			_, _ = io.Copy(io.Discard, r.Body)
			fmt.Fprint(w, `{"file_info":{"md5":"deadbeef","sha256":"deadbeef"}}`)
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/analyze/dynamic/"):
			var req struct {
				Args []string `json:"args"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			gotArgs = append([]string(nil), req.Args...)
			mu.Unlock()
			fmt.Fprint(w, `{"status":"success"}`)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/results/dynamic/"):
			fmt.Fprint(w, `{"status":"completed","scanners":{}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	storeRoot := t.TempDir()
	loop, err := NewLoop(LoopConfig{SandboxURL: server.URL, StoreRoot: storeRoot})
	if err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop-exe-args", Module: "loader_windows", ModuleDir: t.TempDir(),
			Platform: platformWindows, Stages: []string{"dynamic"}, StoreRoot: storeRoot,
		},
		loop: loop,
		db:   loop.Telemetry,
		logf: func(logging.Class, string, ...any) {},
	}
	// Deliberately diverge buildOpts format=dll while detonating an .exe artifact.
	e.buildOpts.Store("format", "dll")
	exePath := filepath.Join(t.TempDir(), "loader.exe")
	if err := os.WriteFile(exePath, []byte("MZexe"), 0o600); err != nil {
		t.Fatal(err)
	}
	art, err := InspectArtifact(exePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.observeArtifact(t.Context(), art, 1, hypothesis{}, PEValidation{}, ""); err != nil {
		t.Fatalf("observeArtifact: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(gotArgs) != 0 {
		t.Fatalf("non-DLL artifact received args %v, want empty", gotArgs)
	}
}

func TestLoggingProviderPrefixesEveryLineInMultilineChunk(t *testing.T) {
	var logged []string
	provider := (&loggingProvider{
		next: scriptedProvider{answer: ""},
		logf: func(_ logging.Class, format string, a ...any) {
			logged = append(logged, fmt.Sprintf(format, a...))
		},
	}).withRole(rolePlanner).(*loggingProvider)

	provider.observe(llm.StreamEvent{Type: llm.SETextDelta, Text: "line one\nline two\nline three\n"})
	provider.observe(llm.StreamEvent{Type: llm.SEThinkingDelta, Text: "think a\r\nthink b\n"})
	provider.flush()

	if len(logged) != 2 {
		t.Fatalf("logged blocks = %+v, want 2", logged)
	}
	wantText := "planner: line one\nplanner: line two\nplanner: line three"
	if logged[0] != wantText {
		t.Fatalf("text block = %q, want %q", logged[0], wantText)
	}
	wantThink := "planner: think a\nplanner: think b"
	if logged[1] != wantThink {
		t.Fatalf("thinking block = %q, want %q", logged[1], wantThink)
	}
}

type countingScriptProvider struct {
	calls *atomic.Int32
	reply string
}

func (p *countingScriptProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.calls.Add(1)
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: p.reply}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop, StopReason: "end_turn"}, nil)
	}
}

func (p *countingScriptProvider) Complete(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls.Add(1)
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(p.reply)}}, "end_turn", llm.Usage{}, nil
}

type sequenceScriptProvider struct {
	calls    *atomic.Int32
	messages []llm.Message
}

func (p *sequenceScriptProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		idx := int(p.calls.Add(1)) - 1
		if idx >= len(p.messages) {
			idx = len(p.messages) - 1
		}
		emitScriptedMessage(yield, p.messages[idx])
	}
}

func (p *sequenceScriptProvider) Complete(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	idx := int(p.calls.Add(1)) - 1
	if idx >= len(p.messages) {
		idx = len(p.messages) - 1
	}
	return p.messages[idx], "end_turn", llm.Usage{}, nil
}

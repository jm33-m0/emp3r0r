package detection

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

func TestExecutionRequiresVerifiedHighAndPromotionFixes(t *testing.T) {
	ctx := t.Context()

	// Verified champion with High=true must not accumulate offline traits into Requires.
	verifiedHigh := ChampionState{
		Traits:    []string{"base-trait"},
		Execution: executionVerified,
		High:      true,
	}
	roundRes := RoundResult{Candidates: []CandidateResult{
		{
			Candidate: Candidate{State: CandidateStateEvaluated, TraitNames: []string{"crashing-trait"}},
			Execution: executionOffline,
		},
	}}
	if got := executionRequires(verifiedHigh, roundRes); len(got) != 0 {
		t.Fatalf("executionRequires on verified high champion = %v, want empty", got)
	}

	// executionRequires filters out DetectionHigh candidates and keeps only the smallest enabler set.
	blocked := ChampionState{Execution: executionBlocked, High: true}
	mixed := RoundResult{Candidates: []CandidateResult{
		{
			Candidate:     Candidate{State: CandidateStateEvaluated, TraitNames: []string{"high-alert-trait"}},
			Execution:     executionOffline,
			DetectionHigh: true,
		},
		{
			Candidate: Candidate{State: CandidateStateEvaluated, TraitNames: []string{"unscored-crash"}},
			Execution: executionOffline,
		},
		{
			Candidate: Candidate{State: CandidateStateEvaluated, TraitNames: []string{"gate-a", "gate-b"}},
			Execution: executionOffline, Summary: replicateSummary{N: 1}, ScoreModel: "endpointpe-v4-model",
		},
		{
			Candidate: Candidate{State: CandidateStateEvaluated, TraitNames: []string{"gate-small"}},
			Execution: executionOffline, Summary: replicateSummary{N: 1}, ScoreModel: "endpointpe-v4-model",
		},
	}}
	if got := executionRequires(blocked, mixed); strings.Join(got, ",") != "gate-small" {
		t.Fatalf("executionRequires = %v, want [gate-small]", got)
	}

	// ExecutionEnablerTraits skips traitless candidates (baseline / build-options).
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const loopID = "loop-enabler-filter"
	enablerID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Name: "gate-enabler", Round: 1, BaseCommit: "base",
		TraitNames: []string{"gate-enabler"}, State: CandidateStateEvaluated,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: enablerID, Replicate: 0, Model: "endpointpe-v4-model", Score: 0.2,
		Execution: executionOffline, DetectionHigh: false,
	}); err != nil {
		t.Fatal(err)
	}
	crashID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Name: "unmeasured-crash", Round: 3, BaseCommit: "base",
		TraitNames: []string{"crash-only"}, State: CandidateStateEvaluated,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: crashID, Replicate: 0, Execution: executionOffline, DetectionHigh: false,
	}); err != nil {
		t.Fatal(err)
	}
	baselineID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Name: buildOptionsCandidateName, Round: 2, BaseCommit: "base",
		TraitNames: nil, State: CandidateStateEvaluated,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: baselineID, Replicate: 0, Execution: executionOffline, DetectionHigh: false,
	}); err != nil {
		t.Fatal(err)
	}
	enablers, err := db.ExecutionEnablerTraits(ctx, loopID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(enablers, ",") != "gate-enabler" {
		t.Fatalf("ExecutionEnablerTraits = %v, want [gate-enabler]", enablers)
	}

	// backfillChampionRequires does not activate on verified champion with High=true.
	e := &evolver{cfg: EvolveConfig{LoopID: loopID}, db: db, logf: func(logging.Class, string, ...any) {}}
	backfilled, err := e.backfillChampionRequires(ctx, ChampionState{
		LoopID: loopID, CommitSHA: "base", Execution: executionVerified, High: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(backfilled.Requires) != 0 {
		t.Fatalf("backfillChampionRequires on verified high champion = %v, want empty", backfilled.Requires)
	}
}

func TestPromotionClearsRequiresAndAllowsVerifiedSupersede(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-promote-requires"
	engine, db, rec, root := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			if candidate.Name == "fixB" {
				return CandidateEvaluation{Execution: executionOffline}, nil
			}
			return CandidateEvaluation{
				Model: "endpointpe-v4-model", Score: 0.40, Execution: executionVerified, Verified: true,
			}, nil
		})
	defer db.Close()
	base := roundTestTraitBase(t, db, loopID)
	commitTestTrait(t, ctx, rec, root, db, loopID, base, "fixB", "b.c", "b1\n")

	// Champion is blocked with a stale prerequisite "old-gate".
	// Candidate "alpha" achieves executionVerified without "old-gate", while "fixB" is offline.
	champion := ChampionState{
		LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.90,
		ScoreModel: "endpointpe-v4-model", Execution: executionBlocked, High: true,
		Requires: []string{"old-gate"},
	}
	result, err := engine.Run(ctx, champion, []plannedCandidate{
		{Name: "alpha", Traits: []string{"alpha"}},
		{Name: "fixB", Traits: []string{"fixB"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	alphaCand := findTestCandidate(t, result, "alpha")
	state, err := engine.ApplyDecision(ctx, result, RoundDecision{
		Champion:  alphaCand.Candidate.ID,
		Keep:      []string{"alpha"},
		Drop:      []string{"fixB"},
		Rationale: "alpha verified directly",
	})
	if err != nil {
		t.Fatalf("verified candidate superseding stale Requires was rejected: %v", err)
	}
	if len(state.Requires) != 0 {
		t.Fatalf("promoted verified champion Requires = %v, want empty (must not leak fixB or old-gate)", state.Requires)
	}
}

func TestMultiTraitRequiresGeneratesRequiredTuples(t *testing.T) {
	champion := ChampionState{Requires: []string{"gate1", "gate2"}}
	specs := applyChampionRequires(champion, []traitSpec{
		{Name: "gate1", Files: []string{"g1.c"}},
		{Name: "gate2", Files: []string{"g2.c"}},
		{Name: "runtime", Files: []string{"r.c"}},
	})
	traits := []Trait{{Name: "gate1"}, {Name: "gate2"}, {Name: "runtime"}}
	planned, failure, ok := planRoundEvaluateCandidates(traits, specs, nil)
	if !ok {
		t.Fatalf("multi-trait requires planning deadlocked: %s", failure.Flatten())
	}
	names := make([]string, 0, len(planned))
	for _, plan := range planned {
		names = append(names, plan.Name)
	}
	if strings.Join(names, ",") != "gate1+gate2,gate1+gate2+runtime" {
		t.Fatalf("planned = %v, want [gate1+gate2 gate1+gate2+runtime]", names)
	}
}

func TestDebuggerJSONGuestOutputDirectRunRetryAndFinalVerification(t *testing.T) {
	ctx := t.Context()
	e := &evolver{logf: func(logging.Class, string, ...any) {}}
	hooks := e.hooksFor(roleDebugger)

	// Failed GuestSSH call must not be recorded.
	hooks.PostToolUse(ctx, toolGuestSSH,
		[]byte(`{"action":"exec","command":"cdb -z C:\\LitterBox\\dump.dmp"}`),
		[]byte(`ssh connection refused`), true)
	if got := e.debuggerGuestEvidenceSnapshot(); len(got) != 0 {
		t.Fatalf("failed GuestSSH call was recorded: %+v", got)
	}

	// Escaped Windows path in GuestSSH JSON stdout must unmarshal so dump_path matches.
	dumpOut, _ := json.Marshal(GuestExecResult{
		ExitCode: 0,
		Stdout:   `Dump written to C:\LitterBox\dump.dmp`,
	})
	hooks.PostToolUse(ctx, toolGuestSSH,
		[]byte(`{"action":"exec","command":"procdump -ma -e candidate.exe"}`),
		dumpOut, false)

	// First cdb run empty, second retry succeeds -> newest matching exchange should validate.
	emptyOut, _ := json.Marshal(GuestExecResult{ExitCode: 0, Stdout: ""})
	goodOut, _ := json.Marshal(GuestExecResult{
		ExitCode: 0,
		Stdout:   "ExceptionCode: c0000005\r\nFAULTING_IP:\r\nntdll!RtlUserThreadStart\r\nntdll!RtlUserThreadStart+0x21",
	})
	cdbCmd := `cdb -cf C:\LitterBox\script.txt C:\LitterBox\candidate.exe`
	cdbInput, _ := json.Marshal(map[string]string{"action": "exec", "command": cdbCmd})
	hooks.PostToolUse(ctx, toolGuestSSH, cdbInput, emptyOut, false)
	hooks.PostToolUse(ctx, toolGuestSSH, cdbInput, goodOut, false)

	// Crash analysis with dump_path from JSON stdout + retried command succeeds.
	diagWithDump := debugDiagnosis{
		Cause:             "access violation",
		SourceFixRequired: true,
		DebuggerEvidence: &debuggerEvidence{
			Kind:           debuggerEvidenceCrash,
			Tool:           "cdb",
			Command:        cdbCmd,
			DumpPath:       `C:\LitterBox\dump.dmp`,
			ExceptionCode:  "0xC0000005",
			FaultingModule: "ntdll.dll",
			Stack:          []string{"ntdll!RtlUserThreadStart"},
		},
	}
	if err := validateDebuggerEvidence(diagWithDump, e.debuggerGuestEvidenceSnapshot(), false); err != nil {
		t.Fatalf("valid JSON-escaped dump_path + retried exchange was rejected: %v", err)
	}

	// Direct debugger run without dump_path (no -z flag) is allowed.
	diagDirect := diagWithDump
	directEv := *diagWithDump.DebuggerEvidence
	directEv.DumpPath = ""
	diagDirect.DebuggerEvidence = &directEv
	if err := validateDebuggerEvidence(diagDirect, e.debuggerGuestEvidenceSnapshot(), false); err != nil {
		t.Fatalf("direct debugger run without dump_path was rejected: %v", err)
	}

	// Using -z without dump_path is still rejected.
	diagMinusZ := diagWithDump
	minusZEv := *diagWithDump.DebuggerEvidence
	minusZEv.Command = `cdb -z C:\LitterBox\dump.dmp -c "kb; q"`
	minusZEv.DumpPath = ""
	diagMinusZ.DebuggerEvidence = &minusZEv
	if err := validateDebuggerEvidence(diagMinusZ, e.debuggerGuestEvidenceSnapshot(), false); err == nil {
		t.Fatal("cdb -z without dump_path was accepted")
	}

	// Final verification (len(req.Targets) == 0) loads findings from the loop's latest trace.
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const loopID = "loop-final-debug"
	if _, err := db.db.ExecContext(ctx, `
		INSERT INTO payloads (id, payload_key, sha256, module, label, artifact_path, table_name)
		VALUES (1, 'sha256:aaa', 'aaa', 'loader_windows', 'test', '', 'payload_1');
		INSERT INTO traces (id, payload_id, run_id, source, artifact_sha256, captured_at, findings_computed)
		VALUES (10, 1, 'run1', 'rededr', 'aaa', 1, 1);
		INSERT INTO findings (trace_pk, payload_id, stage, tool, severity, rule, indicator, detail, signal)
		VALUES (10, 1, 'edr', 'elastic', 'high', 'elastic/malware-prevention-alert', 'Malware Prevention Alert',
			'rule_id=8fcf2b81 blocked_by_av=true', 'signal')`); err != nil {
		t.Fatal(err)
	}
	candID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Name: "cand", Round: 1, BaseCommit: "base", State: CandidateStateEvaluated,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: candID, Replicate: 0, TracePK: 10, Execution: executionBlocked, DetectionHigh: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetChampion(ctx, ChampionState{LoopID: loopID, CommitSHA: "base", Candidate: candID}); err != nil {
		t.Fatal(err)
	}
	coord := &coordinator{e: &evolver{
		cfg:  EvolveConfig{LoopID: loopID},
		db:   db,
		logf: func(logging.Class, string, ...any) {},
	}}
	coord.e.recordDebuggerGuestExchange("Get-MpThreatDetection", `{"exit_code":0,"stdout":"threat"}`)
	finalDiag := debugDiagnosis{
		Cause:    "EDR blocked payload under rule_id=8fcf2b81",
		Evidence: []string{"rule_id=8fcf2b81"},
		DebuggerEvidence: &debuggerEvidence{
			Kind: debuggerEvidenceEDR, Tool: "powershell", Command: "Get-MpThreatDetection",
		},
	}
	if err := coord.validateDebugDiagnosis(ctx, debugRequest{Trigger: "final payload verification"}, finalDiag); err != nil {
		t.Fatalf("final verification edr_prevention diagnosis was rejected: %v", err)
	}

	// Prompts/settlements include debugger_evidence.
	if !strings.Contains(linuxDebuggerSystemPrompt, "debugger_evidence") {
		t.Fatal("linuxDebuggerSystemPrompt omits debugger_evidence")
	}
	if msg := e.evolveRolesRequiredAnswer(roleDebugger, nil); !strings.Contains(msg, "debugger_evidence") {
		t.Fatalf("evolveRolesRequiredAnswer(roleDebugger) = %q, want debugger_evidence", msg)
	}
	if settle := coord.settlementFor(roleDebugger); settle == nil || !strings.Contains(settle.Prompt, "debugger_evidence") {
		t.Fatalf("settlementFor(roleDebugger) = %+v, want debugger_evidence", settle)
	}
}

func TestRuleObservedScopedToLoopAndUnderscorePattern(t *testing.T) {
	ctx := t.Context()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.db.ExecContext(ctx, `
		INSERT INTO payloads (id, payload_key, sha256, module, label, artifact_path, table_name)
		VALUES (1, 'sha256:aaa', 'aaa', 'loader_windows', 'test', '', 'payload_1');
		INSERT INTO traces (id, payload_id, run_id, source, artifact_sha256, captured_at)
		VALUES (1, 1, 'run1', 'rededr', 'aaa', 1);
		INSERT INTO findings (trace_pk, payload_id, stage, tool, severity, rule, indicator, detail, signal)
		VALUES (1, 1, 'edr', 'elastic', 'high', 'elastic/malware-prevention-alert', 'Alert',
			'rule_id=deadbeef risk=73', 'signal')`); err != nil {
		t.Fatal(err)
	}
	candID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: "loop-a", Name: "c1", Round: 1, BaseCommit: "base", State: CandidateStateEvaluated,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: candID, Replicate: 0, TracePK: 1, Execution: executionBlocked,
	}); err != nil {
		t.Fatal(err)
	}

	// rule_id=<hex> must be detected by citedElasticRulePattern.
	loopA := &evolver{db: db, cfg: EvolveConfig{LoopID: "loop-a"}}
	loopB := &evolver{db: db, cfg: EvolveConfig{LoopID: "loop-b"}}
	if err := loopA.validateNarrativeRuleClaims(ctx, "Blocked by rule_id=deadbeef"); err != nil {
		t.Fatalf("loop-a rejected its own observed rule_id=deadbeef: %v", err)
	}
	if err := loopB.validateNarrativeRuleClaims(ctx, "Blocked by rule_id=deadbeef"); err == nil {
		t.Fatal("loop-b accepted rule_id=deadbeef observed only in loop-a")
	}
	if err := loopA.validateNarrativeRuleClaims(ctx, "Blocked by rule_id=12345678"); err == nil {
		t.Fatal("loop-a accepted unobserved rule_id=12345678")
	}
	// LIKE wildcards must be escaped.
	observed, err := db.RuleObserved(ctx, "loop-a", "%")
	if err != nil {
		t.Fatal(err)
	}
	if observed {
		t.Fatal("RuleObserved matched unescaped LIKE wildcard '%'")
	}
}

func TestRoundEvaluateSchemaAndLinuxEditorBuildOptions(t *testing.T) {
	schema := roundEvaluateSchema()
	if req, ok := schema["required"]; ok {
		t.Fatalf("roundEvaluateSchema has required=%v, want traits optional for build-option-only rounds", req)
	}
	if strings.Contains(linuxEditorSystemPrompt, "cannot be composed or scored") {
		t.Fatal("linuxEditorSystemPrompt still claims build-option changes cannot be scored")
	}
}

func TestOperatorPromptLostWakeupToolGateAndDebuggerBudget(t *testing.T) {
	queue := NewOperatorPromptQueue()
	if _, err := queue.Add("change direction now"); err != nil {
		t.Fatal(err)
	}
	// Simulate an earlier watcher consuming Wake() and exiting without draining.
	<-queue.Wake()

	e := &evolver{
		operatorPrompts: queue,
		logf:            func(logging.Class, string, ...any) {},
	}
	coord := &coordinator{e: e}
	done := make(chan struct{})
	defer close(done)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	promptsCh, watchDone := coord.interruptOnOperatorPrompt(done, cancel)
	select {
	case <-watchDone:
	case <-time.After(2 * time.Second):
		t.Fatal("interruptOnOperatorPrompt blocked indefinitely after Wake() was already consumed")
	}
	select {
	case msg := <-promptsCh:
		if !strings.Contains(msg, "change direction now") {
			t.Fatalf("prompt = %q, want operator instruction", msg)
		}
	default:
		t.Fatal("interruptOnOperatorPrompt did not deliver queued prompt")
	}
	if ctx.Err() == nil {
		t.Fatal("interruptOnOperatorPrompt did not cancel session context")
	}
	// Tool gate must block new tool starts once operatorInterrupt is set.
	if res, blocked := e.evolveRolesDeadlineBlock(roleEditor, toolRoundEvaluate); !blocked || res.Decision != "block" {
		t.Fatalf("PreToolUse after operatorInterrupt = (%+v, %v), want blocked", res, blocked)
	}

	// Verify operator redirects do not burn debugger provider-error attempts.
	// 2 operator redirects followed by 2 provider errors must still allow the 3rd attempt to succeed.
	e2 := &evolver{
		cfg:             EvolveConfig{LoopID: "loop-op-budget", DebuggerTimeout: 5 * time.Second, RetryBase: time.Millisecond},
		operatorPrompts: NewOperatorPromptQueue(),
		logf:            func(logging.Class, string, ...any) {},
	}
	var calls int
	provider := &scriptedProviderFunc{fn: func(ctx context.Context, _ llm.CompletionRequest) ([]llm.StreamEvent, error) {
		calls++
		switch calls {
		case 1, 2:
			_, _ = e2.operatorPrompts.Add("redirect")
			<-ctx.Done()
			return nil, ctx.Err()
		case 3, 4:
			return nil, errors.New("transient provider error")
		default:
			return []llm.StreamEvent{
				{Type: llm.SEMessageStart},
				{Type: llm.SETextDelta, Text: `{"cause":"ok","debugger_evidence":{"kind":"guest_inspection","tool":"bash","command":"ls"}}`},
				{Type: llm.SEMessageDelta, StopReason: "end_turn"},
				{Type: llm.SEMessageStop},
			}, nil
		}
	}}
	coord2 := newCoordinator(e2, provider, "test-model", "")
	text, err := coord2.runSession(t.Context(), roleDebugger, "start", func(string) string { return "resume" })
	if err != nil {
		t.Fatalf("debugger failed after operator redirects + 2 provider errors: %v", err)
	}
	if !strings.Contains(text, `"cause":"ok"`) {
		t.Fatalf("debugger text = %q, want final JSON", text)
	}
}

type scriptedProviderFunc struct {
	fn func(ctx context.Context, req llm.CompletionRequest) ([]llm.StreamEvent, error)
}

func (s *scriptedProviderFunc) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		events, err := s.fn(ctx, req)
		if err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		for _, ev := range events {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

func (s *scriptedProviderFunc) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, nil
}

func TestFilterKnownBadCandidatesScopingAndGeneratedSkip(t *testing.T) {
	ctx := t.Context()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// Loss on another module (stager_linux) and loss on pe-shape vs 2 wins on loader.
	if _, err := db.db.ExecContext(ctx, `
		INSERT INTO loop_memory_combinations (mechanism, module, traits, wins, losses, updated_at)
		VALUES
			('pe-shape', 'stager_linux', '["a","b"]', 0, 2, 10),
			('pe-shape', 'loader_windows', '["c","d"]', 0, 1, 20),
			('loader', 'loader_windows', '["c","d"]', 2, 0, 30),
			('loader', 'loader_windows', '["x","y"]', 0, 2, 40)`); err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg:  EvolveConfig{LoopID: "loop-kb", Module: "loader_windows"},
		db:   db,
		logf: func(logging.Class, string, ...any) {},
	}
	e.setRoundMechanism("loader")

	// [a, b] lost only on stager_linux -> allowed on loader_windows.
	// [c, d] won on loader -> allowed.
	// [x, y] lost on loader_windows/loader -> skipped when generated, rejected when explicit.
	plans := []plannedCandidate{
		{Name: "a+b", Traits: []string{"a", "b"}},
		{Name: "c+d", Traits: []string{"c", "d"}},
		{Name: "x+y", Traits: []string{"x", "y"}},
	}
	kept, err := e.filterKnownBadCandidates(ctx, plans, true)
	if err != nil {
		t.Fatalf("generated filter rejected whole round: %v", err)
	}
	if len(kept) != 2 || kept[0].Name != "a+b" || kept[1].Name != "c+d" {
		t.Fatalf("kept = %+v, want [a+b c+d]", kept)
	}
	if _, err := e.filterKnownBadCandidates(ctx, plans, false); err == nil {
		t.Fatal("explicit known-bad candidate x+y was accepted")
	}
	// Without mechanism set, net SUM(wins)=2 > SUM(losses)=1 for [c, d] -> still allowed.
	e.setRoundMechanism("")
	if _, err := e.filterKnownBadCandidates(ctx, []plannedCandidate{{Name: "c+d", Traits: []string{"c", "d"}}}, false); err != nil {
		t.Fatalf("stale loss overrode newer wins for c+d: %v", err)
	}
}

func TestApplyOptionDecisionUnscoredAndRestoreOptions(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-option-unscored"
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, _ Candidate, _ string) (CandidateEvaluation, error) {
			return CandidateEvaluation{Execution: executionVerified, Verified: true}, nil
		})
	defer db.Close()
	base := roundTestTraitBase(t, db, loopID)
	champion := ChampionState{
		LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.85,
		ScoreModel: "endpointpe-v4-model", Execution: executionBlocked, High: true,
		Requires:     []string{"old-gate"},
		BuildOptions: map[string]string{"inject": "apc"},
	}
	result, err := engine.Run(ctx, champion, []plannedCandidate{{
		Name:            buildOptionsCandidateName,
		BuildOptions:    map[string]string{"inject": "self"},
		ProducerOptions: map[string]string{"link_options": "+mutate"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	optCand := findTestCandidate(t, result, buildOptionsCandidateName)
	state, err := engine.ApplyDecision(ctx, result, RoundDecision{
		Champion: optCand.Candidate.ID, Rationale: "verified clean under inject=self",
	})
	if err != nil {
		t.Fatal(err)
	}
	if state.Measured {
		t.Fatalf("unscored option promotion set Measured=true (Score=%v), want Measured=false", state.Score)
	}
	if len(state.Requires) != 0 {
		t.Fatalf("verified option promotion kept Requires=%v, want empty", state.Requires)
	}
	if state.BuildOptions["inject"] != "self" || state.ProducerOptions["link_options"] != "+mutate" {
		t.Fatalf("option promotion options = %v / %v", state.BuildOptions, state.ProducerOptions)
	}
	// restoreLiveChampion must restore options when Candidate > 0 even if Measured == false.
	e := &evolver{
		cfg:            EvolveConfig{LoopID: loopID, Module: "loader_windows", ModuleDir: t.TempDir(), StoreRoot: engine.storeRoot},
		db:             db,
		git:            engine.rec,
		roots:          &sourceRoots{roots: map[string]sourceRoot{"loader_windows": engine.root}, names: []string{"loader_windows"}},
		activeProducer: "crystal_pack",
	}
	e.replaceBuildOptions(map[string]string{"inject": "apc"})
	if err := e.restoreLiveChampion(ctx); err != nil {
		t.Fatal(err)
	}
	if got := e.buildOptionsSnapshot()["inject"]; got != "self" {
		t.Fatalf("restoreLiveChampion inject = %q, want self", got)
	}
	if got := e.activeProducerOptions()["link_options"]; got != "+mutate" {
		t.Fatalf("restoreLiveChampion link_options = %q, want +mutate", got)
	}
}

func TestCycleHistoryViewNullFindingsSummaryObjectAndVerdicts(t *testing.T) {
	ctx := t.Context()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.db.ExecContext(ctx, `
		INSERT INTO payloads (id, payload_key, sha256, module, label, artifact_path, table_name)
		VALUES (1, 'sha256:abc', 'abc', 'loader_windows', 'test', '', 'payload_1');
		INSERT INTO traces (id, payload_id, run_id, source, artifact_sha256, captured_at)
		VALUES (7, 1, 'run7', 'rededr', 'abc', 100);
		INSERT INTO findings (trace_pk, payload_id, stage, tool, severity, rule, indicator, detail, signal)
		VALUES (7, 1, 'edr', 'elastic', 'high', 'elastic/malware-prevention-alert', 'Alert', 'd', 'signal')`); err != nil {
		t.Fatal(err)
	}
	candID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: "loop-ch", Name: "c1", Round: 1, BaseCommit: "base", State: CandidateStateEvaluated,
	})
	if err != nil {
		t.Fatal(err)
	}
	// SaveEvaluation with nil Findings writes "null".
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: candID, Replicate: 0, ArtifactSHA: "sha256:abc", TracePK: 7,
		Model: "endpointpe-v4-model", Score: 0.75, Execution: executionBlocked, DetectionHigh: true,
		Findings: nil,
	}); err != nil {
		t.Fatal(err)
	}
	var findingsCount, verdicts int
	var summaryRaw string
	if err := db.db.QueryRowContext(ctx, `
		SELECT findings, verdicts, summary FROM cycle_history WHERE loop_id = 'loop-ch'`).
		Scan(&findingsCount, &verdicts, &summaryRaw); err != nil {
		t.Fatalf("query cycle_history: %v", err)
	}
	if findingsCount != 0 {
		t.Fatalf("findings = %d, want 0", findingsCount)
	}
	if verdicts != 1 {
		t.Fatalf("verdicts = %d, want 1", verdicts)
	}
	var summary cycleSummary
	if err := json.Unmarshal([]byte(summaryRaw), &summary); err != nil {
		t.Fatalf("cycle_history summary is not a cycleSummary JSON object (%q): %v", summaryRaw, err)
	}
	if summary.Execution != executionBlocked || summary.MLScore != 0.75 {
		t.Fatalf("decoded summary = %+v", summary)
	}
}

func TestShadowedBuildOptionsFallbackAndShellParsing(t *testing.T) {
	// Missing config.json must not skip build.sh check; export, ${VAR:-val}, and # comments are parsed.
	storeRoot := t.TempDir()
	loopID := "loop-shell"
	baseline := loopWorkDir(storeRoot, loopID, "baseline")
	live := t.TempDir()
	if err := os.MkdirAll(baseline, 0o700); err != nil {
		t.Fatal(err)
	}
	before := "#!/bin/bash\nexport SMW=\"${SMW:-on}\" # enabled by default\n"
	after := "#!/bin/bash\nexport SMW=\"${SMW:-off}\" # tried to disable\n"
	if err := os.WriteFile(filepath.Join(baseline, "build.sh"), []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(live, "build.sh"), []byte(after), 0o600); err != nil {
		t.Fatal(err)
	}
	x := traitExtraction{
		root:         sourceRoot{Name: "loader_windows"},
		loopID:       loopID,
		liveDir:      live,
		storeRoot:    storeRoot,
		buildOptions: map[string]string{"smw": "on"},
	}
	if err := x.checkShadowedBuildOptions(); err == nil || !strings.Contains(err.Error(), "build.sh") {
		t.Fatalf("checkShadowedBuildOptions = %v, want build.sh shadowed error even without config.json", err)
	}
}

func TestElasticExecStatusFindingKeepsBlockedByAVWhenKilledByEDR(t *testing.T) {
	block := elasticBlock{
		Hostname: "win11",
	}
	block.Execution.ExecStatus = "killed_by_edr"
	block.Execution.Message = "blocked by Defender/Elastic"
	block.Summary.BlockedByAV = true

	finding, ok := elasticExecStatusFinding(block, "elastic")
	if !ok {
		t.Fatal("elasticExecStatusFinding dropped blocked_by_av=true with killed_by_edr")
	}
	if !strings.Contains(finding.Detail, "blocked_by_av=true") {
		t.Fatalf("finding detail = %q, want blocked_by_av=true", finding.Detail)
	}
}

func TestCommitDecisionReturnsBaseOnError(t *testing.T) {
	ctx := t.Context()
	failing := &failingRoundStore{setChampionErr: errors.New("db full")}
	engine := &roundEngine{loopID: "loop-err", store: failing}
	base := ChampionState{LoopID: "loop-err", CommitSHA: "base-sha", Score: 0.9}
	mutated := ChampionState{LoopID: "loop-err", CommitSHA: "new-sha", Score: 0.4}
	got, err := engine.commitDecision(ctx, base, mutated, RoundResult{}, RoundRecord{}, nil, "accepted", 1)
	if err == nil {
		t.Fatal("expected error from SetChampion")
	}
	if got.CommitSHA != "base-sha" {
		t.Fatalf("commitDecision returned %+v on error, want base", got)
	}
}

type failingRoundStore struct {
	roundStore
	setChampionErr error
}

func (f *failingRoundStore) SetTraitStatus(context.Context, string, string, string) error { return nil }

func (f *failingRoundStore) SetChampion(context.Context, ChampionState) error {
	return f.setChampionErr
}

func TestKnowledgeStatsDeduplicatesMethodologyDocs(t *testing.T) {
	ctx := t.Context()
	docs := methodologyDocInfos(platformWindows)
	if len(docs) == 0 {
		t.Fatal("expected built-in methodology docs")
	}
	kdb := openKnowledgeFixture(t)
	addKnowledgeDoc(t, kdb, docs[0].DocRef, "methodology", docs[0].Title, "", "cached", "cached")
	e := &evolver{
		cfg:       EvolveConfig{Platform: platformWindows},
		knowledge: kdb,
	}
	res, err := e.knowledgeStatsTool().Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	var stats KnowledgeStats
	if err := json.Unmarshal([]byte(res.Flatten()), &stats); err != nil {
		t.Fatal(err)
	}
	if stats.Documents != len(docs) {
		t.Fatalf("stats.Documents = %d, want %d (deduplicated)", stats.Documents, len(docs))
	}
}

func TestRecordTraitOutcomesKeepsNeutralSinglesOnPairConflictLoss(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-pair-conflict-loss"
	_, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild, nil)
	defer db.Close()
	e := &evolver{
		db:   db,
		cfg:  EvolveConfig{LoopID: loopID},
		logf: func(logging.Class, string, ...any) {},
	}
	for _, name := range []string{"alpha", "beta"} {
		if _, err := db.SaveTrait(ctx, Trait{
			LoopID: loopID, Name: name, Kind: TraitKindSourcePatch, Module: "loader_windows",
			Files: []string{name + ".c"}, Status: TraitStatusCommitted, Round: 1,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SetChampion(ctx, ChampionState{
		LoopID: loopID, CommitSHA: "base", Measured: true, Score: 0.90,
		Execution: executionBlocked,
		Findings:  []string{"high elastic/malware-prevention-alert Malware Prevention Alert"},
	}); err != nil {
		t.Fatal(err)
	}
	e.recordTraitOutcomes(ctx, RoundResult{
		Round: 1, Mechanism: "pe-image",
		Candidates: []CandidateResult{
			{
				Candidate: Candidate{LoopID: loopID, Round: 1, TraitNames: []string{"alpha"}, State: CandidateStateEvaluated},
				Verdict:   CandidateVerdictNeutral, Summary: replicateSummary{Median: 0.90, N: 1},
				Execution: executionBlocked,
			},
			{
				Candidate: Candidate{LoopID: loopID, Round: 1, TraitNames: []string{"beta"}, State: CandidateStateEvaluated},
				Verdict:   CandidateVerdictNeutral, Summary: replicateSummary{Median: 0.90, N: 1},
				Execution: executionBlocked,
			},
			{
				Candidate: Candidate{LoopID: loopID, Round: 1, TraitNames: []string{"alpha", "beta"}, State: CandidateStateEvaluated},
				Verdict:   CandidateVerdictRejected, Summary: replicateSummary{Median: 0.98, N: 1},
				Execution: executionBlocked,
			},
		},
	})
	for _, name := range []string{"trait|alpha", "trait|beta"} {
		techs, err := e.memorySearch(ctx, "", "", name, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(techs) != 1 || techs[0].Wins != 0 || techs[0].Losses != 0 || techs[0].Neutral != 1 {
			t.Fatalf("%s = %+v, want 0 wins/0 losses/1 neutral", name, techs)
		}
	}
	combos, err := e.memoryCombinationSearch(ctx, "", "", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(combos) != 1 || combos[0].Losses != 1 || combos[0].Wins != 0 {
		t.Fatalf("combination = %+v, want 1 loss/0 wins", combos)
	}
}

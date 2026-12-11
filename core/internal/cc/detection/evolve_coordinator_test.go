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

func TestWorkerToolPartition(t *testing.T) {
	e := &evolver{
		cfg:   EvolveConfig{Module: "loader_windows", ModuleDir: t.TempDir(), Verify: &stubVerifyOps{}},
		logf:  func(logging.Class, string, ...any) {},
		guest: &fakeGuestRunner{},
	}
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	e.db = db
	e.roots = e.sourceRoots()
	e.cfg.Verify = &stubVerifyOps{}

	names := func(role evolveRole) map[string]bool {
		out := make(map[string]bool)
		for _, candidate := range e.toolsFor(role) {
			out[candidate.Name()] = true
		}
		return out
	}
	planner := names(rolePlanner)
	// Pipeline is a read-only stage report, so every role can call it; the
	// stage builders stay with the editor.
	if !planner["Pipeline"] {
		t.Fatal("planner is missing Pipeline")
	}
	if planner["BuildLoader"] || planner["BuildBeacon"] {
		t.Fatal("planner has a stage builder")
	}
	for _, want := range []string{"SourceRead", "TelemetryQuery", "AgentStatus", "KnowledgeSearch", "KnowledgeRead"} {
		if !planner[want] {
			t.Fatalf("planner is missing %s", want)
		}
	}
	for _, forbidden := range []string{"EditSource", "DetectionCycle", "BuildShellcode", "GuestSSH", "RunModule"} {
		if planner[forbidden] {
			t.Fatalf("planner has mutation or guest tool %s", forbidden)
		}
	}

	editor := names(roleEditor)
	for _, want := range []string{"EditSource", "RoundEvaluate", "BuildShellcode", "BuildLoader", "RevertToPayload", "SourceRead"} {
		if !editor[want] {
			t.Fatalf("editor is missing %s", want)
		}
	}
	for _, forbidden := range []string{"GuestSSH", "RunModule", "AgentStatus"} {
		if editor[forbidden] {
			t.Fatalf("editor has debugger tool %s", forbidden)
		}
	}

	debugger := names(roleDebugger)
	for _, want := range []string{"GuestSSH", "AgentStatus", "RunModule", "CleanupAgent", "SourceRead"} {
		if !debugger[want] {
			t.Fatalf("debugger is missing %s", want)
		}
	}
	for _, forbidden := range []string{"EditSource", "DetectionCycle", "BuildShellcode", "RevertToPayload"} {
		if debugger[forbidden] {
			t.Fatalf("debugger has source tool %s", forbidden)
		}
	}
}

func mustRoots(t *testing.T, moduleDir string) *sourceRoots {
	t.Helper()
	roots, err := newSourceRoots("loader_windows", sourceRoot{Name: "loader_windows", Dir: moduleDir, Writable: true})
	if err != nil {
		t.Fatal(err)
	}
	return roots
}

func TestParsePlannerPlan(t *testing.T) {
	plan, err := parsePlannerPlan(`{"action":"test","mechanism":"bogus","technique":"Pico Link Optimize","prediction":"x","editor_brief":"y"}`)
	if err != nil || plan.Action != "test" || plan.Mechanism != "other" {
		t.Fatalf("test plan = %+v err=%v", plan, err)
	}
	if plan.Technique != "pico-link-optimize" {
		t.Fatalf("technique = %q, want a stable slug", plan.Technique)
	}
	plan, err = parsePlannerPlan(`{"summary":"done","residual":[]}`)
	if err != nil || plan.Action != "stop" || plan.Final["summary"] != "done" {
		t.Fatalf("legacy final = %+v err=%v", plan, err)
	}
	if _, err := parsePlannerPlan(`{"action":"build"}`); err == nil {
		t.Fatal("unknown action was accepted")
	}
}

func TestParseDebugDiagnosis(t *testing.T) {
	diag, err := parseDebugDiagnosis(`{"cause":"never launched","evidence":["no process"],"guest_actions":["started the loader"],"agent_online_after":true,"source_fix_required":false,"confidence":"high"}`)
	if err != nil || diag.Cause != "never launched" || !diag.AgentOnlineAfter ||
		len(diag.Evidence) != 1 || len(diag.GuestActions) != 1 {
		t.Fatalf("diagnosis = %+v err=%v", diag, err)
	}
	if _, err := parseDebugDiagnosis(`{"confidence":"low"}`); err == nil {
		t.Fatal("a diagnosis without cause or evidence was accepted")
	}
}

func TestEditorDecisionWindowForcesRetry(t *testing.T) {
	moduleDir := t.TempDir()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	roots, err := newSourceRoots("loader_windows", sourceRoot{Name: "loader_windows", Dir: moduleDir, Writable: true})
	if err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop", Module: "loader_windows", ModuleDir: moduleDir,
			StoreRoot: t.TempDir(), Turns: 4, EditorTimeout: 200 * time.Millisecond,
			ToolIdleTimeout: time.Hour, SessionTimeout: time.Hour,
		},
		db: db, roots: roots, logf: func(logging.Class, string, ...any) {},
	}
	// Emulate a completed cycle so the editor Stop hook does not force another
	// turn; this test is only about the decision window.
	e.sessionCycles.Store(1)
	provider := &deadlineResumeProvider{wait: 2 * time.Second, answer: "done", cancel: func() {}}
	c := newCoordinator(e, provider, "scripted", "")
	var reasons []string
	started := time.Now()
	text, err := c.runSession(context.Background(), roleEditor, "edit now", func(reason string) string {
		reasons = append(reasons, reason)
		return "retry"
	})
	if err != nil || text != "done" {
		t.Fatalf("runSession = %q err=%v", text, err)
	}
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("the editor window did not cut the stalled session: %s", elapsed)
	}
	if len(reasons) != 1 || reasons[0] != "session" {
		t.Fatalf("resume reasons = %v", reasons)
	}
}

func TestDebuggerPolicyNormalization(t *testing.T) {
	dir := t.TempDir()
	shellcode := filepath.Join(dir, "agent.bin")
	if err := os.WriteFile(shellcode, []byte("SC"), 0o600); err != nil {
		t.Fatal(err)
	}
	base := EvolveConfig{Module: "loader_windows", ModuleDir: dir, Shellcode: shellcode, StoreRoot: t.TempDir(), Stages: []string{"dynamic"}}
	for policy, want := range map[string]string{
		"":          debuggerPolicyFinal,
		"final":     debuggerPolicyFinal,
		"candidate": debuggerPolicyCandidate,
		"off":       debuggerPolicyOff,
	} {
		cfg := base
		cfg.DebuggerPolicy = policy
		if err := normalizeEvolveConfig(&cfg); err != nil {
			t.Fatalf("policy %q: %v", policy, err)
		}
		if cfg.DebuggerPolicy != want {
			t.Fatalf("policy %q normalized to %q, want %q", policy, cfg.DebuggerPolicy, want)
		}
	}
	cfg := base
	cfg.DebuggerPolicy = "sometimes"
	if err := normalizeEvolveConfig(&cfg); err == nil {
		t.Fatal("an unknown debugger policy was accepted")
	}
}

func TestProducerSwapUnavailableWithoutSecondProducer(t *testing.T) {
	e := &evolver{
		cfg:            EvolveConfig{ProducerDirs: map[string]string{"donut": "/tmp/donut"}},
		activeProducer: "donut",
	}
	c := &coordinator{e: e}
	if !c.producerSwapUnavailable("producer-swap") {
		t.Fatal("producer-swap was accepted with only the active producer configured")
	}
	if c.producerSwapUnavailable("producer") {
		t.Fatal("a source edit of the active producer was treated as an impossible swap")
	}
}

func writeProducerModuleConfig(t *testing.T, name, input string) string {
	t.Helper()
	dir := t.TempDir()
	body, err := json.Marshal([]map[string]any{{
		"name": name, "build": "true", "is_local": true,
		"parameters": []map[string]any{{"name": input, "type": "string", "required": true}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestRotationAgentTypeFollowsProducer(t *testing.T) {
	e := &evolver{
		cfg: EvolveConfig{
			AgentType: "windows_executable",
			ProducerDirs: map[string]string{
				"crystal_pack": writeProducerModuleConfig(t, "crystal_pack", "dll"),
				"donut":        writeProducerModuleConfig(t, "donut", "input"),
			},
		},
		activeProducer: "crystal_pack",
	}
	if got := e.rotationAgentType(); got != "windows_dll" {
		t.Fatalf("crystal_pack rotation type = %q, want windows_dll", got)
	}
	e.activeProducer = "donut"
	if got := e.rotationAgentType(); got != "windows_executable" {
		t.Fatalf("donut rotation type = %q, want windows_executable", got)
	}
	e.cfg.AgentType = "auto"
	if got := e.rotationAgentType(); got != "windows_dll" {
		t.Fatalf("auto rotation type = %q, want windows_dll", got)
	}
	e.cfg.AgentType = "windows_dll"
	if got := e.rotationAgentType(); got != "windows_dll" {
		t.Fatalf("dll rotation type = %q, want windows_dll", got)
	}
}

// failingEditorProvider returns a valid plan but fails every editor call, like
// a terminal provider rejection. The coordinator must stop after its
// infrastructure budget instead of retrying the same plan until the plan cap.
type failingEditorProvider struct {
	planner     string
	editorCalls int
}

func (p *failingEditorProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	role := workerRole(req)
	return func(yield func(llm.StreamEvent, error) bool) {
		if role == "editor" {
			p.editorCalls++
			yield(llm.StreamEvent{}, errors.New("provider unavailable"))
			return
		}
		emitScriptedMessage(yield, llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
			llm.TextBlock(p.planner),
		}})
	}
}

func (p *failingEditorProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, nil
}

func TestEditorInfrastructureFailuresStopTheLoop(t *testing.T) {
	moduleDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(moduleDir, "loader.c"), []byte("int f(void){return 0;}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	provider := &failingEditorProvider{planner: `{"action":"test","mechanism":"other","prediction":"x","editor_brief":"y"}`}
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop", Module: "loader_windows", ModuleDir: moduleDir,
			StoreRoot: t.TempDir(), Iterations: 5, Turns: 4,
			RetryBase: time.Millisecond, EditorTimeout: time.Hour,
			ToolIdleTimeout: time.Hour, SessionTimeout: time.Hour,
		},
		roots: mustRoots(t, moduleDir), logf: func(logging.Class, string, ...any) {},
	}
	c := newCoordinator(e, provider, "scripted", "")
	final, err := c.run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if summary := answerString(final, "summary"); !strings.Contains(summary, "editor worker") {
		t.Fatalf("final summary = %q", summary)
	}
	if c.plans > 6 {
		t.Fatalf("coordinator plans = %d; the infrastructure budget did not stop the retry loop", c.plans)
	}
	// Three editor steps, each retried by the session budget.
	if provider.editorCalls > 20 {
		t.Fatalf("editor model calls = %d; the retry budget was reset", provider.editorCalls)
	}
}

func TestRetainedStateBriefNamesTheKeptSource(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	res, err := db.db.Exec(`INSERT INTO payloads(payload_key, sha256, module, table_name)
		VALUES('sha256:kept', 'kept', 'loader_windows', 'payload_kept')`)
	if err != nil {
		t.Fatal(err)
	}
	payloadID, _ := res.LastInsertId()
	if err := db.SaveEdit(ctx, EditRecord{
		LoopID: "loop-kept", Iteration: 9, Module: "loader_windows", File: "build.sh",
		Old: "raw", New: "b64", Reason: "base64 container lowers .rdata entropy", Kind: EditKindModel,
		PayloadID: payloadID,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.Exec(`UPDATE loop_edits SET next_payload_id = ? WHERE loop_id = 'loop-kept'`, payloadID); err != nil {
		t.Fatal(err)
	}
	summary, _ := json.Marshal(cycleSummary{
		Execution: executionBlocked, MLScore: 0.627, Mechanism: "producer", Technique: "packed-payload-entropy",
	})
	kept := &Cycle{ID: 9, Iteration: 9, PayloadKey: "sha256:kept", Summary: string(summary), Execution: executionBlocked}
	e := &evolver{
		cfg:              EvolveConfig{LoopID: "loop-kept", Stages: []string{"edr"}},
		db:               db,
		logf:             func(logging.Class, string, ...any) {},
		bestEDR:          kept,
		bestEDRScore:     0.627,
		retainedBaseline: kept,
	}
	c := newCoordinator(e, &roleScriptProvider{}, "scripted", "")
	brief := c.retainedStateBrief()
	for _, want := range []string{"Retained source", "best endpoint source", "cycle 9", "0.627", "build.sh", "entropy"} {
		if !strings.Contains(brief, want) {
			t.Fatalf("brief is missing %q:\n%s", want, brief)
		}
	}
}

func TestSanitizeCandidateDiagnosisForgetsContaminatedAgent(t *testing.T) {
	t.Run("reported online", func(t *testing.T) {
		verify := &stubVerifyOps{offline: true}
		e := &evolver{
			cfg:               EvolveConfig{Verify: verify},
			logf:              func(logging.Class, string, ...any) {},
			expectedAgentUUID: "contaminated-uuid-1",
		}
		c := newCoordinator(e, &roleScriptProvider{}, "scripted", "")
		diag := debugDiagnosis{Cause: "pre-execution AV block", AgentOnlineAfter: true}
		c.sanitizeCandidateDiagnosis(context.Background(), &diag)
		if diag.AgentOnlineAfter {
			t.Fatal("AgentOnlineAfter should be cleared on candidate debugger passes")
		}
		if len(verify.forgetCalls) != 1 || verify.forgetCalls[0] != "contaminated-uuid-1" {
			t.Fatalf("forgetCalls = %v, want [contaminated-uuid-1]", verify.forgetCalls)
		}
		if _, used := e.testedAgentUUIDs.Load("contaminated-uuid-1"); !used {
			t.Fatal("expected contaminated UUID to be marked used")
		}
	})

	t.Run("observed online on C2", func(t *testing.T) {
		verify := &stubVerifyOps{offline: false}
		e := &evolver{
			cfg:               EvolveConfig{Verify: verify},
			logf:              func(logging.Class, string, ...any) {},
			expectedAgentUUID: "contaminated-uuid-2",
		}
		c := newCoordinator(e, &roleScriptProvider{}, "scripted", "")
		diag := debugDiagnosis{Cause: "pre-execution AV block", AgentOnlineAfter: false}
		c.sanitizeCandidateDiagnosis(context.Background(), &diag)
		if diag.AgentOnlineAfter {
			t.Fatal("AgentOnlineAfter should remain false")
		}
		if len(verify.forgetCalls) != 1 || verify.forgetCalls[0] != "contaminated-uuid-2" {
			t.Fatalf("forgetCalls = %v, want [contaminated-uuid-2]", verify.forgetCalls)
		}
		if _, used := e.testedAgentUUIDs.Load("contaminated-uuid-2"); !used {
			t.Fatal("expected contaminated UUID to be marked used")
		}
	})

	t.Run("clean offline pass", func(t *testing.T) {
		verify := &stubVerifyOps{offline: true}
		e := &evolver{
			cfg:               EvolveConfig{Verify: verify},
			logf:              func(logging.Class, string, ...any) {},
			expectedAgentUUID: "clean-uuid",
		}
		c := newCoordinator(e, &roleScriptProvider{}, "scripted", "")
		diag := debugDiagnosis{Cause: "missing dll", AgentOnlineAfter: false}
		c.sanitizeCandidateDiagnosis(context.Background(), &diag)
		if len(verify.forgetCalls) != 0 {
			t.Fatalf("unexpected forgetCalls = %v", verify.forgetCalls)
		}
		if _, used := e.testedAgentUUIDs.Load("clean-uuid"); used {
			t.Fatal("clean UUID should not be marked used")
		}
	})
}

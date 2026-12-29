package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"

	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

// --- evolve_attempt_test.go ---
func TestLoadAttemptStateCarriesPriorAttempt(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	res, err := db.SQL().Exec(`INSERT INTO payloads(payload_key, sha256, module, table_name)
		VALUES('sha256:prior', 'prior', 'loader_windows', 'payload_prior')`)
	if err != nil {
		t.Fatal(err)
	}
	payloadID, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	for _, cycle := range []Cycle{
		{LoopID: "loop", Iteration: 1, PayloadID: payloadID, Execution: executionVerified, Executed: true},
		{LoopID: "loop", Iteration: 2, PayloadID: payloadID, Execution: executionOffline},
		{LoopID: "loop-r1", Iteration: 1, PayloadID: payloadID, Execution: executionVerified, Executed: true},
	} {
		if _, err := db.SaveCycle(ctx, cycle); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.SQL().Exec(`INSERT INTO loop_results(loop_id, answer, report, created_at)
		VALUES('loop', '{"summary":"prior summary","residual":["prior residual"],"source_tree_hash":"sha256:old","expected_agent_uuid":"uuid-prior"}', '', 1000)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SQL().Exec(`INSERT INTO loop_edits(loop_id, iteration, payload_id, module, file, old, new, reason, created_at)
		VALUES('loop', 3, ?, 'loader_windows', 'build.sh', 'a', 'b', 'revert to payload sha256:prior', 2000)`, payloadID); err != nil {
		t.Fatal(err)
	}

	e := &evolver{
		cfg:        EvolveConfig{LoopID: "loop-r2", BaseLoopID: "loop", Attempt: 2, Iterations: 20, Module: "loader_windows"},
		db:         db,
		baseLoopID: "loop",
		attempt:    2,
		logf:       func(class logging.Class, format string, args ...any) {},
		roots:      newSingleRoot(t.TempDir()),
	}
	if err := e.loadAttemptState(ctx); err != nil {
		t.Fatal(err)
	}
	if e.globalUsed != 3 {
		t.Fatalf("globalUsed = %d, want 3", e.globalUsed)
	}
	if e.priorLastGood == nil || e.priorLastGood.LoopID != "loop-r1" {
		t.Fatalf("priorLastGood = %+v, want last verified r1 cycle", e.priorLastGood)
	}
	if e.lastExecuting != e.priorLastGood {
		t.Fatalf("resumed baseline = %+v, want prior last good", e.lastExecuting)
	}
	if got := answerString(e.priorAnswer, "summary"); got != "prior summary" {
		t.Fatalf("prior summary = %q", got)
	}
	if len(e.pendingEdits) != 1 || e.pendingEdits[0].File != "build.sh" {
		t.Fatalf("pending edits = %+v", e.pendingEdits)
	}
	if _, ok := e.testedAgentUUIDs.Load("uuid-prior"); !ok {
		t.Fatal("prior expected agent UUID was not seeded")
	}

	dossier := e.dossier()
	for _, want := range []string{
		"logical loop: loop; attempt 2 (r2)",
		"rounds used: 3 of 20 global",
		"prior attempt summary: prior summary",
		"pending revert: loader_windows/build.sh",
		"attempt 1 cycle 2 (global 2)",
	} {
		if !strings.Contains(dossier, want) {
			t.Fatalf("dossier missing %q:\n%s", want, dossier)
		}
	}
}

func TestSourceTreeHashTracksEditableSource(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "loader.c")
	if err := os.WriteFile(source, []byte("int main(void){return 0;}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := &evolver{roots: newSingleRoot(dir)}
	first := e.computeSourceTreeHash()
	if !strings.HasPrefix(first, "sha256:") {
		t.Fatalf("hash = %q", first)
	}
	if err := os.WriteFile(source, []byte("int main(void){return 1;}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	second := e.computeSourceTreeHash()
	if second == first {
		t.Fatalf("hash did not change after source edit: %q", first)
	}
}

// --- evolve_coordinator_test.go ---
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
	defer func() { _ = db.Close() }()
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
	if planner["BuildPayload"] || planner["BuildBeacon"] {
		t.Fatal("planner has a stage builder")
	}
	for _, want := range []string{"SourceRead", "TelemetryQuery", "AgentStatus", "KnowledgeSearch", "KnowledgeRead"} {
		if !planner[want] {
			t.Fatalf("planner is missing %s", want)
		}
	}
	for _, forbidden := range []string{"EditSource", "DetectionCycle", "BuildShellcode", "GuestSSH", "GuestSFTP", "RunModule"} {
		if planner[forbidden] {
			t.Fatalf("planner has mutation or guest tool %s", forbidden)
		}
	}

	editor := names(roleEditor)
	for _, want := range []string{"EditSource", "RoundEvaluate", "BuildShellcode", "BuildPayload", "RevertToPayload", "SourceRead"} {
		if !editor[want] {
			t.Fatalf("editor is missing %s", want)
		}
	}
	for _, forbidden := range []string{"GuestSSH", "GuestSFTP", "RunModule", "AgentStatus"} {
		if editor[forbidden] {
			t.Fatalf("editor has debugger tool %s", forbidden)
		}
	}

	debugger := names(roleDebugger)
	for _, want := range []string{"GuestSSH", "GuestSFTP", "AgentStatus", "RunModule", "CleanupAgent", "SourceRead"} {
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
	defer func() { _ = db.Close() }()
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
	text, err := c.RunSession(context.Background(), roleEditor, "edit now", func(reason string) string {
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

type slowToolThenAnswerProvider struct {
	toolName    string
	input       string
	answer      string
	toolTurns   int
	failAfter   int
	failErr     error
	turn        int
	failedCount int
}

func (p *slowToolThenAnswerProvider) Complete(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "end_turn", llm.Usage{}, nil
}

func (p *slowToolThenAnswerProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.turn++
	turn := p.turn
	toolTurns := p.toolTurns
	if toolTurns <= 0 {
		toolTurns = 1
	}
	return func(yield func(llm.StreamEvent, error) bool) {
		if turn <= toolTurns {
			emitScriptedMessage(yield, llm.Message{
				Role: llm.RoleAssistant,
				Content: []llm.ContentBlock{{
					Type:  llm.BlockToolUse,
					ID:    fmt.Sprintf("call-%d", turn),
					Name:  p.toolName,
					Input: json.RawMessage(p.input),
				}},
			})
			return
		}
		if p.failErr != nil && p.failAfter > 0 && turn == toolTurns+1 && p.failedCount == 0 {
			p.failedCount++
			yield(llm.StreamEvent{}, p.failErr)
			return
		}
		emitScriptedMessage(yield, llm.Message{
			Role:    llm.RoleAssistant,
			Content: []llm.ContentBlock{{Type: llm.BlockText, Text: p.answer}},
		})
	}
}

func TestEditorDecisionWindowSuspendsDuringActiveTool(t *testing.T) {
	moduleDir := t.TempDir()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	roots, err := newSourceRoots("loader_windows", sourceRoot{Name: "loader_windows", Dir: moduleDir, Writable: true})
	if err != nil {
		t.Fatal(err)
	}
	shellcodePath := filepath.Join(t.TempDir(), "agent.bin")
	if err := os.WriteFile(shellcodePath, make([]byte, 128*1024), 0o600); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(t.TempDir(), "payload.bin")
	if err := os.WriteFile(outPath, make([]byte, 256*1024), 0o600); err != nil {
		t.Fatal(err)
	}
	var buildCompleted bool
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop-editor-tool-suspend", Module: "loader_windows", ModuleDir: moduleDir,
			Shellcode: shellcodePath,
			StoreRoot: t.TempDir(), Turns: 4, EditorTimeout: 150 * time.Millisecond,
			ToolIdleTimeout: time.Hour, SessionTimeout: time.Hour,
			Build: func(_ string, _ map[string]string) (string, error) {
				time.Sleep(350 * time.Millisecond)
				buildCompleted = true
				return fmt.Sprintf("[+] generated payload: %s (%d bytes)\n", outPath, 256*1024), nil
			},
		},
		db: db, roots: roots, logf: func(logging.Class, string, ...any) {},
	}
	// Mark a cycle complete so the editor stop hook lets the post-tool answer finish.
	e.sessionCycles.Store(1)
	provider := &slowToolThenAnswerProvider{
		toolName: "BuildPayload",
		input:    `{}`,
		answer:   `{"status":"done"}`,
	}
	c := newCoordinator(e, provider, "scripted", "")
	var reasons []string
	text, err := c.RunSession(context.Background(), roleEditor, "build and finish", func(reason string) string {
		reasons = append(reasons, reason)
		return "retry"
	})
	if !buildCompleted {
		t.Fatal("active editor tool did not complete")
	}
	if err != nil || text != `{"status":"done"}` {
		t.Fatalf("RunSession = %q err=%v", text, err)
	}
	if len(reasons) != 0 {
		t.Fatalf("editor decision window fired despite active tool suspension: reasons=%v", reasons)
	}
}

func TestEditorDecisionWindowExcludesSubTickToolTime(t *testing.T) {
	moduleDir := t.TempDir()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	roots, err := newSourceRoots("loader_windows", sourceRoot{Name: "loader_windows", Dir: moduleDir, Writable: true})
	if err != nil {
		t.Fatal(err)
	}
	shellcodePath := filepath.Join(t.TempDir(), "agent.bin")
	if err := os.WriteFile(shellcodePath, make([]byte, 128*1024), 0o600); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(t.TempDir(), "payload.bin")
	if err := os.WriteFile(outPath, make([]byte, 256*1024), 0o600); err != nil {
		t.Fatal(err)
	}
	// EditorTimeout=180ms yields a 90ms Watchdog tick; 5 consecutive 55ms tools
	// total 275ms (> EditorTimeout) while each individual tool is shorter than the
	// tick. Exact tool-busy accounting must not fire the decision window.
	buildCalls := 0
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop-editor-subtick", Module: "loader_windows", ModuleDir: moduleDir,
			Shellcode: shellcodePath,
			StoreRoot: t.TempDir(), Turns: 8, EditorTimeout: 180 * time.Millisecond,
			ToolIdleTimeout: time.Hour, SessionTimeout: time.Hour,
			Build: func(_ string, _ map[string]string) (string, error) {
				buildCalls++
				time.Sleep(55 * time.Millisecond)
				return fmt.Sprintf("[+] generated payload: %s (%d bytes)\n", outPath, 256*1024), nil
			},
		},
		db: db, roots: roots, logf: func(logging.Class, string, ...any) {},
	}
	e.sessionCycles.Store(1)
	provider := &slowToolThenAnswerProvider{
		toolName:  "BuildPayload",
		input:     `{}`,
		toolTurns: 5,
		answer:    `{"status":"done"}`,
	}
	c := newCoordinator(e, provider, "scripted", "")
	var reasons []string
	text, err := c.RunSession(context.Background(), roleEditor, "five builds", func(reason string) string {
		reasons = append(reasons, reason)
		return "retry"
	})
	if err != nil || text != `{"status":"done"}` {
		t.Fatalf("RunSession = %q err=%v", text, err)
	}
	if buildCalls != 5 {
		t.Fatalf("buildCalls = %d, want 5", buildCalls)
	}
	if len(reasons) != 0 {
		t.Fatalf("editor decision window fired on sub-tick tool time: reasons=%v", reasons)
	}
}

func TestEditorDecisionWindowPreservesBusyTimeAcrossProviderRetry(t *testing.T) {
	moduleDir := t.TempDir()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	roots, err := newSourceRoots("loader_windows", sourceRoot{Name: "loader_windows", Dir: moduleDir, Writable: true})
	if err != nil {
		t.Fatal(err)
	}
	shellcodePath := filepath.Join(t.TempDir(), "agent.bin")
	if err := os.WriteFile(shellcodePath, make([]byte, 128*1024), 0o600); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(t.TempDir(), "payload.bin")
	if err := os.WriteFile(outPath, make([]byte, 256*1024), 0o600); err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop-editor-provider-retry", Module: "loader_windows", ModuleDir: moduleDir,
			Shellcode: shellcodePath, RetryBase: time.Millisecond,
			StoreRoot: t.TempDir(), Turns: 6, EditorTimeout: 200 * time.Millisecond,
			ToolIdleTimeout: time.Hour, SessionTimeout: time.Hour,
			Build: func(_ string, _ map[string]string) (string, error) {
				time.Sleep(320 * time.Millisecond)
				return fmt.Sprintf("[+] generated payload: %s (%d bytes)\n", outPath, 256*1024), nil
			},
		},
		db: db, roots: roots, logf: func(logging.Class, string, ...any) {},
	}
	e.sessionCycles.Store(1)
	provider := &slowToolThenAnswerProvider{
		toolName:  "BuildPayload",
		input:     `{}`,
		toolTurns: 1,
		failAfter: 1,
		failErr:   errors.New("transient provider error"),
		answer:    `{"status":"recovered"}`,
	}
	c := newCoordinator(e, provider, "scripted", "")
	var reasons []string
	text, err := c.RunSession(context.Background(), roleEditor, "build then recover", func(reason string) string {
		reasons = append(reasons, reason)
		return "continue"
	})
	if err != nil || text != `{"status":"recovered"}` {
		t.Fatalf("RunSession = %q err=%v", text, err)
	}
	if len(reasons) != 1 || reasons[0] != "provider" {
		t.Fatalf("resume reasons = %v, want [provider] without premature session expiry", reasons)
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
		"":          debuggerPolicyCandidate,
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
	if !c.ProducerSwapUnavailable("producer-swap") {
		t.Fatal("producer-swap was accepted with only the active producer configured")
	}
	if c.ProducerSwapUnavailable("producer") {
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
	provider := &failingEditorProvider{planner: `{"action":"test","mechanism":"other","technique":"x","prediction":"x","editor_brief":"y"}`}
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
	final, err := c.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if summary := answerString(final, "summary"); !strings.Contains(summary, "editor worker") {
		t.Fatalf("final summary = %q", summary)
	}
	if c.Plans > 6 {
		t.Fatalf("coordinator plans = %d; the infrastructure budget did not stop the retry loop", c.Plans)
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
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	res, err := db.SQL().Exec(`INSERT INTO payloads(payload_key, sha256, module, table_name)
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
	if _, err := db.SQL().Exec(`UPDATE loop_edits SET next_payload_id = ? WHERE loop_id = 'loop-kept'`, payloadID); err != nil {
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
	brief := c.RetainedStateBrief()
	for _, want := range []string{"Retained source", "best endpoint source", "cycle 9", "0.627", "build.sh", "entropy"} {
		if !strings.Contains(brief, want) {
			t.Fatalf("brief is missing %q:\n%s", want, brief)
		}
	}
}

func TestSanitizeCandidateDiagnosisForgetsContaminatedAgent(t *testing.T) {
	cases := []struct {
		name           string
		uuid           string
		offline        bool
		reportedOnline bool
		wantForget     []string
		wantUsed       bool
	}{
		{
			name:           "reported online",
			uuid:           "contaminated-uuid-1",
			offline:        true,
			reportedOnline: true,
			wantForget:     []string{"contaminated-uuid-1"},
			wantUsed:       true,
		},
		{
			name:           "observed online on C2",
			uuid:           "contaminated-uuid-2",
			offline:        false,
			reportedOnline: false,
			wantForget:     []string{"contaminated-uuid-2"},
			wantUsed:       true,
		},
		{
			name:           "clean offline pass",
			uuid:           "clean-uuid",
			offline:        true,
			reportedOnline: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			verify := &stubVerifyOps{offline: tc.offline}
			e := &evolver{
				cfg:               EvolveConfig{Verify: verify},
				logf:              func(logging.Class, string, ...any) {},
				expectedAgentUUID: tc.uuid,
			}
			c := newCoordinator(e, &roleScriptProvider{}, "scripted", "")
			diag := debugDiagnosis{Cause: "pre-execution AV block", AgentOnlineAfter: tc.reportedOnline}
			c.SanitizeCandidateDiagnosis(t.Context(), &diag)
			if diag.AgentOnlineAfter {
				t.Fatal("AgentOnlineAfter should be false on candidate debugger passes")
			}
			if !slices.Equal(verify.forgetCalls, tc.wantForget) {
				t.Fatalf("forgetCalls = %v, want %v", verify.forgetCalls, tc.wantForget)
			}
			_, used := e.testedAgentUUIDs.Load(tc.uuid)
			if used != tc.wantUsed {
				t.Fatalf("testedAgentUUIDs[%q] = %v, want %v", tc.uuid, used, tc.wantUsed)
			}
		})
	}
}

// --- evolve_partial_test.go ---
func TestPersistPartialReport(t *testing.T) {
	store := t.TempDir()
	db, err := OpenTelemetryDB(filepath.Join(store, "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	e := &evolver{
		cfg:        EvolveConfig{LoopID: "loop", StoreRoot: store},
		db:         db,
		baseLoopID: "loop",
		attempt:    1,
		lastAnswer: map[string]any{"summary": "partial summary"},
		cycles: []Cycle{{
			LoopID: "loop", Iteration: 1, PayloadID: 1,
			Summary: `{"mechanism":"self-load"}`,
		}},
		logf: func(logging.Class, string, ...any) {},
	}
	e.persistPartial()
	report, err := os.ReadFile(filepath.Join(store, "reports", "loop.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(report), "partial summary") {
		t.Fatalf("partial report = %s", report)
	}
	var answer string
	if err := db.SQL().QueryRow(`SELECT answer FROM loop_results WHERE loop_id = 'loop'`).Scan(&answer); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(answer, "partial summary") {
		t.Fatalf("stored answer = %s", answer)
	}
}

func TestStableTelemetryViews(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	res, err := db.SQL().Exec(`INSERT INTO payloads(payload_key, sha256, module, table_name)
		VALUES('sha256:view', 'view', 'loader_windows', 'payload_view_rows')`)
	if err != nil {
		t.Fatal(err)
	}
	payloadID, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.SQL().Exec(`INSERT INTO loop_cycles(loop_id, iteration, payload_id, run_id)
		VALUES('loop', 1, ?, 'run')`, payloadID); err != nil {
		t.Fatal(err)
	}
	var key string
	var traceID int64
	if err := db.SQL().QueryRow(`SELECT payload_key, COALESCE(trace_id, 0) FROM cycle_history WHERE loop_id = 'loop'`).
		Scan(&key, &traceID); err != nil {
		t.Fatal(err)
	}
	if key != "sha256:view" || traceID != 0 {
		t.Fatalf("cycle_history = %q %d", key, traceID)
	}
	if err := db.SQL().QueryRow(`SELECT payload_key FROM payload_view WHERE payload_id = ?`, payloadID).Scan(&key); err != nil {
		t.Fatal(err)
	}
	if key != "sha256:view" {
		t.Fatalf("payload_view = %q", key)
	}
}

// --- evolve_regression_test.go ---
func TestMechanismCatalogIsGeneral(t *testing.T) {
	brief := mechanismCatalogBrief()
	for _, mechanism := range []string{"self-load", "section-map", "producer", "producer-swap", "static-hygiene"} {
		if !strings.Contains(brief, mechanism) {
			t.Errorf("mechanism catalog is missing %s", mechanism)
		}
	}
	e := &evolver{}
	if got := e.mechanismBrief("producer"); !strings.Contains(got, "Selected mechanism: producer") {
		t.Fatalf("mechanismBrief = %q", got)
	}
}

func TestMechanismCatalogFiltersByPlatform(t *testing.T) {
	linux := mechanismCatalogBriefFor(platformLinux)
	for _, want := range []string{"stager", "agent", "producer", "build-flags", "static-hygiene"} {
		if !strings.Contains(linux, want) {
			t.Errorf("Linux mechanism catalog missing %s: %s", want, linux)
		}
	}
	for _, unwanted := range []string{"self-load", "module-stomp", "remote-apc"} {
		if strings.Contains(linux, unwanted) {
			t.Errorf("Linux mechanism catalog contains Windows mechanism %s", unwanted)
		}
	}
	windows := mechanismCatalogBriefFor(platformWindows)
	if strings.Contains(windows, "stager") || !strings.Contains(windows, "self-load") {
		t.Errorf("Windows mechanism catalog = %s", windows)
	}
}

func TestKnowledgeQueryUsesChampionFindings(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	if err := db.SetChampion(ctx, ChampionState{
		LoopID: "loop", CommitSHA: "abc",
		Findings: []string{"high .rdata", "medium analyzer/dynamic/hsb", "medium callstack private memory"},
	}); err != nil {
		t.Fatal(err)
	}
	e := &evolver{cfg: EvolveConfig{LoopID: "loop"}, db: db}
	got := e.knowledgeQuery("section-map")
	if !strings.Contains(got, ".rdata") || !strings.Contains(got, "section-map") {
		t.Fatalf("knowledgeQuery = %q", got)
	}
	if strings.Contains(got, "analyzer/") {
		t.Fatalf("knowledgeQuery kept an analyzer rule: %q", got)
	}
}

func TestMethodologySearch(t *testing.T) {
	cases := map[string]string{
		"offline baseline execution":         "methodology/offline-after-baseline",
		"rededr hook instrumentation":        "methodology/instrumentation-changed",
		"rdata entropy packed":               "methodology/packed-payload-entropy",
		"agent dll producer":                 "methodology/producer-agent-compatibility",
		"rededr loadlibrary deadlock":        "methodology/sandbox-rededr-hook-deadlock",
		"module stomp":                       "methodology/mechanism-module-stomp",
		"glibc dynload compatibility":        "methodology/linux-glibc-dynload",
		"host.containers.internal podman c2": "methodology/container-host-dns",
	}
	for query, want := range cases {
		hits := methodologySearch(query, 5)
		found := false
		for _, hit := range hits {
			if hit.DocRef == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("methodologySearch(%q) did not return %s: %+v", query, want, hits)
		}
	}
}

func TestMethodologyFiltersMechanismsByPlatform(t *testing.T) {
	for _, hit := range methodologySearchFor("section-map NtCreateSection file section", 10, platformLinux) {
		if hit.DocRef == "methodology/mechanism-section-map" {
			t.Fatalf("Linux search returned a Windows mechanism: %+v", hit)
		}
	}
	if _, ok := methodologyDocFor("methodology/mechanism-section-map", platformLinux); ok {
		t.Fatal("Linux read returned a Windows mechanism")
	}
	if _, ok := methodologyDocFor("methodology/mechanism-section-map", platformWindows); !ok {
		t.Fatal("Windows read lost its section-map mechanism")
	}
	if _, ok := methodologyDocFor("methodology/mechanism-stager", platformLinux); !ok {
		t.Fatal("Linux read lost its stager mechanism")
	}
	if _, ok := methodologyDocFor("methodology/mechanism-stager", platformWindows); ok {
		t.Fatal("Windows read returned a Linux-only mechanism")
	}
}

func TestMethodologyReadAndSearchWithoutCache(t *testing.T) {
	e := &evolver{}
	result, err := e.knowledgeSearchTool().Call(context.Background(), []byte(`{"query":"offline baseline"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError || !strings.Contains(result.Flatten(), "methodology/offline-after-baseline") {
		t.Fatalf("KnowledgeSearch without an external cache = %s", result.Flatten())
	}
	result, err = e.knowledgeReadTool().Call(context.Background(), []byte(`{"document_ref":"methodology/offline-after-baseline"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError || !strings.Contains(result.Flatten(), "loader-start") {
		t.Fatalf("KnowledgeRead methodology = %s", result.Flatten())
	}
}

func TestFinalPayloadVerifiedTreatsLiveCheckInAsHealthy(t *testing.T) {
	cases := []struct {
		output      string
		err         error
		payloadSeen bool
		want        bool
	}{
		{"whoami output", nil, false, true},
		{"", nil, true, true},
		{"", errors.New("verification BOF killed by the sandbox"), true, true},
		{"", errors.New("agent did not come online"), false, false},
		{"", nil, false, false},
	}
	for _, tc := range cases {
		if got := finalPayloadVerified(tc.output, tc.err, tc.payloadSeen); got != tc.want {
			t.Errorf("finalPayloadVerified(%q, %v, %v) = %v, want %v", tc.output, tc.err, tc.payloadSeen, got, tc.want)
		}
	}
}

func TestFindingRegressionPrefersMediumReduction(t *testing.T) {
	base := findingCounts{
		High: 1, Medium: 16, Static: 0, Total: 39,
		DetectionHigh: 1, DetectionMedium: 16, StableTotal: 39,
	}
	cases := []struct {
		name    string
		current findingCounts
		want    bool
	}{
		{"medium reduction with more low findings", findingCounts{High: 1, Medium: 15, Static: 0, Total: 60, DetectionHigh: 1, DetectionMedium: 15, StableTotal: 60}, false},
		// One design produced 12, 12, 15, and 17 detection mediums across four
		// verified runs, so a one- or two-finding move is drift, not an effect.
		{"one medium more is inside the noise band", findingCounts{High: 1, Medium: 17, Static: 0, Total: 39, DetectionHigh: 1, DetectionMedium: 17, StableTotal: 39}, false},
		{"two mediums more is inside the noise band", findingCounts{High: 1, Medium: 18, Static: 0, Total: 41, DetectionHigh: 1, DetectionMedium: 18, StableTotal: 41}, false},
		{"six mediums more exceeds the noise band", findingCounts{High: 1, Medium: 22, Static: 0, Total: 45, DetectionHigh: 1, DetectionMedium: 22, StableTotal: 45}, true},
		{"equal medium and more total is inside the band", findingCounts{High: 1, Medium: 16, Static: 0, Total: 40, DetectionHigh: 1, DetectionMedium: 16, StableTotal: 40}, false},
		{"equal medium and equal total", findingCounts{High: 1, Medium: 16, Static: 0, Total: 39, DetectionHigh: 1, DetectionMedium: 16, StableTotal: 39}, false},
		{"context medium increase is not progress", findingCounts{High: 1, Medium: 20, Static: 0, Total: 45, DetectionHigh: 1, DetectionMedium: 16, StableTotal: 39}, false},
		{"new static high signature", findingCounts{High: 2, Medium: 0, Static: 1, Total: 0, DetectionHigh: 1, HygieneHigh: 1, HygieneStatic: 1, StableTotal: 2}, true},
		// A removed high outranks a medium increase, as it did in the run this
		// band was calibrated from: hygiene high 1 -> 0 with two new mediums.
		{"removed high outweighs two new mediums", findingCounts{High: 0, Medium: 18, Static: 0, Total: 27, DetectionHigh: 0, DetectionMedium: 18, StableTotal: 18}, false},
		{"new high is a regression even with fewer mediums", findingCounts{High: 2, Medium: 10, Static: 0, Total: 20, DetectionHigh: 2, DetectionMedium: 10, StableTotal: 20}, true},
		{"new static signature is a regression", findingCounts{High: 1, Medium: 16, Static: 1, Total: 40, DetectionHigh: 1, DetectionMedium: 16, StableTotal: 40}, true},
	}
	for _, tc := range cases {
		if got := findingRegression(base, tc.current); got != tc.want {
			t.Errorf("%s: findingRegression = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestVerdictChangeDecidesRegression(t *testing.T) {
	// The real loop-20261122-124851 shape: cycle 20 carried one Defender
	// verdict (also counted as a detection high) with fewer mediums; cycle 21
	// removed the verdict and gained six detection mediums.
	withVerdict := findingCounts{
		High: 1, Medium: 9, Static: 0, Total: 12,
		DetectionHigh: 1, DetectionMedium: 6, HygieneMedium: 3, StableTotal: 11,
		Verdicts: 1,
	}
	withoutVerdict := findingCounts{
		High: 0, Medium: 16, Static: 0, Total: 18,
		DetectionHigh: 0, DetectionMedium: 12, HygieneMedium: 3, StableTotal: 16,
	}
	if findingRegression(withVerdict, withoutVerdict) {
		t.Fatal("removing a verdict was treated as a regression because the medium count rose")
	}
	if !findingRegression(withoutVerdict, withVerdict) {
		t.Fatal("gaining a verdict was not a regression")
	}
	// A new detection high still wins over a removed verdict.
	newHigh := withoutVerdict
	newHigh.High = 2
	newHigh.DetectionHigh = 2
	if !findingRegression(withVerdict, newHigh) {
		t.Fatal("a new detection high was accepted because the verdict count fell")
	}
}

func TestRegionFindingKeyIgnoresBaseAddress(t *testing.T) {
	previous := Finding{
		Rule: "moneta/abnormal-private-executable-memory", Severity: "medium",
		Indicator:  "0x00000223b9db0000:0x62000 Abnormal private executable memory",
		Owner:      "loader outer PICO",
		RegionBase: "223b9db0000", RegionSize: 0x62000,
	}
	current := previous
	current.Indicator = "0x000002bbb11f0000:0x62000 Abnormal private executable memory"
	current.RegionBase = "2bbb11f0000"

	if findingKey(previous) != findingKey(current) {
		t.Fatalf("same region at a new base changed identity:\n previous=%q\n current =%q",
			findingKey(previous), findingKey(current))
	}
	// A different owner or size class is a different region.
	other := current
	other.Owner = "producer inner PICO"
	if findingKey(previous) == findingKey(other) {
		t.Fatal("a region with a different owner kept the same identity")
	}
	other = current
	other.RegionSize = 0x46000
	if findingKey(previous) == findingKey(other) {
		t.Fatal("a region with a different size class kept the same identity")
	}
	// An unattributed finding keeps its literal identity, so a static rule
	// still compares by indicator.
	static := Finding{Rule: "pe/entropy", Indicator: ".rdata"}
	if findingKey(static) != "pe/entropy|.rdata" {
		t.Fatalf("static key = %q", findingKey(static))
	}
}

// TestRegionSizeClassRoundsToPages keeps an unaligned committed size from
// splitting one region into two identities.
func TestRegionSizeClassRoundsToPages(t *testing.T) {
	if got := regionSizeClass(0x62000); got != 0x62000 {
		t.Fatalf("aligned size changed: 0x%x", got)
	}
	if got := regionSizeClass(0x62001); got != 0x63000 {
		t.Fatalf("unaligned size = 0x%x, want 0x63000", got)
	}
	if got := regionSizeClass(0); got != 0 {
		t.Fatalf("zero size = 0x%x", got)
	}
}

// TestGateKeepsRelabelledRegion pins the cycle 26/27 shape: the same producer
// region was reported by one analyzer as modified code and the medium count
// moved by one inside the band. A relabelled region is not a regression.
func TestGateKeepsRelabelledRegion(t *testing.T) {
	previous := findingCounts{
		High: 1, Medium: 7, Static: 2, Total: 16,
		DetectionHigh: 1, DetectionMedium: 7, HygieneMedium: 3, HygieneStatic: 2,
		StableTotal: 16,
		Keys:        keySet([]string{"moneta/modified-code|producer inner PICO|0x66000"}),
	}
	current := findingCounts{
		High: 1, Medium: 8, Static: 2, Total: 17,
		DetectionHigh: 1, DetectionMedium: 8, HygieneMedium: 3, HygieneStatic: 2,
		StableTotal: 17,
		Keys:        keySet([]string{"moneta/modified-code|loader outer PICO|0x65000"}),
	}
	if findingRegression(previous, current) {
		t.Fatal("a relabelled and resized region was judged on the count drift it caused")
	}
}

// TestGateTreatsNewRegionAsRegression keeps the identity check from making the
// gate blind: a region the baseline never had is a regression even when the
// weighted score moved by less than the noise band.
func TestGateTreatsNewRegionAsRegression(t *testing.T) {
	previous := findingCounts{
		High: 1, Medium: 7, Static: 2, Total: 16,
		DetectionHigh: 1, DetectionMedium: 7, HygieneMedium: 3, HygieneStatic: 2,
		StableTotal: 16,
		Keys:        keySet([]string{"moneta/abnormal-mapped-executable-memory|loader outer PICO|0x64000"}),
	}
	current := findingCounts{
		High: 1, Medium: 8, Static: 2, Total: 17,
		DetectionHigh: 1, DetectionMedium: 8, HygieneMedium: 3, HygieneStatic: 2,
		StableTotal: 17,
		Keys: keySet([]string{
			"moneta/abnormal-mapped-executable-memory|loader outer PICO|0x64000",
			"moneta/modified-code|producer inner PICO|0x66000",
		}),
	}
	if !findingRegression(previous, current) {
		t.Fatal("a new attributed region was accepted as drift")
	}
}

// TestGateSwappedRegionFallsBackToCounts keeps a swap from being decided by
// identity alone: replacing two regions with one is left to the weighted score.
func TestGateSwappedRegionFallsBackToCounts(t *testing.T) {
	previous := findingCounts{
		DetectionMedium: 7, HygieneMedium: 3, StableTotal: 12,
		Keys: keySet([]string{
			"moneta/abnormal-mapped-executable-memory|loader outer PICO|0x64000",
			"patriot/private-executable-memory|loader outer PICO|0x64000",
		}),
	}
	current := findingCounts{
		DetectionMedium: 13, HygieneMedium: 3, StableTotal: 16,
		Keys: keySet([]string{
			"moneta/abnormal-mapped-executable-memory|loader outer PICO|0x65000",
		}),
	}
	if !findingRegression(previous, current) {
		t.Fatal("a swap with six more mediums exceeded the band and must regress")
	}
	// The same swap with two fewer mediums is progress, not a regression.
	better := current
	better.DetectionMedium = 5
	if findingRegression(previous, better) {
		t.Fatal("a swap with fewer mediums was a regression")
	}
}

// TestGateWithoutIdentitiesKeepsCountBehaviour keeps a resumed loop from an
// older summary working: no persisted identities means the counts decide.
func TestGateWithoutIdentitiesKeepsCountBehaviour(t *testing.T) {
	previous := findingCounts{DetectionMedium: 7, StableTotal: 10}
	current := findingCounts{DetectionMedium: 8, StableTotal: 11}
	if findingRegression(previous, current) {
		t.Fatal("a one-medium drift without identities was a regression")
	}
	current.DetectionMedium = 13
	if !findingRegression(previous, current) {
		t.Fatal("a six-medium drift without identities was not a regression")
	}
}

// --- evolve_session_test.go ---
func TestResilientProviderRetriesEmptyResponse(t *testing.T) {
	next := &emptyThenTextProvider{text: `{"action":"stop","final":{"summary":"done"}}`}
	provider := newResilientProvider(next, func(logging.Class, string, ...any) {})
	var text strings.Builder
	for event, err := range provider.Stream(context.Background(), llm.CompletionRequest{}) {
		if err != nil {
			t.Fatal(err)
		}
		if event.Type == llm.SETextDelta {
			text.WriteString(event.Text)
		}
	}
	if next.calls != 2 {
		t.Fatalf("calls = %d, want 2 after an empty response", next.calls)
	}
	if !strings.Contains(text.String(), `"summary":"done"`) {
		t.Fatalf("text = %q", text.String())
	}
}

type emptyThenTextProvider struct {
	calls int
	text  string
}

func (p *emptyThenTextProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.calls++
	n := p.calls
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart}, nil) {
			return
		}
		if n > 1 {
			if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: p.text}, nil) {
				return
			}
			if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil) {
				return
			}
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p *emptyThenTextProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, nil
}

func TestStopHooksEnforceWorkerContracts(t *testing.T) {
	e := &evolver{logf: func(logging.Class, string, ...any) {}}
	ctx := context.Background()
	answer := func(text string) []llm.Message {
		return []llm.Message{{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(text)}}}
	}

	e.sessionCycles.Store(0)
	if prevent, blocking, _ := e.hooksFor(roleEditor).Stop(ctx, answer("done")); prevent || len(blocking) != 1 {
		t.Fatalf("editor stop without a cycle: prevent=%v blocking=%v", prevent, blocking)
	}
	// An unrecoverable RoundEvaluate block (undecided prior round or exhausted
	// budget) lets the editor exit immediately instead of looping.
	e.setEvaluateRejection("round 1 was measured but never decided", true)
	if _, blocking, _ := e.hooksFor(roleEditor).Stop(ctx, answer("done")); len(blocking) != 0 {
		t.Fatalf("editor stop after blocked RoundEvaluate was blocked: %v", blocking)
	}
	e.clearEvaluateRejection()
	// A fixable RoundEvaluate rejection nudges with the rejection reason up to
	// maxEvaluateStopNudges times, then allows the editor to stop.
	e.setEvaluateRejection("unassigned changed file: src/a.c", false)
	for i := range maxEvaluateStopNudges {
		_, blocking, _ := e.hooksFor(roleEditor).Stop(ctx, answer("done"))
		if len(blocking) != 1 || !strings.Contains(blocking[0], "unassigned changed file") {
			t.Fatalf("editor fixable rejection nudge %d = %v, want rejection reason", i+1, blocking)
		}
	}
	if _, blocking, _ := e.hooksFor(roleEditor).Stop(ctx, answer("done")); len(blocking) != 0 {
		t.Fatalf("editor stop after max fixable nudges was still blocked: %v", blocking)
	}
	e.clearEvaluateRejection()
	e.sessionCycles.Store(1)
	if prevent, blocking, _ := e.hooksFor(roleEditor).Stop(ctx, answer("done")); prevent || len(blocking) != 0 {
		t.Fatalf("editor stop after a cycle: prevent=%v blocking=%v", prevent, blocking)
	}

	if _, blocking, _ := e.hooksFor(rolePlanner).Stop(ctx, answer("not json")); len(blocking) != 1 {
		t.Fatalf("planner invalid JSON was not blocked: %v", blocking)
	}
	if _, blocking, _ := e.hooksFor(rolePlanner).Stop(ctx, answer(`{"action":"stop","final":{"summary":"x"}}`)); len(blocking) != 0 {
		t.Fatalf("valid planner JSON was blocked: %v", blocking)
	}

	// Planner stop must also block while an undecided round exists in SQLite.
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "stop-undecided.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	e.cfg.LoopID = "loop-stop-undecided"
	e.db = db
	if err := db.SaveRound(ctx, RoundRecord{LoopID: e.cfg.LoopID, Round: 1, Verdict: RoundVerdictEvaluated}); err != nil {
		t.Fatal(err)
	}
	if _, blocking, _ := e.hooksFor(rolePlanner).Stop(ctx, answer(`{"action":"stop","final":{"summary":"x"}}`)); len(blocking) != 1 || !strings.Contains(blocking[0], "RoundDecision") {
		t.Fatalf("planner stop with undecided round = %v, want RoundDecision block", blocking)
	}
	if err := db.SaveRound(ctx, RoundRecord{LoopID: e.cfg.LoopID, Round: 1, Verdict: "accepted"}); err != nil {
		t.Fatal(err)
	}
	if _, blocking, _ := e.hooksFor(rolePlanner).Stop(ctx, answer(`{"action":"stop","final":{"summary":"x"}}`)); len(blocking) != 0 {
		t.Fatalf("planner stop after round decided was blocked: %v", blocking)
	}

	if _, blocking, _ := e.hooksFor(roleDebugger).Stop(ctx, answer("not json")); len(blocking) != 1 {
		t.Fatalf("debugger invalid JSON was not blocked: %v", blocking)
	}
}

func TestOperatorPromptsReachRunningSession(t *testing.T) {
	queue := NewOperatorPromptQueue()
	e := &evolver{operatorPrompts: queue, logf: func(logging.Class, string, ...any) {}}
	ctx := context.Background()
	if _, err := queue.Add("focus on the maps consumer"); err != nil {
		t.Fatal(err)
	}
	extra := e.hooksFor(rolePlanner).FireUserPromptSubmit(ctx, "base prompt")
	if !strings.Contains(extra, "focus on the maps consumer") {
		t.Fatalf("session start did not receive the queued prompt: %q", extra)
	}
	if queue.Len() != 0 {
		t.Fatalf("prompt was not drained at session start: %d", queue.Len())
	}

	if _, err := queue.Add("stop after this turn"); err != nil {
		t.Fatal(err)
	}
	e.sessionCycles.Store(1)
	answer := []llm.Message{{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}}
	prevent, blocking, _ := e.hooksFor(roleEditor).Stop(ctx, answer)
	if prevent || len(blocking) != 1 || !strings.Contains(blocking[0], "stop after this turn") {
		t.Fatalf("stop hook did not inject the queued prompt: prevent=%v blocking=%v", prevent, blocking)
	}
	if queue.Len() != 0 {
		t.Fatalf("prompt was not drained at stop: %d", queue.Len())
	}
}

type interruptiblePromptProvider struct {
	started  chan struct{}
	requests []string
}

func (p *interruptiblePromptProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	lastUser := ""
	for _, message := range req.Messages {
		if message.Role == llm.RoleUser {
			lastUser = message.Text()
		}
	}
	p.requests = append(p.requests, lastUser)
	call := len(p.requests)
	return func(yield func(llm.StreamEvent, error) bool) {
		if call == 1 {
			if !yield(llm.StreamEvent{Type: llm.SEMessageStart}, nil) {
				return
			}
			select {
			case p.started <- struct{}{}:
			default:
			}
			<-ctx.Done()
			yield(llm.StreamEvent{}, ctx.Err())
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "operator prompt applied"}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p *interruptiblePromptProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, nil
}

func TestOperatorPromptInterruptsRunningModelTurn(t *testing.T) {
	moduleDir := t.TempDir()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop", Module: "loader_windows", ModuleDir: moduleDir,
			StoreRoot: t.TempDir(), Turns: 4, EditorTimeout: time.Hour,
			ToolIdleTimeout: time.Hour, SessionTimeout: time.Hour,
		},
		db: db, roots: mustRoots(t, moduleDir),
		operatorPrompts: NewOperatorPromptQueue(),
		logf:            func(logging.Class, string, ...any) {},
	}
	// A completed editor cycle keeps the Stop hook from forcing another turn.
	e.sessionCycles.Store(1)
	provider := &interruptiblePromptProvider{started: make(chan struct{}, 1)}
	c := newCoordinator(e, provider, "scripted", "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var reasons []string
	type outcome struct {
		text string
		err  error
	}
	done := make(chan outcome, 1)
	go func() {
		text, err := c.RunSession(ctx, roleEditor, "edit now", func(reason string) string {
			reasons = append(reasons, reason)
			return "continue from the current source state"
		})
		done <- outcome{text: text, err: err}
	}()
	select {
	case <-provider.started:
	case <-time.After(5 * time.Second):
		t.Fatal("model turn did not start")
	}
	if _, err := e.operatorPrompts.Add("switch to the maps consumer"); err != nil {
		t.Fatal(err)
	}
	var got outcome
	select {
	case got = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("running model turn did not stop after the operator prompt")
	}
	if got.err != nil || got.text != "operator prompt applied" {
		t.Fatalf("session result = %q err=%v", got.text, got.err)
	}
	if len(provider.requests) != 2 {
		t.Fatalf("provider calls = %d, want an interrupted first turn and a resumed second turn", len(provider.requests))
	}
	if !strings.Contains(provider.requests[1], "switch to the maps consumer") {
		t.Fatalf("resumed turn missed the operator instruction:\n%s", provider.requests[1])
	}
	if !strings.Contains(provider.requests[1], "continue from the current source state") {
		t.Fatalf("resumed turn missed the interruption guidance:\n%s", provider.requests[1])
	}
	if len(reasons) != 1 || reasons[0] != "operator" {
		t.Fatalf("resume reasons = %v, want operator", reasons)
	}
}

func TestOperatorPromptWaitsForActiveTool(t *testing.T) {
	moduleDir := t.TempDir()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop", Module: "loader_windows", ModuleDir: moduleDir,
			StoreRoot: t.TempDir(), Turns: 4, EditorTimeout: time.Hour,
			ToolIdleTimeout: time.Hour, SessionTimeout: time.Hour,
		},
		db: db, roots: mustRoots(t, moduleDir),
		operatorPrompts: NewOperatorPromptQueue(),
		logf:            func(logging.Class, string, ...any) {},
	}
	e.sessionCycles.Store(1)
	provider := &interruptiblePromptProvider{started: make(chan struct{}, 1)}
	c := newCoordinator(e, provider, "scripted", "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type outcome struct {
		text string
		err  error
	}
	done := make(chan outcome, 1)
	go func() {
		text, err := c.RunSession(ctx, roleEditor, "edit now", func(reason string) string {
			return "resume after " + reason
		})
		done <- outcome{text: text, err: err}
	}()
	select {
	case <-provider.started:
	case <-time.After(5 * time.Second):
		t.Fatal("model turn did not start")
	}
	e.activeTools.Store(1)
	if _, err := e.operatorPrompts.Add("do not cut the tool short"); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-done:
		t.Fatalf("session ended while a tool was active: %+v", got)
	case <-time.After(100 * time.Millisecond):
	}
	e.evolveRolesReleaseActiveTool()
	var got outcome
	select {
	case got = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("session did not resume after the active tool finished")
	}
	if got.err != nil || got.text != "operator prompt applied" {
		t.Fatalf("session result = %q err=%v", got.text, got.err)
	}
}

func TestEditorReadBudgetBlocksFurtherReading(t *testing.T) {
	moduleDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(moduleDir, "selfload.c"), []byte("void f(void) {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	e := &evolver{
		cfg: EvolveConfig{Module: "loader_windows", ModuleDir: moduleDir, StoreRoot: t.TempDir()},
		db:  db, roots: mustRoots(t, moduleDir),
		logf: func(logging.Class, string, ...any) {},
	}
	hooks := e.hooksFor(roleEditor)
	read := []byte(`{"path":"selfload.c"}`)
	for i := range editorReadBudget {
		if blocked, message, _ := hooks.PreToolUse(context.Background(), "SourceRead", read); blocked {
			t.Fatalf("read %d was blocked early: %s", i+1, message)
		}
	}
	blocked, message, _ := hooks.PreToolUse(context.Background(), "SourceRead", read)
	if !blocked || !strings.Contains(message, "read budget") {
		t.Fatalf("read budget did not block: blocked=%v message=%q", blocked, message)
	}
	if blocked, _, _ := hooks.PreToolUse(context.Background(), "EditSource", []byte(`{}`)); blocked {
		t.Fatal("the read budget blocked a mutation")
	}
}

func TestSourceRootsAcceptModulePrefixedPaths(t *testing.T) {
	base := t.TempDir()
	moduleDir := filepath.Join(base, "module")
	producerDir := filepath.Join(base, "donut")
	for _, dir := range []string{moduleDir, producerDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(moduleDir, "selfload.c"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(producerDir, "config.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	roots, err := newSourceRoots("module",
		sourceRoot{Name: "module", Dir: moduleDir, Writable: true},
		sourceRoot{Name: "donut", Dir: producerDir, Writable: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, absPath := range []string{
		filepath.Join(moduleDir, "selfload.c"),
		filepath.Join(producerDir, "config.json"),
	} {
		root, path, err := roots.ResolveAbs(absPath)
		if err != nil {
			t.Fatalf("resolve %s: %v", absPath, err)
		}
		if !strings.HasSuffix(path, filepath.Base(absPath)) {
			t.Fatalf("resolve %s = %s", absPath, path)
		}
		_ = root
	}
	for _, relPath := range []string{"module/selfload.c", "donut/config.json"} {
		if _, _, err := roots.ResolveAbs(relPath); err == nil {
			t.Fatalf("relative path %q was accepted", relPath)
		}
	}
}

func TestTelemetryQueryErrorListsColumns(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	_, queryErr := db.Query(context.Background(), "SELECT attrs FROM findings", 10)
	if queryErr == nil {
		t.Fatal("expected the unknown-column error")
	}
	hint := db.ExplainQueryError(context.Background(), "SELECT attrs FROM findings", queryErr)
	for _, want := range []string{"findings columns:", "attrs", "findings has no attrs"} {
		if !strings.Contains(hint, want) {
			t.Fatalf("hint missing %q:\n%s", want, hint)
		}
	}
}

func TestRestorePreservesLastExecutingShellcode(t *testing.T) {
	storeRoot := t.TempDir()
	path := filepath.Join(storeRoot, "shellcode", "last-good.bin")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("GOOD"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg:  EvolveConfig{StoreRoot: storeRoot},
		logf: func(logging.Class, string, ...any) {},
	}
	e.setPreservedShellcode(path)
	e.cleanupShellcode(path)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("preserved shellcode was deleted: %v", err)
	}
}

func TestInfrastructureFailureClassification(t *testing.T) {
	if !isInfrastructureFailure(fmt.Errorf("%w: empty", errWorkerEmpty)) {
		t.Fatal("empty worker failure was not infrastructure")
	}
	if !isInfrastructureFailure(fmt.Errorf("%w: restarts", errSessionRestarts)) {
		t.Fatal("session restart failure was not infrastructure")
	}
	if !isInfrastructureFailure(fmt.Errorf("%w: health", ErrSandboxUnreachable)) {
		t.Fatal("sandbox outage was not infrastructure")
	}
	if isInfrastructureFailure(errors.New("the editor returned without running RoundEvaluate")) {
		t.Fatal("contract failure was treated as infrastructure")
	}
}

func TestPlannerSystemPromptNoDuplicateBuildOptionsRule(t *testing.T) {
	const needle = "Build options are a hypothesis dimension:"
	withProducer := plannerSystemPromptFor([]string{"static", "edr"}, true)
	if got := strings.Count(withProducer, needle); got != 1 {
		t.Fatalf("withProducer build-options rule count = %d, want 1", got)
	}
	if !strings.Contains(withProducer, "Crystal Palace link options are mechanism=producer.") {
		t.Fatal("withProducer prompt missing Crystal Palace link options rule")
	}
	withoutProducer := plannerSystemPromptFor([]string{"static", "edr"}, false)
	if got := strings.Count(withoutProducer, needle); got != 1 {
		t.Fatalf("withoutProducer build-options rule count = %d, want 1", got)
	}
	if strings.Contains(withoutProducer, "Crystal Palace link options are mechanism=producer.") {
		t.Fatal("withoutProducer prompt should not mention Crystal Palace link options")
	}
}

func TestCompleteAnswerHandlesNilMap(t *testing.T) {
	e := &evolver{
		cfg:        EvolveConfig{LoopID: "loop-nil-answer"},
		baseLoopID: "loop-nil-answer",
		attempt:    1,
		logf:       func(logging.Class, string, ...any) {},
	}
	coord := &coordinator{
		e:             e,
		LastDiagnosis: &debugDiagnosis{Cause: "missing dll"},
	}
	got := e.completeAnswer(t.Context(), e.cfg, coord, nil)
	if got["debugger_diagnosis"] == nil {
		t.Fatalf("debugger_diagnosis missing from completed nil answer: %+v", got)
	}
	if got["summary"] != "the coordinator returned no answer" {
		t.Fatalf("summary = %v, want default summary", got["summary"])
	}
}

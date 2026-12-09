package detection

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

func TestEvolveAgentEditsBuildsAndComparesPayloads(t *testing.T) {
	moduleDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(moduleDir, "bootstrap.c"),
		[]byte("const char *process = \"OLD\";\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var buildCount atomic.Int32
	build := func(_ string, _ map[string]string) (string, error) {
		n := buildCount.Add(1)
		path := filepath.Join(t.TempDir(), fmt.Sprintf("loader%d.exe", n))
		if err := os.WriteFile(path, testPEImage(byte(n)), 0o600); err != nil {
			return "", err
		}
		return fmt.Sprintf("[+] generated payload: %s (10 bytes)\n", path), nil
	}
	server, dynamicCalls := fakeEvolveSandbox(t)
	provider := &roleScriptProvider{scripts: map[string][]llm.Message{
		"planner": {
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
				llm.TextBlock(`{"action":"test","mechanism":"self-load","technique":"hook-less-entry","prediction":"the defender behavior disappears","editor_brief":"remove the detected default from bootstrap.c","reason":"the baseline has a real verdict"}`),
			}},
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
				llm.TextBlock(`{"action":"stop","reason":"done","final":{"summary":"edited","verdicts_before":["Behavior:Win32/Test.A"],"verdicts_after":[],"edits":[{"file":"bootstrap.c","reason":"default"}],"residual":[],"cycles":2}}`),
			}},
		},
		"editor": {
			toolUseMessage("edit-1", "EditSource", map[string]any{
				"file": "bootstrap.c", "old_string": "OLD", "new_string": "NEW",
				"reason": "remove the detected default",
			}),
			toolUseMessage("cycle-2", "DetectionCycle", map[string]any{"note": "after edit"}),
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
				llm.TextBlock(`{"summary":"edited","edits":[{"file":"bootstrap.c","reason":"default"}]}`),
			}},
		},
	}}
	storeRoot := t.TempDir()
	shellcode := filepath.Join(t.TempDir(), "agent.bin")
	if err := os.WriteFile(shellcode, []byte(strings.Repeat("S", 40000)), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	result, err := RunEvolve(ctx, EvolveConfig{
		Provider: provider, Model: "scripted",
		Module: "loader_windows", ModuleDir: moduleDir,
		Shellcode: shellcode, SandboxURL: server.URL,
		StoreRoot: storeRoot, Stages: []string{"dynamic"},
		Iterations: 2, Turns: 8, Build: build,
		Logf: nil,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Cycles) != 2 {
		t.Fatalf("cycles = %d", len(result.Cycles))
	}
	// The plan's technique is recorded with the cycle even when the editor
	// omits it, so the attempt budget keys on the hypothesis the planner chose.
	var planned cycleSummary
	if err := json.Unmarshal([]byte(result.Cycles[1].Summary), &planned); err != nil {
		t.Fatal(err)
	}
	if planned.Mechanism != "self-load" || planned.Technique != "hook-less-entry" {
		t.Fatalf("cycle hypothesis = %q/%q, want self-load/hook-less-entry", planned.Mechanism, planned.Technique)
	}
	if dynamicCalls.Load() != 2 {
		t.Fatalf("dynamic calls = %d", dynamicCalls.Load())
	}
	provider.mu.Lock()
	editorTurns := provider.index["editor"]
	provider.mu.Unlock()
	if editorTurns != 2 {
		t.Fatalf("editor turns = %d, want 2; the session continued after DetectionCycle", editorTurns)
	}
	data, err := os.ReadFile(filepath.Join(moduleDir, "bootstrap.c"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "NEW") {
		t.Fatalf("edit not applied: %q", data)
	}
	verify, err := OpenTelemetryDB(filepath.Join(storeRoot, "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer verify.Close()
	payloads, err := verify.ListPayloads(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(payloads) != 2 || payloads[0].ParentID != result.Cycles[0].PayloadID {
		t.Fatalf("payloads = %+v", payloads)
	}
	edits, err := verify.EditsForPayload(context.Background(), result.Cycles[1].PayloadKey)
	if err != nil || len(edits) != 1 || edits[0].File != "bootstrap.c" {
		t.Fatalf("edits = %+v err=%v", edits, err)
	}
	_ = data
}

func toolUseMessage(id, name string, input map[string]any) llm.Message {
	raw, _ := json.Marshal(input)
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{
		Type: llm.BlockToolUse, ID: id, Name: name, Input: raw,
	}}}
}

// roleScriptProvider selects a script by worker system prompt, so a test can
// drive the planner, editor, and debugger independently.
type roleScriptProvider struct {
	mu      sync.Mutex
	scripts map[string][]llm.Message
	index   map[string]int
}

func workerRole(req llm.CompletionRequest) string {
	system := strings.Join(req.System, "\n")
	switch {
	case strings.Contains(system, "planner and coordinator"):
		return "planner"
	case strings.Contains(system, "editor (evasion) worker"):
		return "editor"
	case strings.Contains(system, "debugger worker"):
		return "debugger"
	default:
		return "editor"
	}
}

func (p *roleScriptProvider) next(req llm.CompletionRequest) llm.Message {
	role := workerRole(req)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.index == nil {
		p.index = make(map[string]int)
	}
	turns := p.scripts[role]
	if len(turns) == 0 {
		return llm.Message{}
	}
	n := p.index[role]
	p.index[role]++
	if n >= len(turns) {
		n = len(turns) - 1
	}
	return turns[n]
}

func (p *roleScriptProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		emitScriptedMessage(yield, p.next(req))
	}
}

func (p *roleScriptProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, nil
}

// emitScriptedMessage turns one assistant message into the event stream the
// harness expects.
func emitScriptedMessage(yield func(llm.StreamEvent, error) bool, message llm.Message) {
	if !yield(llm.StreamEvent{Type: llm.SEMessageStart}, nil) {
		return
	}
	stop := "end_turn"
	for _, block := range message.Content {
		if block.Type == llm.BlockToolUse {
			stop = "tool_use"
			if !yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: block.ID, ToolName: block.Name}, nil) {
				return
			}
			if !yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: string(block.Input)}, nil) {
				return
			}
			continue
		}
		if block.Type == llm.BlockText {
			if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: block.Text}, nil) {
				return
			}
		}
	}
	if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: stop}, nil) {
		return
	}
	yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
}

func fakeEvolveSandbox(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	calls := &atomic.Int32{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/health":
			fmt.Fprint(w, `{"scanners":{"rows":[{"group":"dynamic","name":"rededr","status":"ok","enabled":true,"exists":true}]},"edr_agents":{"agents":[]},"issues":[]}`)
		case r.URL.Path == "/api/edr/profiles":
			fmt.Fprint(w, `{"profiles":[]}`)
		case r.URL.Path == "/upload":
			fmt.Fprint(w, `{"file_info":{"md5":"0123456789abcdef0123456789abcdef","sha256":"abc","size":10,"original_name":"loader.exe"}}`)
		case strings.HasPrefix(r.URL.Path, "/analyze/dynamic/"):
			fmt.Fprint(w, `{"status":"success"}`)
		case strings.HasPrefix(r.URL.Path, "/api/results/dynamic/"):
			n := calls.Add(1)
			extra := ""
			if n > 1 {
				extra = `,{"type":"etw","event":"CreateNewFileInfo ","etw_provider_name":"Microsoft-Windows-Kernel-File","etw_pid":100,"filename":"\\Device\\HarddiskVolume3\\Users\\x\\Temp\\new.bin","trace_id":2}`
			}
			fmt.Fprintf(w, `{"rededr":{"findings":{"events":[
				{"type":"process_query","func":"peb","pid":100,"image_path":"C:\\Users\\x\\loader.exe"},
				{"type":"etw","event":"ProcessStartStart ","etw_provider_name":"Microsoft-Windows-Kernel-Process","etw_pid":100,"processid":200,"imagename":"\\Device\\HarddiskVolume3\\Windows\\System32\\svchost.exe","trace_id":1},
				{"type":"etw","event":"Behavior Monitoring BmDetection","etw_provider_name":"Microsoft-Antimalware-Engine","etw_pid":300,"pid":100,"name":"Behavior:Win32/Test.A","trace_id":1}%s]}}}`, extra)
		case strings.HasPrefix(r.URL.Path, "/api/results/risk/"):
			fmt.Fprint(w, `{"risk_score":10,"risk_level":"Low","risk_factors":[]}`)
		case strings.HasPrefix(r.URL.Path, "/api/results/info/"):
			fmt.Fprint(w, `{}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return server, calls
}

func TestLoggingProviderStreamsModelOutput(t *testing.T) {
	type entry struct {
		class logging.Class
		text  string
	}
	var lines []entry
	provider := &loggingProvider{
		next: scriptedProvider{answer: "hello model"},
		logf: func(class logging.Class, format string, a ...any) {
			lines = append(lines, entry{class: class, text: fmt.Sprintf(format, a...)})
		},
	}
	for event, err := range provider.Stream(context.Background(), llm.CompletionRequest{}) {
		if err != nil {
			t.Fatal(err)
		}
		_ = event
	}
	if len(lines) != 1 || lines[0].class != logging.ClassModel || lines[0].text != "hello model" {
		t.Fatalf("lines = %+v", lines)
	}
}

func TestEvolveDoesNotBuildWhenSandboxIsDown(t *testing.T) {
	dir := t.TempDir()
	shellcode := filepath.Join(dir, "agent.bin")
	if err := os.WriteFile(shellcode, []byte(strings.Repeat("X", 40000)), 0o600); err != nil {
		t.Fatal(err)
	}
	builds := 0
	provider := &captureProvider{answer: `{"summary":"sandbox is down","edits":[],"residual":[]}`}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	result, err := RunEvolve(ctx, EvolveConfig{
		Provider: provider, Model: "scripted",
		Module: "loader_windows", ModuleDir: dir, Shellcode: shellcode,
		SandboxURL: "http://127.0.0.1:1", StoreRoot: t.TempDir(),
		Stages: []string{"dynamic"}, Iterations: 1, Turns: 1, RetryBase: 50 * time.Millisecond,
		Build: func(string, map[string]string) (string, error) {
			builds++
			return "", nil
		},
		Logf: nil,
	})
	if !errors.Is(err, ErrSandboxUnreachable) {
		t.Fatalf("err = %v, want ErrSandboxUnreachable", err)
	}
	if result != nil {
		t.Fatalf("result = %+v, want no result for a host outage", result)
	}
	if builds != 0 {
		t.Fatalf("build ran before the sandbox check: %d", builds)
	}
	if len(provider.requests) != 0 {
		t.Fatalf("the model should not run for a sandbox outage: %v", provider.requests)
	}
}

func TestEvolveFallsBackWhenAgentTextIsNotJSON(t *testing.T) {
	moduleDir := t.TempDir()
	shellcode := filepath.Join(t.TempDir(), "agent.bin")
	if err := os.WriteFile(shellcode, []byte(strings.Repeat("X", 40000)), 0o600); err != nil {
		t.Fatal(err)
	}
	build := func(_ string, _ map[string]string) (string, error) {
		path := filepath.Join(t.TempDir(), "loader.exe")
		if err := os.WriteFile(path, testPEImage(0), 0o600); err != nil {
			return "", err
		}
		return fmt.Sprintf("[+] generated payload: %s (9 bytes)\n", path), nil
	}
	server, _ := fakeEvolveSandbox(t)
	result, err := RunEvolve(context.Background(), EvolveConfig{
		Provider: scriptedProvider{answer: "I reviewed the payload but did not return JSON."},
		Model:    "scripted", Module: "loader_windows", ModuleDir: moduleDir,
		Shellcode: shellcode, SandboxURL: server.URL, StoreRoot: t.TempDir(),
		Stages: []string{"dynamic"}, Iterations: 1, Turns: 2, Build: build,
		Logf: nil,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(result.Answer), "did not return the required JSON object") {
		t.Fatalf("answer = %s", result.Answer)
	}
	if len(result.Cycles) != 1 {
		t.Fatalf("cycles = %d", len(result.Cycles))
	}
}

func TestCheckExecutionUsesAgentStatus(t *testing.T) {
	noop := func(logging.Class, string, ...any) {}
	ctx := context.Background()

	e := &evolver{
		cfg:                   EvolveConfig{Stages: []string{"dynamic"}, Verify: &stubVerifyOps{}},
		expectedAgentUUID:     "loop-uuid",
		executionCheckTimeout: time.Millisecond,
		logf:                  noop,
	}
	execution, online, network := e.checkExecution(ctx, 0, true, nil, false)
	if execution != executionVerified || online == nil || !*online || network != 0 {
		t.Fatalf("online check = %q %v %d", execution, online, network)
	}

	e.cfg.Verify = &stubVerifyOps{offline: true}
	execution, online, _ = e.checkExecution(ctx, 0, true, nil, false)
	if execution != executionOffline || online == nil || *online {
		t.Fatalf("offline check = %q %v", execution, online)
	}

	e.cfg.Verify = nil
	execution, online, _ = e.checkExecution(ctx, 0, true, nil, false)
	if execution != executionUnverified || online != nil {
		t.Fatalf("unverified check = %q %v", execution, online)
	}

	execution, online, _ = e.checkExecution(ctx, 0, false, nil, false)
	if execution != executionStatic || online != nil {
		t.Fatalf("static check = %q %v", execution, online)
	}
}

func TestExecutionGateTracksExecutingCycles(t *testing.T) {
	noop := func(logging.Class, string, ...any) {}
	e := &evolver{logf: noop}
	ctx := context.Background()

	e.applyExecutionGate(ctx, &Cycle{Iteration: 1, PayloadKey: "sha256:first"}, cycleSummary{Execution: executionStatic})
	e.applyExecutionGate(ctx, &Cycle{Iteration: 2}, cycleSummary{Execution: executionUnverified})
	if e.lastExecuting != nil {
		t.Fatalf("lastExecuting = %+v", e.lastExecuting)
	}

	verified := &Cycle{Iteration: 3, PayloadKey: "sha256:running", Summary: `{"shellcode":"","producer":"donut"}`}
	e.applyExecutionGate(ctx, verified, cycleSummary{Execution: executionVerified})
	if e.lastExecuting != verified {
		t.Fatalf("lastExecuting = %+v", e.lastExecuting)
	}

	e.lastExecuting = nil
	if gate := e.recordExecution(&Cycle{Iteration: 4}, cycleSummary{Execution: executionOffline}); gate != gateRestore {
		t.Fatal("an offline cycle without an executing baseline must go to the debugger")
	}
}

func TestPromptStages(t *testing.T) {
	withEDR := plannerSystemPrompt([]string{"static", "dynamic", "edr"})
	for _, want := range []string{
		"EDR verdict:", "blocked:", "high/critical EDR alert", "ElasticRuleSearch", "Static hygiene is secondary",
		"that objective is exclusive",
		"An active detection is the objective before static hygiene",
		"target the endpoint score, not static counts",
		"change a different PE feature family",
	} {
		if !strings.Contains(withEDR, want) {
			t.Fatalf("EDR planner prompt is missing %q", want)
		}
	}
	if strings.Contains(withEDR, "A high/medium static finding from the loader-owned container is actionable") {
		t.Fatal("EDR planner prompt still treats container static findings as a separate objective")
	}
	withoutEDR := plannerSystemPrompt([]string{"static", "dynamic"})
	for _, bad := range []string{"EDR verdict:", "blocked:", "EDR profile", "EDR alert", "ElasticRuleSearch", "endpoint score"} {
		if strings.Contains(withoutEDR, bad) {
			t.Fatalf("static/dynamic planner prompt mentions %q", bad)
		}
	}
	if !strings.Contains(withoutEDR, "Deterministic items") {
		t.Fatal("static/dynamic prompt dropped static hygiene")
	}
	for _, want := range []string{
		"An active detection is the objective before static hygiene",
		"Static hygiene is secondary to an active detection",
	} {
		if !strings.Contains(withoutEDR, want) {
			t.Fatalf("static/dynamic prompt is missing the generic detection guard %q", want)
		}
	}
	if !strings.Contains(withoutEDR, "A high/medium static finding from the loader-owned container is actionable") {
		t.Fatal("static-only prompt dropped container static actionability")
	}
	edrOnly := editorSystemPrompt([]string{"edr"})
	if strings.Contains(edrOnly, "Static hygiene:") {
		t.Fatal("edr-only editor prompt included a static section")
	}
	if !strings.Contains(edrOnly, "EDR verdict:") || !strings.Contains(edrOnly, "blocked:") {
		t.Fatal("edr-only editor prompt dropped EDR policy")
	}
}

func TestSystemPromptStages(t *testing.T) {
	e := &evolver{cfg: EvolveConfig{Stages: []string{"static", "dynamic"}}}
	if strings.Contains(e.systemPrompt(rolePlanner), "EDR verdict:") {
		t.Fatal("Windows planner prompt included EDR without the edr stage")
	}
	e.cfg.Stages = []string{"static", "dynamic", "edr"}
	if !strings.Contains(e.systemPrompt(rolePlanner), "EDR verdict:") {
		t.Fatal("Windows planner prompt omitted EDR with the edr stage")
	}
	e.cfg = EvolveConfig{Platform: platformLinux, Stages: []string{"dynamic"}}
	if strings.Contains(e.systemPrompt(rolePlanner), "EDR verdict:") {
		t.Fatal("Linux planner prompt included EDR without the edr stage")
	}
	e.cfg.Stages = []string{"dynamic", "edr"}
	if !strings.Contains(e.systemPrompt(rolePlanner), "EDR verdict:") {
		t.Fatal("Linux planner prompt omitted EDR with the edr stage")
	}
}

func TestBlockedGateSkippedWithoutEDR(t *testing.T) {
	noop := func(logging.Class, string, ...any) {}
	e := &evolver{logf: noop, cfg: EvolveConfig{Stages: []string{"static", "dynamic"}}}
	e.lastExecuting = &Cycle{ID: 1, Iteration: 1, PayloadKey: "sha256:verified"}
	gate := e.recordExecution(&Cycle{ID: 2, Iteration: 2}, cycleSummary{Execution: executionBlocked, MLScore: 0.99})
	if gate != gateUnchanged {
		t.Fatalf("gate = %v without the edr stage, want gateUnchanged", gate)
	}
	if strings.Contains(priorityBrief(false), "EDR") {
		t.Fatal("priority brief mentioned EDR without the edr stage")
	}
	if !strings.Contains(priorityBrief(true), "EDR") {
		t.Fatal("priority brief omitted EDR with the edr stage")
	}
}

func TestBlockedEDRScoreGate(t *testing.T) {
	noop := func(logging.Class, string, ...any) {}
	e := &evolver{logf: noop, cfg: EvolveConfig{Stages: []string{"edr"}}}
	first := &Cycle{ID: 1, Iteration: 1, PayloadKey: "sha256:first"}
	if gate := e.recordExecution(first, cycleSummary{Execution: executionBlocked, MLScore: 0.90}); gate != gateUnchanged {
		t.Fatalf("first blocked score gate = %v", gate)
	}
	worse := &Cycle{ID: 2, Iteration: 2, PayloadKey: "sha256:worse"}
	if gate := e.recordExecution(worse, cycleSummary{Execution: executionBlocked, MLScore: 0.95}); gate != gateScoreRegressed {
		t.Fatalf("worse score gate = %v, want gateScoreRegressed", gate)
	}
	better := &Cycle{ID: 3, Iteration: 3, PayloadKey: "sha256:better"}
	if gate := e.recordExecution(better, cycleSummary{Execution: executionBlocked, MLScore: 0.88}); gate != gateScoreProgress {
		t.Fatalf("better score gate = %v, want gateScoreProgress", gate)
	}
	if e.bestEDR != better || e.bestEDRScore != 0.88 {
		t.Fatalf("best = %+v/%v", e.bestEDR, e.bestEDRScore)
	}
	if gate := e.recordExecution(&Cycle{ID: 4, Iteration: 4}, cycleSummary{Execution: executionBlocked, MLScore: 0.92}); gate != gateScoreRegressed {
		t.Fatalf("regressed above best gate = %v", gate)
	}
}

func TestBlockedAfterVerifiedRestoresExecuting(t *testing.T) {
	noop := func(logging.Class, string, ...any) {}
	e := &evolver{logf: noop, cfg: EvolveConfig{Stages: []string{"edr"}}}
	e.lastExecuting = &Cycle{ID: 1, Iteration: 1, PayloadKey: "sha256:verified"}
	gate := e.recordExecution(&Cycle{ID: 2, Iteration: 2}, cycleSummary{Execution: executionBlocked, MLScore: 0.10})
	if gate != gateDetectionRegressed {
		t.Fatalf("blocked after verified gate = %v, want gateDetectionRegressed", gate)
	}
}

func TestEDRVerdictOutranksStaticHygiene(t *testing.T) {
	edr := Finding{Stage: StageEDR, Severity: "high", Rule: "elastic/malware-prevention-alert", Signal: "signal"}
	static := Finding{Stage: StageStatic, Severity: "high", Rule: "pe/entropy"}
	if findingPriority(edr) <= findingPriority(static) {
		t.Fatalf("EDR priority %d does not outrank static %d", findingPriority(edr), findingPriority(static))
	}
}

func TestPreviousMLScore(t *testing.T) {
	cycles := []Cycle{
		{ID: 1, Iteration: 1, Summary: `{"ml_score":0.935177}`},
		{ID: 2, Iteration: 2, Summary: `{"ml_score":0.979292}`},
	}
	score, ok := previousMLScore(cycles, &cycles[1])
	if !ok || score != 0.935177 {
		t.Fatalf("previous score = %v/%v", score, ok)
	}
	if _, ok := previousMLScore(nil, nil); ok {
		t.Fatal("empty history produced a score")
	}
}

func TestBlockedExecutionRestoresExecuting(t *testing.T) {
	noop := func(logging.Class, string, ...any) {}
	e := &evolver{logf: noop, cfg: EvolveConfig{Stages: []string{"edr"}}}
	running := &Cycle{Iteration: 1, PayloadKey: "sha256:running"}
	e.lastExecuting = running
	cycle := &Cycle{Iteration: 2, PayloadKey: "sha256:blocked", Execution: executionBlocked}
	if gate := e.recordExecution(cycle, cycleSummary{Execution: executionBlocked}); gate != gateDetectionRegressed {
		t.Fatalf("gate = %v, want gateDetectionRegressed for an EDR block after a verified payload", gate)
	}
	if e.lastExecuting != running {
		t.Fatal("an EDR block replaced the last executing payload")
	}
}

func TestExecutionGateRestoresLastExecutingPayload(t *testing.T) {
	moduleDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(moduleDir, "loader.c"), []byte("GOOD"), 0o600); err != nil {
		t.Fatal(err)
	}
	roots, err := newSourceRoots("loader_windows", sourceRoot{Name: "loader_windows", Dir: moduleDir, Writable: true})
	if err != nil {
		t.Fatal(err)
	}
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	insert := func(key string) int64 {
		res, err := db.db.ExecContext(ctx, `INSERT INTO payloads(payload_key, sha256, module, table_name)
			VALUES(?, ?, 'loader_windows', 'payload_view')`, key, strings.TrimPrefix(key, "sha256:"))
		if err != nil {
			t.Fatal(err)
		}
		id, err := res.LastInsertId()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	goodID := insert("sha256:good")
	badID := insert("sha256:bad")
	if _, err := db.db.ExecContext(ctx, `INSERT INTO loop_edits(loop_id, iteration, payload_id, next_payload_id, module, file, old, new, reason)
		VALUES('loop', 2, ?, ?, 'loader_windows', 'loader.c', 'GOOD', 'BAD', 'cycle edit')`, goodID, badID); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(moduleDir, "loader.c"), []byte("BAD"), 0o600); err != nil {
		t.Fatal(err)
	}
	goodShellcode := filepath.Join(t.TempDir(), "good.bin")
	if err := os.WriteFile(goodShellcode, []byte("GOOD-SHELLCODE"), 0o600); err != nil {
		t.Fatal(err)
	}
	badShellcode := filepath.Join(t.TempDir(), "bad.bin")
	if err := os.WriteFile(badShellcode, []byte("BAD-SHELLCODE"), 0o600); err != nil {
		t.Fatal(err)
	}
	summary, _ := json.Marshal(cycleSummary{Shellcode: goodShellcode, Producer: "donut"})
	e := &evolver{
		cfg: EvolveConfig{LoopID: "loop"}, db: db, roots: roots, iter: 2,
		last:           &Cycle{PayloadID: badID, PayloadKey: "sha256:bad"},
		lastExecuting:  &Cycle{PayloadID: goodID, PayloadKey: "sha256:good", Summary: string(summary)},
		shellcode:      badShellcode,
		activeProducer: "crystal_pack",
		logf:           func(logging.Class, string, ...any) {},
	}
	e.restoreExecutingState(ctx)

	content, err := os.ReadFile(filepath.Join(moduleDir, "loader.c"))
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "GOOD" {
		t.Fatalf("source was not restored: %q", content)
	}
	if e.shellcode != goodShellcode {
		t.Fatalf("shellcode = %q, want %q", e.shellcode, goodShellcode)
	}
	if e.activeProducer != "donut" {
		t.Fatalf("producer = %q, want donut", e.activeProducer)
	}
}

type failOnceProvider struct {
	inner  llm.Provider
	failed atomic.Bool
}

func (p *failOnceProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	if !p.failed.Swap(true) {
		return func(yield func(llm.StreamEvent, error) bool) {
			yield(llm.StreamEvent{}, errors.New("transient provider failure"))
		}
	}
	return p.inner.Stream(ctx, req)
}

func (p *failOnceProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return p.inner.Complete(ctx, req)
}

func TestEvolveRecoversFromAgentSessionFailure(t *testing.T) {
	moduleDir := t.TempDir()
	shellcode := filepath.Join(t.TempDir(), "agent.bin")
	if err := os.WriteFile(shellcode, []byte(strings.Repeat("X", 40000)), 0o600); err != nil {
		t.Fatal(err)
	}
	build := func(_ string, _ map[string]string) (string, error) {
		path := filepath.Join(t.TempDir(), "loader.exe")
		if err := os.WriteFile(path, testPEImage(0), 0o600); err != nil {
			return "", err
		}
		return fmt.Sprintf("[+] generated payload: %s (9 bytes)\n", path), nil
	}
	server, _ := fakeEvolveSandbox(t)
	provider := &failOnceProvider{inner: scriptedProvider{answer: `{"summary":"recovered","edits":[],"residual":[]}`}}
	result, err := RunEvolve(context.Background(), EvolveConfig{
		Provider: provider, Model: "scripted",
		Module: "loader_windows", ModuleDir: moduleDir, Shellcode: shellcode,
		SandboxURL: server.URL, StoreRoot: t.TempDir(), RetryBase: time.Millisecond,
		Stages: []string{"dynamic"}, Iterations: 1, Turns: 2, Build: build,
		Logf: nil,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result == nil || !strings.Contains(string(result.Answer), "recovered") {
		t.Fatalf("result = %+v", result)
	}
}

type captureProvider struct {
	answer   string
	requests []string
}

func (p *captureProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.requests = append(p.requests, fmt.Sprintf("%v", req.Messages))
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: p.answer}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p *captureProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(p.answer)}},
		"end_turn", llm.Usage{}, nil
}

func TestEvolveSendsBaselineFailureToModel(t *testing.T) {
	shellcode := filepath.Join(t.TempDir(), "agent.bin")
	if err := os.WriteFile(shellcode, []byte(strings.Repeat("S", 40000)), 0o600); err != nil {
		t.Fatal(err)
	}
	server, detonations := fakeEvolveSandbox(t)
	provider := &captureProvider{answer: `{"summary":"fixed the build","edits":[],"residual":[]}`}
	var (
		classMu sync.Mutex
		classes []logging.Class
	)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result, err := RunEvolve(ctx, EvolveConfig{
		Provider: provider, Model: "scripted",
		Module: "loader_windows", ModuleDir: t.TempDir(), Shellcode: shellcode,
		SandboxURL: server.URL, StoreRoot: t.TempDir(), RetryBase: time.Millisecond,
		Stages: []string{"dynamic"}, Iterations: 1, Turns: 2,
		Build: func(string, map[string]string) (string, error) {
			return "compiler exploded", errors.New("simulated build failure")
		},
		Logf: func(class logging.Class, _ string, _ ...any) {
			classMu.Lock()
			classes = append(classes, class)
			classMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("err = %v, want a bounded stop after the planner kept stopping", err)
	}
	if result == nil || !strings.Contains(string(result.Answer), "fixed the build") {
		t.Fatalf("result = %+v", result)
	}
	if detonations.Load() != 0 {
		t.Fatalf("host detonated the payload again without model feedback: %d", detonations.Load())
	}
	if len(provider.requests) < 2 {
		t.Fatalf("model was not retried after the baseline failure: %v", provider.requests)
	}
	for _, want := range []string{"simulated build failure", "compiler exploded", "Baseline failure"} {
		if !strings.Contains(provider.requests[0], want) {
			t.Fatalf("first model prompt missing %q:\n%s", want, provider.requests[0])
		}
	}
	classMu.Lock()
	defer classMu.Unlock()
	for _, class := range classes {
		if class == logging.ClassModel {
			return
		}
	}
	t.Fatalf("model output was not logged after the baseline failure: %v", classes)
}

func TestEnsureFreshAgentRotatesAndCleansOldFiles(t *testing.T) {
	workspace := t.TempDir()
	storeRoot := filepath.Join(workspace, "detection")
	if err := os.MkdirAll(storeRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	oldShellcode := filepath.Join(workspace, "old-agent.exe.bin")
	oldArtifact := filepath.Join(workspace, "old-agent.exe")
	if err := os.WriteFile(oldShellcode, []byte(strings.Repeat("S", 40000)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldArtifact, []byte(strings.Repeat("A", 40000)), 0o600); err != nil {
		t.Fatal(err)
	}
	producerDir := t.TempDir()
	config := `[{"name":"donut","build":"bash ./build.sh","is_local":true,"parameters":[
		{"name":"input","type":"string","required":true},
		{"name":"output","type":"string"}]}]`
	if err := os.WriteFile(filepath.Join(producerDir, "config.json"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	verify := &stubVerifyOps{}
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop-test", Module: "loader_windows", ModuleDir: t.TempDir(),
			Shellcode: oldShellcode, InitialAgentArtifact: oldArtifact,
			InitialShellcodeGenerated: true,
			StoreRoot:                 storeRoot, AgentType: "windows_executable",
			ProducerDirs: map[string]string{"donut": producerDir},
			BuildProducer: func(_ string, _ string, flags map[string]string) (string, error) {
				out := flags["output"]
				if err := os.WriteFile(out, []byte(strings.Repeat("P", 40000)), 0o600); err != nil {
					return "", err
				}
				return fmt.Sprintf("[+] generated payload: %s (40000 bytes)\n", out), nil
			},
			BuildAgent: func(AgentBuildOptions) (*AgentBuildResult, error) {
				path := filepath.Join(workspace, "new-agent.exe")
				if err := os.WriteFile(path, []byte(strings.Repeat("N", 40000)), 0o600); err != nil {
					return nil, err
				}
				return &AgentBuildResult{ArtifactPath: path, AgentUUID: "new-uuid", Size: 40000}, nil
			},
			Verify: verify,
		},
		logf:                      func(logging.Class, string, ...any) {},
		shellcode:                 oldShellcode,
		agentArtifact:             oldArtifact,
		initialShellcodeGenerated: true,
		activeProducer:            "donut",
		expectedAgentUUID:         "old-uuid",
	}
	e.testedShellcodes.Store(oldShellcode, struct{}{})
	e.testedAgentUUIDs.Store("old-uuid", struct{}{})
	e.payloadSeenOnline.Store(true)
	if err := e.ensureFreshAgent(context.Background()); err != nil {
		t.Fatal(err)
	}
	if e.expectedAgentUUID != "new-uuid" || e.agentArtifact == oldArtifact || e.shellcode == oldShellcode {
		t.Fatalf("agent was not rotated: uuid=%s artifact=%s shellcode=%s", e.expectedAgentUUID, e.agentArtifact, e.shellcode)
	}
	if len(verify.forgetCalls) != 1 || verify.forgetCalls[0] != "old-uuid" {
		t.Fatalf("old UUID was not forgotten: %v", verify.forgetCalls)
	}
	if _, err := os.Stat(oldShellcode); !os.IsNotExist(err) {
		t.Fatalf("old shellcode still exists: %v", err)
	}
	if _, err := os.Stat(oldArtifact); !os.IsNotExist(err) {
		t.Fatalf("old agent artifact still exists: %v", err)
	}
	if e.payloadSeenOnline.Load() {
		t.Fatal("payload online latch survived agent rotation")
	}
	if _, err := os.Stat(e.shellcode); err != nil {
		t.Fatalf("new shellcode missing: %v", err)
	}
	if _, err := os.Stat(e.agentArtifact); err != nil {
		t.Fatalf("new agent artifact missing: %v", err)
	}
}

func TestCheckExecutionHonorsOnlineLatch(t *testing.T) {
	e := &evolver{
		cfg:               EvolveConfig{Verify: &stubVerifyOps{offline: true}},
		expectedAgentUUID: "11111111-1111-1111-1111-111111111111",
	}
	var seen atomic.Bool
	seen.Store(true)
	state, online, _ := e.checkExecution(context.Background(), 0, true, &seen, false)
	if state != executionVerified || online == nil || !*online {
		t.Fatalf("state=%q online=%v, want verified online", state, online)
	}
	if !e.agentSeenOnline.Load() || !e.payloadSeenOnline.Load() {
		t.Fatal("online latches were not recorded on the evolver")
	}
}

func TestCheckExecutionReportsEDRBlockWithoutPolling(t *testing.T) {
	noop := func(logging.Class, string, ...any) {}
	e := &evolver{
		cfg:                   EvolveConfig{Verify: &stubVerifyOps{offline: true}},
		expectedAgentUUID:     "11111111-1111-1111-1111-111111111111",
		executionCheckTimeout: time.Hour,
		logf:                  noop,
	}
	start := time.Now()
	state, online, _ := e.checkExecution(context.Background(), 0, true, nil, true)
	if state != executionBlocked || online == nil || *online {
		t.Fatalf("state=%q online=%v, want blocked offline", state, online)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("blocked execution waited for the C2: %s", elapsed)
	}
	if e.agentSeenOnline.Load() || e.payloadSeenOnline.Load() {
		t.Fatal("a blocked payload was recorded as online")
	}
}

func TestRenderLoopReport(t *testing.T) {
	answer := map[string]any{
		"loop_id":         "loop-test",
		"summary":         "removed the verdict",
		"verdicts_before": []any{"Behavior:Win32/Test.A"},
		"verdicts_after":  []any{},
		"residual":        []any{".rdata entropy is inherent"},
		"git_dir":         "/tmp/git/loop-test",
		"git_heads":       map[string]string{"loader_windows": "0123456789abcdef0123456789abcdef01234567"},
	}
	cycles := []Cycle{{
		LoopID: "loop-test", Iteration: 1, PayloadID: 1,
		PayloadKey: "sha256:abcdef0123456789", Score: 10, Level: "Low",
		Findings: 3, Verdicts: 1, TraceID: 4,
		Summary: `{"payload_table":"payload_abcdef0123456789"}`,
	}}
	report := RenderLoopReport(answer, cycles, []EditRecord{{
		File: "build.sh", Reason: "switch the default process",
	}})
	for _, want := range []string{
		"# Detection loop `loop-test`", "## Outcome", "removed the verdict",
		"## Findings status", "build.sh", "switch the default process",
		"## Cycles", "payload_abcdef0123456789", "## Residual findings",
		"## Source history", "loader_windows",
	} {
		if !strings.Contains(report, want) {
			t.Fatalf("report missing %q:\n%s", want, report)
		}
	}
}

// deadlineResumeProvider stalls the first session until the cycle deadline,
// answers on the retry, then cancels the loop to prove it kept running.
type deadlineResumeProvider struct {
	wait     time.Duration
	answer   string
	cancel   context.CancelFunc
	mu       sync.Mutex
	requests []string
}

func (p *deadlineResumeProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.mu.Lock()
	p.requests = append(p.requests, fmt.Sprintf("%v", req.Messages))
	n := len(p.requests)
	p.mu.Unlock()
	return func(yield func(llm.StreamEvent, error) bool) {
		switch {
		case n == 1:
			select {
			case <-ctx.Done():
				yield(llm.StreamEvent{}, ctx.Err())
			case <-time.After(p.wait):
				yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
			}
		case n == 2:
			if !yield(llm.StreamEvent{Type: llm.SEMessageStart}, nil) {
				return
			}
			if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: p.answer}, nil) {
				return
			}
			if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil) {
				return
			}
			yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
		default:
			p.cancel()
			yield(llm.StreamEvent{}, context.Canceled)
		}
	}
}

func (p *deadlineResumeProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, nil
}

func TestEvolveResumesPlannerAfterDeadline(t *testing.T) {
	moduleDir := t.TempDir()
	shellcode := filepath.Join(t.TempDir(), "agent.bin")
	if err := os.WriteFile(shellcode, []byte(strings.Repeat("S", 40000)), 0o600); err != nil {
		t.Fatal(err)
	}
	build := func(_ string, _ map[string]string) (string, error) {
		path := filepath.Join(t.TempDir(), "loader.exe")
		if err := os.WriteFile(path, testPEImage(0), 0o600); err != nil {
			return "", err
		}
		return fmt.Sprintf("[+] generated payload: %s (9 bytes)\n", path), nil
	}
	server, _ := fakeEvolveSandbox(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	provider := &deadlineResumeProvider{
		wait:   2 * time.Second,
		answer: `{"summary":"acted","edits":[],"residual":[]}`,
		cancel: cancel,
	}
	started := time.Now()
	_, err := RunEvolve(ctx, EvolveConfig{
		Provider: provider, Model: "scripted",
		Module: "loader_windows", ModuleDir: moduleDir,
		Shellcode: shellcode, SandboxURL: server.URL, StoreRoot: t.TempDir(),
		Stages: []string{"dynamic"}, Iterations: 2, Turns: 4, Build: build,
		PlannerTimeout: 300 * time.Millisecond, ToolIdleTimeout: time.Hour,
		SessionTimeout: time.Hour, RetryBase: time.Millisecond,
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("the planner window did not stop the stalled session: %s", elapsed)
	}
	provider.mu.Lock()
	requests := append([]string(nil), provider.requests...)
	provider.mu.Unlock()
	if len(requests) != 3 {
		t.Fatalf("sessions = %d, want 3; the loop did not retry after the planner window", len(requests))
	}
	for _, want := range []string{"decision window expired", "Return exactly one JSON plan"} {
		if !strings.Contains(requests[1], want) {
			t.Fatalf("retry prompt missing %q:\n%s", want, requests[1])
		}
	}
}

func TestEvolveForcesPlanAfterPlannerTimeout(t *testing.T) {
	moduleDir := t.TempDir()
	shellcode := filepath.Join(t.TempDir(), "agent.bin")
	if err := os.WriteFile(shellcode, []byte(strings.Repeat("S", 40000)), 0o600); err != nil {
		t.Fatal(err)
	}
	build := func(_ string, _ map[string]string) (string, error) {
		path := filepath.Join(t.TempDir(), "loader.exe")
		if err := os.WriteFile(path, testPEImage(0), 0o600); err != nil {
			return "", err
		}
		return fmt.Sprintf("[+] generated payload: %s (9 bytes)\n", path), nil
	}
	server, _ := fakeEvolveSandbox(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	provider := &deadlineResumeProvider{
		wait:   2 * time.Second,
		answer: `{"summary":"acted","edits":[],"residual":[]}`,
		cancel: cancel,
	}
	started := time.Now()
	_, err := RunEvolve(ctx, EvolveConfig{
		Provider: provider, Model: "scripted",
		Module: "loader_windows", ModuleDir: moduleDir,
		Shellcode: shellcode, SandboxURL: server.URL, StoreRoot: t.TempDir(),
		Stages: []string{"dynamic"}, Iterations: 2, Turns: 4, Build: build,
		PlannerTimeout: 300 * time.Millisecond, CycleTimeout: time.Hour,
		ToolIdleTimeout: time.Hour, SessionTimeout: time.Hour, RetryBase: time.Millisecond,
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("the planner timeout did not stop the stalled session: %s", elapsed)
	}
	provider.mu.Lock()
	requests := append([]string(nil), provider.requests...)
	provider.mu.Unlock()
	if len(requests) != 3 {
		t.Fatalf("planner sessions = %d, want 3", len(requests))
	}
	for _, want := range []string{"decision window expired", "Return exactly one JSON plan"} {
		if !strings.Contains(requests[1], want) {
			t.Fatalf("forced-plan prompt missing %q:\n%s", want, requests[1])
		}
	}
}

func TestAllWorkerToolsPassUnionCheck(t *testing.T) {
	e := &evolver{}
	for _, name := range []string{
		"TelemetryQuery", "InspectFeedback", "Payloads", "ComparePayloads",
		"SourceRead", "EditSource", "DetectionCycle",
	} {
		if decision := e.allowToolHook(name); decision.Decision == "block" {
			t.Fatalf("%s was blocked by the union check", name)
		}
	}
}

// countingAnswerProvider returns a non-JSON turn until the last session, where
// it cancels the loop. A stalled-restart cap would stop before that session.
type countingAnswerProvider struct {
	mu     sync.Mutex
	calls  int
	cancel context.CancelFunc
}

func (p *countingAnswerProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.mu.Lock()
	p.calls++
	n := p.calls
	p.mu.Unlock()
	return func(yield func(llm.StreamEvent, error) bool) {
		if n >= 6 {
			p.cancel()
			yield(llm.StreamEvent{}, context.Canceled)
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "still thinking"}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p *countingAnswerProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, nil
}

func TestEvolveDoesNotStopAfterStalledSessions(t *testing.T) {
	moduleDir := t.TempDir()
	shellcode := filepath.Join(t.TempDir(), "agent.bin")
	if err := os.WriteFile(shellcode, []byte(strings.Repeat("S", 40000)), 0o600); err != nil {
		t.Fatal(err)
	}
	build := func(_ string, _ map[string]string) (string, error) {
		path := filepath.Join(t.TempDir(), "loader.exe")
		if err := os.WriteFile(path, testPEImage(0), 0o600); err != nil {
			return "", err
		}
		return fmt.Sprintf("[+] generated payload: %s (9 bytes)\n", path), nil
	}
	server, _ := fakeEvolveSandbox(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	provider := &countingAnswerProvider{cancel: cancel}
	_, err := RunEvolve(ctx, EvolveConfig{
		Provider: provider, Model: "scripted",
		Module: "loader_windows", ModuleDir: moduleDir,
		Shellcode: shellcode, SandboxURL: server.URL, StoreRoot: t.TempDir(),
		Stages: []string{"dynamic"}, Iterations: 2, Turns: 4, Build: build,
		RetryBase: time.Millisecond, CycleTimeout: time.Hour,
		ToolIdleTimeout: time.Hour, SessionTimeout: time.Hour,
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	provider.mu.Lock()
	calls := provider.calls
	provider.mu.Unlock()
	if calls != 6 {
		t.Fatalf("sessions = %d, want 6; the loop stopped on a stalled session", calls)
	}
}

func TestToolErrorResultLogsAsErrorClass(t *testing.T) {
	var classes []logging.Class
	e := &evolver{logf: func(class logging.Class, _ string, _ ...any) {
		classes = append(classes, class)
	}}
	hooks := e.hooks()
	hooks.PostToolUse(context.Background(), "EditSource", nil, []byte("save edit: edit has no payload"), true)
	hooks.PostToolUse(context.Background(), "SourceRead", nil, []byte("read 10 lines"), false)
	if len(classes) != 2 {
		t.Fatalf("log classes = %v", classes)
	}
	if classes[0] != logging.ClassError {
		t.Fatalf("failed tool result logged as %v, want ClassError", classes[0])
	}
	if classes[1] != logging.ClassToolResult {
		t.Fatalf("successful tool result logged as %v, want ClassToolResult", classes[1])
	}
}

// A build failure must restore the last executing source and let the editor
// retry the same plan. The first edit is intentionally broken; the second
// editor session must see the restored file, not the broken tree.
func TestEditorBuildFailureRestoresSourceAndRetries(t *testing.T) {
	moduleDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(moduleDir, "bootstrap.c"),
		[]byte("const char *process = \"OLD\";\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var builds atomic.Int32
	build := func(_ string, _ map[string]string) (string, error) {
		n := builds.Add(1)
		if n == 2 {
			return "compile error: bootstrap.c does not compile", errors.New("compile failed")
		}
		path := filepath.Join(t.TempDir(), fmt.Sprintf("loader%d.exe", n))
		if err := os.WriteFile(path, testPEImage(byte(n)), 0o600); err != nil {
			return "", err
		}
		return fmt.Sprintf("[+] generated payload: %s (10 bytes)\n", path), nil
	}
	server, _ := fakeEvolveSandbox(t)
	provider := &roleScriptProvider{scripts: map[string][]llm.Message{
		"planner": {
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
				llm.TextBlock(`{"action":"test","mechanism":"self-load","prediction":"the defender behavior disappears","editor_brief":"change the default in bootstrap.c","reason":"the baseline has a real verdict"}`),
			}},
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
				llm.TextBlock(`{"action":"stop","reason":"done","final":{"summary":"retried after a broken build","edits":[],"residual":[],"cycles":2}}`),
			}},
		},
		"editor": {
			toolUseMessage("edit-broken", "EditSource", map[string]any{
				"file": "bootstrap.c", "old_string": "OLD", "new_string": "BROKEN",
				"reason": "introduces the broken build",
			}),
			toolUseMessage("cycle-broken", "DetectionCycle", map[string]any{"mechanism": "self-load", "note": "first attempt"}),
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(`{"summary":"build failed"}`)}},
			toolUseMessage("edit-retry", "EditSource", map[string]any{
				"file": "bootstrap.c", "old_string": "OLD", "new_string": "NEW",
				"reason": "retry after the host restored the source",
			}),
			toolUseMessage("cycle-retry", "DetectionCycle", map[string]any{"mechanism": "self-load", "note": "retry"}),
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(`{"summary":"edited"}`)}},
		},
	}}
	shellcode := filepath.Join(t.TempDir(), "agent.bin")
	if err := os.WriteFile(shellcode, []byte(strings.Repeat("S", 40000)), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var (
		logMu sync.Mutex
		logs  strings.Builder
	)
	result, err := RunEvolve(ctx, EvolveConfig{
		Provider: provider, Model: "scripted",
		Module: "loader_windows", ModuleDir: moduleDir,
		Shellcode: shellcode, SandboxURL: server.URL,
		StoreRoot: t.TempDir(), Stages: []string{"dynamic"},
		ExpectedAgentUUID: "baseline-uuid", Verify: &stubVerifyOps{},
		Iterations: 2, Turns: 8, EditorTurns: 2, Build: build,
		Logf: func(class logging.Class, format string, args ...any) {
			logMu.Lock()
			defer logMu.Unlock()
			fmt.Fprintf(&logs, "[%v] "+format+"\n", append([]any{class}, args...)...)
		},
	})
	logMu.Lock()
	logText := logs.String()
	logMu.Unlock()
	if err != nil {
		t.Fatalf("err=%v logs:\n%s", err, logText)
	}
	if len(result.Cycles) != 2 {
		t.Fatalf("cycles = %d, want baseline plus retried cycle; builds=%d logs:\n%s", len(result.Cycles), builds.Load(), logText)
	}
	if builds.Load() != 3 {
		t.Fatalf("builds = %d, want baseline, failed edit, retried edit", builds.Load())
	}
	data, err := os.ReadFile(filepath.Join(moduleDir, "bootstrap.c"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "BROKEN") {
		t.Fatalf("broken edit survived the retry: %q; builds=%d logs:\n%s", data, builds.Load(), logText)
	}
	if !strings.Contains(logText, "restored source and shellcode") {
		t.Fatalf("build failure did not restore the last executing source; logs:\n%s", logText)
	}
	if !strings.Contains(logText, "editor build failed (1/2)") {
		t.Fatalf("editor was not retried after its session ended; logs:\n%s", logText)
	}
}

func TestRetainedBaselineTracksRollback(t *testing.T) {
	best := &Cycle{ID: 1, Iteration: 1, PayloadKey: "sha256:best"}
	discarded := &Cycle{ID: 2, Iteration: 2, PayloadKey: "sha256:discarded"}
	e := &evolver{bestEDR: best}
	e.setRetainedBaseline(discarded, gateScoreRegressed)
	if got := e.retainedFindingBaseline(); got != best {
		t.Fatalf("retained baseline after score rollback = %+v, want the restored best", got)
	}
	e.setRetainedBaseline(discarded, gateScoreProgress)
	if got := e.retainedFindingBaseline(); got != discarded {
		t.Fatalf("retained baseline after progress = %+v, want the kept cycle", got)
	}
	e = &evolver{lastExecuting: best}
	e.setRetainedBaseline(discarded, gateDetectionRegressed)
	if got := e.retainedFindingBaseline(); got != best {
		t.Fatalf("retained baseline after detection rollback = %+v, want the executing payload", got)
	}
}

func TestHighRegressionHintSkippedWhenBestEDR(t *testing.T) {
	last := &Cycle{ID: 3, Iteration: 3, Summary: `{"new_high_findings":["pe/entropy .rdata"]}`}
	e := &evolver{last: last, bestEDR: last}
	if hint := e.highRegressionHint(); hint != "" {
		t.Fatalf("best endpoint cycle produced regression hint %q", hint)
	}
	e.bestEDR = &Cycle{ID: 1, Iteration: 1}
	if hint := e.highRegressionHint(); !strings.Contains(hint, "pe/entropy") {
		t.Fatalf("hint = %q, want the real regression", hint)
	}
}

func TestCleanupShellcodePreservesBestEndpoint(t *testing.T) {
	store := t.TempDir()
	path := filepath.Join(store, "shellcode", "best.bin")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("BEST"), 0o600); err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(cycleSummary{Shellcode: path})
	e := &evolver{
		cfg:       EvolveConfig{StoreRoot: store, Stages: []string{"edr"}},
		shellcode: filepath.Join(store, "shellcode", "current.bin"),
		bestEDR:   &Cycle{ID: 1, Summary: string(encoded)},
		logf:      func(logging.Class, string, ...any) {},
	}
	e.cleanupShellcode(path)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("best endpoint shellcode was deleted: %v", err)
	}
}

func TestBlockedBestEDRPreservesShellcode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "best.bin")
	if err := os.WriteFile(path, []byte("BEST"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg:  EvolveConfig{Stages: []string{"edr"}},
		logf: func(logging.Class, string, ...any) {},
	}
	cycle := &Cycle{ID: 1, Iteration: 1, PayloadKey: "sha256:best"}
	e.recordExecution(cycle, cycleSummary{Execution: executionBlocked, MLScore: 0.9, Shellcode: path})
	if e.preservedShellcode != path {
		t.Fatalf("preserved shellcode = %q, want %q", e.preservedShellcode, path)
	}
}

func TestProgressSuppressesFalseNewHigh(t *testing.T) {
	encoded, _ := json.Marshal(cycleSummary{NewHighFindings: []string{"pe/entropy .rdata"}})
	cycle := &Cycle{ID: 1, Summary: string(encoded)}
	e := &evolver{last: cycle, logf: func(logging.Class, string, ...any) {}}
	e.suppressProgressHighs(context.Background(), cycle, gateScoreProgress)
	var summary cycleSummary
	if err := json.Unmarshal([]byte(cycle.Summary), &summary); err != nil {
		t.Fatal(err)
	}
	if len(summary.NewHighFindings) != 0 {
		t.Fatalf("progress cycle kept new highs: %v", summary.NewHighFindings)
	}
	kept, _ := json.Marshal(cycleSummary{NewHighFindings: []string{"pe/entropy .rdata"}})
	other := &Cycle{ID: 2, Summary: string(kept)}
	e.suppressProgressHighs(context.Background(), other, gateScoreRegressed)
	if err := json.Unmarshal([]byte(other.Summary), &summary); err != nil {
		t.Fatal(err)
	}
	if len(summary.NewHighFindings) == 0 {
		t.Fatal("a score regression lost its new-high annotation")
	}
}

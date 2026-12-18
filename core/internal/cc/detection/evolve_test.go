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
		role: rolePlanner,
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
	if len(lines) != 1 || lines[0].class != logging.ClassModel || lines[0].text != "planner: hello model" {
		t.Fatalf("lines = %+v", lines)
	}
}

func TestLoggingProviderPrefixesToolCallsAndThinking(t *testing.T) {
	type entry struct {
		class logging.Class
		text  string
	}
	var lines []entry
	provider := (&loggingProvider{
		next: scriptedProvider{answer: ""},
		logf: func(class logging.Class, format string, a ...any) {
			lines = append(lines, entry{class: class, text: fmt.Sprintf(format, a...)})
		},
	}).withRole(roleDebugger).(*loggingProvider)
	provider.observe(llm.StreamEvent{Type: llm.SEThinkingDelta, Text: "check dump"})
	provider.observe(llm.StreamEvent{Type: llm.SEToolUseStart, ToolName: "GuestSSH"})
	provider.observe(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: `{"action":"exec"}`})
	provider.flush()
	if len(lines) != 2 ||
		lines[0].class != logging.ClassThinking || lines[0].text != "debugger: check dump" ||
		lines[1].class != logging.ClassTool || lines[1].text != `debugger: GuestSSH {"action":"exec"}` {
		t.Fatalf("lines = %+v", lines)
	}
}

func TestWorkerProviderScopesLoggingRole(t *testing.T) {
	e := &evolver{logf: func(logging.Class, string, ...any) {}}
	c := newCoordinator(e, &loggingProvider{
		next: scriptedProvider{answer: ""},
		logf: e.logf,
	}, "scripted", "")
	provider, ok := c.workerProvider(roleEditor).(*loggingProvider)
	if !ok || provider.role != roleEditor {
		t.Fatalf("worker provider = %#v, want editor-scoped logging provider", provider)
	}
	if provider.next == nil {
		t.Fatal("worker provider lost its underlying model provider")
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
	if strings.Contains(withEDR, "A high/medium static finding from the payload-owned container is actionable") {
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
	if !strings.Contains(withoutEDR, "A high/medium static finding from the payload-owned container is actionable") {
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
		PlannerTimeout:  300 * time.Millisecond,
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
		"SourceRead", "EditSource", "RoundEvaluate",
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
		RetryBase:       time.Millisecond,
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

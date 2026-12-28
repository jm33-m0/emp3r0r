package engine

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

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/gitstore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/rounds"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
	"github.com/jm33-m0/emp3r0r/core/lib/modconfig"
)

// --- evolve_test.go ---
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
			_, _ = fmt.Fprint(w, `{"scanners":{"rows":[{"group":"dynamic","name":"rededr","status":"ok","enabled":true,"exists":true}]},"edr_agents":{"agents":[]},"issues":[]}`)
		case r.URL.Path == "/api/edr/profiles":
			_, _ = fmt.Fprint(w, `{"profiles":[]}`)
		case r.URL.Path == "/upload":
			_, _ = fmt.Fprint(w, `{"file_info":{"md5":"0123456789abcdef0123456789abcdef","sha256":"abc","size":10,"original_name":"loader.exe"}}`)
		case strings.HasPrefix(r.URL.Path, "/analyze/dynamic/"):
			_, _ = fmt.Fprint(w, `{"status":"success"}`)
		case strings.HasPrefix(r.URL.Path, "/api/results/dynamic/"):
			n := calls.Add(1)
			extra := ""
			if n > 1 {
				extra = `,{"type":"etw","event":"CreateNewFileInfo ","etw_provider_name":"Microsoft-Windows-Kernel-File","etw_pid":100,"filename":"\\Device\\HarddiskVolume3\\Users\\x\\Temp\\new.bin","trace_id":2}`
			}
			_, _ = fmt.Fprintf(w, `{"rededr":{"findings":{"events":[
				{"type":"process_query","func":"peb","pid":100,"image_path":"C:\\Users\\x\\loader.exe"},
				{"type":"etw","event":"ProcessStartStart ","etw_provider_name":"Microsoft-Windows-Kernel-Process","etw_pid":100,"processid":200,"imagename":"\\Device\\HarddiskVolume3\\Windows\\System32\\svchost.exe","trace_id":1},
				{"type":"etw","event":"Behavior Monitoring BmDetection","etw_provider_name":"Microsoft-Antimalware-Engine","etw_pid":300,"pid":100,"name":"Behavior:Win32/Test.A","trace_id":1}%s]}}}`, extra)
		case strings.HasPrefix(r.URL.Path, "/api/results/risk/"):
			_, _ = fmt.Fprint(w, `{"risk_score":10,"risk_level":"Low","risk_factors":[]}`)
		case strings.HasPrefix(r.URL.Path, "/api/results/info/"):
			_, _ = fmt.Fprint(w, `{}`)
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
	}).WithRole(roleDebugger).(*loggingProvider)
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
	provider, ok := c.WorkerProvider(roleEditor).(*loggingProvider)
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
		switch n {
		case 1:
			select {
			case <-ctx.Done():
				yield(llm.StreamEvent{}, ctx.Err())
			case <-time.After(p.wait):
				yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
			}
		case 2:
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

// --- fixes_test.go ---
func TestIsSystemImageTreatsKnownBareModuleNamesAsSystem(t *testing.T) {
	for _, name := range []string{"KERNEL32.DLL", "kernelbase.dll", "ntdll.dll", "api-ms-win-core-file-l1-1-0.dll"} {
		if !isSystemImage(name) {
			t.Fatalf("%s should be a system image", name)
		}
	}
	if isSystemImage("payload.dll") {
		t.Fatal("unknown bare module name treated as system")
	}
	if isSystemImage(`C:\LitterBox\Uploads\agent.exe`) {
		t.Fatal("user-writable image treated as system")
	}
	if !isSystemImage(`C:\Windows\System32\kernel32.dll`) {
		t.Fatal("system path not treated as system")
	}
}

func TestGuardModuleConfigKeepsDocumentedSurface(t *testing.T) {
	before := `[{"name":"donut","build":"bash ./build.sh","parameters":[
		{"name":"input"},{"name":"inject","choices":["apc","ct"]}]}]`
	cases := []struct {
		name  string
		after string
		ok    bool
	}{
		{
			name: "adds an option",
			after: `[{"name":"donut","build":"bash ./build.sh","parameters":[
				{"name":"input"},{"name":"inject","choices":["apc","ct"]},{"name":"decoy"}]}]`,
			ok: true,
		},
		{
			name: "changes a default only",
			after: `[{"name":"donut","build":"bash ./build.sh","parameters":[
				{"name":"input"},{"name":"inject","choices":["apc","ct"],"default":"ct"}]}]`,
			ok: true,
		},
		{
			name: "removes a choice",
			after: `[{"name":"donut","build":"bash ./build.sh","parameters":[
				{"name":"input"},{"name":"inject","choices":["apc"]}]}]`,
		},
		{
			name: "removes an option",
			after: `[{"name":"donut","build":"bash ./build.sh","parameters":[
				{"name":"input"}]}]`,
		},
		{
			name: "renames the module",
			after: `[{"name":"generator","build":"bash ./build.sh","parameters":[
				{"name":"input"}]}]`,
		},
		{
			name: "changes the build entrypoint",
			after: `[{"name":"donut","build":"bash ./other.sh","parameters":[
				{"name":"input"},{"name":"inject","choices":["apc","ct"]}]}]`,
		},
		{
			name:  "invalid json",
			after: `[`,
		},
	}
	for _, tc := range cases {
		err := guardModuleConfig(before, tc.after)
		if tc.ok && err != nil {
			t.Fatalf("%s: unexpected error %v", tc.name, err)
		}
		if !tc.ok && err == nil {
			t.Fatalf("%s: expected a rejection", tc.name)
		}
	}
}

func TestSourceRootsKeepEditsInsideWritableRoots(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()
	if err := os.WriteFile(filepath.Join(dirA, "a.c"), []byte("int a;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	roots, err := newSourceRoots("payload", sourceRoot{Name: "payload", Dir: dirA, Writable: true}, sourceRoot{Name: "deps", Dir: dirB})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := roots.Resolve("", filepath.Join(dirA, "a.c")); err != nil {
		t.Fatalf("payload read: %v", err)
	}
	if _, _, err := roots.Resolve("", "a.c"); err == nil {
		t.Fatal("relative path was accepted")
	}
	if _, _, err := roots.Resolve("deps", filepath.Join(dirB, "..", "..", "etc", "passwd")); err == nil {
		t.Fatal("escaped path was accepted")
	}
	dep, err := roots.Pick("deps")
	if err != nil || dep.Writable {
		t.Fatalf("deps root = %+v err=%v", dep, err)
	}
	if _, err := roots.Pick("missing"); err == nil {
		t.Fatal("unknown root was accepted")
	}
}

func TestValidateProducerOptionsRejectsUnknownAndInternal(t *testing.T) {
	declared := def.ModOptions{
		"input":    {Name: "input", Required: true},
		"arch":     {Name: "arch", Vals: []string{"1", "2", "3"}},
		"internal": {Name: "internal", Internal: true},
	}
	if flags, err := validateProducerOptions("donut", declared, map[string]string{"input": "agent.exe", "arch": "2"}, "input"); err != nil || flags["arch"] != "2" {
		t.Fatalf("valid options rejected: %v %+v", err, flags)
	}
	for name, tc := range map[string]struct {
		supplied map[string]string
		deferred string
	}{
		"unknown":  {supplied: map[string]string{"input": "agent.exe", "nope": "1"}, deferred: "input"},
		"internal": {supplied: map[string]string{"input": "agent.exe", "internal": "1"}, deferred: "input"},
		"choice":   {supplied: map[string]string{"input": "agent.exe", "arch": "9"}, deferred: "input"},
		"required": {supplied: map[string]string{"arch": "2"}},
	} {
		if _, err := validateProducerOptions("donut", declared, tc.supplied, tc.deferred); err == nil {
			t.Fatalf("%s: expected rejection", name)
		}
	}
}

func TestBuildShellcodeRunsProducerAndSwapsShellcode(t *testing.T) {
	producerDir := t.TempDir()
	config := `[{"name":"donut","build":"bash ./build.sh","is_local":true,"parameters":[
		{"name":"input","type":"string","required":true},
		{"name":"output","type":"string"},
		{"name":"arch","type":"string","choices":["1","2","3"]}]}]`
	if err := os.WriteFile(filepath.Join(producerDir, "config.json"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	payloadDir := t.TempDir()
	seedExe := filepath.Join(payloadDir, "agent.exe")
	if err := os.WriteFile(seedExe, []byte("MZagent"), 0o600); err != nil {
		t.Fatal(err)
	}
	shellcode := filepath.Join(payloadDir, "agent.exe.bin")
	if err := os.WriteFile(shellcode, []byte("seed"), 0o600); err != nil {
		t.Fatal(err)
	}
	moduleDir := t.TempDir()
	e := &evolver{
		agentArtifact: seedExe,
		cfg: EvolveConfig{
			LoopID: "loop-test", Module: "loader_windows", ModuleDir: moduleDir,
			Shellcode: shellcode, StoreRoot: t.TempDir(),
			ProducerDirs: map[string]string{"donut": producerDir},
			BuildProducer: func(_ string, module string, flags map[string]string) (string, error) {
				if module != "donut" {
					return "", fmt.Errorf("unexpected module %q", module)
				}
				out := flags["output"]
				body := "SHELL:" + flags["input"] + strings.Repeat("X", 40000)
				if err := os.WriteFile(out, []byte(body), 0o600); err != nil {
					return "", err
				}
				return fmt.Sprintf("[+] generated payload: %s (%d bytes)\n", out, len(body)), nil
			},
		},
		logf: func(logging.Class, string, ...any) {},
	}
	e.roots = e.sourceRoots()
	tool := e.buildShellcodeTool()

	result, err := tool.Call(context.Background(), json.RawMessage(`{"producer":"donut","options":{"arch":"2"}}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError {
		t.Fatalf("tool error: %+v", result)
	}
	if e.shellcode == shellcode || !strings.HasPrefix(e.shellcode, e.cfg.StoreRoot) {
		t.Fatalf("shellcode was not swapped: %s", e.shellcode)
	}
	if !e.shellcodeGenerated {
		t.Fatal("a producer-built shellcode was not marked generated")
	}
	data, err := os.ReadFile(e.shellcode)
	if err != nil {
		t.Fatal(err)
	}
	abs, _ := filepath.Abs(seedExe)
	if !strings.Contains(string(data), "SHELL:"+abs) {
		t.Fatalf("producer input not used: %q", data)
	}
	bad, err := tool.Call(context.Background(), json.RawMessage(`{"producer":"donut","options":{"arch":"9"}}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bad.IsError {
		t.Fatal("invalid choice was accepted")
	}
	escape, err := tool.Call(context.Background(), json.RawMessage(`{"producer":"donut","options":{"input":"/etc/passwd"}}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !escape.IsError {
		t.Fatal("input outside the payload directory was accepted")
	}
}

func TestCoverageRecordsAnalyzerFailures(t *testing.T) {
	events := []telemetryEvent{
		{Category: "analysis", Event: "dynamic/yara", Attrs: `{"errors":"error scanning 5412: error: 47","matches":[]}`},
		{Category: "analysis", Event: "dynamic/hsb", Attrs: `{"findings":{}}`},
		{Category: "analysis", Event: "dynamic/analysis_metadata", Attrs: `{"analysis_started":false,"early_termination":true}`},
	}
	coverage := buildTelemetryCoverage(events, nil)
	if !strings.HasPrefix(coverage.Analyzers["dynamic/yara"], "failed:") {
		t.Fatalf("yara status = %q", coverage.Analyzers["dynamic/yara"])
	}
	if coverage.Analyzers["dynamic/hsb"] != "ok" {
		t.Fatalf("hsb status = %q", coverage.Analyzers["dynamic/hsb"])
	}
	if coverage.Analyzers["dynamic/analysis_metadata"] != "early termination" {
		t.Fatalf("metadata status = %q", coverage.Analyzers["dynamic/analysis_metadata"])
	}
	missing := strings.Join(coverage.Missing, ";")
	if !strings.Contains(missing, "dynamic/yara") || !strings.Contains(missing, "early termination") {
		t.Fatalf("missing = %v", coverage.Missing)
	}
}

func TestParseGenericDropsTimelinePseudoFindings(t *testing.T) {
	raw := json.RawMessage(`{"detections":[{"severity":"MID","findings":[
		{"description":"Callstack contains private memory regions","details":{}},
		{"description":"Elevated unbacked execute","details":{}}],
		"timeline":[{"details":"Loaded image: KERNEL32.DLL"},{"details":"Process started: PID 42"}]}]}`)
	findings := parseGeneric(raw, StageDynamic)
	var indicators []string
	for _, finding := range findings {
		indicators = append(indicators, finding.Indicator)
	}
	joined := strings.Join(indicators, " | ")
	if !strings.Contains(joined, "Callstack contains private memory regions") {
		t.Fatalf("real detection dropped: %v", indicators)
	}
	if strings.Contains(joined, "Loaded image") || strings.Contains(joined, "Process started") {
		t.Fatalf("timeline noise kept: %v", indicators)
	}
}

func TestNormalizeEvolveConfigHonoursOperatorBudget(t *testing.T) {
	moduleDir := t.TempDir()
	shellcode := filepath.Join(t.TempDir(), "agent.bin")
	if err := os.WriteFile(shellcode, []byte("shellcode"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := EvolveConfig{
		Module: "loader_windows", ModuleDir: moduleDir, Shellcode: shellcode,
		StoreRoot: t.TempDir(), Stages: []string{"dynamic"},
		Iterations: 12, Turns: 200,
	}
	if err := normalizeEvolveConfig(&cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Iterations != 12 || cfg.Turns != 200 {
		t.Fatalf("operator budget changed: iterations=%d turns=%d", cfg.Iterations, cfg.Turns)
	}
}

func TestNormalizeEvolveConfigRejectsCombinedExecutingStages(t *testing.T) {
	moduleDir := t.TempDir()
	shellcode := filepath.Join(t.TempDir(), "agent.bin")
	if err := os.WriteFile(shellcode, []byte("shellcode"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := EvolveConfig{
		Module: "loader_windows", ModuleDir: moduleDir, Shellcode: shellcode,
		StoreRoot: t.TempDir(), Stages: []string{"static", "dynamic", "edr"},
	}
	err := normalizeEvolveConfig(&cfg)
	if err == nil || !strings.Contains(err.Error(), "cannot run together") {
		t.Fatalf("combined dynamic+edr stages were accepted: %v", err)
	}
}

func TestDonutProducerModuleContract(t *testing.T) {
	moduleDir := filepath.Join("..", "..", "..", "..", "modules", "donut")
	configs, err := modconfig.ReadConfigs(filepath.Join(moduleDir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	var donut *def.ModuleConfig
	for _, cfg := range configs {
		if cfg != nil && cfg.Name == "donut" {
			donut = cfg
			break
		}
	}
	if donut == nil || !donut.IsLocal || donut.Build != "bash ./build.sh" {
		t.Fatalf("donut module = %+v", donut)
	}
	for _, name := range []string{"input", "output", "arch", "entropy", "compression", "bypass", "decoy", "method", "params", "run-thread", "exit"} {
		if _, ok := donut.Options[name]; !ok {
			t.Fatalf("donut is missing option %q", name)
		}
	}
	for _, path := range []string{"src/donut.c", "src/loader/loader.c", "src/loader/mem_shim.c", "src/lib/aplib64.a"} {
		if _, err := os.Stat(filepath.Join(moduleDir, path)); err != nil {
			t.Fatalf("donut source is missing %s: %v", path, err)
		}
	}
}

func TestWriteSourceFileRejectsReadOnlyRoot(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "x.c")
	if err := os.WriteFile(path, []byte("int x;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	root := sourceRoot{Name: "dep", Dir: dir}
	if _, err := writeSourceFile(root, "x.c", "int x;", "int y;"); err == nil {
		t.Fatal("read-only root accepted a write")
	}
	data, _ := os.ReadFile(path)
	if string(data) != "int x;\n" {
		t.Fatal("read-only root was modified")
	}
}

func TestValidateProducerPathOption(t *testing.T) {
	base := t.TempDir()
	inside := filepath.Join(base, "decoy.dll")
	if err := os.WriteFile(inside, []byte("MZ"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateProducerPathOption("decoy", inside, base); err != nil {
		t.Fatalf("inside file rejected: %v", err)
	}
	outside := filepath.Join(t.TempDir(), "secret.dll")
	if err := os.WriteFile(outside, []byte("MZ"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateProducerPathOption("decoy", outside, base); err == nil {
		t.Fatal("decoy outside the payload directory was accepted")
	}
	link := filepath.Join(base, "link.dll")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := validateProducerPathOption("decoy", link, base); err == nil {
		t.Fatal("symlink decoy was accepted")
	}
	if err := validateProducerPathOption("params", "anything", base); err != nil {
		t.Fatalf("non-path option rejected: %v", err)
	}
}

func TestNormalizeEvolveConfigUsesExplicitBudgets(t *testing.T) {
	dir := t.TempDir()
	shell := filepath.Join(dir, "shellcode.bin")
	if err := os.WriteFile(shell, []byte{0x90}, 0o600); err != nil {
		t.Fatal(err)
	}
	base := EvolveConfig{Module: "loader_windows", ModuleDir: dir, Shellcode: shell, StoreRoot: dir, Stages: []string{"dynamic"}}
	explicit := base
	explicit.Iterations = 1000
	explicit.Turns = 1000
	if err := normalizeEvolveConfig(&explicit); err != nil {
		t.Fatalf("explicit budgets rejected: %v", err)
	}
	if explicit.Iterations != 1000 || explicit.Turns != 1000 {
		t.Fatalf("iterations = %d, turns = %d, want 1000 and 1000", explicit.Iterations, explicit.Turns)
	}
	defaulted := base
	if err := normalizeEvolveConfig(&defaulted); err != nil {
		t.Fatal(err)
	}
	if defaulted.Iterations != defaultEvolveIterations || defaulted.Turns != defaultEvolveTurns {
		t.Fatalf("defaults = %d/%d, want %d/%d", defaulted.Iterations, defaulted.Turns,
			defaultEvolveIterations, defaultEvolveTurns)
	}
}

func TestRestoreSourceFileRollsBackEdit(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "x.c")
	original := []byte("int x;\n")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	root := sourceRoot{Name: "module", Dir: dir, Writable: true}
	write, err := writeSourceFile(root, "x.c", "int x;", "int y;")
	if err != nil {
		t.Fatal(err)
	}
	if err := restoreSourceFile(write.Path, write.Original); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != string(original) {
		t.Fatalf("rollback left %q", data)
	}
}

func TestDossierCarriesMechanismAndEditReasons(t *testing.T) {
	dir := t.TempDir()
	roots, err := newSourceRoots("loader_windows", sourceRoot{Name: "loader_windows", Dir: dir, Writable: true})
	if err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg:       EvolveConfig{LoopID: "loop-test", Iterations: 12, ModuleDir: dir},
		roots:     roots,
		shellcode: "agent.exe.bin",
		cycles: []Cycle{{
			LoopID: "loop-test", Iteration: 1, Score: 40, Level: "Medium", Findings: 5,
			Summary: `{"mechanism":"self-load","note":"load the blob in-process",` +
				`"edits":[{"module":"loader_windows","file":"loader.c","reason":"replace remote injection with self-load"}]}`,
		}},
	}
	dossier := e.dossier()
	for _, want := range []string{"mechanism=self-load", "tested: load the blob in-process", "replace remote injection with self-load"} {
		if !strings.Contains(dossier, want) {
			t.Fatalf("dossier missing %q:\n%s", want, dossier)
		}
	}
}

func TestRenderLoopSummaryIsCompact(t *testing.T) {
	answer := map[string]any{
		"loop_id":   "loop-test",
		"summary":   "Moved the loader to self-load and removed the cross-process findings.",
		"mechanism": "self-load",
		"residual":  []any{"Donutloader YARA in the embedded blob"},
	}
	cycles := []Cycle{
		{Iteration: 1, Score: 87.52, Findings: 57},
		{Iteration: 2, Score: 40.1, Findings: 50},
	}
	edits := []EditRecord{{Module: "loader_windows", File: "loader.c", Reason: "replace remote injection"}}
	out := RenderLoopSummary(answer, cycles, edits)
	for _, want := range []string{"**Model-reported mechanism (unverified):** `self-load`", "| High findings | 0 | 0 | 0 |", "| Static findings | 0 | 0 | 0 |", "| Total findings | 57 | 50 | -7 |", "loader_windows/loader.c", "Donutloader YARA"} {
		if !strings.Contains(out, want) {
			t.Fatalf("summary missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "## Cycles") {
		t.Fatalf("executive summary includes the full cycle table:\n%s", out)
	}
	if len(out) > 2500 {
		t.Fatalf("executive summary is not compact: %d bytes", len(out))
	}
}

func TestBuildBeaconBuildsArtifactWithoutShellcode(t *testing.T) {
	dir := t.TempDir()
	shellcode := filepath.Join(dir, "agent.exe.bin")
	if err := os.WriteFile(shellcode, []byte(strings.Repeat("S", 40000)), 0o600); err != nil {
		t.Fatal(err)
	}
	artifact := filepath.Join(dir, "agent.dll")
	e := &evolver{
		shellcode: shellcode,
		cfg: EvolveConfig{
			LoopID: "loop-test", Module: "loader_windows", ModuleDir: dir,
			Shellcode: shellcode, StoreRoot: t.TempDir(),
			BuildAgent: func(opts AgentBuildOptions) (*AgentBuildResult, error) {
				if opts.Type != "windows_dll" || opts.Arch != "amd64" {
					return nil, fmt.Errorf("unexpected options: %+v", opts)
				}
				if len(opts.BuildTags) != 2 || opts.BuildTags[0] != "with_mesh" || opts.BuildTags[1] != "with_kcp" {
					return nil, fmt.Errorf("unexpected build tags: %+v", opts.BuildTags)
				}
				if err := os.WriteFile(artifact, []byte(strings.Repeat("M", 40000)), 0o600); err != nil {
					return nil, err
				}
				return &AgentBuildResult{ArtifactPath: artifact, Type: opts.Type, Arch: opts.Arch}, nil
			},
		},
		logf: func(logging.Class, string, ...any) {},
	}
	e.roots = e.sourceRoots()
	e.agentSourceDirty.Store(true)

	result, err := e.buildBeaconTool().Call(context.Background(),
		json.RawMessage(`{"kind":"dll","tags":["with_mesh","with_kcp"],"note":"crystal input"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError {
		t.Fatalf("tool error: %+v", result)
	}
	if e.agentSourceDirty.Load() {
		t.Fatal("BuildBeacon did not clear the dirty agent source flag")
	}
	if !e.agentNeedsWrap.Load() {
		t.Fatal("BuildBeacon did not mark the agent as needing a shellcode wrap")
	}
	if e.agentArtifact != artifact {
		t.Fatalf("agent artifact = %q, want %q", e.agentArtifact, artifact)
	}
	if e.shellcode != shellcode {
		t.Fatalf("BuildBeacon must not swap shellcode; got %q", e.shellcode)
	}
	if !strings.Contains(result.Flatten(), artifact) {
		t.Fatalf("result does not expose artifact_path: %+v", result)
	}
}

func TestEnsurePayloadPreservedRejectsDroppedPayload(t *testing.T) {
	dir := t.TempDir()
	shellcode := filepath.Join(dir, "agent.bin")
	if err := os.WriteFile(shellcode, []byte(strings.Repeat("S", 40000)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ensurePayloadPreserved(shellcode, Artifact{Size: 100}); err == nil {
		t.Fatal("a loader far smaller than the shellcode was accepted")
	}
	if err := ensurePayloadPreserved(shellcode, Artifact{Size: 40000}); err != nil {
		t.Fatalf("a loader containing the shellcode was rejected: %v", err)
	}
	if err := os.WriteFile(shellcode, []byte("tiny"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ensurePayloadPreserved(shellcode, Artifact{Size: 40000}); err == nil {
		t.Fatal("a tiny active shellcode was accepted")
	}
}

func TestProducerArtifactAcceptsCrystalOutputLine(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "payload.pico.bin")
	if err := os.WriteFile(out, []byte(strings.Repeat("P", 9000)), 0o600); err != nil {
		t.Fatal(err)
	}
	log := "[+] PICO shellcode written to " + out + "\n    size: 9000 bytes\n"
	artifact, err := producerArtifact(log, out)
	if err != nil {
		t.Fatalf("Crystal output line was not accepted: %v", err)
	}
	if artifact.Size != 9000 {
		t.Fatalf("artifact size = %d", artifact.Size)
	}
}

func TestEditSourceHasNoPerCycleCap(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "loader.c")
	if err := os.WriteFile(path, []byte("v0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.SQL().Exec(`INSERT INTO payloads(payload_key, sha256, module, table_name)
		VALUES('sha256:test', 'test', 'loader_windows', 'payload_test')`); err != nil {
		t.Fatal(err)
	}
	roots, err := newSourceRoots("loader_windows",
		sourceRoot{Name: "loader_windows", Dir: dir, Writable: true})
	if err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg:   EvolveConfig{LoopID: "loop", Module: "loader_windows", ModuleDir: dir, Iterations: 20},
		db:    db,
		roots: roots,
		last:  &Cycle{PayloadID: 1},
		logf:  func(logging.Class, string, ...any) {},
	}
	for i := 0; i < 13; i++ {
		raw, err := json.Marshal(map[string]any{
			"file":       path,
			"old_string": fmt.Sprintf("v%d", i),
			"new_string": fmt.Sprintf("v%d", i+1),
		})
		if err != nil {
			t.Fatal(err)
		}
		result, err := e.editSourceTool().Call(context.Background(), raw, nil)
		if err != nil {
			t.Fatalf("edit %d: %v", i+1, err)
		}
		if result.IsError {
			t.Fatalf("edit %d: %s", i+1, result.Flatten())
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "v13") {
		t.Fatalf("13 edits were not all applied: %q", data)
	}
}

func TestReadBoundedSourceRejectsOversizedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "large.c")
	if err := os.WriteFile(path, make([]byte, maxSourceFileBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readBoundedSource(path); err == nil {
		t.Fatal("oversized source file was accepted")
	}
}

func TestReadBoundedSourceAcceptsAnyTextFile(t *testing.T) {
	dir := t.TempDir()
	spec := filepath.Join(dir, "loader.spec")
	if err := os.WriteFile(spec, []byte("text build spec\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	roots, err := newSourceRoots("module", sourceRoot{Name: "module", Dir: dir, Writable: true})
	if err != nil {
		t.Fatal(err)
	}
	_, resolved, err := roots.Resolve("", spec)
	if err != nil {
		t.Fatalf("text file with a build extension was rejected: %v", err)
	}
	data, err := readBoundedSource(resolved)
	if err != nil || string(data) != "text build spec\n" {
		t.Fatalf("read = %q err=%v", data, err)
	}
	binary := filepath.Join(dir, "loader.o")
	if err := os.WriteFile(binary, []byte{'M', 'Z', 0, 1}, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readBoundedSource(binary); err == nil {
		t.Fatal("binary source file was accepted")
	}
}

func TestEditsForPayloadIncludesModule(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	res, err := db.SQL().Exec(`INSERT INTO payloads(payload_key, sha256, module, table_name)
		VALUES('sha256:edits', 'edits', 'loader_windows', 'payload_edits')`)
	if err != nil {
		t.Fatal(err)
	}
	payloadID, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.SQL().Exec(`INSERT INTO loop_edits(
		loop_id, iteration, payload_id, next_payload_id, module, file, old, new, reason, created_at)
		VALUES('loop', 1, ?, ?, 'crystal_pack', 'build.sh', 'a', 'b', 'test', 0)`, payloadID, payloadID); err != nil {
		t.Fatal(err)
	}
	edits, err := db.EditsForPayload(context.Background(), "sha256:edits")
	if err != nil {
		t.Fatal(err)
	}
	if len(edits) != 1 || edits[0].Module != "crystal_pack" {
		t.Fatalf("edits = %+v, want module crystal_pack", edits)
	}
}

func TestSaveCycleKeepsSummaryJSON(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.SQL().Exec(`INSERT INTO payloads(payload_key, sha256, module, table_name)
		VALUES('sha256:summary', 'summary', 'loader_windows', 'payload_summary')`); err != nil {
		t.Fatal(err)
	}
	summary, err := json.Marshal(map[string]any{"build_tail": []string{strings.Repeat("x", 5000)}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.SaveCycle(context.Background(), Cycle{
		LoopID: "loop", Iteration: 1, PayloadKey: "sha256:summary", Summary: string(summary),
	}); err != nil {
		t.Fatal(err)
	}
	cycles, err := db.CyclesForLoop(context.Background(), "loop")
	if err != nil {
		t.Fatal(err)
	}
	if len(cycles) != 1 {
		t.Fatalf("cycles = %d", len(cycles))
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(cycles[0].Summary), &got); err != nil {
		t.Fatalf("stored summary is not JSON: %v", err)
	}
}

func TestNormalizeEvolveConfigRejectsStagerLinux(t *testing.T) {
	moduleDir := t.TempDir()
	shellcode := filepath.Join(t.TempDir(), "agent.bin")
	if err := os.WriteFile(shellcode, []byte("shellcode"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := EvolveConfig{
		Module: "stager_linux", ModuleDir: moduleDir, Shellcode: shellcode,
		StoreRoot: t.TempDir(), Stages: []string{"dynamic"},
	}
	if err := normalizeEvolveConfig(&cfg); err == nil {
		t.Fatal("stager_linux was accepted by the autonomous loop")
	}
}

// A failed baseline leaves the loop with no payload; the model must still be
// able to fix the build that broke it.
func TestEditSourceRecordsEditBeforeTheFirstPayload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "build.sh")
	if err := os.WriteFile(path, []byte("exit 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	roots, err := newSourceRoots("loader_windows",
		sourceRoot{Name: "loader_windows", Dir: dir, Writable: true})
	if err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop-no-payload", Module: "loader_windows",
			ModuleDir: dir, Iterations: 3,
		},
		db:    db,
		roots: roots,
		logf:  func(logging.Class, string, ...any) {},
	}
	raw, err := json.Marshal(map[string]any{
		"file":       path,
		"old_string": "exit 1",
		"new_string": "exit 0",
		"reason":     "the self loader needs format=exe",
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := e.editSourceTool().Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError {
		t.Fatalf("edit failed without a payload: %s", result.Flatten())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "exit 0") {
		t.Fatalf("source was not edited: %q", data)
	}
	edits, err := db.LoopEdits(context.Background(), "loop-no-payload")
	if err != nil {
		t.Fatal(err)
	}
	if len(edits) != 1 || edits[0].PayloadID != 0 || edits[0].File != "build.sh" {
		t.Fatalf("edits = %+v", edits)
	}
	pending, err := db.UncycledEdits(context.Background(), "loop-no-payload")
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 {
		t.Fatalf("pending edits = %+v", pending)
	}
}

func TestProducerBuildFailureIsMarked(t *testing.T) {
	producerDir := t.TempDir()
	config := `[{"name":"donut","build":"bash ./build.sh","is_local":true,"parameters":[
		{"name":"input","type":"string","required":true},
		{"name":"output","type":"string"}]}]`
	if err := os.WriteFile(filepath.Join(producerDir, "config.json"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	payloadDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(payloadDir, "agent.exe"), []byte("MZagent"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop-test", StoreRoot: t.TempDir(),
			ProducerDirs: map[string]string{"donut": producerDir},
			BuildProducer: func(string, string, map[string]string) (string, error) {
				return "compile error", errors.New("compile failed")
			},
		},
		logf:      func(logging.Class, string, ...any) {},
		shellcode: filepath.Join(payloadDir, "agent.exe"),
	}
	e.agentArtifact = filepath.Join(payloadDir, "agent.exe")
	if _, _, _, err := e.buildShellcodeWithProducer(context.Background(), "donut", nil, "test"); !errors.Is(err, errBuildFailed) {
		t.Fatalf("error = %v, want errBuildFailed", err)
	}
}

func TestReportMapsBaselineFindingsToChanges(t *testing.T) {
	baseline, _ := json.Marshal(cycleSummary{
		TopFindings: []string{"high defender/verdict Behavior:Win32/Test.A"},
	})
	changed, _ := json.Marshal(cycleSummary{
		Mechanism:   "module-stomp",
		Note:        "self-load the loader",
		TopFindings: []string{"medium analyzer/private-exec UNSET"},
		BuildTail:   []string{"pack: 100 bytes base64-encoded into 200 bytes"},
		Edits: []EditRecord{{
			Module: "loader_windows", File: "loader.c", Reason: "replace remote injection",
		}},
	})
	cycles := []Cycle{
		{Iteration: 1, PayloadKey: "sha256:one", Execution: executionVerified, Summary: string(baseline)},
		{Iteration: 2, PayloadKey: "sha256:two", Execution: executionVerified, Summary: string(changed)},
	}
	answer := map[string]any{"loop_id": "loop-map", "summary": "changed the loader"}
	report := RenderLoopReport(answer, cycles, nil)
	for _, want := range []string{
		"## Finding-to-change map",
		"Behavior:Win32/Test.A",
		"not in final top findings",
		"First absent in cycle 2",
		"artifact log",
		"base64-encoded",
		"loader_windows/loader.c",
		"New top findings in the final cycle",
		"private-exec UNSET",
		"capped at eight",
	} {
		if !strings.Contains(report, want) {
			t.Fatalf("report missing %q:\n%s", want, report)
		}
	}
	for _, unwanted := range []string{"module-stomp", "self-load the loader"} {
		if strings.Contains(report, unwanted) {
			t.Fatalf("report credits the planner hypothesis %q:\n%s", unwanted, report)
		}
	}
	summary := RenderLoopSummary(answer, cycles, nil)
	if !strings.Contains(summary, "## Finding-to-change map") || !strings.Contains(summary, "Behavior:Win32/Test.A") {
		t.Fatalf("summary lacks the finding map:\n%s", summary)
	}
	if strings.Contains(summary, "## Cycles") {
		t.Fatalf("summary includes the full cycle table:\n%s", summary)
	}
}

func TestReportUsesLastExecutingPayloadAfterRejectedCycle(t *testing.T) {
	baseline, _ := json.Marshal(cycleSummary{HighFindings: 1, MediumFindings: 14, TopFindings: []string{"high .rdata"}})
	good, _ := json.Marshal(cycleSummary{HighFindings: 1, MediumFindings: 13, TopFindings: []string{"high .rdata"}})
	worse, _ := json.Marshal(cycleSummary{HighFindings: 1, MediumFindings: 15, TopFindings: []string{"high .rdata"}})
	cycles := []Cycle{
		{Iteration: 1, PayloadKey: "sha256:base", Findings: 44, Execution: executionVerified, Summary: string(baseline)},
		{Iteration: 2, PayloadKey: "sha256:good", Findings: 42, Execution: executionVerified, Summary: string(good)},
		{Iteration: 3, PayloadKey: "sha256:worse", Findings: 44, Execution: executionVerified, Summary: string(worse)},
	}
	answer := map[string]any{
		"loop_id":                "loop-final",
		"summary":                "stopped",
		"last_executing_payload": "sha256:good",
	}
	report := RenderLoopReport(answer, cycles, nil)
	for _, want := range []string{
		"| Total findings | 44 | 42 | -2 |",
		"Final payload: `good` (high=1, medium=13, static=0, total=42",
		"The last attempted cycle (3) checked in but did not replace the finding baseline",
	} {
		if !strings.Contains(report, want) {
			t.Fatalf("report missing %q:\n%s", want, report)
		}
	}
	summary := RenderLoopSummary(answer, cycles, nil)
	if !strings.Contains(summary, "| Total findings | 44 | 42 | -2 |") {
		t.Fatalf("summary does not use the last executing payload:\n%s", summary)
	}
	if strings.Contains(summary, "44 → 44") {
		t.Fatalf("summary shows the rejected cycle as final:\n%s", summary)
	}
}

func TestSourceReadListsDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "include", "util"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "include", "util.h"), []byte("int x;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "include", "util", "bits.h"), []byte("int y;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	roots, err := newSourceRoots("module", sourceRoot{Name: "module", Dir: dir, Writable: true})
	if err != nil {
		t.Fatal(err)
	}
	includeDir := filepath.Join(dir, "include")
	raw, err := json.Marshal(map[string]any{"path": includeDir})
	if err != nil {
		t.Fatal(err)
	}
	result, err := moduleReadTool(roots, nil).Call(context.Background(), raw, nil)
	if err != nil || result.IsError {
		t.Fatalf("directory read failed: %v %s", err, result.Flatten())
	}
	realInclude, err := filepath.EvalSymlinks(includeDir)
	if err != nil {
		t.Fatal(err)
	}
	out := result.Flatten()
	for _, want := range []string{
		"# " + realInclude + " (2 entries)",
		filepath.Join(realInclude, "util.h"),
		filepath.Join(realInclude, "util") + string(os.PathSeparator),
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("directory listing missing %q:\n%s", want, out)
		}
	}
}

func TestSourceReadLineRangePastEOF(t *testing.T) {
	dir := t.TempDir()
	filePath := filepath.Join(dir, "a.c")
	if err := os.WriteFile(filePath, []byte("one\ntwo\nthree"), 0o600); err != nil {
		t.Fatal(err)
	}
	roots, err := newSourceRoots("module", sourceRoot{Name: "module", Dir: dir, Writable: true})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		args map[string]any
		want string
	}{
		{
			name: "range past EOF",
			args: map[string]any{"path": filePath, "start_line": 10, "end_line": 20},
			want: "beyond end of file (3 lines)",
		},
		{
			name: "open-ended start past EOF",
			args: map[string]any{"path": filePath, "start_line": 4},
			want: "beyond end of file (3 lines)",
		},
		{
			name: "end before start",
			args: map[string]any{"path": filePath, "start_line": 3, "end_line": 1},
			want: "end_line is before start_line",
		},
	}
	for _, tc := range cases {
		raw, err := json.Marshal(tc.args)
		if err != nil {
			t.Fatal(err)
		}
		result, err := moduleReadTool(roots, nil).Call(context.Background(), raw, nil)
		if err != nil || !result.IsError {
			t.Fatalf("%s: read = %v %+v", tc.name, err, result)
		}
		if out := result.Flatten(); !strings.Contains(out, tc.want) {
			t.Fatalf("%s: read error = %q, want %q", tc.name, out, tc.want)
		}
	}
}

func TestSourceSearchScopesDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "include"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "src"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "include", "util.h"), []byte("int needle;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "src", "main.c"), []byte("int needle;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	roots, err := newSourceRoots("module", sourceRoot{Name: "module", Dir: dir, Writable: true})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{"path": filepath.Join(dir, "include"), "pattern": "needle"})
	if err != nil {
		t.Fatal(err)
	}
	result, err := moduleSearchTool(roots).Call(context.Background(), raw, nil)
	if err != nil || result.IsError {
		t.Fatalf("directory search failed: %v %s", err, result.Flatten())
	}
	out := result.Flatten()
	if !strings.Contains(out, "include/util.h:1:") {
		t.Fatalf("directory search missed the include file:\n%s", out)
	}
	if strings.Contains(out, "src/main.c") {
		t.Fatalf("directory search escaped into src:\n%s", out)
	}
}

func TestEditSourceCreatesNewFileAndRevertsIt(t *testing.T) {
	dir := t.TempDir()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	roots, err := newSourceRoots("module", sourceRoot{Name: "module", Dir: dir, Writable: true})
	if err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg:   EvolveConfig{LoopID: "loop", Module: "module", ModuleDir: dir, Iterations: 20},
		db:    db,
		roots: roots,
		logf:  func(logging.Class, string, ...any) {},
	}
	content := "#pragma once\n"
	newPath := filepath.Join(dir, "new.h")
	raw, err := json.Marshal(map[string]any{
		"file": newPath, "new_string": content, "reason": "add a shared helper",
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := e.editSourceTool().Call(context.Background(), raw, nil)
	if err != nil || result.IsError {
		t.Fatalf("create failed: %v %s", err, result.Flatten())
	}
	if !strings.Contains(result.Flatten(), `"created":true`) {
		t.Fatalf("create result does not report the new file: %s", result.Flatten())
	}
	data, err := os.ReadFile(filepath.Join(dir, "new.h"))
	if err != nil || string(data) != content {
		t.Fatalf("created file = %q, err = %v", data, err)
	}
	if second, err := e.editSourceTool().Call(context.Background(), raw, nil); err != nil || !second.IsError {
		t.Fatalf("creating an existing file was accepted: %v %s", err, second.Flatten())
	}
	escape, err := json.Marshal(map[string]any{"file": "../escape.h", "new_string": content})
	if err != nil {
		t.Fatal(err)
	}
	if escaped, err := e.editSourceTool().Call(context.Background(), escape, nil); err != nil || !escaped.IsError {
		t.Fatalf("create escaped the root: %v %s", err, escaped.Flatten())
	}
	var id int64
	if err := db.SQL().QueryRow(`SELECT id FROM loop_edits WHERE loop_id='loop' ORDER BY id DESC LIMIT 1`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := e.applyRevertEdits(context.Background(), []revertEdit{{
		id: id, module: "module", file: "new.h", old: "", new: content, created: true,
	}}, "test"); err != nil {
		t.Fatalf("revert of a created file failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "new.h")); !os.IsNotExist(err) {
		t.Fatalf("revert did not delete the created file: %v", err)
	}
}

func TestEditSourceRejectsMemfdLoader(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "stub.c"), []byte("int keep;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "old.c"), []byte("long fd = syscall2(SYS_memfd_create, 0, 1);\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	roots, err := newSourceRoots("module", sourceRoot{Name: "module", Dir: dir, Writable: true})
	if err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg:   EvolveConfig{LoopID: "loop", Module: "module", ModuleDir: dir, Iterations: 20},
		db:    db,
		roots: roots,
		logf:  func(logging.Class, string, ...any) {},
	}
	add, err := json.Marshal(map[string]any{
		"file": filepath.Join(dir, "stub.c"), "old_string": "int keep;",
		"new_string": "int keep;\nlong fd = syscall2(SYS_memfd_create, 0, 1);\n",
		"reason":     "file-backed exec view",
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := e.editSourceTool().Call(context.Background(), add, nil)
	if err != nil || !result.IsError {
		t.Fatalf("memfd edit was accepted: %v %s", err, result.Flatten())
	}
	if !strings.Contains(strings.ToLower(result.Flatten()), "memfd") {
		t.Fatalf("rejection does not name memfd: %s", result.Flatten())
	}
	data, err := os.ReadFile(filepath.Join(dir, "stub.c"))
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "int keep;\n" {
		t.Fatalf("rejected edit changed the file: %q", data)
	}
	remove, err := json.Marshal(map[string]any{
		"file": filepath.Join(dir, "old.c"), "old_string": "long fd = syscall2(SYS_memfd_create, 0, 1);",
		"new_string": "long fd = -1;", "reason": "restore anonymous loading",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result, err := e.editSourceTool().Call(context.Background(), remove, nil); err != nil || result.IsError {
		t.Fatalf("removing memfd was rejected: %v %s", err, result.Flatten())
	}
}

func TestHygieneSummaryIncludesHighMediumScannerRows(t *testing.T) {
	findings := []Finding{
		{Stage: StageStatic, Tool: "stringnalyzer", Severity: "low", Indicator: "low-fragment"},
		{Stage: StageStatic, Tool: "stringnalyzer", Severity: "high", Indicator: "high-fragment"},
		{Stage: StageStatic, Tool: "pe-info", Rule: "pe/checksum", Severity: "medium", Indicator: "PE checksum"},
		{Stage: StageStatic, Tool: "stringnalyzer", Severity: "medium", Indicator: "medium-fragment"},
		{Stage: StageStatic, Tool: "pe-info", Rule: "pe/baseline", Severity: "high", Indicator: "baseline-row", Signal: "baseline"},
	}
	items := hygieneSummary(findings)
	if len(items) != 3 {
		t.Fatalf("items = %+v, want stable + high + medium rows", items)
	}
	if items[0].Indicator != "PE checksum" {
		t.Fatalf("first item = %+v, want the stable finding first", items[0])
	}
	seen := map[string]bool{}
	for _, item := range items {
		seen[item.Indicator] = true
	}
	if !seen["high-fragment"] || !seen["medium-fragment"] {
		t.Fatalf("high/medium scanner rows missing: %+v", items)
	}
	if seen["low-fragment"] {
		t.Fatalf("low scanner row must be omitted: %+v", items)
	}
	if seen["baseline-row"] {
		t.Fatalf("baseline row must be omitted: %+v", items)
	}
	stableOnly := hygieneSummaryFor(findings, false)
	if len(stableOnly) != 1 || stableOnly[0].Indicator != "PE checksum" {
		t.Fatalf("stable-only hygiene = %+v, want only the deterministic row", stableOnly)
	}
}

// --- source_tools_test.go ---
func newSourceToolTestEvolver(t *testing.T) (*evolver, string) {
	t.Helper()
	dir := t.TempDir()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	roots, err := newSourceRoots("module", sourceRoot{Name: "module", Dir: dir, Writable: true})
	if err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg:   EvolveConfig{LoopID: "loop", Module: "module", ModuleDir: dir, Iterations: 20},
		db:    db,
		roots: roots,
		logf:  func(logging.Class, string, ...any) {},
	}
	return e, dir
}

func callTool(t *testing.T, e *evolver, name string, args any) toolResult {
	t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	coreTool := e.editSourceTool()
	switch name {
	case "EditSource":
	case "SourceWrite":
		coreTool = e.sourceWriteTool()
	case "SourceMultiEdit":
		coreTool = e.sourceMultiEditTool()
	case "SourceDelete":
		coreTool = e.sourceDeleteTool()
	case "SourceMove":
		coreTool = e.sourceMoveTool()
	default:
		t.Fatalf("unknown tool %s", name)
	}
	result, err := coreTool.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	return toolResult{isError: result.IsError, text: result.Flatten()}
}

func TestSourceTreeHidesVendorAndHonorsDepth(t *testing.T) {
	e, dir := newSourceToolTestEvolver(t)
	for _, path := range []string{"internal/agent", "vendor/dep", "build"} {
		if err := os.MkdirAll(filepath.Join(dir, path), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{"internal/agent/main.go", "vendor/dep/dep.go", "build/gen.go", "README.md"} {
		if err := os.WriteFile(filepath.Join(dir, path), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	result, err := sourceTreeTool(e.roots).Call(context.Background(), json.RawMessage(`{"depth":3}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	out := result.Flatten()
	for _, want := range []string{"internal/", "agent/", "main.go", "README.md", "vendor/ (skipped"} {
		if !strings.Contains(out, want) {
			t.Fatalf("tree missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "dep.go") {
		t.Fatalf("tree exposed vendor contents:\n%s", out)
	}
	if strings.Contains(out, "gen.go") {
		t.Fatalf("tree exposed build output:\n%s", out)
	}
	result, err = sourceTreeTool(e.roots).Call(context.Background(), json.RawMessage(`{"include_vendor":true,"depth":2}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if out := result.Flatten(); !strings.Contains(out, "dep/") {
		t.Fatalf("include_vendor did not reveal vendor:\n%s", out)
	}
	scopedRaw, err := json.Marshal(map[string]any{"path": filepath.Join(dir, "internal"), "depth": 1})
	if err != nil {
		t.Fatal(err)
	}
	result, err = sourceTreeTool(e.roots).Call(context.Background(), scopedRaw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out := result.Flatten(); !strings.Contains(out, "agent/") || strings.Contains(out, "README.md") {
		t.Fatalf("scoped tree wrong:\n%s", out)
	}
}

func TestEditSourceReplaceAll(t *testing.T) {
	e, dir := newSourceToolTestEvolver(t)
	path := filepath.Join(dir, "a.go")
	if err := os.WriteFile(path, []byte("foo\nfoo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := callTool(t, e, "EditSource", map[string]any{
		"file": path, "old_string": "foo", "new_string": "bar",
	}); !got.isError {
		t.Fatalf("non-unique edit without replace_all was accepted: %s", got.text)
	}
	if got := callTool(t, e, "EditSource", map[string]any{
		"file": path, "old_string": "foo", "new_string": "bar", "replace_all": true,
	}); got.isError {
		t.Fatalf("replace_all failed: %s", got.text)
	}
	data, _ := os.ReadFile(path)
	if string(data) != "bar\nbar\n" {
		t.Fatalf("replace_all = %q", data)
	}
}

func TestSourceWriteCreatesDirsAndReverts(t *testing.T) {
	e, dir := newSourceToolTestEvolver(t)
	content := "package agent\n\nfunc Run() {}\n"
	path := filepath.Join(dir, "internal/newpkg/agent.go")
	got := callTool(t, e, "SourceWrite", map[string]any{
		"file": path, "content": content, "reason": "new package",
	})
	if got.isError {
		t.Fatalf("SourceWrite failed: %s", got.text)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != content {
		t.Fatalf("written file = %q err=%v", data, err)
	}
	if _, err := e.applyRevertEdits(context.Background(), []revertEdit{{
		id: 1, module: "module", file: "internal/newpkg/agent.go", old: "", new: content, created: true,
	}}, "test"); err != nil {
		t.Fatalf("revert create: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("revert did not remove created file: %v", err)
	}
}

func TestSourceWriteOverwritesAndReverts(t *testing.T) {
	e, dir := newSourceToolTestEvolver(t)
	path := filepath.Join(dir, "agent.go")
	if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := callTool(t, e, "SourceWrite", map[string]any{
		"file": path, "content": "new\n", "reason": "rewrite",
	})
	if got.isError {
		t.Fatalf("overwrite failed: %s", got.text)
	}
	if data, _ := os.ReadFile(path); string(data) != "new\n" {
		t.Fatalf("overwrite = %q", data)
	}
	var id int64
	if err := e.db.SQL().QueryRow(`SELECT id FROM loop_edits WHERE loop_id='loop' ORDER BY id DESC LIMIT 1`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := e.applyRevertEdits(context.Background(), []revertEdit{{
		id: id, module: "module", file: "agent.go", old: "old\n", new: "new\n",
	}}, "test"); err != nil {
		t.Fatalf("revert overwrite: %v", err)
	}
	if data, _ := os.ReadFile(path); string(data) != "old\n" {
		t.Fatalf("revert overwrite = %q", data)
	}
}

func TestSourceMultiEditIsAtomic(t *testing.T) {
	e, dir := newSourceToolTestEvolver(t)
	path := filepath.Join(dir, "a.go")
	if err := os.WriteFile(path, []byte("one two\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := callTool(t, e, "SourceMultiEdit", map[string]any{
		"file": path,
		"edits": []map[string]any{
			{"old_string": "one", "new_string": "ONE"},
			{"old_string": "missing", "new_string": "x"},
		},
	})
	if !got.isError {
		t.Fatalf("failed multi-edit was accepted: %s", got.text)
	}
	if data, _ := os.ReadFile(path); string(data) != "one two\n" {
		t.Fatalf("failed multi-edit changed the file: %q", data)
	}
	got = callTool(t, e, "SourceMultiEdit", map[string]any{
		"file": path,
		"edits": []map[string]any{
			{"old_string": "one", "new_string": "ONE"},
			{"old_string": "two", "new_string": "TWO"},
		},
	})
	if got.isError {
		t.Fatalf("multi-edit failed: %s", got.text)
	}
	if data, _ := os.ReadFile(path); string(data) != "ONE TWO\n" {
		t.Fatalf("multi-edit = %q", data)
	}
}

func TestSourceDeleteReverts(t *testing.T) {
	e, dir := newSourceToolTestEvolver(t)
	path := filepath.Join(dir, "obsolete.go")
	content := "package obsolete\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	got := callTool(t, e, "SourceDelete", map[string]any{"file": path, "reason": "removed"})
	if got.isError {
		t.Fatalf("delete failed: %s", got.text)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("delete left the file: %v", err)
	}
	var id int64
	if err := e.db.SQL().QueryRow(`SELECT id FROM loop_edits WHERE loop_id='loop' ORDER BY id DESC LIMIT 1`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := e.applyRevertEdits(context.Background(), []revertEdit{{
		id: id, module: "module", file: "obsolete.go", old: content, new: "",
	}}, "test"); err != nil {
		t.Fatalf("revert delete: %v", err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != content {
		t.Fatalf("revert delete = %q err=%v", data, err)
	}
}

func TestSourceMoveReverts(t *testing.T) {
	e, dir := newSourceToolTestEvolver(t)
	from := filepath.Join(dir, "old.go")
	to := filepath.Join(dir, "pkg", "new.go")
	content := "package pkg\n"
	if err := os.WriteFile(from, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := callTool(t, e, "SourceMove", map[string]any{
		"from": from, "to": to, "reason": "package split",
	}); got.isError {
		t.Fatalf("move failed: %s", got.text)
	}
	if data, err := os.ReadFile(to); err != nil || string(data) != content {
		t.Fatalf("moved file = %q err=%v", data, err)
	}
	if _, err := os.Stat(from); !os.IsNotExist(err) {
		t.Fatalf("move left the source: %v", err)
	}
	rows, err := e.db.SQL().Query(`SELECT id, COALESCE(module, ''), file, old, new, created FROM loop_edits WHERE loop_id='loop' ORDER BY id DESC`)
	if err != nil {
		t.Fatal(err)
	}
	edits, err := scanRevertEdits(rows)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.applyRevertEdits(context.Background(), edits, "test"); err != nil {
		t.Fatalf("revert move: %v", err)
	}
	if data, err := os.ReadFile(from); err != nil || string(data) != content {
		t.Fatalf("revert source = %q err=%v", data, err)
	}
	if _, err := os.Stat(to); !os.IsNotExist(err) {
		t.Fatalf("revert left the destination: %v", err)
	}
}

func TestSourceLocatorIgnoresManifestArchitectureTokens(t *testing.T) {
	dir := t.TempDir()
	build := "x64 | amd64)\n\"$C2_WIN\"/syscall_amd64.S \"$BUILDDIR\"/\nif [[ \"$ARCH\" == x64 || \"$ARCH\" == amd64 ]]; then\n"
	if err := os.WriteFile(filepath.Join(dir, "build.sh"), []byte(build), 0o600); err != nil {
		t.Fatal(err)
	}
	locator := newLocator(newSourceIndex(dir))
	indicator := `<assemblyIdentity type="win32" name="Microsoft.Windows.Application" version="1.0.0.0" processorArchitecture="amd64"/>`
	if got := locator.Locate(indicator); len(got) != 0 {
		t.Fatalf("manifest literal mapped to unrelated architecture lines: %+v", got)
	}
}

func TestSourceIndexSkipsDependenciesAndKeepsLargeTrees(t *testing.T) {
	dir := t.TempDir()
	for _, path := range []string{"vendor/dep/bad.go", "build/gen.go"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, path)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, path), []byte("package dep\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	for i := range 600 {
		name := filepath.Join(dir, "src", fmt.Sprintf("file%03d.go", i))
		if err := os.WriteFile(name, []byte("package src\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	index := newSourceIndex(dir)
	var sawLast bool
	for _, file := range index.Files {
		if strings.HasPrefix(file.Rel, "vendor/") || strings.HasPrefix(file.Rel, "build/") {
			t.Fatalf("index included dependency file %s", file.Rel)
		}
		if file.Rel == "src/file599.go" {
			sawLast = true
		}
	}
	if !sawLast {
		t.Fatalf("index stopped before the last source file (%d files)", len(index.Files))
	}
}

func TestSourceMultiEditGuardsForbiddenSplitNoOpAndNonRegular(t *testing.T) {
	e, dir := newSourceToolTestEvolver(t)
	path := filepath.Join(dir, "loader.c")
	if err := os.WriteFile(path, []byte("int x = 1;\nint y = 2;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Splitting a forbidden token across two edits must be rejected.
	got := callTool(t, e, "SourceMultiEdit", map[string]any{
		"file": path,
		"edits": []map[string]any{
			{"old_string": "int x = 1;\n", "new_string": "memfd_"},
			{"old_string": "int y = 2;", "new_string": "create(0, 0);"},
		},
	})
	if !got.isError {
		t.Fatalf("split forbidden token was accepted: %s", got.text)
	}
	// Cancelling edits that leave content unchanged must be rejected.
	got = callTool(t, e, "SourceMultiEdit", map[string]any{
		"file": path,
		"edits": []map[string]any{
			{"old_string": "int x = 1;", "new_string": "int x = 9;"},
			{"old_string": "int x = 9;", "new_string": "int x = 1;"},
		},
	})
	if !got.isError {
		t.Fatalf("cancelling no-op multi-edit was accepted: %s", got.text)
	}
	// Directory target must be rejected as not a regular file.
	subDir := filepath.Join(dir, "subdir")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	got = callTool(t, e, "SourceMultiEdit", map[string]any{
		"file":  subDir,
		"edits": []map[string]any{{"old_string": "a", "new_string": "b"}},
	})
	if !got.isError {
		t.Fatalf("directory target was accepted: %s", got.text)
	}
}

func TestSourceMovePreservesModeAndToolsBoundReadSize(t *testing.T) {
	e, dir := newSourceToolTestEvolver(t)
	script := filepath.Join(dir, "build.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(script, 0o755); err != nil {
		t.Fatal(err)
	}
	movedScript := filepath.Join(dir, "scripts", "build.sh")
	if got := callTool(t, e, "SourceMove", map[string]any{
		"from": script, "to": movedScript, "reason": "move script",
	}); got.isError {
		t.Fatalf("SourceMove failed: %s", got.text)
	}
	info, err := os.Stat(movedScript)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("moved file mode = %o, want 0755", info.Mode().Perm())
	}

	big := filepath.Join(dir, "oversized.c")
	if err := os.WriteFile(big, make([]byte, maxSourceFileBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		tool string
		args map[string]any
	}{
		{"SourceWrite", map[string]any{"file": big, "content": "small\n"}},
		{"SourceMultiEdit", map[string]any{"file": big, "edits": []map[string]any{{"old_string": "a", "new_string": "b"}}}},
		{"SourceDelete", map[string]any{"file": big}},
		{"SourceMove", map[string]any{"from": big, "to": filepath.Join(dir, "moved.c")}},
	} {
		got := callTool(t, e, tc.tool, tc.args)
		if !got.isError {
			t.Fatalf("%s accepted oversized file: %s", tc.tool, got.text)
		}
	}
}

func TestWriteToolsEnforceAbsolutePathsAndReadOnlyRoots(t *testing.T) {
	e, dir := newSourceToolTestEvolver(t)
	roDir := t.TempDir()
	outsideDir := t.TempDir()
	roFile := filepath.Join(roDir, "ro.c")
	outsideFile := filepath.Join(outsideDir, "out.c")
	for _, p := range []string{roFile, outsideFile} {
		if err := os.WriteFile(p, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	roots, err := newSourceRoots("module",
		sourceRoot{Name: "module", Dir: dir, Writable: true},
		sourceRoot{Name: "common", Dir: roDir, Writable: false},
	)
	if err != nil {
		t.Fatal(err)
	}
	e.roots = roots
	for _, tc := range []struct {
		tool string
		args map[string]any
	}{
		{"EditSource", map[string]any{"file": "rel.c", "old_string": "", "new_string": "x"}},
		{"EditSource", map[string]any{"file": roFile, "old_string": "x", "new_string": "y"}},
		{"EditSource", map[string]any{"file": outsideFile, "old_string": "x", "new_string": "y"}},
		{"SourceWrite", map[string]any{"file": roFile, "content": "y\n"}},
		{"SourceWrite", map[string]any{"file": outsideFile, "content": "y\n"}},
		{"SourceDelete", map[string]any{"file": roFile}},
		{"SourceMove", map[string]any{"from": roFile, "to": filepath.Join(dir, "stolen.c")}},
	} {
		if got := callTool(t, e, tc.tool, tc.args); !got.isError {
			t.Fatalf("%s(%+v) was accepted: %s", tc.tool, tc.args, got.text)
		}
	}

	// normalizeTraitFiles maps absolute paths inside the payload module root to relative paths.
	absInModule := filepath.Join(dir, "src", "main.c")
	normalized := e.normalizeTraitFiles([]rounds.TraitSpec{{
		Name:  "t1",
		Files: []string{absInModule, roFile},
	}})
	if len(normalized) != 1 || normalized[0].Files[0] != "src/main.c" || normalized[0].Files[1] != roFile {
		t.Fatalf("normalizeTraitFiles = %+v", normalized)
	}
}

// --- modules_testmain_test.go ---
// TestMain registers the bundled detection and producer manifests so package tests see the
// same module coverage a real install does. The registry is the single source
// of truth; no module name is assumed.
func TestMain(m *testing.M) {
	registerBundledDetectionModules()
	os.Exit(m.Run())
}

func registerBundledDetectionModules() {
	root := filepath.Join("..", "..", "..", "..", "modules")
	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		dir := filepath.Join(root, entry.Name())
		configs, err := modconfig.ReadConfigs(filepath.Join(dir, "config.json"))
		if err != nil {
			continue
		}
		for _, mod := range configs {
			if mod == nil || (!mod.Detection && !mod.Producer) {
				continue
			}
			mod.Path = dir
			def.Modules.Store(strings.ToLower(mod.Name), mod)
		}
	}
}

func TestParseProducerDirsResolvesBareInstalledName(t *testing.T) {
	dir := t.TempDir()
	previous, hadPrevious := def.Modules.Load("crystal_pack")
	def.Modules.Store("crystal_pack", &def.ModuleConfig{Name: "crystal_pack", Path: dir, Producer: true, IsLocal: true, Platform: "generic"})
	t.Cleanup(func() {
		if hadPrevious {
			def.Modules.Store("crystal_pack", previous)
			return
		}
		def.Modules.Delete("crystal_pack")
	})

	got, err := ParseProducerDirs([]string{"crystal_pack"})
	if err != nil {
		t.Fatal(err)
	}
	if got["crystal_pack"] != dir {
		t.Fatalf("crystal_pack dir = %q, want %q", got["crystal_pack"], dir)
	}
}

func TestParseProducerDirsRejectsUnknownBareName(t *testing.T) {
	if _, err := ParseProducerDirs([]string{"not_installed"}); err == nil {
		t.Fatal("an unknown bare producer name was accepted")
	}
}

func TestParseProducerDirsKeepsExplicitDir(t *testing.T) {
	got, err := ParseProducerDirs([]string{"donut=/opt/donut"})
	if err != nil {
		t.Fatal(err)
	}
	if got["donut"] != "/opt/donut" {
		t.Fatalf("donut dir = %q, want /opt/donut", got["donut"])
	}
}

func TestLinuxProducerDirUsesSiblingWhenNotInstalled(t *testing.T) {
	previous, hadPrevious := def.Modules.Load("malasada")
	def.Modules.Delete("malasada")
	t.Cleanup(func() {
		if hadPrevious {
			def.Modules.Store("malasada", previous)
			return
		}
		def.Modules.Delete("malasada")
	})

	root := t.TempDir()
	moduleDir := filepath.Join(root, "core", "modules", "stager_linux")
	malasadaDir := filepath.Join(root, "core", "modules", "malasada")
	if err := os.MkdirAll(moduleDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(malasadaDir, 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := `{"name":"malasada","is_local":true,"producer":true,"platform":"Linux"}`
	if err := os.WriteFile(filepath.Join(malasadaDir, "config.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := LinuxProducerDir(moduleDir); got != malasadaDir {
		t.Fatalf("LinuxProducerDir = %q, want %q", got, malasadaDir)
	}
}

func TestParseProducerDirsResolvesAnyManifestProducer(t *testing.T) {
	dir := t.TempDir()
	previous, hadPrevious := def.Modules.Load("custom_producer")
	def.Modules.Store("custom_producer", &def.ModuleConfig{
		Name: "custom_producer", Path: dir, Producer: true, IsLocal: true, Platform: "generic",
	})
	t.Cleanup(func() {
		if hadPrevious {
			def.Modules.Store("custom_producer", previous)
			return
		}
		def.Modules.Delete("custom_producer")
	})
	got, err := ParseProducerDirs([]string{"custom_producer"})
	if err != nil {
		t.Fatal(err)
	}
	if got["custom_producer"] != dir {
		t.Fatalf("custom producer dir = %q, want %q", got["custom_producer"], dir)
	}
}

func TestFreshRoundObjectiveNamesBaselineAndReplay(t *testing.T) {
	objective := (&evolver{}).roundObjective()
	for _, want := range []string{"fresh loop", "untouched baseline", "ReplayCommit"} {
		if !strings.Contains(objective, want) {
			t.Fatalf("fresh round objective missing %q: %s", want, objective)
		}
	}
}

func TestReplayCommitAppliesRecordedTree(t *testing.T) {
	ctx := context.Background()
	storeRoot := t.TempDir()
	moduleDir := t.TempDir()
	for name, body := range map[string]string{
		"a.c":      "int a(void){return 0;}\n",
		"old.c":    "int old(void){return 0;}\n",
		"build.sh": "#!/bin/sh\nexit 0\n",
	} {
		if err := os.WriteFile(filepath.Join(moduleDir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	roots := []model.SourceRoot{{Name: "loader_windows", Dir: moduleDir, Writable: true}}
	prior, err := gitstore.NewRecorder(storeRoot, "loop-prior", roots, func(logging.Class, string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	if err := prior.Init(ctx); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(moduleDir, "a.c"), []byte("int a(void){return 1;}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(moduleDir, "extra.c"), []byte("int extra(void){return 1;}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(moduleDir, "old.c")); err != nil {
		t.Fatal(err)
	}
	priorCommit, err := prior.Commit(ctx, roots[0], "verified winning stack")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(moduleDir, "a.c"), []byte("int a(void){return 0;}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(moduleDir, "extra.c")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(moduleDir, "old.c"), []byte("int old(void){return 0;}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	current, err := gitstore.NewRecorder(storeRoot, "loop-current", roots, func(logging.Class, string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	if err := current.Init(ctx); err != nil {
		t.Fatal(err)
	}
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	e := &evolver{
		cfg: EvolveConfig{
			Module: "loader_windows", ModuleDir: moduleDir, StoreRoot: storeRoot,
			Iterations: 3,
		},
		git:  current,
		db:   db,
		logf: func(logging.Class, string, ...any) {},
	}
	e.roots = e.sourceRoots()
	res, err := e.replayCommitTool().Call(ctx, json.RawMessage(`{"loop_id":"loop-prior","commit":"`+priorCommit[:12]+`"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("ReplayCommit: %v %+v", err, res)
	}
	got, err := os.ReadFile(filepath.Join(moduleDir, "a.c"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "int a(void){return 1;}\n" {
		t.Fatalf("a.c after replay = %q", got)
	}
	if _, err := os.Stat(filepath.Join(moduleDir, "extra.c")); err != nil {
		t.Fatalf("extra.c missing after replay: %v", err)
	}
	if _, err := os.Stat(filepath.Join(moduleDir, "old.c")); !os.IsNotExist(err) {
		t.Fatalf("old.c was not deleted after replay: %v", err)
	}
	var edits int
	if err := db.SQL().QueryRowContext(ctx, `SELECT COUNT(*) FROM loop_edits WHERE loop_id = ?`, e.cfg.LoopID).Scan(&edits); err != nil {
		t.Fatal(err)
	}
	if edits != 3 {
		t.Fatalf("recorded edits = %d, want 3", edits)
	}
	bad, err := e.replayCommitTool().Call(ctx, json.RawMessage(`{"loop_id":"loop-missing","commit":"`+priorCommit[:12]+`"}`), nil)
	if err != nil || !bad.IsError {
		t.Fatalf("ReplayCommit accepted a missing loop tree: %v %+v", err, bad)
	}
}

func TestGitHistoryTool(t *testing.T) {
	ctx := context.Background()
	recorder, root, moduleDir := newGitTestRecorder(t)
	if err := recorder.Init(ctx); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(moduleDir, "a.c"), []byte("int a(void){return 2;}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	head, err := recorder.Commit(ctx, root, "cycle 1")
	if err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg:  EvolveConfig{Module: "loader_windows", StoreRoot: t.TempDir()},
		git:  recorder,
		logf: func(logging.Class, string, ...any) {},
	}
	res, err := e.gitHistoryTool().Call(ctx, json.RawMessage(`{"limit":5}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("GitHistory: %v %+v", err, res)
	}
	if !strings.Contains(res.Flatten(), "cycle 1") {
		t.Fatalf("GitHistory output = %s", res.Flatten())
	}
	res, err = e.gitHistoryTool().Call(ctx, json.RawMessage(`{"commit":"`+head+`"}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "a.c") || !strings.Contains(res.Flatten(), "+int a(void){return 2;}") {
		t.Fatalf("GitHistory show: %v %+v", err, res)
	}
	res, err = e.gitHistoryTool().Call(ctx, json.RawMessage(`{"commit":"`+head[:12]+`"}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "int a(void){return 2;}") {
		t.Fatalf("GitHistory short commit: %v %+v", err, res)
	}
	res, err = e.gitHistoryTool().Call(ctx, json.RawMessage(`{"root":"nope"}`), nil)
	if err != nil || !res.IsError {
		t.Fatalf("GitHistory accepted an unknown root: %v %+v", err, res)
	}
}

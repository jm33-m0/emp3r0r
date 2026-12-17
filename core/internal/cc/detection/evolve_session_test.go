package detection

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

func TestResilientProviderRetriesEmptyResponse(t *testing.T) {
	next := &emptyThenTextProvider{text: `{"action":"stop","final":{"summary":"done"}}`}
	provider := &resilientProvider{next: next, logf: func(logging.Class, string, ...any) {}}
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
	defer db.Close()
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
		text, err := c.runSession(ctx, roleEditor, "edit now", func(reason string) string {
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
	defer db.Close()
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
		text, err := c.runSession(ctx, roleEditor, "edit now", func(reason string) string {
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
	defer db.Close()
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
	for _, tc := range []struct{ module, path string }{
		{"", "module/selfload.c"},
		{"module", "module/selfload.c"},
		{"", "donut/config.json"},
	} {
		root, path, err := roots.resolve(tc.module, tc.path)
		if err != nil {
			t.Fatalf("resolve %s/%s: %v", tc.module, tc.path, err)
		}
		if !strings.HasSuffix(path, filepath.Base(tc.path)) {
			t.Fatalf("resolve %s/%s = %s", tc.module, tc.path, path)
		}
		_ = root
	}
}

func TestTelemetryQueryErrorListsColumns(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_, queryErr := db.Query(context.Background(), "SELECT attrs FROM findings", 10)
	if queryErr == nil {
		t.Fatal("expected the unknown-column error")
	}
	hint := db.explainQueryError(context.Background(), "SELECT attrs FROM findings", queryErr)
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

func runEditorScriptLoop(t *testing.T, editor []llm.Message) (*EvolveResult, string) {
	t.Helper()
	moduleDir := t.TempDir()
	sourcePath := filepath.Join(moduleDir, "bootstrap.c")
	if err := os.WriteFile(sourcePath, []byte("const char *process = \"OLD\";\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	build := func(_ string, _ map[string]string) (string, error) {
		path := filepath.Join(t.TempDir(), "loader.exe")
		if err := os.WriteFile(path, testPEImage(0), 0o600); err != nil {
			return "", err
		}
		return fmt.Sprintf("[+] generated payload: %s (9 bytes)\n", path), nil
	}
	shellcode := filepath.Join(t.TempDir(), "agent.bin")
	if err := os.WriteFile(shellcode, []byte(strings.Repeat("S", 40000)), 0o600); err != nil {
		t.Fatal(err)
	}
	server, _ := fakeEvolveSandbox(t)
	provider := &roleScriptProvider{scripts: map[string][]llm.Message{
		"planner": {
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
				llm.TextBlock(`{"action":"test","mechanism":"self-load","technique":"bootstrap-default","editor_brief":"change the default in bootstrap.c","reason":"test"}`),
			}},
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
				llm.TextBlock(`{"action":"stop","final":{"summary":"done","residual":[]}}`),
			}},
		},
		"editor": editor,
	}}
	result, err := RunEvolve(context.Background(), EvolveConfig{
		Provider: provider, Model: "scripted",
		Module: "loader_windows", ModuleDir: moduleDir,
		Shellcode: shellcode, SandboxURL: server.URL, StoreRoot: t.TempDir(),
		Stages: []string{"dynamic"}, Iterations: 2, Turns: 8, Build: build,
	})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	return result, string(data)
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

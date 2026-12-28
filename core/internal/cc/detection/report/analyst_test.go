package report

import (
	"context"
	"encoding/json"
	"iter"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/tool"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/sourcetree"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/telemetry"
)

type scriptedProvider struct{ answer string }

func (p scriptedProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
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

func (p scriptedProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(p.answer)}}, "end_turn", llm.Usage{}, nil
}

func TestAnalystPathStaysInsideModuleDir(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "build.sh"), []byte("#!/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := sourcetree.AnalystPath(root, "../secret.c"); err == nil {
		t.Fatal("escaping path accepted")
	}
	if _, err := sourcetree.AnalystPath(root, "build.sh"); err != nil {
		t.Fatalf("valid path rejected: %v", err)
	}
}

func TestAnalystParsesEditProposals(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bootstrap.c"), []byte("void run(void) {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	analyst, err := NewAnalyst(AnalystConfig{Provider: scriptedProvider{answer: `{"summary":"replace the literal","edits":[{"file":"bootstrap.c","line":1,"reason":"scanner hit","change":"derive the name at runtime"}]}`}, WorkingDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	answer, err := analyst.Analyze(context.Background(), analysis.Feedback{RunID: "run-1", Module: "loader_windows", ModuleDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Summary string `json:"summary"`
		Edits   []struct {
			File string `json:"file"`
		} `json:"edits"`
	}
	if err := json.Unmarshal(answer, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Summary != "replace the literal" || len(parsed.Edits) != 1 || parsed.Edits[0].File != "bootstrap.c" {
		t.Fatalf("answer = %+v", parsed)
	}
}

func TestAnalystToolsAreReadOnlyAndScoped(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "bootstrap.c"), []byte("line one\nVirtualAllocEx(h, 0, 0, 0, 0);\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	list := analystListTool(root)
	if !list.IsReadOnly(nil) {
		t.Fatal("SourceList is not read-only")
	}
	result, err := list.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil || !strings.Contains(result.Flatten(), "bootstrap.c") {
		t.Fatalf("list = %q err=%v", result.Flatten(), err)
	}
	listedPath := strings.TrimSpace(result.Flatten())
	read := analystReadTool(root)
	readRaw, err := json.Marshal(map[string]any{"path": listedPath, "start_line": 2, "end_line": 2})
	if err != nil {
		t.Fatal(err)
	}
	result, err = read.Call(context.Background(), readRaw, nil)
	if err != nil || !strings.Contains(result.Flatten(), "VirtualAllocEx") {
		t.Fatalf("read = %q err=%v", result.Flatten(), err)
	}
	result, err = read.Call(context.Background(), json.RawMessage(`{"path":"../secret.c"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !result.IsError {
		t.Fatalf("escaping read succeeded: %q", result.Flatten())
	}
	search := analystSearchTool(root)
	result, err = search.Call(context.Background(), json.RawMessage(`{"pattern":"VirtualAlloc"}`), nil)
	if err != nil || !strings.Contains(result.Flatten(), "bootstrap.c:2") {
		t.Fatalf("search = %q err=%v", result.Flatten(), err)
	}
}

func TestAnalystTelemetryToolIsReadOnly(t *testing.T) {
	db, err := telemetry.OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	fixture := `[
{"type":"meta","func":"init","trace_id":41,"version":"1.0","do_etw":true,"targets":["malware"],"event_time":134382680038271379},
{"type":"process_query","func":"peb","id":2,"pid":8216,"parent_pid":4856,"image_path":"C:\\Users\\Public\\Downloads\\sample.exe","trace_id":41,"event_time":134382680109164370}
]`
	if _, err := db.Import(context.Background(), []byte(fixture), telemetry.ImportOptions{}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bootstrap.c"), []byte("void f(void) {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	analyst, err := NewAnalyst(AnalystConfig{
		Provider:   scriptedProvider{answer: `{"summary":"ok","edits":[]}`},
		WorkingDir: dir, Telemetry: db,
	})
	if err != nil {
		t.Fatal(err)
	}
	var telemetryTool tool.CoreTool
	for _, candidate := range analyst.tools {
		if candidate.Name() == "TelemetryQuery" {
			telemetryTool = candidate
		}
	}
	if telemetryTool == nil {
		t.Fatal("TelemetryQuery tool is missing")
	}
	if !telemetryTool.IsReadOnly(nil) {
		t.Fatal("TelemetryQuery is not read-only")
	}
	result, err := telemetryTool.Call(context.Background(),
		json.RawMessage(`{"sql":"SELECT count(*) AS n FROM events"}`), nil)
	if err != nil || result.IsError || !strings.Contains(result.Flatten(), `"rows":[[`) {
		t.Fatalf("query = %q err=%v", result.Flatten(), err)
	}
	result, err = telemetryTool.Call(context.Background(),
		json.RawMessage(`{"sql":"DELETE FROM events"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !result.IsError {
		t.Fatalf("write query succeeded: %q", result.Flatten())
	}
}

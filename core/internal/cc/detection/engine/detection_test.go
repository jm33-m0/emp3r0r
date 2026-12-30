package engine

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"iter"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/rounds"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/sandbox"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

// --- detection_test.go ---
func TestParseGeneratedPayloads(t *testing.T) {
	log := strings.Join([]string{
		"building stager",
		"[+] generated payload: /tmp/work/stager.bin (4096 bytes)",
		"[+] generated payload: C:\\out\\loader.exe (1024 bytes)\r",
		"[+] generated payload: broken line",
		"[+] generated payload: /tmp/zero.bin (0 bytes)",
	}, "\n")
	got := ParseGeneratedPayloads(log)
	if len(got) != 2 {
		t.Fatalf("payloads = %d, want 2: %+v", len(got), got)
	}
	if got[0].Path != "/tmp/work/stager.bin" || got[0].Size != 4096 {
		t.Fatalf("first = %+v", got[0])
	}
	if got[1].Path != `C:\out\loader.exe` || got[1].Size != 1024 {
		t.Fatalf("second = %+v", got[1])
	}
}

func TestBuildPlanSeparatesPassiveAndActiveStages(t *testing.T) {
	dir := t.TempDir()
	artifact := filepath.Join(dir, "loader.exe")
	if err := os.WriteFile(artifact, []byte("MZ\x90\x00payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bootstrap.c"), []byte("void run(void) {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	health := Health{
		URL:         "http://127.0.0.1:1337",
		Available:   true,
		Scanners:    []Scanner{{Group: "static", Name: "yara", Status: "ok", Enabled: true, Exists: true}, {Group: "dynamic", Name: "pe_sieve", Status: "ok", Enabled: true, Exists: true}},
		EDRProfiles: []string{"elastic"},
	}
	plan, err := BuildPlan(Request{Module: "loader_windows", ModuleDir: dir, Platform: "Windows", ArtifactPath: artifact}, health)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Artifact.Kind != "pe" || plan.Platform != "windows" {
		t.Fatalf("artifact = %+v platform = %s", plan.Artifact, plan.Platform)
	}
	var static, dynamic, edr int
	for _, stage := range plan.Stages {
		switch stage.Kind {
		case StageStatic:
			static++
			if stage.Executes || stage.RequiresApproval || !stage.Runnable {
				t.Fatalf("static stage = %+v", stage)
			}
		case StageDynamic:
			dynamic++
			if !stage.Executes || !stage.RequiresApproval || !stage.Runnable {
				t.Fatalf("dynamic stage = %+v", stage)
			}
		case StageEDR:
			edr++
			if !stage.Executes || !stage.RequiresApproval || !stage.Runnable {
				t.Fatalf("EDR stage = %+v", stage)
			}
		}
	}
	if static != 1 || dynamic != 1 || edr != 1 {
		t.Fatalf("stages static=%d dynamic=%d edr=%d", static, dynamic, edr)
	}
	if len(plan.SourceTargets) == 0 {
		t.Fatal("no source targets listed")
	}
}

func TestBuildPlanLinuxRunsDetonation(t *testing.T) {
	dir := t.TempDir()
	artifact := filepath.Join(dir, "stager.bin")
	if err := os.WriteFile(artifact, []byte("\x7fELFpayload"), 0o600); err != nil {
		t.Fatal(err)
	}
	health := Health{
		Available: true,
		Scanners:  []Scanner{{Group: "static", Name: "yara", Status: "ok", Enabled: true, Exists: true}, {Group: "dynamic", Name: "tracee", Status: "ok", Enabled: true, Exists: true}},
	}
	plan, err := BuildPlan(Request{Module: "stager_linux", ModuleDir: dir, Platform: "Linux", ArtifactPath: artifact}, health)
	if err != nil {
		t.Fatal(err)
	}
	runnable := false
	for _, stage := range plan.Stages {
		if stage.Kind == StageDynamic {
			runnable = stage.Runnable && stage.Executes && stage.RequiresApproval
		}
	}
	if !runnable {
		t.Fatalf("Linux dynamic stage is not runnable: %+v", plan.Stages)
	}
}

func TestBuildPlanUnknownPlatformSkipsDetonation(t *testing.T) {
	dir := t.TempDir()
	artifact := filepath.Join(dir, "sample.bin")
	if err := os.WriteFile(artifact, []byte("MZpayload"), 0o600); err != nil {
		t.Fatal(err)
	}
	health := Health{
		Available: true,
		Scanners:  []Scanner{{Group: "dynamic", Name: "pe_sieve", Status: "ok", Enabled: true, Exists: true}},
	}
	plan, err := BuildPlan(Request{Module: "custom", ModuleDir: dir, Platform: "freebsd", ArtifactPath: artifact}, health)
	if err != nil {
		t.Fatal(err)
	}
	for _, stage := range plan.Stages {
		if stage.Kind == StageDynamic && stage.Runnable {
			t.Fatalf("dynamic stage ran on an unsupported platform: %+v", stage)
		}
	}
}

func TestBuildFeedbackMapsIndicatorsToSource(t *testing.T) {
	dir := t.TempDir()
	source := "void run(void) {\n  void *p = VirtualAllocEx(h, 0, size, 0, 0);\n  char *s = \"secret-marker\";\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "bootstrap.c"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	raw := json.RawMessage(`{
	  "yara": {"matches": [{"rule": "C2_Beacon", "meta": {"severity": "HIGH"},
	    "strings": [{"identifier": "$a", "data": "VirtualAllocEx"}]}]},
	  "stringnalyzer": {"findings": {"found_suspicious_strings": ["secret-marker"],
	    "found_ip": ["203.0.113.9"]}}
	}`)
	run := Run{
		ID:     "loader_windows-abc",
		Module: "loader_windows",
		Plan:   Plan{Module: "loader_windows", ModuleDir: dir, Artifact: Artifact{Name: "loader.exe"}},
		Stages: []StageResult{{Kind: StageStatic, Tool: "yara", Status: "completed", Raw: raw}},
	}
	feedback := BuildFeedback(run)
	if len(feedback.Findings) < 2 {
		t.Fatalf("findings = %d: %+v", len(feedback.Findings), feedback.Findings)
	}
	var foundAPI, foundString bool
	for _, finding := range feedback.Findings {
		for _, location := range finding.Sources {
			if location.File != "bootstrap.c" {
				t.Fatalf("location = %+v", location)
			}
			switch finding.Indicator {
			case "VirtualAllocEx":
				foundAPI = true
				if location.Line != 2 {
					t.Fatalf("VirtualAllocEx line = %d", location.Line)
				}
			case "secret-marker":
				foundString = true
				if location.Line != 3 {
					t.Fatalf("secret-marker line = %d", location.Line)
				}
			}
		}
	}
	if !foundAPI || !foundString {
		t.Fatalf("API=%v string=%v findings=%+v", foundAPI, foundString, feedback.Findings)
	}
	if len(feedback.SourceEdits) == 0 {
		t.Fatal("no source edits")
	}
}

func TestRunPlanSkipsExecutionWithoutApproval(t *testing.T) {
	var dynamicCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/health":
			_, _ = fmt.Fprint(w, `{"scanners": {"rows": [
			  {"group":"static","name":"yara","status":"ok","enabled":true,"exists":true},
			  {"group":"dynamic","name":"pe_sieve","status":"ok","enabled":true,"exists":true}]},
			  "edr_agents": {"agents":[]}, "issues": []}`)
		case r.URL.Path == "/api/edr/profiles":
			_, _ = fmt.Fprint(w, `{"profiles": []}`)
		case r.URL.Path == "/upload":
			if err := r.ParseMultipartForm(1 << 20); err != nil {
				t.Errorf("multipart: %v", err)
			}
			_, _ = fmt.Fprint(w, `{"file_info": {"md5": "d41d8cd98f00b204e9800998ecf8427e", "sha256": "abc", "size": 10, "original_name": "loader.exe"}}`)
		case strings.HasPrefix(r.URL.Path, "/analyze/static/"):
			_, _ = fmt.Fprint(w, `{"status": "success", "results": {"yara": {"matches": [], "status": "completed"}}}`)
		case strings.HasPrefix(r.URL.Path, "/analyze/dynamic/"):
			dynamicCalls.Add(1)
			_, _ = fmt.Fprint(w, `{"status": "success"}`)
		case strings.HasPrefix(r.URL.Path, "/api/results/dynamic/"):
			_, _ = fmt.Fprint(w, `{"status": "completed", "scanners": {}}`)
		case strings.HasPrefix(r.URL.Path, "/api/results/risk/"):
			_, _ = fmt.Fprint(w, `{"risk_score": 0, "risk_level": "Low"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	loop, err := NewLoop(LoopConfig{SandboxURL: server.URL, StoreRoot: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	artifact := filepath.Join(dir, "loader.exe")
	if err := os.WriteFile(artifact, []byte("MZpayload"), 0o600); err != nil {
		t.Fatal(err)
	}
	plan, err := loop.CreatePlan(context.Background(), Request{Module: "loader_windows", ModuleDir: dir, Platform: "windows", ArtifactPath: artifact})
	if err != nil {
		t.Fatal(err)
	}

	run, err := loop.RunPlan(context.Background(), plan, RunOptions{Static: true, Dynamic: true})
	if err != nil {
		t.Fatal(err)
	}
	if dynamicCalls.Load() != 0 {
		t.Fatalf("dynamic ran without approval: %d calls", dynamicCalls.Load())
	}
	var skipped bool
	for _, stage := range run.Stages {
		if stage.Kind == StageDynamic && stage.Status == "skipped" && strings.Contains(stage.Reason, "approve_execution") {
			skipped = true
		}
	}
	if !skipped {
		t.Fatalf("dynamic stage was not skipped: %+v", run.Stages)
	}

	run, err = loop.RunPlan(context.Background(), plan, RunOptions{Static: true, Dynamic: true, ApproveExecution: true})
	if err != nil {
		t.Fatal(err)
	}
	if dynamicCalls.Load() != 1 {
		t.Fatalf("dynamic calls = %d, want 1", dynamicCalls.Load())
	}
	if !run.Executed {
		t.Fatal("run did not record execution")
	}
	if _, err := loop.Store.Load(run.ID); err != nil {
		t.Fatalf("load run: %v", err)
	}
}

func TestRunExecutedFalseWhenEDRStageFails(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/health":
			_, _ = w.Write([]byte(`{"scanners":{"rows":[]},"edr_agents":{"agents":[{"profile":"elastic","ok":true}]}}`))
		case r.URL.Path == "/api/edr/profiles":
			_, _ = w.Write([]byte(`{"profiles":[{"name":"elastic","kind":"edr"}]}`))
		case r.URL.Path == "/upload":
			_, _ = w.Write([]byte(`{"file_info":{"md5":"deadbeef","sha256":"deadbeef"}}`))
		case strings.HasPrefix(r.URL.Path, "/analyze/edr/"):
			http.Error(w, "bad gateway", http.StatusBadGateway)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	loop, err := NewLoop(LoopConfig{SandboxURL: server.URL, StoreRoot: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	artifact := filepath.Join(dir, "loader.exe")
	if err := os.WriteFile(artifact, []byte("MZpayload"), 0o600); err != nil {
		t.Fatal(err)
	}
	plan, err := loop.CreatePlan(t.Context(), Request{Module: "loader_windows", ModuleDir: dir, Platform: "windows", ArtifactPath: artifact})
	if err != nil {
		t.Fatal(err)
	}
	run, err := loop.RunPlan(t.Context(), plan, RunOptions{EDR: true, EDRProfile: "elastic", ApproveExecution: true})
	if !isSandboxInfrastructureError(err) {
		t.Fatalf("RunPlan error = %v, want a retryable sandbox infrastructure error", err)
	}
	if run.Executed {
		t.Fatalf("run.Executed = true after HTTP 502 EDR dispatch error, want false; stages=%+v", run.Stages)
	}
	if len(run.Stages) != 1 || run.Stages[0].Status != "error" {
		t.Fatalf("stages = %+v, want 1 errored EDR stage", run.Stages)
	}
}

func TestRunPlanRejectsCombinedDynamicAndEDR(t *testing.T) {
	loop, err := NewLoop(LoopConfig{SandboxURL: "http://127.0.0.1:1337", StoreRoot: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	plan := Plan{Module: "loader_windows", Platform: "windows"}
	_, err = loop.RunPlan(t.Context(), plan, RunOptions{Dynamic: true, EDR: true, ApproveExecution: true})
	if err == nil || !strings.Contains(err.Error(), "cannot run together") {
		t.Fatalf("combined dynamic+edr stages were accepted: %v", err)
	}
}

func TestStoreRecordsArtifactsAndRuns(t *testing.T) {
	store := NewStore(t.TempDir())
	dir := t.TempDir()
	artifactPath := filepath.Join(dir, "stager.bin")
	if err := os.WriteFile(artifactPath, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	artifact, err := InspectArtifact(artifactPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RecordArtifact("stager_linux", artifact); err != nil {
		t.Fatal(err)
	}
	known, ok := store.KnownArtifact("stager_linux", artifactPath)
	if !ok || known.SHA256 != artifact.SHA256 {
		t.Fatalf("known = %+v ok=%v", known, ok)
	}
	if _, ok := store.KnownArtifact("stager_linux", filepath.Join(dir, "other.bin")); ok {
		t.Fatal("unrecorded artifact accepted")
	}
	run := Run{Module: "stager_linux", Plan: Plan{Module: "stager_linux", Artifact: artifact}}
	saved, err := store.Save(run)
	if err != nil {
		t.Fatal(err)
	}
	latest, ok, err := store.Latest("stager_linux")
	if err != nil || !ok {
		t.Fatalf("latest ok=%v err=%v", ok, err)
	}
	if latest.ID != saved.ID {
		t.Fatalf("latest = %s want %s", latest.ID, saved.ID)
	}
	runs, err := store.List()
	if err != nil || len(runs) != 1 {
		t.Fatalf("runs = %d err=%v", len(runs), err)
	}
}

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

// --- coverage_test.go ---
func TestRenderLoopReportWarnsAboutCoverage(t *testing.T) {
	summary, _ := json.Marshal(cycleSummary{
		Execution:       executionVerified,
		HighFindings:    1,
		CoverageMissing: []string{"dynamic/yara: failed", "dynamic/pe_sieve: failed"},
	})
	cycles := []Cycle{{Iteration: 1, PayloadKey: "sha256:gap", Execution: executionVerified, Summary: string(summary)}}
	report := RenderLoopReport(map[string]any{"loop_id": "loop-coverage"}, cycles, nil)
	if !strings.Contains(report, "Final payload coverage is incomplete") || !strings.Contains(report, "dynamic/yara") {
		t.Fatalf("report does not warn about coverage:\n%s", report)
	}
	executive := RenderLoopSummary(map[string]any{"loop_id": "loop-coverage"}, cycles, nil)
	if !strings.Contains(executive, "| Coverage | incomplete") {
		t.Fatalf("summary does not warn about coverage:\n%s", executive)
	}
}

func TestReportMarksInstrumentationAndOverlayBlindSpots(t *testing.T) {
	reportCycle := func(iteration int, delivered []string, tops []string, note string, buildTail []string, high, static int) Cycle {
		summary, err := json.Marshal(cycleSummary{
			Execution:      executionVerified,
			TopFindings:    tops,
			Note:           note,
			BuildTail:      buildTail,
			HighFindings:   high,
			StaticFindings: static,
			Telemetry:      &TelemetryStats{Coverage: TelemetryCoverage{Delivered: delivered}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return Cycle{LoopID: "loop", Iteration: iteration, Execution: executionVerified, Findings: len(tops), Summary: string(summary)}
	}
	cycles := []Cycle{
		reportCycle(1, []string{"etw", "etwti"}, []string{"high telemetry/thread-suspend SuspendThread", "high pe/entropy .rdata"}, "baseline", nil, 2, 29),
		reportCycle(2, []string{"etw"}, []string{"high telemetry/process-access OpenProcess"}, "Container move", []string{"pack: appended 100-byte container as overlay at 1234"}, 1, 31),
	}
	out := RenderLoopSummary(map[string]any{"loop_id": "loop"}, cycles, nil)
	for _, want := range []string{"Counts are not comparable", "removed `etwti`", "Not attributable", "analyzer blind spot"} {
		if !strings.Contains(out, want) {
			t.Errorf("summary missing %q:\n%s", want, out)
		}
	}
}

// --- dll_execution_test.go ---
func TestAnalyzePassesDLLArgsToLitterBox(t *testing.T) {
	var mu sync.Mutex
	var gotArgs []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/analyze/dynamic/"):
			var req struct {
				Args []string `json:"args"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			gotArgs = append([]string(nil), req.Args...)
			mu.Unlock()
			_, _ = fmt.Fprint(w, `{"status":"success"}`)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/results/dynamic/"):
			_, _ = fmt.Fprint(w, `{"status":"completed","scanners":{}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client, err := NewClient(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := client.Analyze(context.Background(), "deadbeef", StageDynamic, true, []string{dllRunEntry})
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if !json.Valid(raw) {
		t.Fatalf("Analyze returned invalid JSON: %s", raw)
	}
	mu.Lock()
	defer mu.Unlock()
	if !reflect.DeepEqual(gotArgs, []string{"Run"}) {
		t.Fatalf("dynamic analysis args = %v, want [Run]", gotArgs)
	}
}

func TestAnalyzeSendsPerRequestExecTimeout(t *testing.T) {
	var mu sync.Mutex
	var gotTimeout int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/analyze/dynamic/"):
			var req struct {
				Args        []string `json:"args"`
				ExecTimeout int      `json:"exec_timeout"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			gotTimeout = req.ExecTimeout
			mu.Unlock()
			_, _ = fmt.Fprint(w, `{"status":"success"}`)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/results/dynamic/"):
			_, _ = fmt.Fprint(w, `{"status":"completed","scanners":{}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client, err := NewClient(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.AnalyzeWithTimeout(context.Background(), "deadbeef", StageDynamic, true, nil, 90*time.Second); err != nil {
		t.Fatalf("AnalyzeWithTimeout: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if gotTimeout != 90 {
		t.Fatalf("exec_timeout = %d, want 90", gotTimeout)
	}
}

func TestAnalyzeEDRSendsPerRequestExecTimeoutAndArgs(t *testing.T) {
	var mu sync.Mutex
	var gotArgs []string
	var gotTimeout int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/analyze/edr/elastic/"):
			var req struct {
				Args        []string `json:"args"`
				ExecTimeout int      `json:"exec_timeout"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			gotArgs = req.Args
			gotTimeout = req.ExecTimeout
			mu.Unlock()
			_, _ = fmt.Fprint(w, `{"status":"polling_alerts"}`)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/results/edr/elastic/"):
			_, _ = fmt.Fprint(w, `{"status":"completed","alerts":[]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client, err := NewClient(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	// Sub-second remainder rounds up to whole seconds (1500ms -> 2s).
	if _, err := client.AnalyzeEDRWithTimeout(context.Background(), "elastic", "deadbeef", time.Second, []string{dllRunEntry}, 1500*time.Millisecond); err != nil {
		t.Fatalf("AnalyzeEDRWithTimeout: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if gotTimeout != 2 || len(gotArgs) != 1 || gotArgs[0] != dllRunEntry {
		t.Fatalf("EDR request = (timeout=%d, args=%v), want (2, [%s])", gotTimeout, gotArgs, dllRunEntry)
	}
}

func TestUploadSendsExecTimeoutAndCancelsCleanly(t *testing.T) {
	var mu sync.Mutex
	var gotTimeout string
	var uploads int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/upload" {
			http.NotFound(w, r)
			return
		}
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		gotTimeout = r.FormValue("exec_timeout")
		uploads++
		mu.Unlock()
		_, _ = fmt.Fprint(w, `{"file_info":{"md5":"deadbeef","sha256":"","size":4,"original_name":"sample.bin"}}`)
	}))
	defer server.Close()

	client, err := NewClient(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "sample.bin")
	if err := os.WriteFile(path, []byte("test"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := client.UploadWithTimeout(context.Background(), path, 90*time.Second); err != nil {
		t.Fatalf("UploadWithTimeout: %v", err)
	}
	mu.Lock()
	if gotTimeout != "90" {
		mu.Unlock()
		t.Fatalf("upload exec_timeout = %q, want 90", gotTimeout)
	}
	gotTimeout = ""
	mu.Unlock()

	if _, err := client.Upload(context.Background(), path); err != nil {
		t.Fatalf("Upload: %v", err)
	}
	mu.Lock()
	if uploads != 2 || gotTimeout != "" {
		mu.Unlock()
		t.Fatalf("plain Upload exec_timeout = %q after %d uploads, want empty", gotTimeout, uploads)
	}
	mu.Unlock()

	// Pre-canceled context must exit without racing the multipart writer against file.Close().
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := client.UploadWithTimeout(cancelCtx, path, 90*time.Second); err == nil {
		t.Fatal("UploadWithTimeout with canceled context unexpectedly succeeded")
	}
}

func TestSandboxExecTimeoutScalesStageAndRunDeadlines(t *testing.T) {
	// Default 2m gives a 10m stage, 11m EDR, and 17m outer budget.
	stage, edr, budget := observeRunTimeouts(sandbox.DefaultAnalysisExecTimeout)
	if stage != 10*time.Minute || edr != 11*time.Minute || budget != 17*time.Minute {
		t.Fatalf("observeRunTimeouts(%v) = (%v, %v, %v), want (10m, 11m, 17m)", sandbox.DefaultAnalysisExecTimeout, stage, edr, budget)
	}
	// Raising SandboxExecTimeout to 20m scales stage, EDR, and outer budgets above 20m.
	stage, edr, budget = observeRunTimeouts(20 * time.Minute)
	if stage != 25*time.Minute || edr != 29*time.Minute || budget != 35*time.Minute {
		t.Fatalf("observeRunTimeouts(20m) = (%v, %v, %v), want (25m, 29m, 35m)", stage, edr, budget)
	}
	// RunPlan normalization also scales stage and EDR deadlines above SandboxExecTimeout.
	opts, err := runPlanNormalizeOptions(RunOptions{Dynamic: true, SandboxExecTimeout: 25 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if opts.Timeout < 30*time.Minute || opts.EDRTimeout < 34*time.Minute {
		t.Fatalf("runPlanNormalizeOptions(25m) = (Timeout=%v, EDRTimeout=%v), want >= (30m, 34m)", opts.Timeout, opts.EDRTimeout)
	}
	// Exceeding MaxAnalysisExecTimeout clamps cleanly to 30m.
	clamped, err := runPlanNormalizeOptions(RunOptions{Dynamic: true, SandboxExecTimeout: 2 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if clamped.SandboxExecTimeout != sandbox.MaxAnalysisExecTimeout {
		t.Fatalf("clamped SandboxExecTimeout = %v, want %v", clamped.SandboxExecTimeout, sandbox.MaxAnalysisExecTimeout)
	}
}

func TestRunPlanStaticOnlyOmitsUploadExecTimeout(t *testing.T) {
	var mu sync.Mutex
	var gotUploadTimeout string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/upload":
			if err := r.ParseMultipartForm(1 << 20); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			gotUploadTimeout = r.FormValue("exec_timeout")
			mu.Unlock()
			_, _ = fmt.Fprint(w, `{"file_info":{"md5":"deadbeef","sha256":"deadbeef"}}`)
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/analyze/static/"):
			_, _ = fmt.Fprint(w, `{"status":"completed"}`)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/results/static/"):
			_, _ = fmt.Fprint(w, `{"status":"completed","scanners":{}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	loop, err := NewLoop(LoopConfig{SandboxURL: server.URL, StoreRoot: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "sample.exe")
	if err := os.WriteFile(path, []byte("MZstatic"), 0o600); err != nil {
		t.Fatal(err)
	}
	artifact, err := InspectArtifact(path)
	if err != nil {
		t.Fatal(err)
	}
	plan := Plan{
		Module:   "loader_windows",
		Platform: "windows",
		Artifact: artifact,
		Stages: []Stage{{
			Kind: StageStatic, Tool: "yara", Runnable: true,
		}},
	}
	if _, err := loop.RunPlan(context.Background(), plan, RunOptions{
		Static: true, SandboxExecTimeout: 120 * time.Second,
	}); err != nil {
		t.Fatalf("RunPlan static: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if gotUploadTimeout != "" {
		t.Fatalf("static upload exec_timeout = %q, want empty", gotUploadTimeout)
	}
}

type syncStubVerifyOps struct {
	mu   sync.Mutex
	stub *stubVerifyOps
}

func (s *syncStubVerifyOps) AgentStatus(ctx context.Context, agentUUID string) (*VerifyAgentStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stub.AgentStatus(ctx, agentUUID)
}

func (s *syncStubVerifyOps) RunVerifyCommand(ctx context.Context, agentUUID string, command VerifyCommand) (*VerifyResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stub.RunVerifyCommand(ctx, agentUUID, command)
}

func (s *syncStubVerifyOps) ForgetAgent(ctx context.Context, agentUUID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stub.ForgetAgent(ctx, agentUUID)
}

func TestDetonateRoundCandidateScreeningDefersProbesAndOmitsExecTimeout(t *testing.T) {
	var mu sync.Mutex
	var uploadTimeouts []string
	var dynamicTimeouts []int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/health":
			_, _ = fmt.Fprint(w, `{"scanners":{"rows":[{"group":"dynamic","name":"rededr","status":"ok","enabled":true,"exists":true}]},"edr_agents":{"agents":[]},"issues":[]}`)
		case r.URL.Path == "/api/edr/profiles":
			_, _ = fmt.Fprint(w, `{"profiles":[]}`)
		case r.Method == http.MethodPost && r.URL.Path == "/upload":
			if err := r.ParseMultipartForm(1 << 20); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			uploadTimeouts = append(uploadTimeouts, r.FormValue("exec_timeout"))
			mu.Unlock()
			_, _ = fmt.Fprint(w, `{"file_info":{"md5":"deadbeef","sha256":"deadbeef"}}`)
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/analyze/dynamic/"):
			var req struct {
				ExecTimeout int `json:"exec_timeout"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			dynamicTimeouts = append(dynamicTimeouts, req.ExecTimeout)
			mu.Unlock()
			_, _ = fmt.Fprint(w, `{"status":"success"}`)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/results/dynamic/"):
			_, _ = fmt.Fprint(w, `{"status":"completed","scanners":{}}`)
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
	verify := &syncStubVerifyOps{stub: &stubVerifyOps{}}
	e := &evolver{
		cfg: EvolveConfig{
			LoopID:             "loop-screen-defer",
			Module:             "loader_windows",
			ModuleDir:          t.TempDir(),
			Platform:           platformWindows,
			Stages:             []string{"dynamic"},
			StoreRoot:          storeRoot,
			SandboxExecTimeout: 120 * time.Second,
			Verify:             verify,
		},
		expectedAgentUUID:    "agent-uuid-1",
		runtimeReconnectWait: -1,
		loop:                 loop,
		db:                   loop.Telemetry,
		logf:                 func(logging.Class, string, ...any) {},
	}
	exePath := filepath.Join(t.TempDir(), "loader.exe")
	if err := os.WriteFile(exePath, []byte("MZexe"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Screening run (ExtendedExecTimeout=false) omits exec_timeout and holds off runtime probes.
	screenEv, err := e.detonateRoundCandidate(rounds.WithExtendedExecTimeout(t.Context(), false), Candidate{Name: "alpha"}, exePath)
	if err != nil {
		t.Fatalf("screening detonateRoundCandidate: %v", err)
	}
	if screenEv.Execution != executionVerified {
		t.Fatalf("screening execution = %q, want %q", screenEv.Execution, executionVerified)
	}
	if screenEv.Runtime != nil || !screenEv.RuntimeDeferred || !screenEv.Verified {
		t.Fatalf("screening evaluation = %+v, want deferred runtime verification (Runtime=nil, RuntimeDeferred=true, Verified=true)", screenEv)
	}
	verify.mu.Lock()
	if len(verify.stub.builtinCalls) != 0 || len(verify.stub.moduleCalls) != 0 {
		verify.mu.Unlock()
		t.Fatalf("screening ran runtime probes unexpectedly: builtin=%v module=%v", verify.stub.builtinCalls, verify.stub.moduleCalls)
	}
	verify.mu.Unlock()

	// Extended run (ExtendedExecTimeout=true) sends SandboxExecTimeout and runs runtime verification.
	e.expectedAgentUUID = "agent-uuid-2"
	extEv, err := e.detonateRoundCandidate(rounds.WithExtendedExecTimeout(t.Context(), true), Candidate{Name: "alpha"}, exePath)
	if err != nil {
		t.Fatalf("extended detonateRoundCandidate: %v", err)
	}
	if extEv.Execution != executionVerified || !extEv.Verified || extEv.Runtime == nil || !extEv.Runtime.Verified {
		t.Fatalf("extended evaluation = %+v, want Verified=true with verified Runtime", extEv)
	}
	verify.mu.Lock()
	if len(verify.stub.builtinCalls) == 0 {
		verify.mu.Unlock()
		t.Fatal("extended run did not invoke runtime verification probes")
	}
	verify.mu.Unlock()

	mu.Lock()
	defer mu.Unlock()
	if !reflect.DeepEqual(uploadTimeouts, []string{"", "120"}) {
		t.Fatalf("upload exec_timeout = %v, want [\"\" \"120\"]", uploadTimeouts)
	}
	if !reflect.DeepEqual(dynamicTimeouts, []int{0, 120}) {
		t.Fatalf("dynamic timeout = %v, want [0 120]", dynamicTimeouts)
	}
}

func TestAnalyzeEDRPassesDLLArgsToWhiskers(t *testing.T) {
	var mu sync.Mutex
	var gotArgs []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/analyze/edr/elastic/"):
			var req struct {
				Args []string `json:"args"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			gotArgs = append([]string(nil), req.Args...)
			mu.Unlock()
			_, _ = fmt.Fprint(w, `{"status":"polling_alerts"}`)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/results/edr/elastic/"):
			_, _ = fmt.Fprint(w, `{"status":"completed","alerts":[]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client, err := NewClient(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := client.AnalyzeEDR(context.Background(), "elastic", "deadbeef", time.Second, []string{dllRunEntry})
	if err != nil {
		t.Fatalf("AnalyzeEDR: %v", err)
	}
	if !strings.Contains(string(raw), `"completed"`) {
		t.Fatalf("AnalyzeEDR result = %s", raw)
	}
	mu.Lock()
	defer mu.Unlock()
	if !reflect.DeepEqual(gotArgs, []string{"Run"}) {
		t.Fatalf("EDR analysis args = %v, want [Run]", gotArgs)
	}
}

func TestRunPlanDLLPassesRunArgsToSandbox(t *testing.T) {
	var mu sync.Mutex
	var gotArgs []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/upload":
			_, _ = io.Copy(io.Discard, r.Body)
			_, _ = fmt.Fprint(w, `{"file_info":{"md5":"deadbeef","sha256":"deadbeef"}}`)
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/analyze/edr/elastic/"):
			var req struct {
				Args []string `json:"args"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			gotArgs = append([]string(nil), req.Args...)
			mu.Unlock()
			_, _ = fmt.Fprint(w, `{"status":"polling_alerts"}`)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/results/edr/elastic/"):
			_, _ = fmt.Fprint(w, `{"status":"completed","alerts":[]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	loop, err := NewLoop(LoopConfig{SandboxURL: server.URL, StoreRoot: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "loader.dll")
	if err := os.WriteFile(path, []byte("MZpayload"), 0o600); err != nil {
		t.Fatal(err)
	}
	artifact, err := InspectArtifact(path)
	if err != nil {
		t.Fatal(err)
	}
	plan := Plan{
		Module:   "loader_windows",
		Platform: "windows",
		Artifact: artifact,
		Stages: []Stage{{
			Kind: StageEDR, Tool: "elastic", Executes: true, RequiresApproval: true, Runnable: true,
		}},
	}
	run, err := loop.RunPlan(context.Background(), plan, RunOptions{
		EDR: true, EDRProfile: "elastic", ApproveExecution: true, EDRTimeout: time.Second,
	})
	if err != nil {
		t.Fatalf("RunPlan: %v", err)
	}
	if !run.Executed {
		t.Fatalf("run did not execute: %+v", run.Stages)
	}
	mu.Lock()
	defer mu.Unlock()
	if !reflect.DeepEqual(gotArgs, []string{"Run"}) {
		t.Fatalf("RunPlan EDR args = %v, want [Run]", gotArgs)
	}
}

func TestRunOptionsWithDLLArgs(t *testing.T) {
	cases := []struct {
		name     string
		opts     RunOptions
		artifact Artifact
		want     []string
	}{
		{name: "dynamic dll", opts: RunOptions{Dynamic: true}, artifact: Artifact{Name: "loader.dll"}, want: []string{"Run"}},
		{name: "edr dll path", opts: RunOptions{EDR: true}, artifact: Artifact{Path: "/tmp/loader.DLL"}, want: []string{"Run"}},
		{name: "exe", opts: RunOptions{EDR: true}, artifact: Artifact{Name: "loader.exe"}, want: nil},
		{name: "static dll", opts: RunOptions{Static: true}, artifact: Artifact{Name: "loader.dll"}, want: nil},
		{name: "explicit args", opts: RunOptions{EDR: true, Args: []string{"Other"}}, artifact: Artifact{Name: "loader.dll"}, want: []string{"Other"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := runOptionsWithDLLArgs(tc.opts, tc.artifact).Args; !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("args = %v, want %v", got, tc.want)
			}
		})
	}
}

// --- rededr_attribution_test.go ---
const litterBoxPayloadTrace = `[
 {"type":"meta","func":"init","trace_id":41,"version":"1.0","do_etw":true,"do_etwti":true,
  "do_antimalwareengine":false,"targets":["malware"],"event_time":134395611380000000},
 {"type":"process_query","func":"peb","id":13,"pid":4456,"parent_pid":4928,
  "image_path":"C:\\LitterBox\\Uploads\\payload.exe","working_dir":"C:\\LitterBox\\",
  "is_debugged":0,"is_protected_process":0,"trace_id":41,"event_time":134395611386000000},
 {"type":"etw","event":"ProcessStartStart ","etw_provider_name":"Microsoft-Windows-Kernel-Process",
  "etw_pid":4456,"etw_tid":4288,"processid":5356,"parentprocessid":4456,
  "imagename":"\\Device\\HarddiskVolume3\\Windows\\System32\\dllhost.exe",
  "trace_id":41,"event_time":134395611386100000},
 {"type":"etw","event":"ThreadStartStart ","etw_provider_name":"Microsoft-Windows-Kernel-Process",
  "etw_pid":4456,"etw_tid":4288,"processid":5356,"threadid":4396,
  "trace_id":41,"event_time":134395611386200000},
 {"type":"etw","event":"KERNEL_THREATINT_TASK_WRITEVM",
  "etw_provider_name":"Microsoft-Windows-Threat-Intelligence",
  "etw_pid":4456,"callingprocessid":4456,"targetprocessid":5356,
  "baseaddress":2277431312384,"bytescopied":9444801,
  "trace_id":41,"event_time":134395611386300000},
 {"type":"etw","event":"KERNEL_THREATINT_TASK_PROTECTVM",
  "etw_provider_name":"Microsoft-Windows-Threat-Intelligence",
  "etw_pid":4456,"callingprocessid":4456,"targetprocessid":5356,
  "baseaddress":2277431312384,"regionsize":9444833,"protectionmask":"R-X",
  "trace_id":41,"event_time":134395611386400000},
 {"type":"etw","event":"KERNEL_THREATINT_TASK_SUSPENDRESUME_THREAD",
  "etw_provider_name":"Microsoft-Windows-Threat-Intelligence",
  "etw_pid":4456,"callingprocessid":4456,"targetprocessid":5356,"targetthreadid":4396,
  "trace_id":41,"event_time":134395611386500000},
 {"type":"etw","event":"PspLogAuditOpenProcessEvent",
  "etw_provider_name":"Microsoft-Windows-Kernel-Audit-API-Calls",
  "etw_event_id":5,"etw_pid":2592,"targetprocessid":4456,"desiredaccess":2035711,
  "trace_id":41,"event_time":134395611386600000}
]`

func TestLitterBoxUploadIsThePayloadNotAScanner(t *testing.T) {
	if looksLikeScanner(`C:\LitterBox\Uploads\payload.exe`) {
		t.Fatal("the payload upload path was treated as a scanner")
	}
	if !looksLikeScanner(`C:\LitterBox\Scanners\Moneta\moneta.exe`) {
		t.Fatal("an analyzer path was not treated as a scanner")
	}
	if isAmbientImage(`C:\LitterBox\Uploads\payload.exe`, "payload", "") {
		t.Fatal("the payload upload path was treated as ambient")
	}
}

func TestRedEdrAttributionUnlocksBehavioralFindings(t *testing.T) {
	db := openTestTelemetry(t)
	trace, err := db.Import(context.Background(), []byte(litterBoxPayloadTrace), ImportOptions{
		Source: "rededr", RunID: "loader_windows-litterbox",
		Module: "loader_windows", ArtifactSHA256: "deadbeef",
	})
	if err != nil {
		t.Fatal(err)
	}
	if trace.Attribution != "peb" || trace.PayloadPID != 4456 {
		t.Fatalf("attribution = %q pid = %d, want peb/4456", trace.Attribution, trace.PayloadPID)
	}
	if !strings.Contains(strings.ToLower(trace.PayloadImage), `\litterbox\uploads\`) {
		t.Fatalf("payload image = %q", trace.PayloadImage)
	}
	findings, err := db.Findings(context.Background(), trace.ID)
	if err != nil {
		t.Fatal(err)
	}
	rules := findingRules(findings)
	for rule, severity := range map[string]string{
		"telemetry/cross-process-write":   "high",
		"telemetry/cross-process-protect": "high",
		"telemetry/thread-suspend":        "high",
		"telemetry/remote-thread":         "medium",
		"telemetry/child-process":         "medium",
	} {
		finding, ok := rules[rule]
		if !ok {
			t.Fatalf("missing %s in %+v", rule, findings)
		}
		if finding.Severity != severity {
			t.Fatalf("%s severity = %q, want %q", rule, finding.Severity, severity)
		}
	}
	for _, rule := range []string{"telemetry/attribution", "telemetry/unattributed-etwti", "telemetry/unattributed-process"} {
		if _, ok := rules[rule]; ok {
			t.Fatalf("unexpected unattributed finding %s: %+v", rule, rules[rule])
		}
	}
}

func TestRedEdrBehavioralFindingIsActionableWithoutSource(t *testing.T) {
	finding := Finding{
		Stage: StageTelemetry, Tool: "telemetry", Severity: "high",
		Rule: "telemetry/cross-process-write", Indicator: "WriteProcessMemory",
	}
	if !actionableFinding(finding) {
		t.Fatal("high behavioral telemetry was not actionable without a source location")
	}
	coverage := Finding{
		Stage: StageTelemetry, Tool: "telemetry", Severity: "medium",
		Rule: "telemetry/coverage", Indicator: "missing analyzer",
	}
	if actionableFinding(coverage) {
		t.Fatal("coverage metadata was treated as an actionable detection")
	}
}

func TestTelemetrySourceHint(t *testing.T) {
	finding := Finding{Stage: StageTelemetry, Rule: "telemetry/cross-process-protect"}
	hint := telemetrySourceHint(finding)
	if hint != "VirtualProtect" {
		t.Fatalf("source hint = %q", hint)
	}
	finding.SourceHint = hint
	encoded, _ := json.Marshal(finding)
	if strings.Contains(string(encoded), "VirtualProtect") {
		t.Fatalf("internal source hint leaked into JSON: %s", encoded)
	}
}

// --- telemetry_test.go ---
const redEdrFixture = `[
 {"type":"meta","func":"init","trace_id":41,"version":"1.0","do_etw":true,"do_etwti":false,
  "do_antimalwareengine":false,"targets":["malware"],"event_time":134382680038271379},
 {"type":"process_query","func":"peb","id":2,"pid":8216,"parent_pid":4856,
  "image_path":"C:\\Users\\Public\\Downloads\\sample.exe","working_dir":"C:\\Windows\\",
  "is_debugged":0,"is_protected_process":0,"trace_id":41,"event_time":134382680109164370},
 {"type":"etw","event":"ProcessStartStart ","etw_provider_name":"Microsoft-Windows-Kernel-Process",
  "etw_pid":8216,"etw_tid":4512,"processid":6476,"parentprocessid":8216,
  "imagename":"\\Device\\HarddiskVolume3\\Users\\rededr\\AppData\\Local\\Temp\\run\\sample.tmp",
  "trace_id":41,"event_time":134382680150000000},
 {"type":"etw","event":"CreateNewFileInfo ","etw_provider_name":"Microsoft-Windows-Kernel-File",
  "etw_pid":8216,"filename":"\\Device\\HarddiskVolume3\\Users\\rededr\\AppData\\Local\\Temp\\run\\drop.bin",
  "trace_id":41,"event_time":134382680160000000},
 {"type":"etw","event":"PspLogAuditOpenProcessEvent","etw_provider_name":"Microsoft-Windows-Kernel-Audit-API-Calls",
  "etw_event_id":5,"etw_pid":8216,"targetprocessid":4,"desiredaccess":2035711,
  "trace_id":41,"event_time":134382680170000000},
 {"type":"etw","event":"ThreatFound","etw_provider_name":"Microsoft-Antimalware-Engine",
  "etw_pid":1234,"threatname":"Trojan:Win32/Test","filename":"C:\\Users\\Public\\sample.exe",
  "trace_id":41,"event_time":134382680180000000}
]`

func openTestTelemetry(t *testing.T) *TelemetryDB {
	t.Helper()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func findingRules(findings []Finding) map[string]Finding {
	out := map[string]Finding{}
	for _, finding := range findings {
		out[finding.Rule] = finding
	}
	return out
}

func TestTelemetryImportsRedEdrAndFinds(t *testing.T) {
	db := openTestTelemetry(t)
	trace, err := db.Import(context.Background(), []byte(redEdrFixture), ImportOptions{
		RunID: "loader_windows-deadbeef00", Module: "loader_windows", ArtifactSHA256: "deadbeef",
	})
	if err != nil {
		t.Fatal(err)
	}
	if trace.Events != 5 || trace.Source != "rededr" {
		t.Fatalf("trace = %+v", trace)
	}
	if trace.Meta["payload_pid"] == nil || trace.Meta["payload_pid"].(int64) != 8216 {
		t.Fatalf("payload pid = %v", trace.Meta["payload_pid"])
	}
	findings, err := db.Findings(context.Background(), trace.ID)
	if err != nil {
		t.Fatal(err)
	}
	rules := findingRules(findings)
	if rules["telemetry/child-process"].Severity != "medium" {
		t.Fatalf("child process finding = %+v", rules["telemetry/child-process"])
	}
	if rules["telemetry/file-write"].Severity != "medium" {
		t.Fatalf("file write finding = %+v", rules["telemetry/file-write"])
	}
	if rules["telemetry/process-access"].Severity != "high" {
		t.Fatalf("process access finding = %+v", rules["telemetry/process-access"])
	}
	if rules["defender/verdict"].Severity != "critical" {
		t.Fatalf("defender finding = %+v", rules["defender/verdict"])
	}
	if !strings.Contains(rules["telemetry/child-process"].Detail, "6476") {
		t.Fatalf("child detail = %q", rules["telemetry/child-process"].Detail)
	}

	result, err := db.Query(context.Background(),
		`SELECT event, count(*) AS n FROM events WHERE trace_pk = `+itoa(trace.ID)+` GROUP BY event ORDER BY n DESC`, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Rows) != 5 || len(result.Columns) != 2 {
		t.Fatalf("query result = %+v", result)
	}

	// Re-importing the same run and trace replaces the trace and its events.
	again, err := db.Import(context.Background(), []byte(redEdrFixture), ImportOptions{
		RunID: "loader_windows-deadbeef00", Module: "loader_windows", ArtifactSHA256: "deadbeef",
	})
	if err != nil {
		t.Fatal(err)
	}
	var traces, events int
	if err := db.SQL().QueryRow(`SELECT count(*) FROM traces`).Scan(&traces); err != nil {
		t.Fatal(err)
	}
	if err := db.SQL().QueryRow(`SELECT count(*) FROM events WHERE trace_pk = ?`, again.ID).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if traces != 1 || events != 5 {
		t.Fatalf("traces=%d events=%d", traces, events)
	}
}

func TestFindingsResolveLoadedDllInventoryThroughSystemPaths(t *testing.T) {
	db := openTestTelemetry(t)
	fixture := `[
 {"type":"meta","func":"init","trace_id":7,"version":"1.0","event_time":134382680038271379},
 {"type":"process_query","func":"peb","pid":500,"parent_pid":4,
  "image_path":"C:\\LitterBox\\Uploads\\sample.exe","event_time":134382680109164370},
 {"type":"process_query","func":"loaded_dll","pid":500,"dlls":[
   {"addr":140700746121216,"name":"C:\\LitterBox\\Uploads\\sample.exe","size":573440},
   {"addr":140728571265024,"name":"NSI.dll","size":32768},
   {"addr":140728528011264,"name":"helper.dll","size":4096}],"event_time":134382680120000000},
 {"type":"kernel","func":"image_load","pid":500,
  "name":"\\Device\\HarddiskVolume3\\Windows\\System32\\nsi.dll","event_time":134382680130000000}
]`
	trace, err := db.Import(context.Background(), []byte(fixture), ImportOptions{RunID: "loop-fix", Module: "loader_windows"})
	if err != nil {
		t.Fatal(err)
	}
	findings, err := db.Findings(context.Background(), trace.ID)
	if err != nil {
		t.Fatal(err)
	}
	var helper *Finding
	for i := range findings {
		finding := &findings[i]
		if finding.Rule != "telemetry/user-module" {
			continue
		}
		switch {
		case strings.EqualFold(finding.Indicator, "nsi.dll"):
			t.Fatalf("System32 module reported as a user-writable load: %+v", *finding)
		case strings.EqualFold(finding.Indicator, "helper.dll"):
			helper = finding
		}
	}
	if helper == nil {
		t.Fatalf("unresolved bare module was not reported: %+v", findings)
	}
	if !strings.Contains(helper.Detail, "bare name") {
		t.Fatalf("detail does not state the evidence: %q", helper.Detail)
	}
}

func TestDynamicStagesKeepAnalyzerOwnRulesAndEvidence(t *testing.T) {
	peSieve := `{"findings":{"implanted_shc":4,"total_scanned":40,"raw_output":
"PID: 5868\n[*] Dumped module to: C:\\LitterBox\\Scanners\\PE-Sieve\\analysis\\process_5868\\22d3c870000.shc as VIRTUAL\n[*] Dumped module to: C:\\LitterBox\\Scanners\\PE-Sieve\\analysis\\process_5868\\7ff4adb61000.shc as VIRTUAL\n---\nSUMMARY: \n\nTotal scanned:      40\nImplanted:          4\n---\n"}}`
	moneta := `{"findings":{"raw_output":
"sample.exe : 5868 : x64 : C:\\LitterBox\\Uploads\\sample.exe\n  0x0000022D3C870000:0x00063000   | Mapped   | Page File\n    0x0000022D3C870000:0x00063000 | RX       | 0x00000000 | Abnormal mapped executable memory\n  0x00007FF4ADB60000:0x00063000   | Private\n    0x00007FF4ADB61000:0x00046000 | RX       | 0x00000000 | Abnormal private executable memory\n"}}`
	patriot := `{"findings":{"findings":[{"details":"Elevated unbacked execute at Base: 0000022d3c870000, Protection: 00000020, Size: 0x00063000","level":"suspect","type":"elevatedUnbackedExecute","pid":5868,"parsed_details":{"base":"0000022d3c870000","protection":"00000020","size":"00063000","size_decimal":405504,"protection_flags":["PAGE_EXECUTE_READ"]}}]}}`
	hsb := `{"findings":{"detections":[{"findings":[{"description":"Callstack contains private memory regions","severity":"MID","type":"Abnormal Page in Callstack","pid":5868,"thread_id":5144,"raw_message":"Thread 5144 | Abnormal Page in Callstack"}]}]}}`
	raw := json.RawMessage(`{"analysis_metadata":{"early_termination":false},"hsb":` + hsb + `,"moneta":` + moneta + `,"patriot":` + patriot + `,"pe_sieve":` + peSieve + `,"process_output":{"had_output":false}}`)
	findings := parseDynamicResults(raw)
	byRule := map[string]Finding{}
	for _, finding := range findings {
		byRule[finding.Rule] = finding
	}
	for _, want := range []string{"hsb/abnormal-page-in-callstack", "patriot/elevated-unbacked-execute", "pe_sieve/implanted-shc", "moneta/abnormal-mapped-executable-memory", "moneta/abnormal-private-executable-memory"} {
		if _, ok := byRule[want]; !ok {
			t.Fatalf("missing analyzer rule %q in %v", want, byRule)
		}
	}
	if got := byRule["patriot/elevated-unbacked-execute"]; got.RegionSize != 405504 || got.RegionBase != "0000022d3c870000" {
		t.Fatalf("patriot region evidence = %+v", got)
	}
	// One finding per dumped region: each dump is a separate address the
	// planner must be able to attribute.
	if len(byRule) < 5 || byRule["pe_sieve/implanted-shc"].RegionBase == "" {
		t.Fatalf("pe-sieve dumps not reported per region: %+v", byRule)
	}
	if got := byRule["hsb/abnormal-page-in-callstack"]; got.Tool != "hsb" || !strings.Contains(got.Detail, "thread=5144") {
		t.Fatalf("hsb evidence = %+v", got)
	}
}

func TestAnalyzerSummaryIsContextNotADetection(t *testing.T) {
	findings := []Finding{
		{Stage: StageTelemetry, Severity: "medium", Rule: "analyzer/dynamic/moneta", Indicator: "dynamic/moneta"},
		{Stage: StageTelemetry, Severity: "medium", Rule: "moneta/abnormal-private-executable-memory", Indicator: "0x1000:0x1000 Abnormal private executable memory"},
		{Stage: StageTelemetry, Severity: "medium", Rule: "telemetry/child-process", Indicator: "cmd.exe"},
	}
	counts := countFindings(findings)
	if counts.MemoryMedium != 1 || counts.DetectionMedium != 1 {
		t.Fatalf("counts = %+v, want MemoryMedium=1 (moneta) and DetectionMedium=1 (telemetry)", counts)
	}
	if classifyFinding(findings[0]) != findingContext {
		t.Fatal("an analyzer aggregate row was counted as a detection")
	}
	if classifyFinding(findings[1]) != findingMemory {
		t.Fatalf("reloaded moneta finding classified as %v, want findingMemory", classifyFinding(findings[1]))
	}
}

func TestOwnerAttributionMakesRegionPlannable(t *testing.T) {
	dir := t.TempDir()
	shellcode := filepath.Join(dir, "pico.bin")
	if err := os.WriteFile(shellcode, make([]byte, 0x62000), 0o600); err != nil {
		t.Fatal(err)
	}
	findings := []Finding{
		{Stage: StageDynamic, Tool: "moneta", Rule: "moneta/abnormal-mapped-executable-memory", Severity: "medium", Indicator: "outer", RegionBase: "22d3c870000", RegionSize: 0x63000},
		{Stage: StageDynamic, Tool: "moneta", Rule: "moneta/abnormal-private-executable-memory", Severity: "medium", Indicator: "inner", RegionBase: "7ff4adb61000", RegionSize: 0x46000},
	}
	attributeFindingOwners(findings, shellcode)
	if findings[0].Owner != "loader outer PICO" || findings[1].Owner != "producer inner PICO" {
		t.Fatalf("owners = %q / %q", findings[0].Owner, findings[1].Owner)
	}
	if !actionableFinding(findings[0]) || !actionableFinding(findings[1]) {
		t.Fatal("an owner-attributed region is not plannable")
	}
}

func TestFindingsKeepCaptureProvenanceAndPriority(t *testing.T) {
	dir := t.TempDir()
	shellcode := filepath.Join(dir, "pico.bin")
	if err := os.WriteFile(shellcode, make([]byte, 0x62000), 0o600); err != nil {
		t.Fatal(err)
	}
	run := Run{
		ID: "loader_windows-prov", Plan: Plan{ModuleDir: dir},
		Telemetry: &TelemetryRun{TraceID: 127, Findings: []Finding{
			{Stage: StageTelemetry, Severity: "medium", Rule: "analyzer/dynamic/moneta", Indicator: "dynamic/moneta"},
			{Stage: StageTelemetry, Severity: "medium", Rule: "telemetry/user-module", Indicator: "helper.dll"},
		}},
		Stages: []StageResult{{Kind: StageDynamic, Tool: "moneta", Status: "completed", Raw: json.RawMessage(`{"moneta":{"findings":{"raw_output":
"  0x00007FF4ADB60000:0x00063000   | Private\n    0x00007FF4ADB61000:0x00046000 | RX       | 0x00000000 | Abnormal private executable memory\n"}}}`)}},
	}
	fb := BuildFeedback(run)
	attributeFindingOwners(fb.Findings, shellcode)
	sortFindings(fb.Findings)
	var analyzer, rededr, region *Finding
	for i := range fb.Findings {
		switch fb.Findings[i].Rule {
		case "analyzer/dynamic/moneta":
			analyzer = &fb.Findings[i]
		case "telemetry/user-module":
			rededr = &fb.Findings[i]
		case "moneta/abnormal-private-executable-memory":
			region = &fb.Findings[i]
		}
	}
	if analyzer == nil || analyzer.Source != "litterbox" {
		t.Fatalf("analyzer source = %+v", analyzer)
	}
	if analyzer.Provenance == "" || !strings.Contains(analyzer.Provenance, "trace=127") {
		t.Fatalf("analyzer provenance = %q", analyzer.Provenance)
	}
	if rededr == nil || rededr.Source != "rededr" {
		t.Fatalf("RedEdr source = %+v", rededr)
	}
	if region == nil || region.Owner != "producer inner PICO" || region.Source != "litterbox" {
		t.Fatalf("region finding = %+v", region)
	}
	// The evidenced region outranks an unattributed analyzer aggregate, and
	// the aggregate is context rather than a detection.
	if fb.Findings[0].Rule != "moneta/abnormal-private-executable-memory" {
		t.Fatalf("finding order = %v", fb.Findings)
	}
	if findingPriority(*analyzer) >= findingPriority(*region) {
		t.Fatalf("aggregate priority %d is not below region priority %d", findingPriority(*analyzer), findingPriority(*region))
	}
}

func TestParseHexRegionRejectsOverflow(t *testing.T) {
	if got := parseHexRegion("0x7fffffffffffffff"); got != 0x7fffffffffffffff {
		t.Fatalf("max int64 = %d, want %d", got, int64(0x7fffffffffffffff))
	}
	if got := parseHexRegion("0x8000000000000000"); got != 0 {
		t.Fatalf("overflowing uint64 = %d, want 0", got)
	}
	if got := parseHexRegion("0xffffffffffffffff"); got != 0 {
		t.Fatalf("max uint64 = %d, want 0", got)
	}
	if got := parseHexRegion("0x63000"); got != 0x63000 {
		t.Fatalf("valid region = 0x%x, want 0x63000", got)
	}
}

func TestTelemetryRejectsWriteQueries(t *testing.T) {
	db := openTestTelemetry(t)
	for _, statement := range []string{
		"DELETE FROM events",
		"PRAGMA journal_mode=DELETE",
		"SELECT 1; DROP TABLE events",
		"SELECT 1 -- comment",
		"ATTACH DATABASE 'x' AS y",
		"INSERT INTO traces(source) VALUES('x')",
	} {
		if _, err := db.Query(context.Background(), statement, 10); err == nil {
			t.Fatalf("query %q was accepted", statement)
		}
	}
}

func TestTelemetryQueryLimit(t *testing.T) {
	db := openTestTelemetry(t)
	if _, err := db.Import(context.Background(), []byte(redEdrFixture), ImportOptions{}); err != nil {
		t.Fatal(err)
	}
	result, err := db.Query(context.Background(), `SELECT id FROM events ORDER BY id`, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Rows) != 3 || !result.Truncated {
		t.Fatalf("result = %+v", result)
	}
}

func TestTelemetryImportsDefenderObserverJSONL(t *testing.T) {
	db := openTestTelemetry(t)
	payload := `{"timestamp":"2026-11-12T09:43:06.4430000Z","providerName":"Microsoft-Antimalware-Engine",` +
		`"id":19,"symbol":"BmEvent","task":"BehaviorMonitoring","processId":43940,` +
		`"processName":"sample.exe","threadId":4,"payload":{"Path":"C:\\Users\\Public\\sample.exe","ThreatName":""}}`
	second := strings.Replace(payload, "09:43:06.4430000Z", "09:43:06.4440000Z", 1)
	trace, err := db.Import(context.Background(), []byte(payload+"\n"+second), ImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if trace.Source != "defender_observer" || trace.Events != 2 {
		t.Fatalf("trace = %+v", trace)
	}
	result, err := db.Query(context.Background(), `SELECT category, pid, path FROM events ORDER BY id`, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Rows) != 2 || result.Rows[0][0] != "defender" || result.Rows[0][1] != int64(43940) {
		t.Fatalf("rows = %+v", result.Rows)
	}
	if result.Rows[0][2] != `C:\Users\Public\sample.exe` {
		t.Fatalf("path = %v", result.Rows[0][2])
	}
}

func TestTelemetryImportsLitterBoxWrapper(t *testing.T) {
	db := openTestTelemetry(t)
	wrapped := `{"rededr":{"status":"completed","findings":{"events":[` +
		`{"type":"etw","event":"ImageLoadInfo","etw_provider_name":"Microsoft-Windows-Kernel-Process",` +
		`"etw_pid":9,"processid":9,"imagename":"\\Device\\HarddiskVolume3\\Users\\x\\a.exe",` +
		`"imagesize":123,"trace_id":7,"event_time":134382680083633302}]}}}`
	trace, err := db.Import(context.Background(), []byte(wrapped), ImportOptions{Source: "litterbox-rededr"})
	if err != nil {
		t.Fatal(err)
	}
	if trace.Source != "litterbox-rededr" || trace.Events != 1 {
		t.Fatalf("trace = %+v", trace)
	}
}

func TestBuildFeedbackIncludesTelemetryAndMapsSource(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bootstrap.c"),
		[]byte("CreateProcessW(path, cmd, 0, 0, 0, 0, 0, 0, &si, &pi);\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := Run{
		ID: "loader_windows-deadbeef00", Module: "loader_windows",
		Plan: Plan{ModuleDir: dir, Artifact: Artifact{SHA256: "deadbeef"}},
		Telemetry: &TelemetryRun{
			TraceID: 1, Source: "rededr", Events: 2,
			Findings: []Finding{{
				Stage: StageTelemetry, Tool: "telemetry", Severity: "high",
				Rule: "telemetry/child-process", Indicator: "CreateProcessW",
				Detail: "payload created process 6476 from a temp path",
			}},
		},
	}
	feedback := BuildFeedback(run)
	if len(feedback.Findings) != 1 || feedback.Telemetry == nil || feedback.Telemetry.TraceID != 1 {
		t.Fatalf("feedback = %+v", feedback)
	}
	if feedback.Findings[0].Stage != StageTelemetry || len(feedback.Findings[0].Sources) == 0 {
		t.Fatalf("finding = %+v", feedback.Findings[0])
	}
}

func itoa(value int64) string { return strconv.FormatInt(value, 10) }

func TestTelemetryDistinguishesDefenderVerdictFromScan(t *testing.T) {
	db := openTestTelemetry(t)
	fixture := `[{"type":"meta","trace_id":5},
	 {"type":"etw","event":"Behavior Monitoring BmNotificationHandleStart","etw_provider_name":"Microsoft-Antimalware-Engine",
	  "etw_pid":300,"pid":100,"ismultiprocdetection":"unsupported","trace_id":5},
	 {"type":"etw","event":"Cache MOACLookup","etw_provider_name":"Microsoft-Antimalware-Engine",
	  "etw_pid":300,"pid":100,"verdict":"unsupported","trace_id":5},
	 {"type":"etw","event":"Behavior Monitoring BmDetection","etw_provider_name":"Microsoft-Antimalware-Engine",
	  "etw_pid":300,"pid":100,"name":"Behavior:Win32/Inject.A","imagepath":"C:\\Users\\x\\a.exe","trace_id":5}]`
	trace, err := db.Import(context.Background(), []byte(fixture), ImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	findings, err := db.Findings(context.Background(), trace.ID)
	if err != nil {
		t.Fatal(err)
	}
	verdicts := 0
	for _, finding := range findings {
		if finding.Rule == "defender/verdict" {
			verdicts++
			if finding.Indicator != "Behavior:Win32/Inject.A" {
				t.Fatalf("verdict indicator = %q", finding.Indicator)
			}
		}
	}
	if verdicts != 1 {
		t.Fatalf("verdict findings = %d (%+v)", verdicts, findings)
	}
}

func TestCompareRunsReportsResolvedAndAdded(t *testing.T) {
	store := NewStore(t.TempDir())
	previous := Run{
		ID: "loader_windows-aaaa", Module: "loader_windows",
		Plan:      Plan{Artifact: Artifact{SHA256: "aaaa"}},
		StartedAt: time.Now().Add(-time.Hour), FinishedAt: time.Now().Add(-time.Hour),
		Telemetry: &TelemetryRun{Findings: []Finding{
			{Rule: "defender/verdict", Indicator: "Behavior:Win32/Old"},
			{Rule: "telemetry/child-process", Indicator: "CreateProcessW"},
		}},
	}
	current := Run{
		ID: "loader_windows-bbbb", Module: "loader_windows",
		Plan:      Plan{Artifact: Artifact{SHA256: "bbbb"}},
		StartedAt: time.Now(), FinishedAt: time.Now(),
		Telemetry: &TelemetryRun{Findings: []Finding{
			{Rule: "telemetry/child-process", Indicator: "CreateProcessW"},
			{Rule: "telemetry/file-write", Indicator: "CreateFileW"},
		}},
	}
	if _, err := store.Save(previous); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Save(current); err != nil {
		t.Fatal(err)
	}
	loop := &Loop{Store: store}
	comparison, err := loop.Compare(current.ID)
	if err != nil {
		t.Fatal(err)
	}
	if comparison == nil || len(comparison.Resolved) != 1 || len(comparison.Added) != 1 {
		t.Fatalf("comparison = %+v", comparison)
	}
	if comparison.Resolved[0].Indicator != "Behavior:Win32/Old" {
		t.Fatalf("resolved = %+v", comparison.Resolved)
	}
	if comparison.Added[0].Indicator != "CreateFileW" {
		t.Fatalf("added = %+v", comparison.Added)
	}
}

func TestFetchTelemetryRejectsNonHTTPScheme(t *testing.T) {
	if _, err := FetchTelemetry(context.Background(), "file:///etc/passwd", "http://127.0.0.1:1337"); err == nil {
		t.Fatal("file scheme accepted")
	}
}

func TestFetchTelemetryRejectsForeignOrigin(t *testing.T) {
	if _, err := FetchTelemetry(context.Background(), "http://example.com/telemetry.json", "http://127.0.0.1:1337"); err == nil {
		t.Fatal("foreign origin accepted")
	}
}

func TestPayloadViewsAndDiff(t *testing.T) {
	db := openTestTelemetry(t)
	first := `[{"type":"meta","trace_id":1},
	 {"type":"etw","event":"ProcessStartStart ","etw_provider_name":"Microsoft-Windows-Kernel-Process",
	  "etw_pid":100,"processid":200,"imagename":"\\Device\\HarddiskVolume3\\Windows\\System32\\svchost.exe","trace_id":1}]`
	second := `[{"type":"meta","trace_id":2},
	 {"type":"etw","event":"ProcessStartStart ","etw_provider_name":"Microsoft-Windows-Kernel-Process",
	  "etw_pid":100,"processid":200,"imagename":"\\Device\\HarddiskVolume3\\Windows\\System32\\dllhost.exe","trace_id":2},
	 {"type":"etw","event":"Behavior Monitoring BmDetection","etw_provider_name":"Microsoft-Antimalware-Engine",
	  "etw_pid":300,"pid":100,"name":"Behavior:Win32/Test.A","trace_id":2}]`
	a, err := db.Import(context.Background(), []byte(first), ImportOptions{
		RunID: "run-a", Module: "loader_windows", ArtifactSHA256: "aaaa", Path: "/tmp/a.exe",
	})
	if err != nil {
		t.Fatal(err)
	}
	b, err := db.Import(context.Background(), []byte(second), ImportOptions{
		RunID: "run-b", Module: "loader_windows", ArtifactSHA256: "bbbb", Path: "/tmp/b.exe",
		ParentKey: a.PayloadKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	if a.PayloadID == 0 || b.PayloadID == 0 || a.PayloadKey == b.PayloadKey {
		t.Fatalf("payload identities: a=%+v b=%+v", a, b)
	}
	payloads, err := db.ListPayloads(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(payloads) != 2 || payloads[0].ParentID != a.PayloadID {
		t.Fatalf("payloads = %+v", payloads)
	}
	// The per-payload view is queryable and contains only that payload.
	result, err := db.Query(context.Background(),
		`SELECT count(*) FROM `+b.PayloadTable, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Rows) != 1 || result.Rows[0][0] != int64(2) {
		t.Fatalf("payload view = %+v", result.Rows)
	}
	diff, err := db.ComparePayloads(context.Background(), a.PayloadKey, b.PayloadKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(diff.Added) == 0 || diff.AddedTotal == 0 || len(diff.Removed) == 0 || diff.RemovedTotal == 0 {
		t.Fatalf("diff = %+v", diff)
	}
	// Re-importing the same artifact appends to the existing payload.
	if _, err := db.Import(context.Background(), []byte(first), ImportOptions{
		RunID: "run-a", Module: "loader_windows", ArtifactSHA256: "aaaa", Path: "/tmp/a.exe",
	}); err != nil {
		t.Fatal(err)
	}
	again, err := db.ListPayloads(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != 2 {
		t.Fatalf("re-import created a payload: %+v", again)
	}
}

func TestTelemetryUsesETWTIKernelHooksAndCoverage(t *testing.T) {
	db := openTestTelemetry(t)
	fixture := `[
	 {"type":"meta","func":"init","trace_id":9,"do_etw":true,"do_etwti":true,"do_kernel":true,"do_hook":true},
	 {"type":"process_query","func":"peb","pid":100,"image_path":"C:\\Users\\Public\\sample.exe","event_time":134382680109164370},
	 {"type":"etw","event":"KERNEL_THREATINT_TASK_WRITEVM","etw_provider_name":"Microsoft-Windows-Threat-Intelligence","etw_pid":100,"callingprocessid":100,"targetprocessid":200,"baseaddress":4096,"bytescopied":4096,"etw_time":134382680150000000},
	 {"type":"etw","event":"KERNEL_THREATINT_TASK_PROTECTVM","etw_provider_name":"Microsoft-Windows-Threat-Intelligence","etw_pid":100,"callingprocessid":100,"targetprocessid":200,"baseaddress":4096,"regionsize":4096,"protectionmask":"R-X","lastprotectionmask":"RW-","etw_time":134382680151000000},
	 {"type":"etw","event":"KERNEL_THREATINT_TASK_SUSPENDRESUME_THREAD","etw_provider_name":"Microsoft-Windows-Threat-Intelligence","etw_pid":100,"callingprocessid":100,"targetprocessid":200,"targetthreadid":201,"etw_time":134382680152000000},
	 {"type":"etw","event":"KERNEL_THREATINT_TASK_READVM","etw_provider_name":"Microsoft-Windows-Threat-Intelligence","etw_pid":100,"callingprocessid":100,"targetprocessid":200,"regionsize":4096,"etw_time":134382680153000000},
	 {"type":"dll","func":"NtProtectVirtualMemory","pid":100,"tid":101,"addr":4096,"size":4096,"protect":"R-X","return":0,"time":134382680154000000},
	 {"type":"kernel","func":"thread_create","pid":200,"krn_pid":100,"ppid":100,"threadid":201,"event_time":134382680155000000},
	 {"type":"etw","event":"KERNEL_NETWORK_TASK_TCPIPConnection attempted.","etw_provider_name":"Microsoft-Windows-Kernel-Network","etw_pid":100,"saddr":16777343,"daddr":134744072,"sport":50000,"dport":443,"size":1200,"etw_time":134382680156000000},
	 {"type":"etw","event":"KERNEL_NETWORK_TASK_TCPIPConnection attempted.","etw_provider_name":"Microsoft-Windows-Kernel-Network","etw_pid":999,"etw_process":"MsMpEng.exe","saddr":1,"daddr":2,"sport":1,"dport":2,"etw_time":134382680157000000}
	]`
	trace, err := db.Import(context.Background(), []byte(fixture), ImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if trace.PayloadPID != 100 || trace.Attribution != "peb" {
		t.Fatalf("attribution = %+v", trace)
	}
	delivered := strings.Join(trace.Coverage.Delivered, ",")
	for _, source := range []string{"etw", "etwti", "kernel", "hook"} {
		if !strings.Contains(delivered, source) {
			t.Fatalf("coverage missing %s: %+v", source, trace.Coverage)
		}
	}
	if len(trace.Coverage.Missing) != 0 {
		t.Fatalf("coverage = %+v", trace.Coverage)
	}
	findings, err := db.Findings(context.Background(), trace.ID)
	if err != nil {
		t.Fatal(err)
	}
	rules := findingRules(findings)
	for _, rule := range []string{
		"telemetry/cross-process-write", "telemetry/cross-process-protect",
		"telemetry/thread-suspend", "telemetry/readvm", "telemetry/hook",
		"telemetry/remote-thread", "telemetry/network",
	} {
		if _, ok := rules[rule]; !ok {
			t.Fatalf("missing %s in %+v", rule, findings)
		}
	}
	if rules["telemetry/cross-process-write"].Severity != "high" {
		t.Fatalf("write finding = %+v", rules["telemetry/cross-process-write"])
	}
	if rules["telemetry/hook"].Indicator != "NtProtectVirtualMemory" {
		t.Fatalf("hook finding = %+v", rules["telemetry/hook"])
	}
	var memory, hook, ambient int
	if err := db.SQL().QueryRow(`SELECT count(*) FROM events WHERE trace_pk = ? AND category = 'memory'`, trace.ID).Scan(&memory); err != nil {
		t.Fatal(err)
	}
	if err := db.SQL().QueryRow(`SELECT count(*) FROM events WHERE trace_pk = ? AND category = 'hook'`, trace.ID).Scan(&hook); err != nil {
		t.Fatal(err)
	}
	if err := db.SQL().QueryRow(`SELECT count(*) FROM events WHERE trace_pk = ? AND payload_role = 'ambient'`, trace.ID).Scan(&ambient); err != nil {
		t.Fatal(err)
	}
	if memory != 4 || hook != 1 || ambient != 1 {
		t.Fatalf("memory=%d hook=%d ambient=%d", memory, hook, ambient)
	}
	var stored int
	if err := db.SQL().QueryRow(`SELECT count(*) FROM findings WHERE trace_pk = ?`, trace.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != len(findings) {
		t.Fatalf("stored findings = %d, returned %d", stored, len(findings))
	}
	stats, err := db.Stats(context.Background(), trace.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stats.PayloadEvents < 7 || stats.SignalEvents == 0 {
		t.Fatalf("stats = %+v", stats)
	}
}

func TestTelemetryUnknownAttributionExcludesScannerEvents(t *testing.T) {
	db := openTestTelemetry(t)
	fixture := `[
	 {"type":"meta","func":"init","trace_id":10},
	 {"type":"process_query","func":"peb","pid":3112,"image_path":"","process_name":"MsMpEng.exe","event_time":134382680109164370},
	 {"type":"etw","event":"Info","etw_event_id":5,"etw_provider_name":"Microsoft-Windows-Kernel-Audit-API-Calls","etw_pid":3112,"targetprocessid":100,"desiredaccess":2035711,"event_time":134382680150000000}
	]`
	trace, err := db.Import(context.Background(), []byte(fixture), ImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if trace.Attribution != "unknown" || trace.PayloadPID != 0 {
		t.Fatalf("trace = %+v", trace)
	}
	findings, err := db.Findings(context.Background(), trace.ID)
	if err != nil {
		t.Fatal(err)
	}
	rules := findingRules(findings)
	if _, ok := rules["telemetry/process-access"]; ok {
		t.Fatalf("scanner event was attributed to the payload: %+v", findings)
	}
	if rules["telemetry/attribution"].Severity != "low" {
		t.Fatalf("attribution finding = %+v", rules["telemetry/attribution"])
	}
}

func TestTelemetryMergesFindingsAndRawOutput(t *testing.T) {
	db := openTestTelemetry(t)
	peb := map[string]any{
		"type": "process_query", "func": "peb", "pid": 100,
		"image_path": `C:\Users\Public\sample.exe`, "event_time": 134382680109164370,
	}
	raw := "INFO starting\n" +
		`{"type":"process_query","func":"peb","pid":100,"image_path":"C:\\Users\\Public\\sample.exe","event_time":134382680109164370}` + "\n" +
		`{"type":"kernel","func":"image_load","pid":100,"name":"C:\\Users\\Public\\stage.dll","event_time":134382680150000000}` + "\n" +
		`{"type":"dll","func":"NtWriteVirtualMemory","pid":100,"tid":101,"addr":4096,"size":32,"return":0,"time":134382680151000000}`
	wrapped, err := json.Marshal(map[string]any{"rededr": map[string]any{
		"findings":   map[string]any{"events": []any{peb}},
		"raw_output": raw,
	}})
	if err != nil {
		t.Fatal(err)
	}
	trace, err := db.Import(context.Background(), wrapped, ImportOptions{Source: "litterbox-rededr"})
	if err != nil {
		t.Fatal(err)
	}
	if trace.Events != 3 {
		t.Fatalf("events = %d", trace.Events)
	}
	result, err := db.Query(context.Background(), `SELECT category, count(*) FROM events GROUP BY category ORDER BY category`, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Rows) != 3 {
		t.Fatalf("categories = %+v", result.Rows)
	}
}

func TestTelemetryMigratesV1Database(t *testing.T) {
	path := filepath.Join(t.TempDir(), "telemetry.db")
	raw, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	v1 := `
CREATE TABLE payloads (
  id INTEGER PRIMARY KEY AUTOINCREMENT, payload_key TEXT NOT NULL UNIQUE,
  sha256 TEXT NOT NULL DEFAULT '', module TEXT NOT NULL DEFAULT '',
  label TEXT NOT NULL DEFAULT '', artifact_path TEXT NOT NULL DEFAULT '',
  table_name TEXT NOT NULL DEFAULT '', parent_id INTEGER, created_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE traces (
  id INTEGER PRIMARY KEY AUTOINCREMENT, payload_id INTEGER, run_id TEXT NOT NULL DEFAULT '',
  external_id TEXT NOT NULL DEFAULT '', module TEXT NOT NULL DEFAULT '',
  artifact_sha256 TEXT NOT NULL DEFAULT '', source TEXT NOT NULL,
  captured_at INTEGER NOT NULL DEFAULT 0, path TEXT NOT NULL DEFAULT '',
  meta TEXT NOT NULL DEFAULT '{}', UNIQUE(run_id, source, external_id));
CREATE TABLE events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, payload_id INTEGER, trace_pk INTEGER NOT NULL,
  ts_ns INTEGER, type TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT '',
  event TEXT NOT NULL DEFAULT '', provider TEXT NOT NULL DEFAULT '',
  pid INTEGER, tid INTEGER, process TEXT NOT NULL DEFAULT '',
  path TEXT NOT NULL DEFAULT '', image TEXT NOT NULL DEFAULT '',
  address INTEGER, size INTEGER, category TEXT NOT NULL DEFAULT 'other',
  severity TEXT NOT NULL DEFAULT '', attrs TEXT NOT NULL DEFAULT '{}');
INSERT INTO payloads(payload_key, sha256, module, label, artifact_path, table_name, created_at)
  VALUES('sha256:deadbeef', 'deadbeef', 'loader_windows', 'sample.exe', '/tmp/sample.exe', 'payload_0000000000000000', 1);
INSERT INTO traces(payload_id, run_id, external_id, module, artifact_sha256, source, captured_at, path, meta)
  VALUES(1, 'run-v1', 'trace:1', 'loader_windows', 'deadbeef', 'rededr', 1, '/tmp/t.json', '{}');
INSERT INTO events(payload_id, trace_pk, type, source, event, provider, pid, category, attrs)
  VALUES(1, 1, 'process_query', 'rededr', 'peb', '', 100, 'query',
    '{"type":"process_query","func":"peb","pid":100,"image_path":"C:\\\\Users\\\\Public\\\\sample.exe","event_time":134382680109164370}');
INSERT INTO events(payload_id, trace_pk, type, source, event, provider, pid, category, attrs)
  VALUES(1, 1, 'etw', 'rededr', 'KERNEL_THREATINT_TASK_WRITEVM', 'Microsoft-Windows-Threat-Intelligence', 100, 'other',
    '{"type":"etw","event":"KERNEL_THREATINT_TASK_WRITEVM","etw_provider_name":"Microsoft-Windows-Threat-Intelligence","etw_pid":100,"callingprocessid":100,"targetprocessid":200,"bytescopied":4096,"event_time":134382680150000000}');
PRAGMA user_version = 1;
`
	if _, err := raw.Exec(v1); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := OpenTelemetryDB(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var version int
	if err := db.SQL().QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != TelemetrySchemaVersion {
		t.Fatalf("version = %d", version)
	}
	var pid int64
	var attribution string
	if err := db.SQL().QueryRow(`SELECT COALESCE(payload_pid, 0), attribution FROM traces WHERE id = 1`).Scan(&pid, &attribution); err != nil {
		t.Fatal(err)
	}
	if pid != 100 || attribution != "peb" {
		t.Fatalf("payload pid=%d attribution=%q", pid, attribution)
	}
	var category, role, signal string
	if err := db.SQL().QueryRow(`SELECT category, payload_role, signal FROM events WHERE trace_pk = 1 AND provider <> ''`).Scan(&category, &role, &signal); err != nil {
		t.Fatal(err)
	}
	if category != "memory" || role != "payload" || signal != "signal" {
		t.Fatalf("event category=%q role=%q signal=%q", category, role, signal)
	}
	findings, err := db.Findings(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if findings == nil || findingRules(findings)["telemetry/cross-process-write"].Severity != "high" {
		t.Fatalf("findings = %+v", findings)
	}
}

func TestFetchTelemetryStaysOnSandboxOrigin(t *testing.T) {
	var foreignHits atomic.Int32
	foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		foreignHits.Add(1)
		_, _ = fmt.Fprint(w, `[{"type":"meta","trace_id":1}]`)
	}))
	defer foreign.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, foreign.URL, http.StatusFound)
			return
		}
		_, _ = fmt.Fprint(w, `[{"type":"meta","trace_id":1}]`)
	}))
	defer origin.Close()

	if _, err := FetchTelemetry(context.Background(), origin.URL+"/redirect", origin.URL); err == nil {
		t.Fatal("telemetry redirect to another origin was accepted")
	}
	if foreignHits.Load() != 0 {
		t.Fatalf("foreign origin was contacted %d times", foreignHits.Load())
	}
	if _, err := FetchTelemetry(context.Background(), origin.URL+"/ok", origin.URL); err != nil {
		t.Fatalf("same-origin telemetry failed: %v", err)
	}
}

func TestImportSandboxStoresEveryAnalyzer(t *testing.T) {
	db := openTestTelemetry(t)
	results := SandboxResults{
		Info: json.RawMessage(`{"original_name":"sample.exe","md5":"deadbeef"}`),
		Static: json.RawMessage(`{
			"yara":{"matches":[{"rule":"test_rule"}]},
			"checkplz":{"findings":{"initial_threat":true}}
		}`),
		Dynamic: json.RawMessage(`{
			"rededr":{"findings":{"events":[
				{"type":"process_query","func":"peb","id":2,"pid":8216,
				 "parent_pid":42,"image_path":"C:\\Users\\Public\\sample.exe",
				 "trace_id":41,"event_time":134382680109164370}
			]}},
			"moneta":{"findings":{"total_private_rwx":1}},
			"pe_sieve":{"findings":{"total_suspicious":2}},
			"hsb":{"findings":{"total_findings":1}},
			"patriot":{"findings":[{"description":"test"}]},
			"blender":{"findings":{"test":true}}
		}`),
		HolyGrail: json.RawMessage(`{"findings":{"vulnerable":true}}`),
		EDR: map[string]json.RawMessage{
			"elastic": json.RawMessage(`{"alerts":[{"rule":"test"}]}`),
		},
	}
	trace, err := db.ImportSandbox(context.Background(), results, ImportOptions{
		RunID: "loader_windows-all-analyzers", Module: "loader_windows", ArtifactSHA256: "deadbeef",
	})
	if err != nil {
		t.Fatal(err)
	}
	if trace.Source != "sandbox" {
		t.Fatalf("source = %q", trace.Source)
	}
	if trace.Events < 11 {
		t.Fatalf("events = %d, want at least 11", trace.Events)
	}
	if trace.Coverage.Categories["analysis"] == 0 {
		t.Fatalf("analysis coverage = %+v", trace.Coverage)
	}
	findings, err := db.Findings(context.Background(), trace.ID)
	if err != nil {
		t.Fatal(err)
	}
	rules := findingRules(findings)
	for _, rule := range []string{
		"analyzer/static/yara", "analyzer/static/checkplz",
		"analyzer/dynamic/moneta", "analyzer/dynamic/pe_sieve",
		"analyzer/dynamic/hsb", "analyzer/dynamic/patriot",
		"analyzer/dynamic/blender", "analyzer/holygrail",
		"analyzer/edr/elastic",
	} {
		if _, ok := rules[rule]; !ok {
			t.Fatalf("missing finding %q in %+v", rule, rules)
		}
	}
}

func TestFetchResultsFetchesEveryBlock(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/results/info/hash":
			_, _ = fmt.Fprint(w, `{"name":"sample.exe"}`)
		case "/api/results/static/hash":
			_, _ = fmt.Fprint(w, `{"yara":{"matches":[]}}`)
		case "/api/results/dynamic/hash":
			_, _ = fmt.Fprint(w, `{"rededr":{"findings":{"events":[]}}}`)
		case "/api/results/holygrail/hash":
			_, _ = fmt.Fprint(w, `{"findings":{}}`)
		case "/api/results/edr/hash":
			_, _ = fmt.Fprint(w, `{"profiles":["elastic"]}`)
		case "/api/results/edr/elastic/hash":
			_, _ = fmt.Fprint(w, `{"alerts":[]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client, err := NewClient(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	results := client.FetchResults(context.Background(), "hash", nil, nil)
	if len(results.Info) == 0 || len(results.Static) == 0 || len(results.Dynamic) == 0 || len(results.HolyGrail) == 0 {
		t.Fatalf("missing result block: %+v", results)
	}
	if len(results.EDR["elastic"]) == 0 {
		t.Fatalf("missing EDR result: %+v", results)
	}
	if len(results.Warnings) != 0 {
		t.Fatalf("warnings = %v", results.Warnings)
	}
}

func TestFetchResultsCapsEDRProfiles(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/results/edr/hash":
			profiles := make([]string, 50)
			for i := range profiles {
				profiles[i] = fmt.Sprintf("profile%d", i)
			}
			data, _ := json.Marshal(map[string]any{"profiles": profiles})
			_, _ = w.Write(data)
		case strings.HasPrefix(r.URL.Path, "/api/results/edr/"):
			_, _ = fmt.Fprint(w, `{"alerts":[]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client, err := NewClient(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	results := client.FetchResults(context.Background(), "hash", json.RawMessage(`{}`), json.RawMessage(`{}`))
	if len(results.EDR) != maxFetchedEDRProfiles {
		t.Fatalf("got %d EDR profiles, want %d", len(results.EDR), maxFetchedEDRProfiles)
	}
	foundTruncated := false
	for _, warning := range results.Warnings {
		if strings.Contains(warning, "truncated") {
			foundTruncated = true
			break
		}
	}
	if !foundTruncated {
		t.Fatalf("warnings = %v, want a truncation warning", results.Warnings)
	}
}

func TestFetchResultsRetriesTransientEDRReset(t *testing.T) {
	var edrAttempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/results/edr/hash":
			_, _ = fmt.Fprint(w, `{"profiles":["elastic"]}`)
		case "/api/results/edr/elastic/hash":
			if edrAttempts.Add(1) == 1 {
				if hj, ok := w.(http.Hijacker); ok {
					conn, _, err := hj.Hijack()
					if err == nil {
						_ = conn.Close()
						return
					}
				}
			}
			_, _ = fmt.Fprint(w, `{"status":"blocked_by_av","summary":{"blocked_by_av":true}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client, err := NewClient(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	results := client.FetchResults(t.Context(), "hash", json.RawMessage(`{}`), json.RawMessage(`{}`))
	if got := edrAttempts.Load(); got != 2 {
		t.Fatalf("edrAttempts = %d, want 2", got)
	}
	if len(results.EDR["elastic"]) == 0 {
		t.Fatalf("missing EDR result after retry: warnings=%v", results.Warnings)
	}
	if len(results.Warnings) != 0 {
		t.Fatalf("unexpected warnings after retry: %v", results.Warnings)
	}
}

func TestImportSandboxIgnoresCleanAnalyzerOutput(t *testing.T) {
	db := openTestTelemetry(t)
	results := SandboxResults{
		Static: json.RawMessage(`{
			"yara":{"matches":[],"rules":500,"level":"info","status":"completed"},
			"clamav":{"signatures":120000,"threats":"none","findings":{}},
			"checkplz":{"findings":{"initial_threat":false,"status":"clean"}}
		}`),
		Dynamic: json.RawMessage(`{
			"moneta":{"findings":{"scanned_files":100,"suspicious":0}},
			"pe_sieve":{"level":"info","severity":"low","findings":{"total_suspicious":2}}
		}`),
	}
	trace, err := db.ImportSandbox(context.Background(), results, ImportOptions{
		RunID: "clean-scan", Module: "loader_windows", ArtifactSHA256: "deadbeef",
	})
	if err != nil {
		t.Fatal(err)
	}
	findings, err := db.Findings(context.Background(), trace.ID)
	if err != nil {
		t.Fatal(err)
	}
	rules := findingRules(findings)
	for _, rule := range []string{
		"analyzer/static/yara", "analyzer/static/clamav",
		"analyzer/static/checkplz", "analyzer/dynamic/moneta",
	} {
		if _, ok := rules[rule]; ok {
			t.Fatalf("clean analyzer produced %q: %+v", rule, rules)
		}
	}
	finding, ok := rules["analyzer/dynamic/pe_sieve"]
	if !ok {
		t.Fatalf("pe_sieve finding missing: %+v", rules)
	}
	if finding.Severity != "medium" {
		t.Fatalf("pe_sieve severity = %q, want medium; a log level must not rank a detection", finding.Severity)
	}
}

func TestImportSandboxKeepsAnalyzerAttrsValid(t *testing.T) {
	db := openTestTelemetry(t)
	large := strings.Repeat("A", 70<<10)
	block, err := json.Marshal(map[string]any{
		"yara": map[string]any{
			"matches": []any{map[string]any{
				"rule":    "large_rule",
				"strings": []any{map[string]any{"data": large}},
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	trace, err := db.ImportSandbox(context.Background(), SandboxResults{Static: block}, ImportOptions{
		RunID: "large-analyzer", Module: "loader_windows", ArtifactSHA256: "deadbeef",
	})
	if err != nil {
		t.Fatal(err)
	}
	var attrs string
	if err := db.SQL().QueryRow(
		`SELECT attrs FROM events WHERE trace_pk = ? AND category = 'analysis'`, trace.ID,
	).Scan(&attrs); err != nil {
		t.Fatal(err)
	}
	if !json.Valid([]byte(attrs)) {
		t.Fatalf("analysis attrs is not valid JSON (%d bytes)", len(attrs))
	}
	if !strings.Contains(attrs, large) {
		t.Fatal("analysis attrs was truncated")
	}
}

func TestTelemetryUnattributedETWTIIsEvidence(t *testing.T) {
	const fixture = `[
 {"type":"etw","event":"KERNEL_THREATINT_TASK_PROTECTVM",
  "etw_provider_name":"Microsoft-Windows-Threat-Intelligence",
  "callingprocessid":1968,"targetprocessid":1968,
  "protectionmask":"R-X","regionsize":3783245,
  "event_time":134382680150000000},
 {"type":"etw","event":"KERNEL_THREATINT_TASK_PROTECTVM",
  "etw_provider_name":"Microsoft-Windows-Threat-Intelligence",
  "callingprocessid":1968,"targetprocessid":1968,
  "protectionmask":"RWX","regionsize":64,
  "event_time":134382680160000000},
 {"type":"etw","event":"KERNEL_THREATINT_TASK_PROTECTVM",
  "etw_provider_name":"Microsoft-Windows-Threat-Intelligence",
  "callingprocessid":2000,"targetprocessid":2000,
  "protectionmask":"R-X","regionsize":100,
  "event_time":134382680165000000},
 {"type":"etw","event":"KERNEL_THREATINT_TASK_MAPVIEW",
  "etw_provider_name":"Microsoft-Windows-Threat-Intelligence",
  "callingprocessid":1968,"targetprocessid":1968,
  "protectionmask":"EXECUTE_WRITECOPY","regionsize":43278336,
  "event_time":134382680170000000},
 {"type":"etw","event":"KERNEL_THREATINT_TASK_ALLOCVM",
  "etw_provider_name":"Microsoft-Windows-Threat-Intelligence",
  "callingprocessid":1968,"targetprocessid":1968,
  "protectionmask":"RWX","regionsize":4096,
  "event_time":134382680180000000},
 {"type":"etw","event":"ProcessStartStart ",
  "etw_provider_name":"Microsoft-Windows-Kernel-Process",
  "etw_pid":1968,"processid":4000,"parentprocessid":1968,
  "imagename":"\\Device\\HarddiskVolume3\\Users\\Public\\spawn.exe",
  "event_time":134382680190000000},
 {"type":"etw","event":"ProcessStartStart ",
  "etw_provider_name":"Microsoft-Windows-Kernel-Process",
  "etw_pid":1968,"processid":4000,"parentprocessid":1968,
  "imagename":"\\Device\\HarddiskVolume3\\Users\\Public\\spawn2.exe",
  "commandline":"spawn2.exe -x",
  "event_time":134382680200000000}
]`
	db := openTestTelemetry(t)
	trace, err := db.Import(context.Background(), []byte(fixture), ImportOptions{
		RunID: "loader_windows-cafe0000", Module: "loader_windows", ArtifactSHA256: "cafe",
	})
	if err != nil {
		t.Fatal(err)
	}
	var signals, unattributed int
	if err := db.SQL().QueryRow(`SELECT
		sum(CASE WHEN signal='signal' THEN 1 ELSE 0 END),
		sum(CASE WHEN signal='unattributed' THEN 1 ELSE 0 END)
		FROM events WHERE trace_pk = ?`, trace.ID).Scan(&signals, &unattributed); err != nil {
		t.Fatal(err)
	}
	if unattributed != 7 || signals != 0 {
		t.Fatalf("signals=%d unattributed=%d", signals, unattributed)
	}
	stats, err := db.Stats(context.Background(), trace.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stats.UnattributedEvents != 7 || stats.ETWTIUnattributed != 5 {
		t.Fatalf("stats = %+v", stats)
	}
	findings, err := db.Findings(context.Background(), trace.ID)
	if err != nil {
		t.Fatal(err)
	}
	found, largest, allocateFinding, otherPID := false, false, false, false
	processFindings := 0
	for _, finding := range findings {
		if finding.Rule == "telemetry/unattributed-process" {
			processFindings++
			if finding.Signal != "unattributed" || finding.Severity != "low" {
				t.Fatalf("process finding = %+v", finding)
			}
			continue
		}
		if finding.Rule != "telemetry/unattributed-etwti" {
			continue
		}
		found = true
		if finding.Signal != "unattributed" || finding.Severity != "low" {
			t.Fatalf("finding = %+v", finding)
		}
		if strings.Contains(finding.Detail, "3783245") {
			largest = true
		}
		if strings.Contains(finding.Indicator, "allocate") {
			allocateFinding = true
		}
		if strings.Contains(finding.Indicator, "pid 2000") {
			otherPID = true
		}
	}
	if !found || !largest || processFindings != 2 || !allocateFinding || !otherPID {
		t.Fatalf("findings = %+v", findings)
	}
	feedback := BuildFeedback(Run{Telemetry: &TelemetryRun{Findings: findings}})
	visible := false
	for _, finding := range feedback.Findings {
		if finding.Rule == "telemetry/unattributed-etwti" ||
			finding.Rule == "telemetry/unattributed-process" {
			visible = true
		}
	}
	if !visible {
		t.Fatalf("feedback dropped unattributed evidence: %+v", feedback.Findings)
	}
}

// TestDefenderCacheMissIsNotAVerdict pins the cycle 20 defender finding: the
// antimalware engine's cache lookup reported MISS, the summary set is_threat,
// and the loop counted a scan that found nothing as a real detection.
func TestDefenderCacheMissIsNotAVerdict(t *testing.T) {
	miss := map[string]any{
		"event":       "Cache CacheLookup",
		"verdict":     "MISS",
		"provider":    "antimalware_engine",
		"scan_target": `C:\LitterBox\Uploads\agent.exe`,
	}
	if defenderSummaryIsThreat(miss) {
		t.Fatal("a Defender cache MISS was lifted as a threat verdict")
	}
	hit := map[string]any{
		"event":    "Cache CacheLookup",
		"verdict":  "HIT",
		"provider": "antimalware_engine",
	}
	if !defenderSummaryIsThreat(hit) {
		t.Fatal("a Defender cache HIT stopped being a verdict")
	}
	named := map[string]any{
		"event":    "Malware Detection",
		"verdict":  "Behavior:Win32/MalExcl.C",
		"provider": "antimalware_engine",
	}
	if !defenderSummaryIsThreat(named) {
		t.Fatal("a named Defender verdict stopped being a threat")
	}
}

// A positive CheckPlz verdict is a detection: the AV engine flagged the file.
// Classifying it as static hygiene let a Defender-detected build stay in the
// champion with detection_high=0.
func TestCheckPlzThreatCountsAsDetection(t *testing.T) {
	run := Run{
		ID: "run-checkplz-threat", Module: "loader_windows",
		Stages: []StageResult{{
			Kind: StageStatic, Tool: "checkplz", Status: "completed",
			Raw: json.RawMessage(`{"checkplz":{"findings":{"initial_threat":"Trojan:Win32/Sabsik.FL.A!ml"}}}`),
		}},
	}
	feedback := BuildFeedback(run)
	var threat *Finding
	for i := range feedback.Findings {
		if feedback.Findings[i].Rule == "initial_threat" {
			threat = &feedback.Findings[i]
		}
	}
	if threat == nil {
		t.Fatalf("initial_threat finding missing: %+v", feedback.Findings)
	}
	if threat.Stage != StageEDR {
		t.Fatalf("stage = %q, want %q", threat.Stage, StageEDR)
	}
	if class := classifyFinding(*threat); class != findingDetection {
		t.Fatalf("class = %v, want detection", class)
	}
	if counts := countFindings(feedback.Findings); counts.DetectionHigh == 0 {
		t.Fatalf("counts = %+v, want a detection high", counts)
	}
}

// The findings table is what the planner's SQL queries see. The analyzer's own
// rules must be stored there, not only the coverage summary row: a query for
// pe/sections or an AV verdict found nothing before.
func TestImportSandboxPersistsAnalyzerDetailFindings(t *testing.T) {
	ctx := t.Context()
	db := openTestTelemetry(t)
	results := SandboxResults{
		Info:   json.RawMessage(`{"pe_info":{"detection_notes":["Non-standard PE sections detected - May trigger static analysis"],"sections":[{"name":".xdata","is_standard":false}]},"risk_assessment":{"level":"Low","score":0,"factors":[]}}`),
		Static: json.RawMessage(`{"checkplz":{"findings":{"initial_threat":"Trojan:Win32/Sabsik.FL.A!ml"}}}`),
	}
	trace, err := db.ImportSandbox(ctx, results, ImportOptions{
		RunID: "analyzer-details", Module: "loader_windows", ArtifactSHA256: "deadbeef",
	})
	if err != nil {
		t.Fatal(err)
	}
	findings, err := db.Findings(ctx, trace.ID)
	if err != nil {
		t.Fatal(err)
	}
	rules := findingRules(findings)
	pe, ok := rules["pe/sections"]
	if !ok {
		t.Fatalf("pe/sections finding missing: %+v", rules)
	}
	if pe.Stage != StageStatic || pe.Tool != "pe-info" || classifyFinding(pe) != findingHygiene {
		t.Fatalf("pe/sections = stage:%q tool:%q class:%v, want static/pe-info/hygiene", pe.Stage, pe.Tool, classifyFinding(pe))
	}
	threat, ok := rules["initial_threat"]
	if !ok {
		t.Fatalf("initial_threat finding missing: %+v", rules)
	}
	if threat.Severity != "critical" || threat.Stage != StageEDR || threat.Tool != "checkplz" || classifyFinding(threat) != findingDetection {
		t.Fatalf("initial_threat = sev:%q stage:%q tool:%q class:%v, want critical/edr/checkplz/detection",
			threat.Severity, threat.Stage, threat.Tool, classifyFinding(threat))
	}
	// Reloading through persistedFindings must keep pe/* classified as hygiene.
	reloaded, err := db.Findings(ctx, trace.ID)
	if err != nil {
		t.Fatal(err)
	}
	reloadedRules := findingRules(reloaded)
	if peReloaded, ok := reloadedRules["pe/sections"]; !ok || classifyFinding(peReloaded) != findingHygiene {
		t.Fatalf("reloaded pe/sections = %+v class=%v, want hygiene", peReloaded, classifyFinding(peReloaded))
	}
	if threatReloaded, ok := reloadedRules["initial_threat"]; !ok || classifyFinding(threatReloaded) != findingDetection {
		t.Fatalf("reloaded initial_threat = %+v class=%v, want detection", threatReloaded, classifyFinding(threatReloaded))
	}
	// Reloaded memory-scanner rules keep findingMemory across SQLite round-trips.
	for _, rule := range []string{"moneta/abnormal-private-executable-memory", "pe_sieve/implanted-shc", "hollows-hunter/implanted-pe"} {
		f := Finding{Stage: StageTelemetry, Tool: "telemetry", Severity: "high", Rule: rule}
		if got := classifyFinding(f); got != findingMemory {
			t.Fatalf("classifyFinding(%s) = %v, want findingMemory", rule, got)
		}
	}
}

func TestCollectAuditsDoesNotShadowRemoteWithEarlierLocalOrQuery(t *testing.T) {
	db := openTestTelemetry(t)
	raw := `[
		{"type":"process_query","func":"peb","pid":4000,"image_path":"C:\\LitterBox\\Uploads\\sample.exe"},
		{"type":"etw","event":"PspLogAuditOpenProcessEvent","etw_provider_name":"Microsoft-Windows-Kernel-Audit-API-Calls","etw_event_id":5,"etw_pid":4000,"targetprocessid":5000,"desiredaccess":4096},
		{"type":"etw","event":"PspLogAuditOpenProcessEvent","etw_provider_name":"Microsoft-Windows-Kernel-Audit-API-Calls","etw_event_id":5,"etw_pid":4000,"targetprocessid":5001,"desiredaccess":2035711},
		{"type":"etw","event":"SetContextThread","etw_provider_name":"Microsoft-Windows-Kernel-Audit-API-Calls","etw_event_id":4,"etw_pid":4000,"targetprocessid":4000,"targetthreadid":4001},
		{"type":"etw","event":"SetContextThread","etw_provider_name":"Microsoft-Windows-Kernel-Audit-API-Calls","etw_event_id":4,"etw_pid":4000,"targetprocessid":5001,"targetthreadid":5002},
		{"type":"etw","event":"OpenThread","etw_provider_name":"Microsoft-Windows-Kernel-Audit-API-Calls","etw_event_id":6,"etw_pid":4000,"targetprocessid":4000,"desiredaccess":64},
		{"type":"etw","event":"OpenThread","etw_provider_name":"Microsoft-Windows-Kernel-Audit-API-Calls","etw_event_id":6,"etw_pid":4000,"targetprocessid":5001,"desiredaccess":64}
	]`
	trace, err := db.Import(context.Background(), []byte(raw), ImportOptions{
		Source: "rededr", RunID: "audit-shadow", Module: "loader_windows", ArtifactSHA256: "deadbeef",
	})
	if err != nil {
		t.Fatal(err)
	}
	findings, err := db.Findings(context.Background(), trace.ID)
	if err != nil {
		t.Fatal(err)
	}
	rules := findingRules(findings)
	if f, ok := rules["telemetry/process-query"]; !ok || f.Severity != "low" {
		t.Fatalf("missing low telemetry/process-query in %+v", findings)
	}
	if f, ok := rules["telemetry/process-access"]; !ok || f.Severity != "high" {
		t.Fatalf("risky OpenProcess shadowed by earlier query: %+v", findings)
	}
	hasRemoteSetCtx := false
	hasRemoteOpenThread := false
	for _, f := range findings {
		if f.Rule == "telemetry/thread-context" && f.Severity == "high" {
			hasRemoteSetCtx = true
		}
		if f.Rule == "telemetry/thread-access" && f.Severity == "medium" {
			hasRemoteOpenThread = true
		}
	}
	if !hasRemoteSetCtx {
		t.Fatalf("remote high SetContextThread shadowed by earlier self call: %+v", findings)
	}
	if !hasRemoteOpenThread {
		t.Fatalf("remote medium OpenThread shadowed by earlier self call: %+v", findings)
	}
}

func TestCollectImagesSkipsExactPayloadAndWhiskersNotSuffixCollision(t *testing.T) {
	db := openTestTelemetry(t)
	results := SandboxResults{
		Info: json.RawMessage(`{"original_name": "sample.dll", "md5": "abc123"}`),
		Dynamic: json.RawMessage(`{
			"rededr": {
				"findings": {
					"events": [
						{"type":"process_query","func":"peb","pid":4242,"image_path":"C:\\Windows\\System32\\rundll32.exe","commandline":"rundll32.exe C:\\LitterBox\\Uploads\\abc123_sample.dll,Run"},
						{"type":"etw","event":"ImageLoad","etw_provider_name":"Microsoft-Windows-Kernel-Process","etw_pid":4242,"imagename":"C:\\LitterBox\\Uploads\\abc123_sample.dll"},
						{"type":"etw","event":"ImageLoad","etw_provider_name":"Microsoft-Windows-Kernel-Process","etw_pid":4242,"imagename":"C:\\LitterBox\\Utils\\Whiskers.exe"},
						{"type":"etw","event":"ImageLoad","etw_provider_name":"Microsoft-Windows-Kernel-Process","etw_pid":4242,"imagename":"C:\\Users\\Public\\other_sample.dll"}
					]
				}
			}
		}`),
	}
	trace, err := db.ImportSandbox(context.Background(), results, ImportOptions{
		Source: "sandbox", RunID: "image-skip", Module: "loader_windows", ArtifactSHA256: "deadbeef",
	})
	if err != nil {
		t.Fatal(err)
	}
	if trace.Attribution != "peb-host" || trace.PayloadPID != 4242 {
		t.Fatalf("attribution = (%q, %d), want (peb-host, 4242)", trace.Attribution, trace.PayloadPID)
	}
	findings, err := db.Findings(context.Background(), trace.ID)
	if err != nil {
		t.Fatal(err)
	}
	sawOther := false
	for _, f := range findings {
		if f.Rule != "telemetry/user-image" && f.Rule != "telemetry/user-module" {
			continue
		}
		if strings.EqualFold(f.Indicator, "abc123_sample.dll") || strings.EqualFold(f.Indicator, "whiskers.exe") {
			t.Fatalf("unexpected user-image finding for payload/host: %+v", f)
		}
		if strings.EqualFold(f.Indicator, "other_sample.dll") {
			sawOther = true
		}
	}
	if !sawOther {
		t.Fatalf("unrelated suffix-matching other_sample.dll was skipped: %+v", findings)
	}
}

func TestCheckPlzThreatIgnoresCleanAndEmptyValues(t *testing.T) {
	for _, value := range []any{
		nil, false, float64(0), "", " ", "clean", "CLEAN", "none", "false", "null", "n/a", "no", "0",
		map[string]any{},
		[]any{},
	} {
		if threat, ok := checkPlzThreat(value); ok {
			t.Errorf("checkPlzThreat(%#v) = (%q, true), want false", value, threat)
		}
	}
	if threat, ok := checkPlzThreat(true); !ok || threat != "flagged" {
		t.Fatalf("checkPlzThreat(true) = (%q, %v), want (flagged, true)", threat, ok)
	}
	if threat, ok := checkPlzThreat("Trojan:Win32/Test"); !ok || threat != "Trojan:Win32/Test" {
		t.Fatalf("checkPlzThreat(named) = (%q, %v), want (Trojan:Win32/Test, true)", threat, ok)
	}
}

func TestNoiseFindingIsNotActionable(t *testing.T) {
	finding := Finding{
		Stage: StageTelemetry, Severity: "medium", Rule: "telemetry/user-module",
		Signal: "noise", Sources: []SourceLocation{{File: "loader.c"}},
	}
	if actionableFinding(finding) {
		t.Fatal("noise finding is actionable")
	}
	finding.Signal = "signal"
	if !actionableFinding(finding) {
		t.Fatal("signal finding was ignored")
	}
}

func TestPEPromptOnlyForWindows(t *testing.T) {
	e := &evolver{cfg: EvolveConfig{Platform: platformWindows, Stages: []string{"edr"}}}
	if !strings.Contains(e.systemPrompt(rolePlanner), "PE soundness") {
		t.Fatal("Windows planner prompt omitted the PE soundness preflight")
	}
	e.cfg.Platform = platformLinux
	if strings.Contains(e.systemPrompt(rolePlanner), "PE soundness") {
		t.Fatal("Linux planner prompt included the Windows PE preflight")
	}
}

func TestModulePreflightPolicyComesFromManifest(t *testing.T) {
	dir := t.TempDir()
	config := `{
		"name": "custom_loader",
		"build": "bash ./build.sh",
		"is_local": true,
		"detection": true,
		"platform": "Windows",
		"preflight": {
			"pe": {
				"require_timestamp": true,
				"require_checksum": true,
				"require_resources": true,
				"require_version_info": true,
				"require_manifest": true,
				"manifest_level": "asInvoker",
				"max_base64_run": 1024
			}
		}
	}`
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(config), 0o644); err != nil {
		t.Fatal(err)
	}
	e := &evolver{cfg: EvolveConfig{Module: "custom_loader", ModuleDir: dir}}
	policy := e.peValidationPolicy()
	want := PEValidationPolicy{
		RequireTimestamp: true, RequireChecksum: true, RequireResources: true,
		RequireVersionInfo: true, RequireManifest: true, ManifestLevel: "asInvoker", MaxBase64Run: 1024,
	}
	if policy != want {
		t.Fatalf("policy = %+v, want %+v", policy, want)
	}

	// A module without a preflight block gets structural validation only.
	plain := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(plain, []byte(`{"name":"custom_loader","is_local":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	e = &evolver{cfg: EvolveConfig{Module: "custom_loader", ModuleDir: filepath.Dir(plain)}}
	if policy := e.peValidationPolicy(); policy != (PEValidationPolicy{}) {
		t.Fatalf("policy without preflight = %+v, want zero", policy)
	}
}

func TestBundledLoaderDeclaresPEPreflight(t *testing.T) {
	dir := filepath.Join("..", "..", "..", "modules", "loader_windows")
	if _, err := os.Stat(filepath.Join(dir, "config.json")); err != nil {
		t.Skip("bundled loader module is not in this checkout")
	}
	e := &evolver{cfg: EvolveConfig{Module: "loader_windows", ModuleDir: dir}}
	policy := e.peValidationPolicy()
	if !policy.RequireTimestamp || !policy.RequireChecksum || !policy.RequireResources ||
		!policy.RequireVersionInfo || !policy.RequireManifest || policy.MaxBase64Run == 0 {
		t.Fatalf("bundled loader preflight = %+v, want the identity policy", policy)
	}
}

// testPEPolicyWithSubsystem is testPEPolicy plus the subsystem requirement.

func TestSandboxImportKeepsElasticAlertsQueryable(t *testing.T) {
	db := openTestTelemetry(t)
	sha := "111e726dd0e3da3b6c36e4e899bc128ad58714038a8234ae83310e18ef24ce9d"
	results := SandboxResults{
		Info: json.RawMessage(`{"original_name":"sample.exe"}`),
		EDR:  map[string]json.RawMessage{"elastic": json.RawMessage(elasticAlertFixture)},
	}
	trace, err := db.ImportSandbox(context.Background(), results, ImportOptions{
		RunID: "loader_windows-elastic", Module: "loader_windows", ArtifactSHA256: sha,
	})
	if err != nil {
		t.Fatal(err)
	}
	alerts, err := db.Rows(context.Background(), `SELECT event, provider, severity, pid, path, payload_role, signal
		FROM events WHERE trace_pk = ? AND category = 'alert'`, trace.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 {
		t.Fatalf("alert events = %+v", alerts)
	}
	alert := alerts[0]
	if alert.String("event") != "Malware Prevention Alert" || alert.String("provider") != "elastic" {
		t.Fatalf("alert event = %+v", alert)
	}
	if alert.String("severity") != "high" || alert.Int("pid") != 6792 {
		t.Fatalf("alert severity/pid = %+v", alert)
	}
	if alert.String("payload_role") != "payload" || alert.String("signal") != "signal" {
		t.Fatalf("alert role/signal = %+v", alert)
	}
	if !strings.Contains(alert.String("path"), "sc-adb706-8.exe") {
		t.Fatalf("alert path = %q", alert.String("path"))
	}
	findings, err := db.Findings(context.Background(), trace.ID)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, finding := range findings {
		if finding.Rule != "elastic/malware-prevention-alert" {
			continue
		}
		found = true
		if finding.Severity != "high" || !strings.Contains(finding.Detail, "risk=73") ||
			!strings.Contains(finding.Detail, "sha256="+sha) {
			t.Fatalf("alert finding = %+v", finding)
		}
	}
	if !found {
		t.Fatalf("alert finding missing from %+v", findings)
	}
}

func TestElasticAlertWithoutSeverityStaysVisible(t *testing.T) {
	raw := json.RawMessage(`{"profile":"elastic","alerts":[{"title":"Suspicious Process",
		"details":{"event_action":"execution","process":{"name":"sample.exe","pid":4242}}}]}`)
	findings := parseEDRResults("elastic", raw)
	if len(findings) != 1 {
		t.Fatalf("findings = %+v", findings)
	}
	if findings[0].Rule != "elastic/suspicious-process" ||
		findings[0].Severity != "medium" || findings[0].SeveritySource != "host" {
		t.Fatalf("finding = %+v", findings[0])
	}
	db := openTestTelemetry(t)
	trace, err := db.ImportSandbox(context.Background(), SandboxResults{
		Info: json.RawMessage(`{"original_name":"sample.exe"}`),
		EDR:  map[string]json.RawMessage{"elastic": raw},
	}, ImportOptions{RunID: "loader_windows-no-severity", Module: "loader_windows", ArtifactSHA256: "deadbeef"})
	if err != nil {
		t.Fatal(err)
	}
	alerts, err := db.Rows(context.Background(), `SELECT event, severity FROM events
		WHERE trace_pk = ? AND category = 'alert'`, trace.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 || alerts[0].String("event") != "Suspicious Process" ||
		alerts[0].String("severity") != "medium" {
		t.Fatalf("alert events = %+v", alerts)
	}
}

func TestElasticProcessHashAttributesPayload(t *testing.T) {
	sha := "111e726dd0e3da3b6c36e4e899bc128ad58714038a8234ae83310e18ef24ce9d"
	raw := json.RawMessage(`{"profile":"elastic","alerts":[{"title":"Dropped File","severity":"high",
		"details":{"file":{"path":"C:\\Temp\\staged.bin","sha256":"other-file"},
		"process":{"name":"sample.exe","pid":77,"sha256":"` + sha + `"}}}]}`)
	db := openTestTelemetry(t)
	trace, err := db.ImportSandbox(context.Background(), SandboxResults{
		Info: json.RawMessage(`{"original_name":"sample.exe"}`),
		EDR:  map[string]json.RawMessage{"elastic": raw},
	}, ImportOptions{RunID: "loader_windows-process-hash", Module: "loader_windows", ArtifactSHA256: sha})
	if err != nil {
		t.Fatal(err)
	}
	alerts, err := db.Rows(context.Background(), `SELECT payload_role, signal FROM events
		WHERE trace_pk = ? AND category = 'alert'`, trace.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 || alerts[0].String("payload_role") != "payload" ||
		alerts[0].String("signal") != "signal" {
		t.Fatalf("alert attribution = %+v", alerts)
	}
}

func TestElasticRiskScoreDoesNotOverflow(t *testing.T) {
	sha := "111e726dd0e3da3b6c36e4e899bc128ad58714038a8234ae83310e18ef24ce9d"
	raw := json.RawMessage(`{"profile":"elastic","alerts":[{"title":"Huge Risk","severity":"high",
		"details":{"risk_score":1e300,"process":{"pid":9,"sha256":"` + sha + `"}}}]}`)
	findings := parseEDRResults("elastic", raw)
	if len(findings) != 1 {
		t.Fatalf("findings = %+v", findings)
	}
	if !strings.Contains(findings[0].Detail, "risk=100") ||
		strings.Contains(findings[0].Detail, "-9223372036854775808") {
		t.Fatalf("detail = %q", findings[0].Detail)
	}
	db := openTestTelemetry(t)
	trace, err := db.ImportSandbox(context.Background(), SandboxResults{
		Info: json.RawMessage(`{"original_name":"sample.exe"}`),
		EDR:  map[string]json.RawMessage{"elastic": raw},
	}, ImportOptions{RunID: "loader_windows-huge-risk", Module: "loader_windows", ArtifactSHA256: sha})
	if err != nil {
		t.Fatal(err)
	}
	telemetryFindings, err := db.Findings(context.Background(), trace.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, finding := range telemetryFindings {
		if finding.Rule != "elastic/huge-risk" {
			continue
		}
		if !strings.Contains(finding.Detail, "risk=100") {
			t.Fatalf("telemetry detail = %q", finding.Detail)
		}
		return
	}
	t.Fatalf("alert finding missing from %+v", telemetryFindings)
}

func TestElasticHarnessCleanupIsBaseline(t *testing.T) {
	raw := json.RawMessage(`{
  "profile": "elastic",
  "status": "completed",
  "execution": {"exec_status": "killed"},
  "summary": {"total_alerts": 1, "high_severity_alerts": 0, "blocked_by_av": false},
  "alerts": [{
    "severity": "medium",
    "title": "Process Termination followed by Deletion",
    "details": {
      "event_action": ["deletion"],
      "event_category": ["file"],
      "risk_score": 47,
      "process": {"name": "Whiskers.exe", "pid": 4648},
      "parent": {"name": "svchost.exe", "pid": 1172},
      "file": {"name": "sample.exe", "path": "C:\\Whiskers\\samples\\sample.exe"}
    }
  }]
}`)
	findings := parseEDRResults("elastic", raw)
	if len(findings) != 1 {
		t.Fatalf("findings = %+v, want the cleanup alert", findings)
	}
	cleanup := findings[0]
	if cleanup.Rule != "elastic/process-termination-followed-by-deletion" {
		t.Fatalf("rule = %q", cleanup.Rule)
	}
	if cleanup.Signal != "baseline" {
		t.Fatalf("signal = %q, want baseline", cleanup.Signal)
	}
	if class := classifyFinding(cleanup); class != findingContext {
		t.Fatalf("class = %v, want context", class)
	}
	if actionableFinding(cleanup) {
		t.Fatal("harness cleanup must not be actionable")
	}
}

const elasticAlertFixture = `{
  "profile": "elastic",
  "hostname": "LITTERB-AT109DE",
  "status": "blocked_by_av",
  "agent_info": {"agent_version": "0.1.0", "os_version": "Windows 10.0.19045"},
  "execution": {
    "exec_status": "virus",
    "message": "Antivirus blocked spawn: Operation did not complete successfully because the file contains a virus or potentially unwanted software. (os error 225)"
  },
  "summary": {"total_alerts": 1, "high_severity_alerts": 1, "blocked_by_av": true},
  "alerts": [{
    "detected_at": "2026-12-08T22:20:19.449893Z",
    "severity": "high",
    "title": "Malware Prevention Alert",
    "rule_id": "rule-abc",
    "rule_uuid": "uuid-abc",
    "details": {
      "event_action": "execution",
      "event_code": "malicious_file",
      "event_outcome": "success",
      "reason": "Malware Prevention Alert",
      "risk_score": 73,
      "file": {
        "name": "4215ad16ba62329702b416fdad577484_sc-adb706-8.exe",
        "path": "C:\\Whiskers\\samples\\4215ad16ba62329702b416fdad577484_sc-adb706-8.exe",
        "sha256": "111e726dd0e3da3b6c36e4e899bc128ad58714038a8234ae83310e18ef24ce9d",
        "size": 12604928,
        "pe": {"architecture": "x64"}
      },
      "process": {
        "name": "4215ad16ba62329702b416fdad577484_sc-adb706-8.exe",
        "pid": 6792,
        "command_line": "\"C:\\Whiskers\\samples\\4215ad16ba62329702b416fdad577484_sc-adb706-8.exe\"",
        "executable": "C:\\Whiskers\\samples\\4215ad16ba62329702b416fdad577484_sc-adb706-8.exe",
        "entity_id": "4Gqd/gb69A61Au4/gonZbg",
        "integrity_level": "high",
        "sha256": "111e726dd0e3da3b6c36e4e899bc128ad58714038a8234ae83310e18ef24ce9d"
      },
      "parent": {
        "name": "Whiskers.exe",
        "pid": 4576,
        "command_line": "C:\\Whiskers\\Whiskers.exe"
      },
      "user": {"name": "litterbox", "domain": "LITTERB-AT109DE"}
    },
    "raw": {
      "file": {
        "Ext": {
          "malware_classification": {
            "identifier": "endpointpe-v4-model",
            "score": 0.9792921543121338,
            "threshold": 0.58,
            "version": "4.0.73000"
          },
          "quarantine_message": "Not found"
        }
      }
    }
  }]
}`

func TestOpenElasticRulesWarnsWhenMissing(t *testing.T) {
	e := &evolver{
		cfg:  EvolveConfig{StoreRoot: t.TempDir(), Stages: []string{"edr"}},
		logf: func(logging.Class, string, ...any) {},
	}
	e.openElasticRules()
	if e.rules != nil {
		t.Fatal("opened a rules database that does not exist")
	}
	if !strings.Contains(e.rulesState, "elastic-rules-sync") {
		t.Fatalf("rules state = %q", e.rulesState)
	}
}

package detection

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
	"github.com/jm33-m0/emp3r0r/core/lib/modconfig"
)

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

func TestHasActionableFindingsIgnoresUnmatchedMediums(t *testing.T) {
	unmatched := []Finding{
		{Stage: StageTelemetry, Severity: "medium", Rule: "telemetry/user-module"},
		{Stage: StageDynamic, Severity: "medium", Tool: "hollows_hunter"},
	}
	if hasActionableFindings(unmatched) {
		t.Fatal("unmatched medium findings must be residuals")
	}
	matched := []Finding{{
		Stage: StageTelemetry, Severity: "medium", Rule: "telemetry/cross-process-write",
		Sources: []SourceLocation{{File: "loader.c", Line: 10}},
	}}
	if !hasActionableFindings(matched) {
		t.Fatal("medium finding with a source location is actionable")
	}
	if hasActionableFindings([]Finding{{Stage: StageTelemetry, Severity: "high"}}) {
		t.Fatal("high finding without a source location must be a residual")
	}
	if !hasActionableFindings([]Finding{{
		Stage: StageTelemetry, Severity: "high",
		Sources: []SourceLocation{{File: "loader.c", Line: 10}},
	}}) {
		t.Fatal("high finding with a source location is actionable")
	}
	if !hasActionableFindings([]Finding{{Rule: "defender/verdict", Severity: "high"}}) {
		t.Fatal("a real Defender verdict is actionable without a source location")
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
	if _, _, err := roots.resolve("", "a.c"); err != nil {
		t.Fatalf("payload read: %v", err)
	}
	if _, _, err := roots.resolve("deps", "../../etc/passwd"); err == nil {
		t.Fatal("escaped path was accepted")
	}
	dep, err := roots.pick("deps")
	if err != nil || dep.Writable {
		t.Fatalf("deps root = %+v err=%v", dep, err)
	}
	if _, err := roots.pick("missing"); err == nil {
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

func TestFTSTermsNeutraliseOperators(t *testing.T) {
	terms := ftsTerms(`module stomping" OR * NEAR("etc") --`)
	joined := strings.Join(terms, ",")
	for _, forbidden := range []string{`"`, `*`, "OR", "NEAR", "--"} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("term %q survived sanitising: %q", forbidden, joined)
		}
	}
	if len(terms) != 5 {
		t.Fatalf("terms = %v", terms)
	}
}

func TestKnowledgeSyncRefetchesTruncatedPages(t *testing.T) {
	var singleFetches int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			ID     int             `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decode request: %v", err)
			return
		}
		var result any
		switch request.Method {
		case "initialize":
			result = map[string]any{"protocolVersion": "2025-03-26"}
		case "tools/call":
			var call struct {
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
			}
			if err := json.Unmarshal(request.Params, &call); err != nil {
				t.Errorf("decode call: %v", err)
				return
			}
			switch call.Name {
			case "list_bookmarks":
				result = mcpText(t, knowledgeCatalog{
					Notebooks: []string{"maldev"},
					Bookmarks: []knowledgeBookmark{
						{Notebook: "maldev", Filename: "one.md", Title: "One", Summarized: true},
						{Notebook: "maldev", Filename: "two.md", Title: "Two", Summarized: true},
					},
				})
			case "get_documents":
				var args struct {
					DocumentRefs []string `json:"document_refs"`
					Artifact     string   `json:"artifact"`
				}
				if err := json.Unmarshal(call.Arguments, &args); err != nil {
					t.Errorf("decode arguments: %v", err)
					return
				}
				truncated := len(args.DocumentRefs) > 1
				var docs []knowledgeDocument
				for _, ref := range args.DocumentRefs {
					content := "complete content for " + ref
					if truncated {
						content = "clipped"
					}
					docs = append(docs, knowledgeDocument{DocumentRef: ref, Artifact: args.Artifact, Content: content})
				}
				if !truncated && args.Artifact == "content" {
					singleFetches++
				}
				result = mcpText(t, knowledgeDocuments{Documents: docs, Truncated: truncated})
			default:
				t.Errorf("unexpected tool %q", call.Name)
			}
		default:
			t.Errorf("unexpected method %q", request.Method)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		payload, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": request.ID, "result": result})
		_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", payload)
	}))
	defer server.Close()

	path := filepath.Join(t.TempDir(), "knowledge.db")
	db, err := OpenKnowledgeDB(path, true)
	if err != nil {
		t.Fatal(err)
	}
	stats, err := SyncKnowledge(context.Background(), db, KnowledgeSyncOptions{URL: server.URL, Content: true})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Contents != 2 {
		t.Fatalf("stats = %+v", stats)
	}
	if singleFetches != 2 {
		t.Fatalf("truncated pages fetched individually %d times, want 2", singleFetches)
	}
	for _, ref := range []string{"maldev/one", "maldev/two"} {
		doc, err := db.Read(context.Background(), ref, "content", 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(doc.Content, "complete content for "+ref) {
			t.Fatalf("%s cached truncated content: %q", ref, doc.Content)
		}
	}
	_ = db.Close()
}

func TestKnowledgeSyncCachesAndSearchesOffline(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			ID     int             `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decode request: %v", err)
			return
		}
		var result any
		switch request.Method {
		case "initialize":
			result = map[string]any{"protocolVersion": "2025-03-26"}
		case "tools/call":
			var call struct {
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
			}
			if err := json.Unmarshal(request.Params, &call); err != nil {
				t.Errorf("decode call: %v", err)
				return
			}
			switch call.Name {
			case "list_bookmarks":
				result = mcpText(t, knowledgeCatalog{
					Notebooks: []string{"maldev"},
					Bookmarks: []knowledgeBookmark{
						{Notebook: "maldev", Filename: "stomp.llm", Title: "Stomping", Summarized: true, URL: "https://example/stomp"},
						{Notebook: "maldev", Filename: "raw.md", Title: "Not summarised"},
					},
				})
			case "get_documents":
				var args struct {
					DocumentRefs []string `json:"document_refs"`
					Artifact     string   `json:"artifact"`
				}
				if err := json.Unmarshal(call.Arguments, &args); err != nil {
					t.Errorf("decode arguments: %v", err)
					return
				}
				var docs []knowledgeDocument
				for _, ref := range args.DocumentRefs {
					docs = append(docs, knowledgeDocument{
						DocumentRef: ref, Artifact: args.Artifact,
						Content: "Module stomping maps payload bytes over a legitimate module .text.",
					})
				}
				result = mcpText(t, knowledgeDocuments{Documents: docs})
			default:
				t.Errorf("unexpected tool %q", call.Name)
			}
		default:
			t.Errorf("unexpected method %q", request.Method)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		payload, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": request.ID, "result": result})
		_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", payload)
	}))
	defer server.Close()

	path := filepath.Join(t.TempDir(), "knowledge.db")
	db, err := OpenKnowledgeDB(path, true)
	if err != nil {
		t.Fatal(err)
	}
	stats, err := SyncKnowledge(context.Background(), db, KnowledgeSyncOptions{URL: server.URL})
	_ = db.Close()
	if err != nil {
		t.Fatal(err)
	}
	if stats.Summaries != 1 || stats.Skipped != 1 {
		t.Fatalf("stats = %+v", stats)
	}
	// A completed sync can leave the database in WAL mode without sidecars.
	// The loop must still open the existing cache for query-only reads.
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.Remove(path + suffix); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}

	readOnly, err := OpenKnowledgeDB(path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = readOnly.Close() }()
	hits, err := readOnly.Search(context.Background(), "module stomping", "", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 || hits[0].DocRef != "maldev/stomp" {
		t.Fatalf("hits = %+v", hits)
	}
	doc, err := readOnly.Read(context.Background(), hits[0].DocRef, "summary", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(doc.Content, "legitimate module") || doc.Artifact != "summary" {
		t.Fatalf("document = %+v", doc)
	}
}

func mcpText(t *testing.T, value any) mcpToolResult {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return mcpToolResult{Content: []mcpContent{{Type: "text", Text: string(encoded)}}}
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

func TestDonutProducerModuleContract(t *testing.T) {
	moduleDir := filepath.Join("..", "..", "..", "modules", "donut")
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

func TestSanitizeKnowledgeTextDropsTerminalAndBidiControls(t *testing.T) {
	in := "safe\x1b]0;title\x07 \u0085 \u202e text\nnext\tline"
	got := sanitizeKnowledgeText(in)
	for _, bad := range []string{"\x1b", "\x07", "\u0085", "\u202e"} {
		if strings.Contains(got, bad) {
			t.Fatalf("sanitized text still contains %q: %q", bad, got)
		}
	}
	if !strings.Contains(got, "safe") || !strings.Contains(got, "text\nnext\tline") {
		t.Fatalf("sanitized text lost prose: %q", got)
	}
}

func TestNewMCPClientRejectsUnsafeURLs(t *testing.T) {
	for _, raw := range []string{
		"ftp://example.test/mcp",
		"file:///etc/passwd",
		"https://user:pass@example.test/mcp",
		"http://",
	} {
		if _, err := newMCPClient(raw); err == nil {
			t.Errorf("newMCPClient(%q) accepted an unsafe URL", raw)
		}
	}
	client, err := newMCPClient("http://127.0.0.1:1337/mcp")
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, "https://example.test/mcp", nil)
	if err := client.http.CheckRedirect(req, nil); err == nil {
		t.Fatal("redirect to another origin was accepted")
	}
	req, _ = http.NewRequest(http.MethodGet, "http://127.0.0.1:1337/other", nil)
	if err := client.http.CheckRedirect(req, nil); err != nil {
		t.Fatalf("same-origin redirect rejected: %v", err)
	}
}

func TestKnowledgeSidecarsArePrivate(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "knowledge.db")
	db, err := OpenKnowledgeDB(path, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	for _, name := range []string{path, path + "-wal", path + "-shm"} {
		info, err := os.Stat(name)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("%s mode = %o, want 600", filepath.Base(name), perm)
		}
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

func TestSummarizeCycleRecordsMechanism(t *testing.T) {
	online := true
	summary := summarizeCycle("loop-test", 2, Run{ID: "run-2"}, Feedback{}, "", hypothesis{Mechanism: "module-stomp", Note: "switch paths"}, "agent.bin", "donut", executionVerified, &online, 3, false)
	if summary.Mechanism != "module-stomp" || summary.Note != "switch paths" {
		t.Fatalf("mechanism or note lost: %+v", summary)
	}
	if !summary.Executed || summary.Execution != executionVerified || summary.AgentOnline == nil || !*summary.AgentOnline || summary.NetworkEvents != 3 {
		t.Fatalf("execution evidence lost: %+v", summary)
	}
}

func TestDirectionHintCallsOutRepeatedMechanism(t *testing.T) {
	e := &evolver{cycles: []Cycle{
		{Execution: executionVerified, Summary: `{"mechanism":"self-load","execution":"verified"}`},
		{Execution: executionVerified, Summary: `{"mechanism":"self-load","execution":"verified"}`},
	}}
	e.cfg.MechanismAttempts = 3
	if hint := e.directionHint(); !strings.Contains(hint, "self-load") {
		t.Fatalf("repeated mechanism not reported: %q", hint)
	}
	e.cycles[1].Summary = `{"mechanism":"module-stomp","execution":"verified"}`
	if hint := e.directionHint(); hint != "" {
		t.Fatalf("different mechanisms should not produce a hint: %q", hint)
	}
	// An offline cycle is an execution repair; it does not consume the budget.
	e.cycles[1].Summary = `{"mechanism":"self-load","execution":"offline"}`
	e.cycles[1].Execution = executionOffline
	if hint := e.directionHint(); hint != "" {
		t.Fatalf("an unverified cycle produced a progress hint: %q", hint)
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
	defer db.Close()
	if _, err := db.db.Exec(`INSERT INTO payloads(payload_key, sha256, module, table_name)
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
			"file":       "loader.c",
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
	_, resolved, err := roots.resolve("", "loader.spec")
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
	defer db.Close()
	res, err := db.db.Exec(`INSERT INTO payloads(payload_key, sha256, module, table_name)
		VALUES('sha256:edits', 'edits', 'loader_windows', 'payload_edits')`)
	if err != nil {
		t.Fatal(err)
	}
	payloadID, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.Exec(`INSERT INTO loop_edits(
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
	defer db.Close()
	if _, err := db.db.Exec(`INSERT INTO payloads(payload_key, sha256, module, table_name)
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
	defer db.Close()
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
		"file":       "build.sh",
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
	raw, err := json.Marshal(map[string]any{"path": "include"})
	if err != nil {
		t.Fatal(err)
	}
	result, err := moduleReadTool(roots, nil).Call(context.Background(), raw, nil)
	if err != nil || result.IsError {
		t.Fatalf("directory read failed: %v %s", err, result.Flatten())
	}
	out := result.Flatten()
	for _, want := range []string{"directory include (2 entries)", "util.h", "util/"} {
		if !strings.Contains(out, want) {
			t.Fatalf("directory listing missing %q:\n%s", want, out)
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
	raw, err := json.Marshal(map[string]any{"path": "include", "pattern": "needle"})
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
	defer db.Close()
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
	raw, err := json.Marshal(map[string]any{
		"file": "new.h", "new_string": content, "reason": "add a shared helper",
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
	if err := db.db.QueryRow(`SELECT id FROM loop_edits WHERE loop_id='loop' ORDER BY id DESC LIMIT 1`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := e.applyRevertEdits(context.Background(), []revertEdit{{
		id: id, module: "module", file: "new.h", old: "", new: content, created: true,
	}}, 0, "test"); err != nil {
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
	defer db.Close()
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
		"file": "stub.c", "old_string": "int keep;",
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
		"file": "old.c", "old_string": "long fd = syscall2(SYS_memfd_create, 0, 1);",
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

func TestHasReducibleStaticFindingsIgnoresBaselineAndLow(t *testing.T) {
	cases := []struct {
		name     string
		findings []Finding
		want     bool
	}{
		{"clean", nil, false},
		{"low only", []Finding{{Stage: StageStatic, Tool: "stringnalyzer", Severity: "low"}}, false},
		{"medium scanner", []Finding{{Stage: StageStatic, Tool: "stringnalyzer", Severity: "medium"}}, true},
		{"baseline medium", []Finding{{Stage: StageStatic, Tool: "stringnalyzer", Severity: "medium", Signal: "baseline"}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasReducibleStaticFindings(tc.findings); got != tc.want {
				t.Fatalf("hasReducibleStaticFindings = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestNeedsMoreWorkContinuesForStaticScannerRows(t *testing.T) {
	ctx := context.Background()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	res, err := db.db.Exec(`INSERT INTO payloads(payload_key, sha256, module, table_name)
		VALUES('sha256:static', 'static', 'loader_windows', 'payload_static')`)
	if err != nil {
		t.Fatal(err)
	}
	payloadID, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		loopID    string
		body      string
		summary   string
		execution string
		want      bool
	}{
		{
			loopID:    "loop-static",
			body:      `{"findings":[{"stage":"static","tool":"stringnalyzer","severity":"medium","indicator":"fragment"},{"stage":"edr","tool":"elastic","severity":"medium","rule":"elastic/process-termination-followed-by-deletion","signal":"baseline"}]}`,
			execution: executionVerified,
			want:      true,
		},
		{
			loopID:    "loop-static-only",
			body:      `{"findings":[{"stage":"static","tool":"stringnalyzer","severity":"medium","indicator":"fragment"}]}`,
			execution: executionStatic,
			want:      true,
		},
		{
			loopID:    "loop-active-detection",
			body:      `{"findings":[{"stage":"static","tool":"stringnalyzer","severity":"medium","indicator":"fragment"}]}`,
			summary:   `{"detection_medium":1}`,
			execution: executionVerified,
			want:      false,
		},
		{
			loopID:    "loop-noise",
			body:      `{"findings":[{"stage":"static","tool":"stringnalyzer","severity":"low","indicator":"fragment"},{"stage":"edr","tool":"elastic","severity":"medium","rule":"elastic/process-termination-followed-by-deletion","signal":"baseline"}]}`,
			execution: executionVerified,
			want:      false,
		},
		{
			loopID:    "loop-blocked",
			body:      `{"findings":[{"stage":"static","tool":"stringnalyzer","severity":"medium","indicator":"fragment"}]}`,
			execution: executionBlocked,
			want:      false,
		},
	} {
		if err := db.SaveFeedback(ctx, FeedbackRecord{
			LoopID: tc.loopID, Iteration: 1, PayloadID: payloadID, RunID: "run", Body: []byte(tc.body),
		}); err != nil {
			t.Fatal(err)
		}
		summary := tc.summary
		if summary == "" {
			summary = "{}"
		}
		e := &evolver{
			db:         db,
			last:       &Cycle{LoopID: tc.loopID, Iteration: 1, Execution: tc.execution, Summary: summary},
			lastAnswer: map[string]any{},
		}
		if got := e.needsMoreWork(ctx); got != tc.want {
			t.Fatalf("%s: needsMoreWork = %v, want %v", tc.loopID, got, tc.want)
		}
	}
}

func TestRunObjectiveIsSingleAndStageAgnostic(t *testing.T) {
	makeCycle := func(execution string, summary cycleSummary) Cycle {
		body, err := json.Marshal(summary)
		if err != nil {
			t.Fatal(err)
		}
		return Cycle{Execution: execution, Summary: string(body), Executed: execution == executionVerified}
	}
	cases := []struct {
		name   string
		cycle  *Cycle
		want   string
		absent string
	}{
		{
			name: "no baseline",
			want: "Establish a verified execution baseline",
		},
		{
			name:  "offline restores execution",
			cycle: func() *Cycle { c := makeCycle(executionOffline, cycleSummary{}); return &c }(),
			want:  "Restore execution",
		},
		{
			name: "blocked removes the detection",
			cycle: func() *Cycle {
				c := makeCycle(executionBlocked, cycleSummary{TopFindings: []string{"high: elastic/malware-prevention-alert — blocked"}})
				return &c
			}(),
			want:   "Remove the detection that blocked execution",
			absent: "Reduce the remaining static findings",
		},
		{
			name: "etw-ti detection outranks static",
			cycle: func() *Cycle {
				c := makeCycle(executionVerified, cycleSummary{
					DetectionHigh: 1,
					HygieneHigh:   1,
					TopFindings:   []string{"high: telemetry/remote-thread — CreateRemoteThread"},
					Hygiene:       []hygieneFinding{{Rule: "pe/entropy", Severity: "high", Indicator: ".rdata"}},
				})
				return &c
			}(),
			want:   "Remove the active detection",
			absent: "Reduce the remaining static findings",
		},
		{
			name: "static-only loop reduces static",
			cycle: func() *Cycle {
				c := makeCycle(executionStatic, cycleSummary{
					HygieneHigh: 1,
					Hygiene:     []hygieneFinding{{Rule: "pe/checksum", Severity: "high", Indicator: "bad checksum"}},
				})
				return &c
			}(),
			want:   "Reduce the remaining static findings",
			absent: "Remove the active detection",
		},
		{
			name: "stringnalyzer medium remains reducible",
			cycle: func() *Cycle {
				c := makeCycle(executionVerified, cycleSummary{
					// stringnalyzer is context-classified, so the hygiene
					// counters stay zero while the row remains actionable.
					Hygiene: []hygieneFinding{{
						Rule: "stringnalyzer/encoded-url", Tool: "stringnalyzer",
						Severity: "medium", Indicator: "http://example.invalid/a",
					}},
				})
				return &c
			}(),
			want:   "Reduce the remaining static findings",
			absent: "Stop: no detection",
		},
		{
			name: "clean verified reduces static",
			cycle: func() *Cycle {
				c := makeCycle(executionVerified, cycleSummary{
					HygieneHigh: 1,
					Hygiene:     []hygieneFinding{{Rule: "pe/checksum", Severity: "high", Indicator: "bad checksum"}},
				})
				return &c
			}(),
			want:   "Reduce the remaining static findings",
			absent: "Remove the active detection",
		},
		{
			name:  "clean verified stops",
			cycle: func() *Cycle { c := makeCycle(executionVerified, cycleSummary{}); return &c }(),
			want:  "Stop: no detection and no reducible high/medium static finding remains",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := &evolver{}
			if tc.cycle != nil {
				e.cycles = []Cycle{*tc.cycle}
			}
			got := e.runObjective()
			if !strings.Contains(got, tc.want) {
				t.Fatalf("runObjective = %q, want %q", got, tc.want)
			}
			if tc.absent != "" && strings.Contains(got, tc.absent) {
				t.Fatalf("runObjective = %q, must not mention %q", got, tc.absent)
			}
		})
	}
}

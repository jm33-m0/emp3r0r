package knowledge

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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

package knowledge

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// HTTPClient returns the MCP client's HTTP client (used by adapters/tests).
func (c *mcpClient) HTTPClient() *http.Client {
	return c.http
}

// ---------------------------------------------------------------- MCP client

type mcpClient struct {
	url    string
	http   *http.Client
	nextID int64
}

func newMCPClient(rawURL string) (*mcpClient, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil, fmt.Errorf("knowledge server URL is required")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme == "" || parsed.Hostname() == "" {
		return nil, fmt.Errorf("invalid knowledge server URL %q", rawURL)
	}
	switch strings.ToLower(parsed.Scheme) {
	case "http", "https":
	default:
		return nil, fmt.Errorf("knowledge server URL must use http or https")
	}
	if parsed.User != nil {
		return nil, fmt.Errorf("knowledge server URL must not contain credentials")
	}
	origin := strings.ToLower(parsed.Scheme) + "://" + strings.ToLower(parsed.Host)
	client := &http.Client{
		Timeout: 60 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return fmt.Errorf("knowledge server redirected too many times")
			}
			if req.URL.User != nil {
				return fmt.Errorf("knowledge server redirected to a URL with credentials")
			}
			next := strings.ToLower(req.URL.Scheme) + "://" + strings.ToLower(req.URL.Host)
			if next != origin {
				return fmt.Errorf("knowledge server redirected outside %s", origin)
			}
			return nil
		},
	}
	return &mcpClient{url: rawURL, http: client}, nil
}

func (c *mcpClient) call(ctx context.Context, method string, params any, out any) error {
	c.nextID++
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": c.nextID, "method": method, "params": params,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxKnowledgeResponse))
	if err != nil {
		return fmt.Errorf("read knowledge response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("knowledge server returned %s", resp.Status)
	}
	envelope, err := decodeMCPEnvelope(data)
	if err != nil {
		return err
	}
	if envelope.Error != nil {
		return fmt.Errorf("knowledge server error: %s", envelope.Error.Message)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(envelope.Result, out); err != nil {
		return fmt.Errorf("decode knowledge result: %w", err)
	}
	return nil
}

type mcpEnvelope struct {
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func decodeMCPEnvelope(data []byte) (mcpEnvelope, error) {
	var envelope mcpEnvelope
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		if err := json.Unmarshal(trimmed, &envelope); err == nil {
			return envelope, nil
		}
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 64<<10), maxKnowledgeResponse)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		payload, ok := strings.CutPrefix(line, "data:")
		if !ok {
			continue
		}
		payload = strings.TrimSpace(payload)
		if payload == "" || payload == "[DONE]" {
			continue
		}
		if err := json.Unmarshal([]byte(payload), &envelope); err == nil {
			return envelope, nil
		}
	}
	if err := scanner.Err(); err != nil {
		return envelope, fmt.Errorf("read knowledge stream: %w", err)
	}
	return envelope, fmt.Errorf("knowledge server returned no JSON-RPC message")
}

type mcpContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type mcpToolResult struct {
	Content []mcpContent `json:"content"`
	IsError bool         `json:"isError"`
}

func (c *mcpClient) tool(ctx context.Context, name string, args any, out any) error {
	var result mcpToolResult
	if err := c.call(ctx, "tools/call", map[string]any{"name": name, "arguments": args}, &result); err != nil {
		return err
	}
	if result.IsError {
		return fmt.Errorf("knowledge tool %s failed", name)
	}
	var text string
	for _, item := range result.Content {
		if item.Type == "text" && strings.TrimSpace(item.Text) != "" {
			text = item.Text
			break
		}
	}
	if text == "" {
		return fmt.Errorf("knowledge tool %s returned no text", name)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal([]byte(text), out); err != nil {
		return fmt.Errorf("decode knowledge tool %s output: %w", name, err)
	}
	return nil
}

type knowledgeBookmark struct {
	URL        string `json:"url"`
	Title      string `json:"title"`
	Filename   string `json:"filename"`
	Notebook   string `json:"notebook"`
	Summarized bool   `json:"summarized"`
	Scraped    bool   `json:"scraped"`
}

type knowledgeCatalog struct {
	Notebooks []string            `json:"notebooks"`
	Bookmarks []knowledgeBookmark `json:"bookmarks"`
}

type knowledgeDocuments struct {
	Documents        []knowledgeDocument `json:"documents"`
	Truncated        bool                `json:"response_truncated"`
	MaxResponseBytes int                 `json:"max_response_bytes"`
}

type knowledgeDocument struct {
	DocumentRef string `json:"document_ref"`
	Artifact    string `json:"artifact"`
	Filename    string `json:"filename"`
	Content     string `json:"content"`
}

type (
	MCPContent         = mcpContent
	MCPToolResult      = mcpToolResult
	KnowledgeBookmark  = knowledgeBookmark
	KnowledgeCatalog   = knowledgeCatalog
	KnowledgeDocuments = knowledgeDocuments
	KnowledgeDocument  = knowledgeDocument
)

// SyncKnowledge refreshes the cache from an MCP notebook server. It is only
// called by the operator command; the detection loop never makes network calls.
func SyncKnowledge(ctx context.Context, db *KnowledgeDB, opts KnowledgeSyncOptions) (KnowledgeSyncStats, error) {
	stats := KnowledgeSyncStats{}
	if db == nil || db.db == nil {
		return stats, fmt.Errorf("knowledge database is not writable")
	}
	defer func() { _ = restrictKnowledgeFiles(db.path) }()
	logf := opts.Logf
	if logf == nil {
		logf = func(string) {}
	}
	client, err := knowledgeSyncConnect(ctx, opts)
	if err != nil {
		return stats, err
	}
	notebooks, skipped, refs, err := knowledgeSyncBookmarks(ctx, client, opts.Notebook, logf)
	if err != nil {
		return stats, err
	}
	stats.Notebooks = notebooks
	stats.Skipped = skipped
	byRef, refIDs := knowledgeSyncBookmarkIndex(refs)
	summaries, err := knowledgeSyncFetchPages(ctx, client, refIDs, "summary", logf)
	if err != nil {
		return stats, err
	}
	if err := knowledgeSyncStoreSummaries(ctx, db, refIDs, byRef, summaries, &stats); err != nil {
		return stats, err
	}
	if opts.Content {
		contents, err := knowledgeSyncFetchPages(ctx, client, refIDs, "content", logf)
		if err != nil {
			return stats, err
		}
		if err := knowledgeSyncStoreContents(ctx, db, refIDs, contents, &stats); err != nil {
			return stats, err
		}
	}
	logf(fmt.Sprintf("knowledge: cached %d summaries, %d contents, skipped %d", stats.Summaries, stats.Contents, stats.Skipped))
	return stats, nil
}

func knowledgeSyncConnect(ctx context.Context, opts KnowledgeSyncOptions) (*mcpClient, error) {
	client, err := newMCPClient(opts.URL)
	if err != nil {
		return nil, err
	}
	var init any
	if err := client.call(ctx, "initialize", map[string]any{
		"protocolVersion": "2025-03-26",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "emp3r0r-detection", "version": "1"},
	}, &init); err != nil {
		return nil, fmt.Errorf("initialize knowledge server: %w", err)
	}
	return client, nil
}

func knowledgeSyncBookmarks(ctx context.Context, client *mcpClient, notebookRaw string, logf func(string)) (int, int, []knowledgeBookmark, error) {
	var catalog knowledgeCatalog
	if err := client.tool(ctx, "list_bookmarks", map[string]any{}, &catalog); err != nil {
		return 0, 0, nil, err
	}
	notebooks := len(catalog.Notebooks)
	notebook := strings.ToLower(strings.TrimSpace(notebookRaw))
	skipped := 0
	var refs []knowledgeBookmark
	for _, bookmark := range catalog.Bookmarks {
		if notebook != "" && strings.ToLower(bookmark.Notebook) != notebook {
			continue
		}
		if !bookmark.Summarized {
			skipped++
			continue
		}
		if knowledgeRef(bookmark) == "" {
			skipped++
			continue
		}
		refs = append(refs, bookmark)
	}
	logf(fmt.Sprintf("knowledge: %d notebooks, %d summarised documents", notebooks, len(refs)))
	return notebooks, skipped, refs, nil
}

func knowledgeSyncBookmarkIndex(refs []knowledgeBookmark) (map[string]knowledgeBookmark, []string) {
	byRef := make(map[string]knowledgeBookmark, len(refs))
	refIDs := make([]string, 0, len(refs))
	for _, bookmark := range refs {
		ref := knowledgeRef(bookmark)
		byRef[ref] = bookmark
		refIDs = append(refIDs, ref)
	}
	return byRef, refIDs
}

// knowledgeSyncPageFetcher retrieves one artifact for a set of refs. The
// server clips a response that exceeds its byte budget, so a truncated page is
// split until the documents are complete; a single oversized document is kept
// with whatever the server returned.
type knowledgeSyncPageFetcher struct {
	client   *mcpClient
	artifact string
	out      map[string]knowledgeDocument
	partial  int
}

func (f *knowledgeSyncPageFetcher) fetchRange(ctx context.Context, refs []string) error {
	var documents knowledgeDocuments
	if err := f.client.tool(ctx, "get_documents", map[string]any{
		"document_refs": refs, "artifact": f.artifact,
	}, &documents); err != nil {
		return err
	}
	if documents.Truncated && len(refs) > 1 {
		mid := len(refs) / 2
		if err := f.fetchRange(ctx, refs[:mid]); err != nil {
			return err
		}
		return f.fetchRange(ctx, refs[mid:])
	}
	if documents.Truncated {
		f.partial++
	}
	for _, document := range documents.Documents {
		f.out[document.DocumentRef] = document
	}
	return nil
}

func (f *knowledgeSyncPageFetcher) fetchMissing(ctx context.Context, refIDs []string) error {
	for _, ref := range refIDs {
		if _, ok := f.out[ref]; ok {
			continue
		}
		var single knowledgeDocuments
		if err := f.client.tool(ctx, "get_documents", map[string]any{
			"document_refs": []string{ref}, "artifact": f.artifact,
		}, &single); err != nil {
			return err
		}
		if single.Truncated {
			f.partial++
		}
		for _, document := range single.Documents {
			f.out[document.DocumentRef] = document
		}
	}
	return nil
}

func knowledgeSyncFetchPages(ctx context.Context, client *mcpClient, refIDs []string, artifact string, logf func(string)) (map[string]knowledgeDocument, error) {
	const batch = 20
	fetcher := &knowledgeSyncPageFetcher{
		client:   client,
		artifact: artifact,
		out:      make(map[string]knowledgeDocument, len(refIDs)),
	}
	for start := 0; start < len(refIDs); start += batch {
		end := start + batch
		if end > len(refIDs) {
			end = len(refIDs)
		}
		if err := fetcher.fetchRange(ctx, refIDs[start:end]); err != nil {
			return nil, err
		}
		if end == len(refIDs) || end%100 == 0 {
			logf(fmt.Sprintf("knowledge: fetched %s for %d/%d documents", artifact, end, len(refIDs)))
		}
	}
	if err := fetcher.fetchMissing(ctx, refIDs); err != nil {
		return nil, err
	}
	if fetcher.partial > 0 {
		logf(fmt.Sprintf("knowledge: %d %s artifacts exceed the server response limit and are cached partially", fetcher.partial, artifact))
	}
	return fetcher.out, nil
}

func knowledgeSyncStoreSummaries(ctx context.Context, db *KnowledgeDB, refIDs []string, byRef map[string]knowledgeBookmark, summaries map[string]knowledgeDocument, stats *KnowledgeSyncStats) error {
	for _, ref := range refIDs {
		document, ok := summaries[ref]
		if !ok {
			stats.Skipped++
			continue
		}
		if err := db.storeDocument(ctx, byRef[ref], document, "summary"); err != nil {
			return err
		}
		stats.Summaries++
	}
	return nil
}

func knowledgeSyncStoreContents(ctx context.Context, db *KnowledgeDB, refIDs []string, contents map[string]knowledgeDocument, stats *KnowledgeSyncStats) error {
	for _, ref := range refIDs {
		document, ok := contents[ref]
		if !ok || strings.TrimSpace(document.Content) == "" {
			stats.Skipped++
			continue
		}
		stored, err := db.updateContent(ctx, ref, document.Content)
		if err != nil {
			return err
		}
		if stored {
			stats.Contents++
		}
	}
	return nil
}

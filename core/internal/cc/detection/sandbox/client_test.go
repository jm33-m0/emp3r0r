package sandbox

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

type zeroStream struct{}

func (zeroStream) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func TestDoAcceptsLinuxSizedSandboxResponse(t *testing.T) {
	const size = 64<<20 + 1
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := io.CopyN(w, zeroStream{}, size); err != nil {
			t.Errorf("write response: %v", err)
		}
	}))
	defer server.Close()

	client, err := NewClient(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	data, _, err := client.do(context.Background(), http.MethodGet, "/api/results/dynamic/test", "", nil)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	if len(data) != size {
		t.Fatalf("response bytes = %d, want %d", len(data), size)
	}
}

func TestFetchRulesFromSandbox(t *testing.T) {
	defaultYAML := model.DefaultRulesYAML()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/rules" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
		_, _ = w.Write(defaultYAML)
	}))
	defer server.Close()

	client, err := NewClient(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := client.FetchRules(context.Background())
	if err != nil {
		t.Fatalf("FetchRules: %v", err)
	}
	if rs.SHA256 != model.DefaultRuleSet().SHA256 {
		t.Fatalf("sha256 mismatch: got %s want %s", rs.SHA256, model.DefaultRuleSet().SHA256)
	}
	if len(rs.Rules) == 0 || len(rs.Correlations) == 0 {
		t.Fatalf("unexpected empty fetched ruleset: %+v", rs)
	}
}

func TestPushAndResetRulesOnSandbox(t *testing.T) {
	var gotMethod, gotQuery, gotBody string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/rules" {
			http.NotFound(w, r)
			return
		}
		gotMethod = r.Method
		gotQuery = r.URL.RawQuery
		raw, _ := io.ReadAll(r.Body)
		gotBody = string(raw)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer server.Close()

	client, err := NewClient(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	customYAML := []byte("version: 1\nrules:\n  - id: telemetry/custom\n    category: network\n    severity: high\n    indicator: net\n    match: {}\n")
	if err := client.PushRules(context.Background(), customYAML, true); err != nil {
		t.Fatalf("PushRules: %v", err)
	}
	if gotMethod != http.MethodPut || gotQuery != "persist=1" || gotBody != string(customYAML) {
		t.Fatalf("PushRules sent method=%q query=%q body=%q", gotMethod, gotQuery, gotBody)
	}
	if err := client.ResetRules(context.Background()); err != nil {
		t.Fatalf("ResetRules: %v", err)
	}
	if gotMethod != http.MethodDelete {
		t.Fatalf("ResetRules sent method=%q, want DELETE", gotMethod)
	}
}

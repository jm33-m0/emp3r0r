package detection

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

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
			fmt.Fprint(w, `{"status":"success"}`)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/results/dynamic/"):
			fmt.Fprint(w, `{"status":"completed","scanners":{}}`)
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
			fmt.Fprint(w, `{"status":"polling_alerts"}`)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/results/edr/elastic/"):
			fmt.Fprint(w, `{"status":"completed","alerts":[]}`)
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
			fmt.Fprint(w, `{"file_info":{"md5":"deadbeef","sha256":"deadbeef"}}`)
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
			fmt.Fprint(w, `{"status":"polling_alerts"}`)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/results/edr/elastic/"):
			fmt.Fprint(w, `{"status":"completed","alerts":[]}`)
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
			if got := tc.opts.withDLLArgs(tc.artifact).Args; !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("args = %v, want %v", got, tc.want)
			}
		})
	}
}

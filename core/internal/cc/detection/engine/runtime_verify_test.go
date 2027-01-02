package engine

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/rounds"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

func TestRuntimeVerificationRunsBuiltinModuleAndReconnectProbes(t *testing.T) {
	ops := &stubVerifyOps{}
	e := &evolver{
		cfg: EvolveConfig{
			Stages: []string{"dynamic"},
			Verify: ops,
		},

		logf: func(logging.Class, string, ...any) {}, verifyState: verifyState{runtimeReconnectWait: -1},
	}
	status := &VerifyAgentStatus{
		ExpectedAgent: "loop-uuid",
		Online:        true,
		Agent:         map[string]any{"goos": "windows", "tag": "agent-tag"},
	}
	verification := e.runRuntimeVerification(context.Background(), status)
	if verification == nil || !verification.Verified {
		t.Fatalf("runtime verification = %+v, want verified", verification)
	}
	if len(verification.Checks) == 0 || verification.PassedChecks() != len(verification.Checks) {
		t.Fatalf("checks = %+v", verification.Checks)
	}
	kinds := map[string]bool{}
	for _, check := range verification.Checks {
		kinds[check.Kind] = true
		if check.JobID == "" {
			t.Fatalf("check %+v has no job id", check)
		}
	}
	for _, kind := range []string{model.RuntimeCheckBuiltin, model.RuntimeCheckModule, model.RuntimeCheckReconnect} {
		if !kinds[kind] {
			t.Fatalf("runtime checks missing kind %q: %+v", kind, verification.Checks)
		}
	}
	if !slices.Contains(ops.moduleCalls, "loop-uuid:whoami") || !slices.Contains(ops.moduleCalls, "loop-uuid:sha256") {
		t.Fatalf("module calls = %v", ops.moduleCalls)
	}
	if cached := e.latchedRuntimeVerification("loop-uuid"); cached != verification {
		t.Fatalf("latched verification = %+v, want published snapshot", cached)
	}
}

func TestRuntimeVerificationFailureReportsFirstCheckAndCleansUp(t *testing.T) {
	ops := &stubVerifyOps{failName: "cp"}
	e := &evolver{
		cfg: EvolveConfig{
			Stages: []string{"dynamic"},
			Verify: ops,
		},

		logf: func(logging.Class, string, ...any) {}, verifyState: verifyState{runtimeReconnectWait: -1},
	}
	status := &VerifyAgentStatus{
		ExpectedAgent: "loop-uuid",
		Online:        true,
		Agent:         map[string]any{"goos": "windows"},
	}
	verification := e.runRuntimeVerification(context.Background(), status)
	if verification == nil || verification.Verified {
		t.Fatalf("runtime verification = %+v, want failed", verification)
	}
	if !strings.Contains(verification.Message, "builtin/file_io") {
		t.Fatalf("verification message = %q, want failing check name", verification.Message)
	}
	if verification.PassedChecks() != len(verification.Checks)-1 {
		t.Fatalf("passed = %d of %d", verification.PassedChecks(), len(verification.Checks))
	}
	if !slices.Contains(ops.builtinCalls, "rm") {
		t.Fatalf("cleanup did not run after copy failure: %v", ops.builtinCalls)
	}
	if idxCP, idxRM := slices.Index(ops.builtinCalls, "cp"), slices.Index(ops.builtinCalls, "rm"); idxRM < idxCP {
		t.Fatalf("cleanup ran before copy: %v", ops.builtinCalls)
	}
}

func TestFinalVerificationEnforcesRuntimeLiveness(t *testing.T) {
	tests := []struct {
		name           string
		failName       string
		wantRuntimeOK  bool
		wantPayloadOK  bool
		wantVerifyNote bool
		wantVerifyErr  bool
	}{
		{name: "runtime checks pass", wantRuntimeOK: true, wantPayloadOK: true, wantVerifyNote: false},
		{name: "non-fatal single BOF error keeps liveness verified", failName: "whoami", wantRuntimeOK: false, wantPayloadOK: true, wantVerifyNote: true},
		{name: "initial pwd failure rejects crashing agent", failName: "pwd", wantRuntimeOK: false, wantPayloadOK: false, wantVerifyErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ops := &stubVerifyOps{failName: tc.failName}
			e := &evolver{
				cfg: EvolveConfig{
					Stages: []string{"dynamic"},
					Verify: ops,
				},

				logf: func(logging.Class, string, ...any) {}, verifyState: verifyState{
					expectedAgentUUID:    "loop-uuid",
					runtimeReconnectWait: -1,
				},
			}
			answer := map[string]any{}
			e.applyFinalVerification(context.Background(), e.cfg, nil, answer)
			if got, _ := answer["payload_verified"].(bool); got != tc.wantPayloadOK {
				t.Fatalf("payload_verified = %v, want %v; answer=%v", got, tc.wantPayloadOK, answer)
			}
			if got, _ := answer["runtime_verified"].(bool); got != tc.wantRuntimeOK {
				t.Fatalf("runtime_verified = %v, want %v; answer=%v", got, tc.wantRuntimeOK, answer)
			}
			if _, ok := answer["runtime_verification"].(*model.RuntimeVerification); !ok {
				t.Fatalf("answer missing runtime_verification: %v", answer)
			}
			errMsg, _ := answer["payload_verification_error"].(string)
			if tc.wantVerifyErr && errMsg == "" {
				t.Fatalf("expected payload_verification_error for crashing agent, got empty")
			}
			if !tc.wantVerifyErr && errMsg != "" {
				t.Fatalf("unexpected payload_verification_error = %q", errMsg)
			}
			note, _ := answer["payload_verification_note"].(string)
			if tc.wantVerifyNote && !strings.Contains(note, "liveness") {
				t.Fatalf("payload_verification_note = %q, want liveness note", note)
			}
		})
	}
}

type transientCrashVerifyOps struct {
	online    atomic.Bool
	liveError string
}

func (o *transientCrashVerifyOps) AgentStatus(_ context.Context, uuid string) (*VerifyAgentStatus, error) {
	return &VerifyAgentStatus{
		ExpectedAgent: uuid,
		Online:        o.online.Load(),
		Agent:         map[string]any{"goos": "windows"},
	}, nil
}

func (o *transientCrashVerifyOps) RunVerifyCommand(_ context.Context, _ string, command VerifyCommand) (*VerifyResult, error) {
	if o.liveError != "" {
		// Simulate a live agent that stays online but fails every module execution.
		return nil, errors.New(o.liveError)
	}
	// Simulate the agent crashing right after check-in, before pwd can succeed.
	o.online.Store(false)
	return nil, errors.New("agent is not online; payload is not running")
}

func (o *transientCrashVerifyOps) ForgetAgent(context.Context, string) error { return nil }

func TestCrashingAgentAfterCheckInIsDowngradedToOffline(t *testing.T) {
	cases := []struct {
		name               string
		dynamicJSON        string
		extended           bool
		verifyCrashes      bool
		liveError          string
		wantCrashSubstr    string
		forbidCrashSubstr  string
	}{
		{
			name:            "screening run crashes mid-window with clean score",
			dynamicJSON:     `{"analysis_metadata":{"early_termination":false,"analysis_started":true,"execution_window":60.0,"actual_execution_time":4.1},"process_output":{"had_output":false,"output_truncated":false,"stderr":"","stdout":""}}`,
			extended:        false,
			verifyCrashes:   false,
			wantCrashSubstr: "crashed after check-in",
		},
		{
			name:            "extended run checks in transiently then dies before runtime pwd",
			dynamicJSON:     `{"analysis_metadata":{"early_termination":false,"analysis_started":true,"execution_window":120.0,"actual_execution_time":120.0},"process_output":{"had_output":false,"note":"Process tree terminated after execution window","output_truncated":false,"stderr":"","stdout":""}}`,
			extended:        true,
			verifyCrashes:   true,
			wantCrashSubstr: "crashed after check-in",
		},
		{
			name:              "live agent fails runtime module execution without crashing",
			dynamicJSON:       `{"analysis_metadata":{"early_termination":false,"analysis_started":true,"execution_window":120.0,"actual_execution_time":120.0},"process_output":{"had_output":false,"note":"Process tree terminated after execution window","output_truncated":false,"stderr":"","stdout":""}}`,
			extended:          true,
			verifyCrashes:     true,
			liveError:         `agent reported "module: run failed"`,
			wantCrashSubstr:   "failed runtime validation after check-in (agent stayed alive)",
			forbidCrashSubstr: "crashed after check-in",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			const fileMD5 = "deadbeefdeadbeefdeadbeefdeadbeef"
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.URL.Path == "/health":
					_, _ = w.Write([]byte(`{"scanners":{"rows":[{"group":"dynamic","name":"rededr","status":"ok","enabled":true,"exists":true}]},"edr_agents":{"agents":[]},"issues":[]}`))
				case r.URL.Path == "/api/edr/profiles":
					_, _ = w.Write([]byte(`{"profiles":[]}`))
				case r.URL.Path == "/upload":
					_, _ = w.Write([]byte(`{"file_info":{"md5":"` + fileMD5 + `"}}`))
				case strings.HasPrefix(r.URL.Path, "/analyze/dynamic/"):
					_, _ = w.Write([]byte(tc.dynamicJSON))
				case strings.HasPrefix(r.URL.Path, "/api/results/dynamic/"):
					_, _ = w.Write([]byte(`{"results":` + tc.dynamicJSON + `}`))
				case strings.HasPrefix(r.URL.Path, "/api/results/info/"):
					_, _ = w.Write([]byte(`{"md5":"` + fileMD5 + `","original_name":"loader.exe"}`))
				case strings.HasPrefix(r.URL.Path, "/api/results/risk/"):
					_, _ = w.Write([]byte(`{"score":0,"level":"Low"}`))
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			storeRoot := t.TempDir()
			loop, err := NewLoop(LoopConfig{
				SandboxURL: srv.URL,
				StoreRoot:  storeRoot,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = loop.Telemetry.Close() }()

			var verifyOps VerifyOps
			if tc.verifyCrashes {
				v := &transientCrashVerifyOps{liveError: tc.liveError}
				v.online.Store(true)
				verifyOps = v
			} else {
				verifyOps = &syncStubVerifyOps{stub: &stubVerifyOps{}}
			}

			e := &evolver{
				cfg: EvolveConfig{
					LoopID:             "loop-crash-gate",
					Module:             "loader_windows",
					ModuleDir:          t.TempDir(),
					Platform:           platformWindows,
					Stages:             []string{"dynamic"},
					StoreRoot:          storeRoot,
					SandboxExecTimeout: 120 * time.Second,
					Verify:             verifyOps,
				},
				loop: loop,
				db:   loop.Telemetry,
				logf: func(logging.Class, string, ...any) {},
				verifyState: verifyState{
					expectedAgentUUID:    "crash-uuid-1",
					runtimeReconnectWait: -1,
				},
			}
			exePath := filepath.Join(t.TempDir(), "loader.exe")
			if err := os.WriteFile(exePath, []byte("MZexe"), 0o600); err != nil {
				t.Fatal(err)
			}

			ev, err := e.detonateRoundCandidate(rounds.WithExtendedExecTimeout(t.Context(), tc.extended), Candidate{Name: "crash-cand"}, exePath)
			if err != nil {
				t.Fatalf("detonateRoundCandidate: %v", err)
			}
			if ev.Execution != executionOffline || ev.Verified {
				t.Fatalf("crashing agent evaluation = (execution=%q, verified=%v), want (offline, false)", ev.Execution, ev.Verified)
			}
			if e.payloadSeenOnline.Load() {
				t.Fatal("payloadSeenOnline latch was not cleared after crashing-agent downgrade")
			}
			if !strings.Contains(ev.RuntimeSummary, tc.wantCrashSubstr) {
				t.Fatalf("RuntimeSummary = %q, want substring %q", ev.RuntimeSummary, tc.wantCrashSubstr)
			}
			if tc.forbidCrashSubstr != "" && strings.Contains(ev.RuntimeSummary, tc.forbidCrashSubstr) {
				t.Fatalf("RuntimeSummary = %q, must not contain %q", ev.RuntimeSummary, tc.forbidCrashSubstr)
			}
		})
	}
}

func TestRuntimeOutputValidationRejectsMalformedResults(t *testing.T) {
	tests := []struct {
		name string
		run  func(string) error
		in   string
	}{
		{name: "pwd marker", run: errOf(checkPwdOutput), in: "C:\\LitterBox"},
		{name: "ls cbor", run: errOf(checkLSOutput), in: "not a listing"},
		{name: "module error marker", run: errOf(checkTextOutput), in: "custom_module: failed"},
		{name: "c agent loader error", run: errOf(checkTextOutput), in: "module: module loader rc=1: no error text"},
		{name: "ls loader error", run: errOf(checkLSOutput), in: "module: module loader rc=1: no error text"},
		{name: "sha256 digest", run: errOf(checkSHA256Output), in: "done"},
		{name: "registry value", run: errOf(checkRegistryOutput), in: "ProductName REG_SZ Linux"},
		{name: "rm marker", run: errOf(checkDeletedOutput), in: "removed"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.run(tc.in); err == nil {
				t.Fatalf("validator accepted %q", tc.in)
			}
		})
	}
}

func errOf(check func(string) (string, error)) func(string) error {
	return func(output string) error {
		_, err := check(output)
		return err
	}
}

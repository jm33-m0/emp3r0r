package engine

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

func TestRuntimeVerificationRunsBuiltinModuleAndReconnectProbes(t *testing.T) {
	ops := &stubVerifyOps{}
	e := &evolver{
		cfg: EvolveConfig{
			Stages: []string{"dynamic"},
			Verify: ops,
		},
		runtimeReconnectWait: -1,
		logf:                 func(logging.Class, string, ...any) {},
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
		runtimeReconnectWait: -1,
		logf:                 func(logging.Class, string, ...any) {},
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

func TestFinalVerificationRequiresRuntimeGate(t *testing.T) {
	tests := []struct {
		name     string
		failName string
		want     bool
	}{
		{name: "runtime checks pass", want: true},
		{name: "runtime checks fail", failName: "whoami", want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ops := &stubVerifyOps{failName: tc.failName}
			e := &evolver{
				cfg: EvolveConfig{
					Stages: []string{"dynamic"},
					Verify: ops,
				},
				expectedAgentUUID:    "loop-uuid",
				runtimeReconnectWait: -1,
				logf:                 func(logging.Class, string, ...any) {},
			}
			answer := map[string]any{}
			e.applyFinalVerification(context.Background(), e.cfg, nil, answer)
			if got, _ := answer["payload_verified"].(bool); got != tc.want {
				t.Fatalf("payload_verified = %v, want %v; answer=%v", got, tc.want, answer)
			}
			if got, _ := answer["runtime_verified"].(bool); got != tc.want {
				t.Fatalf("runtime_verified = %v, want %v; answer=%v", got, tc.want, answer)
			}
			if _, ok := answer["runtime_verification"].(*model.RuntimeVerification); !ok {
				t.Fatalf("answer missing runtime_verification: %v", answer)
			}
			if !tc.want {
				if msg, _ := answer["payload_verification_error"].(string); !strings.Contains(msg, "runtime validation failed") {
					t.Fatalf("payload_verification_error = %q", msg)
				}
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

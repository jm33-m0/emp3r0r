package engine

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/sandbox"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

func TestGuestSSHRemovedFromDebuggerAndFixedToolsEnforced(t *testing.T) {
	guest := &trackedOrderGuest{}
	e := &evolver{
		cfg: EvolveConfig{
			Platform: platformWindows,
			AgentCC:  "https://host.containers.internal:32796",
			Guest:    &GuestSSHConfig{Host: "127.0.0.1", Port: 2222, User: "litterbox", ExcludePath: `C:\LitterBox\emp-debug`},
		},
		logf:       func(logging.Class, string, ...any) {},
		debugState: debugState{guest: guest},
	}

	// GuestSSH must not exist on any worker role.
	for _, role := range []evolveRole{rolePlanner, roleEditor, roleDebugger, roleDebugEditor} {
		for _, candidate := range e.toolsFor(role) {
			if candidate.Name() == "GuestSSH" {
				t.Fatalf("role %s still exposes raw GuestSSH tool", role.Label())
			}
		}
	}
	if decision := e.allowToolHookFor(roleDebugger, "GuestSSH"); decision.Decision != "block" {
		t.Fatalf("allowToolHookFor(debugger, GuestSSH) = %+v, want block", decision)
	}

	// GuestInspect rejects arbitrary exec action.
	res, err := e.guestInspectTool().Call(t.Context(), []byte(`{"action":"exec","command":"Start-Process sample.exe"}`), nil)
	if err != nil {
		t.Fatalf("unexpected tool error: %v", err)
	}
	if !res.IsError {
		t.Fatalf("expected GuestInspect action=exec to be rejected, got: %+v", res)
	}

	// DebugAnalyzeDump analyzes an existing dump offline and satisfies crash_analysis validation.
	dumpRes, err := e.debugAnalyzeDumpTool().Call(t.Context(), []byte(`{"dump_path":"C:\\LitterBox\\emp-debug\\crash-1234.dmp"}`), nil)
	if err != nil || dumpRes.IsError {
		t.Fatalf("DebugAnalyzeDump failed: err=%v res=%+v", err, dumpRes)
	}
	diag := debugDiagnosis{
		SourceFixRequired: true,
		DebuggerEvidence: &debuggerEvidence{
			Kind:           debuggerEvidenceCrash,
			Tool:           "cdb",
			Command:        `cdb.exe -z C:\LitterBox\emp-debug\crash-1234.dmp -c ".ecxr; kb; q"`,
			DumpPath:       `C:\LitterBox\emp-debug\crash-1234.dmp`,
			ExceptionCode:  "0xC0000005",
			FaultingModule: "payload!entry+0x42",
			Stack:          []string{"payload!entry+0x42"},
		},
	}
	if err := validateDebuggerEvidence(diag, e.debuggerGuestEvidenceSnapshot(), false); err != nil {
		t.Fatalf("crash_analysis from DebugAnalyzeDump rejected: %v", err)
	}
}

type trackedOrderGuest struct {
	events       []string
	cleanedPIDs  [][]int
	cleanedFiles []bool
	nextPID      int
}

func (g *trackedOrderGuest) Exec(_ context.Context, cmd string, _ time.Duration) (model.GuestExecResult, error) {
	return model.GuestExecResult{Stdout: cmd}, nil
}

func (g *trackedOrderGuest) ReadFile(_ context.Context, _ string, _, _ int64) ([]byte, error) {
	return nil, nil
}

func (g *trackedOrderGuest) EnsureExclusion(_ context.Context) (model.GuestExclusionStatus, error) {
	return model.GuestExclusionStatus{Path: `C:\LitterBox\emp-debug`, Present: true}, nil
}

func (g *trackedOrderGuest) Close() error { return nil }

func (g *trackedOrderGuest) CleanDebugStage(_ context.Context, pids []int, removeArtifacts bool) error {
	g.events = append(g.events, "clean")
	g.cleanedPIDs = append(g.cleanedPIDs, append([]int(nil), pids...))
	g.cleanedFiles = append(g.cleanedFiles, removeArtifacts)
	return nil
}

func (g *trackedOrderGuest) AnalyzeDump(_ context.Context, dumpPath, _ string, _ time.Duration) (sandbox.GuestDumpAnalysis, error) {
	return sandbox.GuestDumpAnalysis{
		DumpPath: dumpPath,
		Tool:     "cdb",
		Command:  `cdb.exe -z ` + dumpPath + ` -c ".ecxr; kb; q"`,
		ExitCode: 0,
		Output:   "ExceptionCode: c0000005\n00007ff7`00011234 payload!entry+0x42\n",
	}, nil
}

func (g *trackedOrderGuest) DebugRun(ctx context.Context, localPath string) (GuestDebugRun, error) {
	return g.DebugRunWithOptions(ctx, localPath, sandbox.GuestDebugRunOptions{Mode: sandbox.DebugRunModeRun})
}

func (g *trackedOrderGuest) DebugRunWithOptions(_ context.Context, localPath string, opts sandbox.GuestDebugRunOptions) (GuestDebugRun, error) {
	g.nextPID += 100
	g.events = append(g.events, "launch:"+opts.Mode)
	if opts.Mode == sandbox.DebugRunModeTrace {
		return GuestDebugRun{
			Artifact:  localPath,
			GuestPath: `C:\LitterBox\emp-debug\sample-deadbeef1234.exe`,
			SHA256:    "deadbeef1234",
			Mode:      opts.Mode,
			Command:   `cdb.exe -o -g -G -c "sxe av; g; .exr -1; kb; q" C:\LitterBox\emp-debug\sample-deadbeef1234.exe`,
			Started:   true,
			Exited:    true,
			ExitCode:  0,
			PID:       g.nextPID,
			DumpPath:  `C:\LitterBox\emp-debug\crash-12345678.dmp`,
			Output:    "Access violation - code c0000005\nExceptionCode: c0000005\n00007ff7`00011234 payload!entry+0x42\n",
		}, nil
	}
	return GuestDebugRun{
		Artifact:  localPath,
		GuestPath: `C:\LitterBox\emp-debug\sample-deadbeef1234.exe`,
		SHA256:    "deadbeef1234",
		Mode:      opts.Mode,
		Command:   "DebugRun",
		Started:   true,
		Exited:    false,
		ExitCode:  0,
		PID:       g.nextPID,
	}, nil
}

type orderRecordingVerify struct {
	events *[]string
}

func (v *orderRecordingVerify) AgentStatus(_ context.Context, uuid string) (*VerifyAgentStatus, error) {
	return &VerifyAgentStatus{ExpectedAgent: uuid, Online: true}, nil
}

func (v *orderRecordingVerify) RunVerifyCommand(_ context.Context, _ string, _ VerifyCommand) (*VerifyResult, error) {
	return &VerifyResult{}, nil
}

func (v *orderRecordingVerify) ForgetAgent(_ context.Context, uuid string) error {
	*v.events = append(*v.events, "forget:"+uuid)
	return nil
}

func TestDebugRunTracksRunsKillsPriorBeforeForgetAndSupportsTrace(t *testing.T) {
	artifact := filepath.Join(t.TempDir(), "built.exe")
	if err := os.WriteFile(artifact, []byte("MZstub"), 0o600); err != nil {
		t.Fatal(err)
	}
	guest := &trackedOrderGuest{}
	verify := &orderRecordingVerify{events: &guest.events}
	e := &evolver{
		cfg: EvolveConfig{
			Platform: platformWindows,
			Verify:   verify,
			Guest:    &GuestSSHConfig{Host: "127.0.0.1", Port: 2222, User: "litterbox", ExcludePath: `C:\LitterBox\emp-debug`},
		},
		logf:        func(logging.Class, string, ...any) {},
		verifyState: verifyState{expectedAgentUUID: "uuid-trace-1"},
		debugState:  debugState{guest: guest},
	}
	e.setDebugBuiltArtifact(artifact)

	// 1. Traced run under cdb captures crash output and dump_path without marking the fix verified.
	res1, err := e.debugRunTool().Call(t.Context(), []byte(`{"mode":"trace","timeout_s":20}`), nil)
	if err != nil || res1.IsError {
		t.Fatalf("DebugRun trace failed: err=%v res=%+v", err, res1)
	}
	if e.debuggerRunVerified.Load() {
		t.Fatal("mode=trace must not mark debuggerRunVerified=true")
	}
	if !strings.Contains(res1.Content[0].Text, "crash-12345678.dmp") {
		t.Fatalf("trace result missing dump_path: %s", res1.Content[0].Text)
	}
	// Crash evidence recorded by DebugRun(mode="trace") must satisfy model.Validate directly.
	diag := debugDiagnosis{
		SourceFixRequired: true,
		DebuggerEvidence: &debuggerEvidence{
			Kind:           debuggerEvidenceCrash,
			Tool:           "cdb",
			Command:        `cdb.exe -o -g -G -c "sxe av; g; .exr -1; kb; q" C:\LitterBox\emp-debug\sample-deadbeef1234.exe`,
			ExceptionCode:  "0xC0000005",
			FaultingModule: "payload!entry+0x42",
			Stack:          []string{"payload!entry+0x42"},
		},
	}
	if err := validateDebuggerEvidence(diag, e.debuggerGuestEvidenceSnapshot(), false); err != nil {
		t.Fatalf("crash_analysis from DebugRun(mode=trace) rejected: %v", err)
	}

	// 2. Normal run must kill prior tracked PID (100) BEFORE forgetting the agent and launching.
	res2, err := e.debugRunTool().Call(t.Context(), []byte(`{"mode":"run"}`), nil)
	if err != nil || res2.IsError {
		t.Fatalf("DebugRun run failed: err=%v res=%+v", err, res2)
	}
	if !e.debuggerRunVerified.Load() {
		t.Fatal("mode=run with built artifact should mark debuggerRunVerified=true")
	}
	wantEvents := []string{"clean", "forget:uuid-trace-1", "launch:trace", "clean", "forget:uuid-trace-1", "launch:run"}
	if !reflect.DeepEqual(guest.events, wantEvents) {
		t.Fatalf("event order = %v, want %v", guest.events, wantEvents)
	}
	if len(guest.cleanedPIDs) != 2 || !reflect.DeepEqual(guest.cleanedPIDs[1], []int{100}) {
		t.Fatalf("second clean PIDs = %v, want [100]", guest.cleanedPIDs)
	}
	runs := e.debuggerRunsSnapshot()
	if len(runs) != 2 || runs[0].RunID != 1 || runs[0].Mode != "trace" || runs[1].RunID != 2 || runs[1].Mode != "run" {
		t.Fatalf("tracked debugger runs = %+v", runs)
	}
	var payload map[string]any
	if len(res2.Content) == 0 {
		t.Fatalf("empty DebugRun result content: %+v", res2)
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(res2.Content[0].Text)), &payload); err != nil {
		t.Fatalf("decode DebugRun result: %v", err)
	}
	if payload["run_id"] != float64(2) || payload["mode"] != "run" || payload["agent_uuid"] != "uuid-trace-1" {
		t.Fatalf("unexpected DebugRun JSON payload: %+v", payload)
	}
}

func TestDebuggerInvestigationBudgetForcesActionAndResetsOnEditorDelegation(t *testing.T) {
	e := &evolver{
		cfg:        EvolveConfig{Platform: platformWindows, Verify: &stubVerifyOps{}, Guest: &GuestSSHConfig{Host: "127.0.0.1", Port: 2222, User: "litterbox", ExcludePath: `C:\LitterBox\emp-debug`}},
		logf:       func(logging.Class, string, ...any) {},
		debugState: debugState{guest: &trackedOrderGuest{}},
	}
	hooks := e.hooksFor(roleDebugger)
	for i := range debuggerReadBudget {
		if blocked, msg, _ := hooks.PreToolUse(t.Context(), model.ToolSourceRead, []byte(`{}`)); blocked {
			t.Fatalf("call %d unexpectedly blocked: %s", i+1, msg)
		}
	}
	// Next read/inspect call must be blocked.
	for _, blockedTool := range []string{model.ToolSourceRead, model.ToolDebugAnalyzeDump, model.ToolGuestInspect} {
		if blocked, _, _ := hooks.PreToolUse(t.Context(), blockedTool, []byte(`{}`)); !blocked {
			t.Fatalf("expected %s to be blocked after budget exhaustion", blockedTool)
		}
	}
	// Action & verification tools remain allowed.
	for _, allowedTool := range []string{model.ToolAgentStatus, model.ToolDebugRun} {
		if blocked, msg, _ := hooks.PreToolUse(t.Context(), allowedTool, []byte(`{}`)); blocked {
			t.Fatalf("expected %s to stay allowed after read budget exhaustion: %s", allowedTool, msg)
		}
	}
	// Delegating a fix to Agent(editor) resets the debugger investigation budget.
	if blocked, msg, _ := hooks.PreToolUse(t.Context(), model.ToolAgent, []byte(`{"agent_type":"editor"}`)); blocked {
		t.Fatalf("expected Agent(editor) to be allowed: %s", msg)
	}
	if blocked, msg, _ := hooks.PreToolUse(t.Context(), model.ToolDebugAnalyzeDump, []byte(`{}`)); blocked {
		t.Fatalf("expected DebugAnalyzeDump to be allowed again after Agent(editor) reset: %s", msg)
	}
}

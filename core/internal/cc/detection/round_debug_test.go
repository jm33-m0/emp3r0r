package detection

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

func TestOfflineDebugTargetsSelectOnlyUnmeasuredRuns(t *testing.T) {
	result := RoundResult{Candidates: []CandidateResult{
		{Candidate: Candidate{ID: 1, Name: "offline", TraitNames: []string{"a"}}, Execution: executionOffline, Artifact: "/tmp/one", TracePK: 11},
		{Candidate: Candidate{ID: 2, Name: "unverified"}, Execution: executionUnverified, Artifact: "/tmp/two"},
		{Candidate: Candidate{ID: 3, Name: "blocked"}, Execution: executionBlocked, Artifact: "/tmp/three"},
		{Candidate: Candidate{ID: 4, Name: "static"}, Execution: executionStatic, Artifact: "/tmp/four"},
		{Candidate: Candidate{ID: 5, Name: "verified"}, Execution: executionVerified, Artifact: "/tmp/five"},
		{Candidate: Candidate{ID: 6, Name: "no-artifact"}, Execution: executionOffline},
	}}
	targets := offlineDebugTargets(result)
	if len(targets) != 2 {
		t.Fatalf("targets = %+v, want the offline and unverified candidates", targets)
	}
	if targets[0].CandidateID != 1 || targets[1].CandidateID != 2 {
		t.Fatalf("targets = %+v, want candidates 1 and 2", targets)
	}
	if len(targets[0].Traits) != 1 || targets[0].TracePK != 11 || targets[0].Artifact != "/tmp/one" {
		t.Fatalf("offline target lost its identity: %+v", targets[0])
	}
}

func TestAfterRoundDebugsOfflineCandidate(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	if err := db.SaveRound(ctx, RoundRecord{LoopID: "loop", Round: 1, Verdict: RoundVerdictEvaluated}); err != nil {
		t.Fatal(err)
	}
	guest := &fakeGuestRunner{}
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop", StoreRoot: t.TempDir(), DebuggerPolicy: debuggerPolicyCandidate,
			RetryBase: time.Millisecond,
			Guest:     &GuestSSHConfig{Host: "127.0.0.1", Port: 2222, User: "litterbox", ExcludePath: guestStageDir},
		},
		db:    db,
		guest: guest,
		logf:  func(logging.Class, string, ...any) {},
	}
	e.setDebugTargets([]debugTarget{{
		CandidateID: 7, Name: "import-table", Traits: []string{"import-table"},
		Execution: executionOffline, Verdict: string(CandidateVerdictRejected),
		TracePK: 42, Artifact: "/work/candidate.exe", ArtifactSHA: "abc",
	}})
	provider := &roleScriptProvider{scripts: map[string][]llm.Message{
		"debugger": {
			toolUseMessage("guest-1", toolGuestSSH, map[string]any{
				"action": "exec", "command": "Get-Process candidate -ErrorAction SilentlyContinue",
			}),
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(`{"cause":"the staging path was missing so the process never started","evidence":["GuestSSH Get-Process found no candidate process"],"debugger_evidence":{"kind":"no_process","tool":"powershell","command":"Get-Process candidate -ErrorAction SilentlyContinue"},"guest_actions":[],"agent_online_after":false,"source_fix_required":true,"editor_brief":"fix the injection entry","confidence":"medium"}`)}},
		},
	}}
	c := newCoordinator(e, provider, "scripted", "")
	if err := c.afterRound(ctx); err != nil {
		t.Fatalf("afterRound: %v", err)
	}
	if c.lastDiagnosis == nil || c.lastDiagnosis.Cause != "the staging path was missing so the process never started" {
		t.Fatalf("diagnosis = %+v, want the debugger cause; note=%q", c.lastDiagnosis, c.plannerNote)
	}
	if !strings.Contains(c.plannerNote, "candidate 7") || !strings.Contains(c.plannerNote, "fix the injection entry") {
		t.Fatalf("planner note lost the candidate diagnosis: %q", c.plannerNote)
	}
	if req := c.e.requiredDebugFix(); req == nil || req.Cause != "the staging path was missing so the process never started" || req.EditorBrief != "fix the injection entry" {
		t.Fatalf("debugger fix requirement = %+v, want the briefed source fix", req)
	}
	if !strings.Contains(c.plannerNote, "host requires the next plan") {
		t.Fatalf("planner note did not state the mandatory fix: %q", c.plannerNote)
	}
	if !guest.excluded {
		t.Fatal("the debugger did not prepare the guest staging")
	}
	if len(guest.commands) != 1 || guest.commands[0] != "Get-Process candidate -ErrorAction SilentlyContinue" {
		t.Fatalf("debugger guest commands = %v, want the recorded inspection command", guest.commands)
	}
	if targets := e.takeDebugTargets(); len(targets) != 0 {
		t.Fatalf("targets were not consumed: %+v", targets)
	}
}

func TestAfterRoundRetriesRejectedDebuggerAnswer(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	if err := db.SaveRound(ctx, RoundRecord{LoopID: "loop", Round: 1, Verdict: RoundVerdictEvaluated}); err != nil {
		t.Fatal(err)
	}
	guest := &fakeGuestRunner{}
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop", StoreRoot: t.TempDir(), DebuggerPolicy: debuggerPolicyCandidate,
			RetryBase: time.Millisecond,
			Guest:     &GuestSSHConfig{Host: "127.0.0.1", Port: 2222, User: "litterbox", ExcludePath: guestStageDir},
		},
		db:    db,
		guest: guest,
		logf:  func(logging.Class, string, ...any) {},
	}
	e.setDebugTargets([]debugTarget{{
		CandidateID: 9, Name: "offline", Execution: executionOffline, Artifact: "/work/candidate.exe",
	}})
	command := "Get-Process candidate -ErrorAction SilentlyContinue"
	provider := &roleScriptProvider{scripts: map[string][]llm.Message{
		"debugger": {
			toolUseMessage("guest-2", toolGuestSSH, map[string]any{"action": "exec", "command": command}),
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(
				`{"cause":"sample crashed","evidence":["no process"],"debugger_evidence":{"kind":"crash_analysis","tool":"cdb","command":"cdb -z C:\\dump.dmp -c \".ecxr; !analyze -v\""},"guest_actions":[],"agent_online_after":false,"source_fix_required":false,"confidence":"medium"}`,
			)}},
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(
				`{"cause":"the staging path was missing so the process never started","evidence":["GuestSSH found no candidate process"],"debugger_evidence":{"kind":"guest_inspection","tool":"powershell","command":"` + command + `"},"guest_actions":[],"agent_online_after":false,"source_fix_required":false,"editor_brief":"fix the injection entry","confidence":"medium"}`,
			)}},
		},
	}}
	c := newCoordinator(e, provider, "scripted", "")
	if err := c.afterRound(ctx); err != nil {
		t.Fatalf("afterRound: %v", err)
	}
	if c.lastDiagnosis == nil || c.lastDiagnosis.EditorBrief != "fix the injection entry" {
		t.Fatalf("diagnosis = %+v, want the valid retried diagnosis", c.lastDiagnosis)
	}
	if strings.Contains(c.plannerNote, "candidate debugger failed") {
		t.Fatalf("planner note returned to planner after a rejected debugger answer: %q", c.plannerNote)
	}
	if len(guest.commands) != 1 || guest.commands[0] != command {
		t.Fatalf("debugger guest commands = %v, want one recorded inspection", guest.commands)
	}
}

func TestAfterRoundClearsDebuggerFixWhenNoFixBriefRemains(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	if err := db.SaveRound(ctx, RoundRecord{LoopID: "loop", Round: 1, Verdict: RoundVerdictEvaluated}); err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop", StoreRoot: t.TempDir(), DebuggerPolicy: debuggerPolicyCandidate,
			RetryBase: time.Millisecond,
			Guest:     &GuestSSHConfig{Host: "127.0.0.1", Port: 2222, User: "litterbox", ExcludePath: guestStageDir},
		},
		db:    db,
		guest: &fakeGuestRunner{},
		logf:  func(logging.Class, string, ...any) {},
	}
	e.setRequiredDebugFix(&debuggerFixRequirement{Cause: "previous crash", EditorBrief: "fix loader"})
	c := newCoordinator(e, scriptedProvider{answer: `{}`}, "scripted", "")
	if err := c.afterRound(ctx); err != nil {
		t.Fatalf("afterRound: %v", err)
	}
	if req := e.requiredDebugFix(); req != nil {
		t.Fatalf("debugger fix requirement was not cleared after a clean measured round: %+v", req)
	}
}

func TestPlannerMustFixDebuggerCrash(t *testing.T) {
	e := &evolver{
		cfg:  EvolveConfig{Module: "loader_windows"},
		logf: func(logging.Class, string, ...any) {},
	}
	c := newCoordinator(e, scriptedProvider{answer: `{}`}, "scripted", "")
	e.setRequiredDebugFix(&debuggerFixRequirement{
		Cause: "payload crashed with STATUS_ACCESS_VIOLATION", EditorBrief: "fix the loader staging path",
	})
	if err := c.validateRequiredDebugFixPlan(plannerPlan{
		Action: "stop", Final: map[string]any{"summary": "done"},
	}); err == nil {
		t.Fatal("planner stop was accepted while a debugger fix was outstanding")
	}
	for _, mechanism := range []string{"build-flags", "static-hygiene", "producer-swap", "baseline"} {
		if err := c.validateRequiredDebugFixPlan(plannerPlan{
			Action: "test", Mechanism: mechanism, Technique: "x", EditorBrief: "fix it",
		}); err == nil {
			t.Fatalf("planner mechanism %q was accepted for a required source fix", mechanism)
		}
	}
	if err := c.validateRequiredDebugFixPlan(plannerPlan{
		Action: "test", Mechanism: "other", Technique: "fix-staging", EditorBrief: "",
	}); err == nil {
		t.Fatal("planner test plan without an editor brief was accepted for a required fix")
	}
	if err := c.validateRequiredDebugFixPlan(plannerPlan{
		Action: "test", Mechanism: "other", Technique: "fix-staging", EditorBrief: "repair the staging path",
	}); err != nil {
		t.Fatalf("valid source-fix plan was rejected: %v", err)
	}
	e.clearRequiredDebugFix()
	if err := c.validateRequiredDebugFixPlan(plannerPlan{Action: "stop"}); err != nil {
		t.Fatalf("stop after the fix requirement cleared was rejected: %v", err)
	}
}

func TestRoundEvaluateRequiresSourceTraitDuringDebuggerFix(t *testing.T) {
	e := &evolver{logf: func(logging.Class, string, ...any) {}}
	e.setRequiredDebugFix(&debuggerFixRequirement{Cause: "crash", EditorBrief: "fix staging"})
	if err := e.validateRequiredDebugFixRound(roundEvaluateArgs{}); err == nil {
		t.Fatal("build-option-only round was accepted while a debugger fix was outstanding")
	}
	if err := e.validateRequiredDebugFixRound(roundEvaluateArgs{Traits: []traitSpec{{Name: "hygiene", EffectClass: TraitEffectHygiene}}}); err == nil {
		t.Fatal("hygiene-only round was accepted while a debugger fix was outstanding")
	}
	if err := e.validateRequiredDebugFixRound(roundEvaluateArgs{Traits: []traitSpec{{Name: "fix-staging", EffectClass: TraitEffectDetection}}}); err != nil {
		t.Fatalf("source-fix round was rejected: %v", err)
	}
	e.clearRequiredDebugFix()
	if err := e.validateRequiredDebugFixRound(roundEvaluateArgs{}); err != nil {
		t.Fatalf("build-option round after clearing the fix requirement was rejected: %v", err)
	}
}

func TestAfterRoundSkipsCandidateDebuggerForFinalPolicy(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	if err := db.SaveRound(ctx, RoundRecord{LoopID: "loop", Round: 1, Verdict: RoundVerdictEvaluated}); err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop", StoreRoot: t.TempDir(), DebuggerPolicy: debuggerPolicyFinal,
			Guest: &GuestSSHConfig{Host: "127.0.0.1", Port: 2222, User: "litterbox", ExcludePath: guestStageDir},
		},
		db:    db,
		guest: &fakeGuestRunner{},
		logf:  func(logging.Class, string, ...any) {},
	}
	e.setDebugTargets([]debugTarget{{CandidateID: 1, Name: "offline", Execution: executionOffline, Artifact: "/tmp/a"}})
	c := newCoordinator(e, scriptedProvider{answer: `{"cause":"unexpected"}`}, "scripted", "")
	if err := c.afterRound(ctx); err != nil {
		t.Fatalf("afterRound: %v", err)
	}
	if c.lastDiagnosis != nil {
		t.Fatalf("final policy ran the candidate debugger: %+v", c.lastDiagnosis)
	}
	if len(e.takeDebugTargets()) != 0 {
		t.Fatal("targets were not cleared")
	}
}

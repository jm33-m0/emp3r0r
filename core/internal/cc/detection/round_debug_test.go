package detection

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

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
			Guest: &GuestSSHConfig{Host: "127.0.0.1", Port: 2222, User: "litterbox", ExcludePath: guestStageDir},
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
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(`{"cause":"the staging path was missing so the process never started","evidence":["GuestSSH Get-Process found no candidate process"],"debugger_evidence":{"kind":"guest_inspection","tool":"powershell","command":"Get-Process candidate -ErrorAction SilentlyContinue"},"guest_actions":[],"agent_online_after":false,"source_fix_required":false,"editor_brief":"fix the injection entry","confidence":"medium"}`)}},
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

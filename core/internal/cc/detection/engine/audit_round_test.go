package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/hook"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/tool"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/builder"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

// --- round_debug_test.go ---
func TestOfflineDebugTargetsSelectOnlyUnmeasuredRuns(t *testing.T) {
	result := RoundResult{Candidates: []CandidateResult{
		{Candidate: Candidate{ID: 1, Name: "offline", TraitNames: []string{"a"}}, Execution: executionOffline, Artifact: "/tmp/one", TracePK: 11},
		{Candidate: Candidate{ID: 2, Name: "unverified"}, Execution: executionUnverified, Artifact: "/tmp/two"},
		{Candidate: Candidate{ID: 3, Name: "blocked"}, Execution: executionBlocked, Artifact: "/tmp/three"},
		{Candidate: Candidate{ID: 4, Name: "static"}, Execution: executionStatic, Artifact: "/tmp/four"},
		{Candidate: Candidate{ID: 5, Name: "verified"}, Execution: executionVerified, Artifact: "/tmp/five"},
		{Candidate: Candidate{ID: 6, Name: "no-artifact"}, Execution: executionOffline},
		{
			Candidate: Candidate{ID: 7, Name: "mixed", TraitNames: []string{"a"}}, Execution: executionBlocked, Artifact: "/tmp/mixed",
			Replicates: []CandidateReplicate{
				{Execution: executionBlocked, Artifact: "/tmp/mixed", TracePK: 21, ArtifactSHA: "sha-blocked", PayloadKey: "pk-blocked"},
				{Execution: executionOffline, Artifact: "/tmp/mixed.rep1", TracePK: 22, ArtifactSHA: "sha-offline", PayloadKey: "pk-offline"},
			},
		},
	}}
	targets := offlineDebugTargets(result)
	if len(targets) != 3 {
		t.Fatalf("targets = %+v, want the offline, unverified, and mixed offline replicate", targets)
	}
	if targets[0].CandidateID != 1 || targets[1].CandidateID != 2 {
		t.Fatalf("targets = %+v, want candidates 1 and 2", targets)
	}
	if len(targets[0].Traits) != 1 || targets[0].TracePK != 11 || targets[0].Artifact != "/tmp/one" {
		t.Fatalf("offline target lost its identity: %+v", targets[0])
	}
	mixed := targets[2]
	if mixed.CandidateID != 7 || mixed.Execution != executionOffline || mixed.TracePK != 22 ||
		mixed.Artifact != "/tmp/mixed.rep1" || mixed.ArtifactSHA != "sha-offline" || mixed.PayloadKey != "pk-offline" {
		t.Fatalf("mixed target = %+v, want the offline replicate behind the blocked sibling", mixed)
	}
}

func TestOfflineDebugTargetsFallsBackToHighDetectedOfflineRun(t *testing.T) {
	result := RoundResult{
		Champion: ChampionState{Measured: true, Score: 25.5, ScoreModel: "endpointpe-v4-model", High: true},
		Band:     1.0,
		Candidates: []CandidateResult{{
			Candidate: Candidate{ID: 3, Name: "champion"}, Execution: executionOffline,
			DetectionHigh: true, Artifact: "/tmp/champion.exe", TracePK: 5,
			Replicates: []CandidateReplicate{
				{Execution: executionOffline, DetectionHigh: true, Artifact: "/tmp/champion.exe", TracePK: 5},
				{Execution: executionOffline, DetectionHigh: true, Artifact: "/tmp/champion-rep1.exe", TracePK: 6},
			},
		}},
	}
	targets := offlineDebugTargets(result)
	if len(targets) != 1 || targets[0].CandidateID != 3 || targets[0].TracePK != 6 ||
		targets[0].Artifact != "/tmp/champion-rep1.exe" || targets[0].Execution != executionOffline {
		t.Fatalf("targets = %+v, want the high-detected offline replicate", targets)
	}
}

func TestOfflineDebugTargetsFallbackSkipsWhenRoundHasVerifiedOrAccepted(t *testing.T) {
	tests := []struct {
		name   string
		winner CandidateResult
	}{
		{
			name: "verified sibling",
			winner: CandidateResult{
				Candidate: Candidate{ID: 1, Name: "ok", TraitNames: []string{"ok"}},
				Execution: executionVerified, Verified: true, Artifact: "/tmp/ok.exe",
			},
		},
		{
			name: "accepted sibling",
			winner: CandidateResult{
				Candidate: Candidate{ID: 2, Name: "win", TraitNames: []string{"win"}},
				Execution: executionStatic, Verdict: CandidateVerdictAccepted, Artifact: "/tmp/win.exe",
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := RoundResult{
				Champion: ChampionState{Measured: true, Score: 25.5, ScoreModel: "endpointpe-v4-model", High: true},
				Band:     1.0,
				Candidates: []CandidateResult{
					tc.winner,
					{
						Candidate: Candidate{ID: 3, Name: "champion"},
						Execution: executionOffline, DetectionHigh: true, Artifact: "/tmp/champion.exe", TracePK: 5,
					},
					{
						Candidate: Candidate{ID: 4, Name: "bad", TraitNames: []string{"bad"}},
						Execution: executionOffline, DetectionHigh: true, Artifact: "/tmp/bad.exe", TracePK: 6,
					},
				},
			}
			if targets := offlineDebugTargets(result); len(targets) != 0 {
				t.Fatalf("targets = %+v, want empty when round already has %s", targets, tc.name)
			}
		})
	}
}

func TestOfflineDebugTargetsFallbackProtectsCleanAndVerifiedChampion(t *testing.T) {
	tests := []struct {
		name       string
		champion   ChampionState
		band       float64
		candidates []CandidateResult
		wantIDs    []int64
	}{
		{
			name:     "clean verified champion rejects high-detected trait",
			champion: ChampionState{Measured: true, Score: 0.1, ScoreModel: "endpointpe-v4-model", High: false, Execution: executionVerified},
			band:     0.02,
			candidates: []CandidateResult{{
				Candidate: Candidate{ID: 1, Name: "bad", TraitNames: []string{"bad"}},
				Execution: executionOffline, DetectionHigh: true, Artifact: "/tmp/bad.exe", TracePK: 1,
				ScoreModel: "endpointpe-v4-model", Summary: replicateSummary{Median: 0.9},
			}},
		},
		{
			name:     "clean measured champion keeps score gate for worse clean offline trait",
			champion: ChampionState{Measured: true, Score: 0.2, ScoreModel: "endpointpe-v4-model", High: false, Execution: executionBlocked},
			band:     0.02,
			candidates: []CandidateResult{{
				Candidate: Candidate{ID: 2, Name: "worse", TraitNames: []string{"worse"}},
				Execution: executionOffline, DetectionHigh: false, Artifact: "/tmp/worse.exe", TracePK: 2,
				ScoreModel: "endpointpe-v4-model", Summary: replicateSummary{Median: 0.8},
			}},
		},
		{
			name:     "verified high champion rejects high-detected crashing trait",
			champion: ChampionState{Measured: true, Score: 0.8, ScoreModel: "endpointpe-v4-model", High: true, Execution: executionVerified},
			band:     0.02,
			candidates: []CandidateResult{{
				Candidate: Candidate{ID: 3, Name: "still-high", TraitNames: []string{"still-high"}},
				Execution: executionOffline, DetectionHigh: true, Artifact: "/tmp/still-high.exe", TracePK: 3,
				ScoreModel: "endpointpe-v4-model", Summary: replicateSummary{Median: 0.4},
			}},
		},
		{
			name:     "blocked high champion rejects score-regressed high trait",
			champion: ChampionState{Measured: true, Score: 0.8, ScoreModel: "endpointpe-v4-model", High: true, Execution: executionBlocked},
			band:     0.02,
			candidates: []CandidateResult{{
				Candidate: Candidate{ID: 4, Name: "regressed", TraitNames: []string{"regressed"}},
				Execution: executionOffline, DetectionHigh: true, Artifact: "/tmp/regressed.exe", TracePK: 4,
				ScoreModel: "endpointpe-v4-model", Summary: replicateSummary{Median: 0.95},
			}},
		},
		{
			name:     "blocked high champion rejects tier-regressed high trait",
			champion: ChampionState{Measured: true, Score: 4.0, ScoreModel: scoreModelFindingsDetection, High: true, Execution: executionBlocked},
			band:     0.5,
			candidates: []CandidateResult{{
				Candidate: Candidate{ID: 5, Name: "tier-regressed", TraitNames: []string{"tier-regressed"}},
				Execution: executionOffline, DetectionHigh: true, Artifact: "/tmp/tier.exe", TracePK: 5,
				ScoreModel: "endpointpe-v4-model", Summary: replicateSummary{Median: 0.2},
			}},
		},
		{
			name:     "blocked high champion accepts non-regressing high offline trait",
			champion: ChampionState{Measured: true, Score: 0.8, ScoreModel: "endpointpe-v4-model", High: true, Execution: executionBlocked},
			band:     0.02,
			candidates: []CandidateResult{{
				Candidate: Candidate{ID: 6, Name: "better", TraitNames: []string{"better"}},
				Execution: executionOffline, DetectionHigh: true, Artifact: "/tmp/better.exe", TracePK: 6,
				ScoreModel: "endpointpe-v4-model", Summary: replicateSummary{Median: 0.5},
			}},
			wantIDs: []int64{6},
		},
		{
			name:     "clean measured champion still diagnoses offline baseline",
			champion: ChampionState{Measured: true, Score: 0.2, ScoreModel: "endpointpe-v4-model", High: false, Execution: executionBlocked},
			band:     0.02,
			candidates: []CandidateResult{
				{
					Candidate: Candidate{ID: 7, Name: "bad-trait", TraitNames: []string{"bad-trait"}},
					Execution: executionOffline, DetectionHigh: true, Artifact: "/tmp/bad.exe", TracePK: 7,
				},
				{
					Candidate: Candidate{ID: 8, Name: baselineCandidateName},
					Execution: executionOffline, DetectionHigh: true, Artifact: "/tmp/base.exe", TracePK: 8,
				},
			},
			wantIDs: []int64{8},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			targets := offlineDebugTargets(RoundResult{
				Champion:   tc.champion,
				Band:       tc.band,
				Candidates: tc.candidates,
			})
			var gotIDs []int64
			for _, target := range targets {
				gotIDs = append(gotIDs, target.CandidateID)
			}
			if !reflect.DeepEqual(gotIDs, tc.wantIDs) {
				t.Fatalf("target candidate IDs = %v, want %v (targets=%+v)", gotIDs, tc.wantIDs, targets)
			}
		})
	}
}

func TestOfflineDebugTargetsFallbackRanksCleanReplicateAndBaselineFirst(t *testing.T) {
	t.Run("prefers clean replicate over unscored high replicate", func(t *testing.T) {
		result := RoundResult{
			Champion: ChampionState{Measured: true, Score: 0.2, ScoreModel: "endpointpe-v4-model", High: false, Execution: executionBlocked},
			Band:     0.02,
			Candidates: []CandidateResult{{
				Candidate: Candidate{ID: 1, Name: baselineCandidateName},
				Execution: executionOffline, DetectionHigh: true, Artifact: "/tmp/base.exe", TracePK: 11,
				Replicates: []CandidateReplicate{
					{Execution: executionOffline, DetectionHigh: true, Artifact: "/tmp/high-unscored.exe", TracePK: 12},
					{Execution: executionOffline, DetectionHigh: false, Model: "endpointpe-v4-model", Score: 0.5, Artifact: "/tmp/clean-scored.exe", TracePK: 10},
				},
			}},
		}
		targets := offlineDebugTargets(result)
		if len(targets) != 1 || targets[0].TracePK != 10 || targets[0].Artifact != "/tmp/clean-scored.exe" {
			t.Fatalf("targets = %+v, want clean replicate (TracePK 10) over unscored high replicate", targets)
		}
	})

	t.Run("prefers scored high replicate over unscored high replicate", func(t *testing.T) {
		result := RoundResult{
			Champion: ChampionState{Measured: true, Score: 25.5, ScoreModel: "endpointpe-v4-model", High: true},
			Band:     1.0,
			Candidates: []CandidateResult{{
				Candidate: Candidate{ID: 2, Name: baselineCandidateName},
				Execution: executionOffline, DetectionHigh: true, Artifact: "/tmp/base.exe", TracePK: 20,
				Replicates: []CandidateReplicate{
					{Execution: executionOffline, DetectionHigh: true, Artifact: "/tmp/unscored.exe", TracePK: 22},
					{Execution: executionOffline, DetectionHigh: true, Model: "endpointpe-v4-model", Score: 20.0, Artifact: "/tmp/scored.exe", TracePK: 21},
				},
			}},
		}
		targets := offlineDebugTargets(result)
		if len(targets) != 1 || targets[0].TracePK != 21 || targets[0].Artifact != "/tmp/scored.exe" {
			t.Fatalf("targets = %+v, want scored high replicate (TracePK 21) over unscored high replicate", targets)
		}
	})

	t.Run("ranks baseline first before cap and skips invalid candidates", func(t *testing.T) {
		result := RoundResult{
			Champion: ChampionState{Measured: true, Score: 1.0, ScoreModel: "endpointpe-v4-model", High: true, Execution: executionBlocked},
			Band:     0.05,
			Candidates: []CandidateResult{
				{
					Candidate: Candidate{ID: 10, Name: "invalid", TraitNames: []string{"inv"}, State: CandidateStateInvalid},
					Execution: executionOffline, DetectionHigh: true, Artifact: "/tmp/inv.exe", TracePK: 10,
					ScoreModel: scoreModelFindingsHygiene, Summary: replicateSummary{Median: 0.1},
				},
				{
					Candidate: Candidate{ID: 11, Name: "t1", TraitNames: []string{"t1"}},
					Execution: executionOffline, DetectionHigh: true, Artifact: "/tmp/t1.exe", TracePK: 11,
					ScoreModel: "endpointpe-v4-model", Summary: replicateSummary{Median: 0.9},
				},
				{
					Candidate: Candidate{ID: 12, Name: "t2", TraitNames: []string{"t2"}},
					Execution: executionOffline, DetectionHigh: true, Artifact: "/tmp/t2.exe", TracePK: 12,
					ScoreModel: "endpointpe-v4-model", Summary: replicateSummary{Median: 0.8},
				},
				{
					Candidate: Candidate{ID: 13, Name: "t3", TraitNames: []string{"t3"}},
					Execution: executionOffline, DetectionHigh: true, Artifact: "/tmp/t3.exe", TracePK: 13,
					ScoreModel: "endpointpe-v4-model", Summary: replicateSummary{Median: 0.7},
				},
				{
					Candidate: Candidate{ID: 14, Name: "t4", TraitNames: []string{"t4"}},
					Execution: executionOffline, DetectionHigh: true, Artifact: "/tmp/t4.exe", TracePK: 14,
					ScoreModel: "endpointpe-v4-model", Summary: replicateSummary{Median: 0.6},
				},
				{
					Candidate: Candidate{ID: 15, Name: baselineCandidateName},
					Execution: executionOffline, DetectionHigh: true, Artifact: "/tmp/base.exe", TracePK: 15,
					ScoreModel: "endpointpe-v4-model", Summary: replicateSummary{Median: 0.95},
				},
			},
		}
		targets := offlineDebugTargets(result)
		wantIDs := []int64{15, 14, 13, 12}
		var gotIDs []int64
		for _, target := range targets {
			gotIDs = append(gotIDs, target.CandidateID)
		}
		if !reflect.DeepEqual(gotIDs, wantIDs) {
			t.Fatalf("ranked fallback candidate IDs = %v, want %v", gotIDs, wantIDs)
		}
	})
}

func TestAfterRoundDebugsOfflineCandidate(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	if err := db.SaveRound(ctx, RoundRecord{LoopID: "loop", Round: 1, Verdict: RoundVerdictEvaluated}); err != nil {
		t.Fatal(err)
	}
	guest := &fakeGuestRunner{}
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop", StoreRoot: t.TempDir(), DebuggerPolicy: debuggerPolicyCandidate,
			RetryBase: time.Millisecond,
			Verify:    &stubVerifyOps{},
			Guest:     &GuestSSHConfig{Host: "127.0.0.1", Port: 2222, User: "litterbox", ExcludePath: guestStageDir},
		},
		db: db,

		logf: func(logging.Class, string, ...any) {}, verifyState: verifyState{expectedAgentUUID: "guest-repair-agent"}, debugState: debugState{guest: guest},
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
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(`{"cause":"the staging path was missing so the process never started","evidence":["GuestSSH Get-Process found no candidate process"],"debugger_evidence":{"kind":"no_process","tool":"powershell","command":"Get-Process candidate -ErrorAction SilentlyContinue"},"guest_actions":[],"agent_online_after":true,"source_fix_required":false,"editor_brief":"guest staging repair: created the missing staging path","confidence":"medium"}`)}},
		},
	}}
	c := newCoordinator(e, provider, "scripted", "")
	if err := c.AfterRound(ctx); err != nil {
		t.Fatalf("afterRound: %v", err)
	}
	if c.LastDiagnosis == nil || c.LastDiagnosis.Cause != "the staging path was missing so the process never started" {
		t.Fatalf("diagnosis = %+v, want the debugger cause; note=%q", c.LastDiagnosis, c.PlannerNote)
	}
	if !strings.Contains(c.PlannerNote, "candidate 7") || !strings.Contains(c.PlannerNote, "guest staging repair") {
		t.Fatalf("planner note lost the candidate diagnosis: %q", c.PlannerNote)
	}
	if strings.Contains(c.PlannerNote, "host requires the next plan") {
		t.Fatalf("planner note forced the planner to fix a guest-side diagnosis: %q", c.PlannerNote)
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

func TestDebuggerContinuesUntilBeaconOnlineAfterOfflineAnswer(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	if err := db.SaveRound(ctx, RoundRecord{LoopID: "loop", Round: 1, Verdict: RoundVerdictEvaluated}); err != nil {
		t.Fatal(err)
	}
	guest := &fakeGuestRunner{}
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop", StoreRoot: t.TempDir(), DebuggerPolicy: debuggerPolicyCandidate,
			RetryBase: time.Millisecond,
			Verify:    &stubVerifyOps{},
			Guest:     &GuestSSHConfig{Host: "127.0.0.1", Port: 2222, User: "litterbox", ExcludePath: guestStageDir},
		},
		db: db,

		logf: func(logging.Class, string, ...any) {}, verifyState: verifyState{expectedAgentUUID: "forced-continuation-agent"}, debugState: debugState{guest: guest},
	}
	e.setDebugTargets([]debugTarget{{
		CandidateID: 12, Name: "offline", Execution: executionOffline, Artifact: "/work/candidate.exe",
	}})
	command := "Test-NetConnection host.containers.internal -Port 32796"
	provider := &roleScriptProvider{scripts: map[string][]llm.Message{
		"debugger": {
			toolUseMessage("guest-c2", toolGuestSSH, map[string]any{"action": "exec", "command": command}),
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(
				`{"cause":"public DoH cannot resolve host.containers.internal","evidence":["guest DNS test"],"debugger_evidence":{"kind":"connectivity","tool":"powershell","command":"` + command + `"},"guest_actions":[],"agent_online_after":false,"source_fix_required":false,"editor_brief":"need to switch resolver","confidence":"high"}`,
			)}},
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(
				`{"cause":"public DoH cannot resolve host.containers.internal; switched to system DNS and rebuilt","evidence":["guest DNS test","AgentStatus online"],"debugger_evidence":{"kind":"connectivity","tool":"powershell","command":"` + command + `"},"guest_actions":[],"agent_online_after":true,"source_fix_required":false,"editor_brief":"switched C agent resolver to system and verified check-in","confidence":"high"}`,
			)}},
		},
	}}
	c := newCoordinator(e, provider, "scripted", "")
	if err := c.AfterRound(ctx); err != nil {
		t.Fatalf("afterRound: %v", err)
	}
	if c.LastDiagnosis == nil || !strings.Contains(c.LastDiagnosis.EditorBrief, "system") {
		t.Fatalf("diagnosis = %+v, want the verified continuation answer", c.LastDiagnosis)
	}
	if got := provider.index["debugger"]; got < 3 {
		t.Fatalf("debugger provider calls = %d, want continuation after the offline diagnosis", got)
	}
	if len(guest.commands) != 1 || guest.commands[0] != command {
		t.Fatalf("debugger guest commands = %v, want one recorded connectivity inspection", guest.commands)
	}
}

func TestDebuggerContinuesAfterTurnBudgetCheckpoint(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	if err := db.SaveRound(ctx, RoundRecord{LoopID: "loop", Round: 1, Verdict: RoundVerdictEvaluated}); err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop", StoreRoot: t.TempDir(), DebuggerPolicy: debuggerPolicyCandidate,
			DebuggerTurns: 1, RetryBase: time.Millisecond,
			Verify: &stubVerifyOps{},
			Guest:  &GuestSSHConfig{Host: "127.0.0.1", Port: 2222, User: "litterbox", ExcludePath: guestStageDir},
		},
		db: db,

		logf: func(logging.Class, string, ...any) {}, verifyState: verifyState{expectedAgentUUID: "budget-checkpoint-agent"}, debugState: debugState{guest: &fakeGuestRunner{}},
	}
	e.setDebugTargets([]debugTarget{{CandidateID: 1, Name: "offline", Execution: executionOffline, Artifact: "/tmp/a.exe"}})
	command := "Get-Process candidate"
	provider := &roleScriptProvider{scripts: map[string][]llm.Message{
		"debugger": {
			toolUseMessage("guest-budget", toolGuestSSH, map[string]any{"action": "exec", "command": command}),
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(
				`{"cause":"still offline at budget checkpoint","evidence":["no process"],"debugger_evidence":{"kind":"no_process","tool":"powershell","command":"` + command + `"},"guest_actions":[],"agent_online_after":false,"source_fix_required":false,"confidence":"medium"}`,
			)}},
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(
				`{"cause":"fixed after checkpoint","evidence":["no process","online"],"debugger_evidence":{"kind":"no_process","tool":"powershell","command":"` + command + `"},"guest_actions":[],"agent_online_after":true,"source_fix_required":false,"editor_brief":"fixed after checkpoint","confidence":"high"}`,
			)}},
		},
	}}
	c := newCoordinator(e, provider, "scripted", "")
	if err := c.AfterRound(ctx); err != nil {
		t.Fatalf("afterRound: %v", err)
	}
	if c.LastDiagnosis == nil || c.LastDiagnosis.EditorBrief != "fixed after checkpoint" {
		t.Fatalf("diagnosis = %+v, want the post-checkpoint verified fix", c.LastDiagnosis)
	}
	if got := provider.index["debugger"]; got < 3 {
		t.Fatalf("debugger model calls = %d, want continuation after budget checkpoint", got)
	}
}

func TestConfirmDebuggerFixRequiresHostOnlineWhenVerifyEnabled(t *testing.T) {
	e := &evolver{cfg: EvolveConfig{Verify: &stubVerifyOps{offline: true}}, verifyState: verifyState{expectedAgentUUID: "offline-agent"}}
	c := &coordinator{e: e}
	diag := &debugDiagnosis{SourceFixRequired: true}
	err := c.confirmDebuggerFix(context.Background(), diag)
	if !errors.Is(err, errDebuggerFixUnverified) {
		t.Fatalf("confirmDebuggerFix error = %v, want errDebuggerFixUnverified", err)
	}
	if diag.AgentOnlineAfter {
		t.Fatal("offline host status was accepted as agent_online_after")
	}
}

func TestConfirmDebuggerFixAllowsObservedEDRPreventionAndDisabledVerify(t *testing.T) {
	t.Run("observed edr_prevention passes while offline", func(t *testing.T) {
		e := &evolver{cfg: EvolveConfig{Verify: &stubVerifyOps{offline: true}}, verifyState: verifyState{expectedAgentUUID: "offline-agent"}}
		c := &coordinator{e: e}
		diag := &debugDiagnosis{
			SourceFixRequired: false,
			DebuggerEvidence:  &debuggerEvidence{Kind: debuggerEvidenceEDR, Tool: "powershell", Command: "Get-MpThreatDetection"},
		}
		if err := c.confirmDebuggerFix(context.Background(), diag); err != nil {
			t.Fatalf("confirmDebuggerFix(edr_prevention) = %v, want nil", err)
		}
	})

	t.Run("disabled verify allows guest-side diagnosis", func(t *testing.T) {
		e := &evolver{cfg: EvolveConfig{}, verifyState: verifyState{expectedAgentUUID: "agent-1"}}
		c := &coordinator{e: e}
		diag := &debugDiagnosis{SourceFixRequired: false, AgentOnlineAfter: false}
		if err := c.confirmDebuggerFix(context.Background(), diag); err != nil {
			t.Fatalf("confirmDebuggerFix(verify disabled) = %v, want nil", err)
		}
	})

	t.Run("empty expected UUID allows guest-side diagnosis", func(t *testing.T) {
		e := &evolver{cfg: EvolveConfig{Verify: &stubVerifyOps{offline: true}}}
		c := &coordinator{e: e}
		diag := &debugDiagnosis{SourceFixRequired: false, AgentOnlineAfter: false}
		if err := c.confirmDebuggerFix(context.Background(), diag); err != nil {
			t.Fatalf("confirmDebuggerFix(empty uuid) = %v, want nil", err)
		}
	})
}

type statefulVerifyOps struct {
	stubVerifyOps
	online atomic.Bool
}

func (s *statefulVerifyOps) AgentStatus(_ context.Context, agentUUID string) (*VerifyAgentStatus, error) {
	s.statusCalls = append(s.statusCalls, agentUUID)
	return &VerifyAgentStatus{ExpectedAgent: agentUUID, Online: s.online.Load()}, nil
}

func (s *statefulVerifyOps) ForgetAgent(_ context.Context, agentUUID string) error {
	s.forgetCalls = append(s.forgetCalls, agentUUID)
	s.online.Store(false)
	return nil
}

func TestDebuggerForgetsStaleOnlineAgentBeforeCandidatePass(t *testing.T) {
	verify := &statefulVerifyOps{}
	verify.online.Store(true)
	guest := &fakeGuestRunner{}
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop-stale-online", StoreRoot: t.TempDir(), DebuggerPolicy: debuggerPolicyCandidate,
			RetryBase: time.Millisecond, Verify: verify,
			Guest: &GuestSSHConfig{Host: "127.0.0.1", Port: 2222, User: "litterbox", ExcludePath: guestStageDir},
		},

		logf: func(logging.Class, string, ...any) {}, verifyState: verifyState{expectedAgentUUID: "sibling-verified-uuid"}, debugState: debugState{guest: guest},
	}
	command := "Get-Process candidate"
	offlineJSON := `{"cause":"stale check-in must not pass","evidence":["checked"],"debugger_evidence":{"kind":"no_process","tool":"powershell","command":"` + command + `"},"guest_actions":[],"agent_online_after":true,"source_fix_required":false,"confidence":"high"}`
	msgs := []llm.Message{
		toolUseMessage("guest-stale", toolGuestSSH, map[string]any{"action": "exec", "command": command}),
	}
	for range maxDebugContinuations + 2 {
		msgs = append(msgs, llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(offlineJSON)}})
	}
	c := newCoordinator(e, &roleScriptProvider{scripts: map[string][]llm.Message{"debugger": msgs}}, "scripted", "")
	_, err := c.Debug(t.Context(), debugRequest{
		Trigger: "round 1 offline",
		Targets: []debugTarget{{CandidateID: 1, Name: "offline-cand", Execution: executionOffline, Artifact: "/tmp/a.exe"}},
	})
	if !errors.Is(err, errDebuggerFixUnverified) {
		t.Fatalf("Debug with stale pre-existing check-in error = %v, want errDebuggerFixUnverified", err)
	}
	if len(verify.forgetCalls) == 0 || verify.forgetCalls[0] != "sibling-verified-uuid" {
		t.Fatalf("forgetCalls = %v, want sibling-verified-uuid cleared before debugging", verify.forgetCalls)
	}
}

type orderCheckDebugGuest struct {
	fakeGuestRunner
	onRun func()
}

func (g *orderCheckDebugGuest) DebugRun(ctx context.Context, localPath string) (GuestDebugRun, error) {
	if g.onRun != nil {
		g.onRun()
	}
	return g.fakeGuestRunner.DebugRun(ctx, localPath)
}

func TestDebugRunForgetsPriorPinnedAgentBeforeLaunch(t *testing.T) {
	verify := &statefulVerifyOps{}
	verify.online.Store(true)
	var forgetCountAtLaunch int
	guest := &orderCheckDebugGuest{
		onRun: func() {
			forgetCountAtLaunch = len(verify.forgetCalls)
		},
	}
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop-tofu-reset", StoreRoot: t.TempDir(), Verify: verify,
			Guest: &GuestSSHConfig{Host: "127.0.0.1", Port: 2222, User: "litterbox", ExcludePath: guestStageDir},
		},

		logf: func(logging.Class, string, ...any) {}, verifyState: verifyState{expectedAgentUUID: "pinned-debug-uuid"}, debugState: debugState{guest: guest},
	}
	e.runtimeResults.Store("pinned-debug-uuid", &model.RuntimeVerification{Verified: true})
	e.setDebugBuiltArtifact("/tmp/rebuilt.exe")

	res, err := e.debugRunTool().Call(t.Context(), []byte(`{}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("DebugRun failed: err=%v res=%+v", err, res)
	}
	if forgetCountAtLaunch != 1 {
		t.Fatalf("forget calls before runner.DebugRun = %d, want 1", forgetCountAtLaunch)
	}
	if len(verify.forgetCalls) != 1 || verify.forgetCalls[0] != "pinned-debug-uuid" {
		t.Fatalf("forgetCalls = %v, want [pinned-debug-uuid]", verify.forgetCalls)
	}
	if verify.online.Load() {
		t.Fatal("stale online state was not cleared before DebugRun launch")
	}
	if e.latchedRuntimeVerification("pinned-debug-uuid") != nil {
		t.Fatal("stale runtimeResults entry was not cleared before DebugRun launch")
	}
	if _, used := e.testedAgentUUIDs.Load("pinned-debug-uuid"); !used {
		t.Fatal("expectedAgentUUID was not marked used before DebugRun launch")
	}
}

type errForgetVerifyOps struct {
	stubVerifyOps
	err error
}

func (s *errForgetVerifyOps) ForgetAgent(_ context.Context, agentUUID string) error {
	s.forgetCalls = append(s.forgetCalls, agentUUID)
	return s.err
}

func TestDebugRunTreatsAgentNotFoundAsExpectedAbsence(t *testing.T) {
	verify := &errForgetVerifyOps{err: errors.New("agent not found")}
	var warnings []string
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop-tofu-not-found", StoreRoot: t.TempDir(), Verify: verify,
			Guest: &GuestSSHConfig{Host: "127.0.0.1", Port: 2222, User: "litterbox", ExcludePath: guestStageDir},
		},

		logf: func(class logging.Class, format string, args ...any) {
			if class == logging.ClassWarning {
				warnings = append(warnings, fmt.Sprintf(format, args...))
			}
		}, verifyState: verifyState{expectedAgentUUID: "unregistered-debug-uuid"}, debugState: debugState{guest: &fakeGuestRunner{}},
	}
	e.setDebugBuiltArtifact("/tmp/rebuilt.exe")

	res, err := e.debugRunTool().Call(t.Context(), []byte(`{}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("DebugRun call failed: err=%v res=%+v", err, res)
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings for expected agent-not-found: %v", warnings)
	}
}

func TestBuildPayloadAlwaysRotatesToNewAgentUUID(t *testing.T) {
	storeRoot := t.TempDir()
	workspace := filepath.Dir(storeRoot)
	moduleDir := filepath.Join(workspace, "loader_windows")
	if err := os.MkdirAll(moduleDir, 0o700); err != nil {
		t.Fatal(err)
	}
	oldShell := filepath.Join(workspace, "old_pico.bin")
	if err := os.WriteFile(oldShell, bytes.Repeat([]byte{0x90}, minAgentShellcodeBytes), 0o600); err != nil {
		t.Fatal(err)
	}
	carrier := filepath.Join(workspace, "carrier.bin")
	if err := os.WriteFile(carrier, bytes.Repeat([]byte{0xcc}, minAgentShellcodeBytes+4096), 0o600); err != nil {
		t.Fatal(err)
	}

	verify := &statefulVerifyOps{}
	buildCount := 0
	e := &evolver{
		cfg: EvolveConfig{
			LoopID:       "loop-debug-rotate",
			Module:       "loader_windows",
			ModuleDir:    moduleDir,
			Platform:     platformWindows,
			StoreRoot:    storeRoot,
			AgentType:    "windows_pico",
			AgentKind:    "pico",
			AgentRuntime: "c",
			Verify:       verify,
			BuildAgent: func(opts AgentBuildOptions) (*AgentBuildResult, error) {
				buildCount++
				shell := filepath.Join(workspace, fmt.Sprintf("new_pico_%d.bin", buildCount))
				if err := os.WriteFile(shell, bytes.Repeat([]byte{byte(0xc0 + buildCount)}, minAgentShellcodeBytes), 0o600); err != nil {
					return nil, err
				}
				return &AgentBuildResult{
					ArtifactPath:  shell,
					ShellcodePath: shell,
					AgentUUID:     fmt.Sprintf("fresh-uuid-%d", buildCount),
				}, nil
			},
			Build: func(string, map[string]string) (string, error) {
				return fmt.Sprintf("[+] generated payload: %s (%d bytes)\n", carrier, minAgentShellcodeBytes+4096), nil
			},
		},
		logf:          func(logging.Class, string, ...any) {},
		artifactState: artifactState{shellcode: oldShell, shellcodeGenerated: true},
		verifyState:   verifyState{expectedAgentUUID: "stale-uuid-0"},
	}

	// First build rotates unconditionally even without markActiveAgentUsed.
	out1, err := e.buildPayload(t.Context())
	if err != nil {
		t.Fatalf("first buildPayload: %v", err)
	}
	if e.expectedAgentUUID != "fresh-uuid-1" || out1["agent_uuid"] != "fresh-uuid-1" {
		t.Fatalf("first expectedAgentUUID = %q out=%v, want fresh-uuid-1", e.expectedAgentUUID, out1["agent_uuid"])
	}

	// Second consecutive build also rotates to a brand-new UUID and forgets fresh-uuid-1.
	out2, err := e.buildPayload(t.Context())
	if err != nil {
		t.Fatalf("second buildPayload: %v", err)
	}
	if buildCount != 2 {
		t.Fatalf("BuildAgent calls = %d, want 2 rotations", buildCount)
	}
	if e.expectedAgentUUID != "fresh-uuid-2" || out2["agent_uuid"] != "fresh-uuid-2" {
		t.Fatalf("second expectedAgentUUID = %q out=%v, want fresh-uuid-2", e.expectedAgentUUID, out2["agent_uuid"])
	}
	if !reflect.DeepEqual(verify.forgetCalls, []string{"stale-uuid-0", "fresh-uuid-1"}) {
		t.Fatalf("forgetCalls = %v, want [stale-uuid-0 fresh-uuid-1]", verify.forgetCalls)
	}
}

func TestBuildBeaconToolResolverPersistsAndRollsBackOnFailedDebug(t *testing.T) {
	storeRoot := t.TempDir()
	workspace := filepath.Dir(storeRoot)
	var seenResolvers []string
	buildNum := 0
	makeArtifact := func(opts AgentBuildOptions) (*AgentBuildResult, error) {
		seenResolvers = append(seenResolvers, opts.Resolver)
		buildNum++
		path := filepath.Join(workspace, fmt.Sprintf("agent-%d.pico.bin", buildNum))
		if err := os.WriteFile(path, make([]byte, minAgentShellcodeBytes+16), 0o600); err != nil {
			return nil, err
		}
		return &AgentBuildResult{
			ArtifactPath: path, ShellcodePath: path, Type: opts.Type, Runtime: opts.Runtime,
			Kind: opts.Kind, Arch: opts.Arch, Platform: opts.Platform,
			AgentUUID: fmt.Sprintf("uuid-%d", buildNum),
		}, nil
	}

	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop-resolver", StoreRoot: storeRoot, Platform: platformWindows,
			AgentRuntime: "c", AgentKind: builder.BeaconKindPICO, AgentArch: "amd64",
			BuildAgent: makeArtifact,
		},
		logf: func(logging.Class, string, ...any) {},
	}

	// BuildBeacon rejects resolver on Go runtime.
	res, err := e.buildBeaconTool().Call(t.Context(), json.RawMessage(`{"runtime":"go","kind":"dll","resolver":"system"}`), &tool.ToolContext{})
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "C beacon only") {
		t.Fatalf("Go runtime with resolver = err:%v isErr:%v out:%s", err, res.IsError, res.Flatten())
	}

	// BuildBeacon accepts resolver="system" on C runtime and persists it for rotateAgentBuild.
	res, err = e.buildBeaconTool().Call(t.Context(), json.RawMessage(`{"runtime":"c","kind":"pico","resolver":"system"}`), &tool.ToolContext{})
	if err != nil || res.IsError {
		t.Fatalf("C runtime with resolver=system failed: err=%v out=%s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), `"resolver":"system"`) {
		t.Fatalf("BuildBeacon result missing resolver: %s", res.Flatten())
	}
	if e.agentResolver != "system" || e.cfg.AgentResolver != "system" {
		t.Fatalf("resolver not persisted: agentResolver=%q cfg=%q", e.agentResolver, e.cfg.AgentResolver)
	}
	if _, err := e.rotateAgentBuild(builder.PayloadTypeWindowsPICO, "amd64"); err != nil {
		t.Fatalf("rotateAgentBuild: %v", err)
	}
	if len(seenResolvers) != 2 || seenResolvers[0] != "system" || seenResolvers[1] != "system" {
		t.Fatalf("seenResolvers = %v, want [system system]", seenResolvers)
	}

	// Failed debugger pass rolls back an unverified resolver change.
	e.agentResolver = "doh"
	e.cfg.AgentResolver = "doh"
	e.guest = &fakeGuestRunner{}
	e.cfg.RetryBase = time.Millisecond
	e.cfg.Guest = &GuestSSHConfig{Host: "127.0.0.1", Port: 2222, User: "sandbox", ExcludePath: guestStageDir}
	var calls atomic.Int32
	mutProv := &callbackScriptProvider{
		calls: &calls,
		onCall: func() string {
			e.agentResolver = "system"
			e.cfg.AgentResolver = "system"
			return "not valid json"
		},
	}
	c := newCoordinator(e, mutProv, "scripted", "")
	if _, err := c.Debug(t.Context(), debugRequest{Trigger: "offline"}); err == nil {
		t.Fatal("expected failed Debug")
	}
	if e.agentResolver != "doh" || e.cfg.AgentResolver != "doh" {
		t.Fatalf("failed Debug did not roll back resolver: agentResolver=%q cfg=%q", e.agentResolver, e.cfg.AgentResolver)
	}
}

type callbackScriptProvider struct {
	calls  *atomic.Int32
	onCall func() string
}

func (p *callbackScriptProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.calls.Add(1)
	return scriptedProvider{answer: p.onCall()}.Stream(ctx, req)
}

func (p *callbackScriptProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls.Add(1)
	return scriptedProvider{answer: p.onCall()}.Complete(ctx, req)
}

func TestDebuggerContinuationPromptAndBriefResolver(t *testing.T) {
	goCoord := &coordinator{e: &evolver{cfg: EvolveConfig{AgentRuntime: "go"}}}
	goPrompt := goCoord.debuggerContinuationPrompt(errors.New("unexpected end of JSON input"), true, true)
	if strings.Contains(goPrompt, "RESOLVER=system") {
		t.Fatalf("continuation prompt included C-agent resolver advice: %q", goPrompt)
	}
	if strings.Contains(goPrompt, "Diagnosis rejected:") {
		t.Fatalf("pure budget checkpoint prompt claimed Diagnosis rejected: %q", goPrompt)
	}

	cCoord := &coordinator{e: &evolver{cfg: EvolveConfig{AgentRuntime: "c", AgentCC: "https://c2.example.com"}}}
	cPrompt := cCoord.debuggerContinuationPrompt(errDebuggerFixUnverified, false, false)
	if !strings.Contains(cPrompt, "Diagnosis rejected:") || strings.Contains(cPrompt, "RESOLVER=system") {
		t.Fatalf("C continuation prompt = %q, want rejection reason without resolver prompt bloat", cPrompt)
	}

	// DebuggerBriefIntro reports the effective resolver factually.
	renderBrief := func(cfg EvolveConfig) string {
		c := &coordinator{e: &evolver{cfg: cfg, artifactState: artifactState{agentResolver: strings.ToLower(strings.TrimSpace(cfg.AgentResolver))}}}
		var w coordinatorBriefBuilder
		c.DebuggerBriefIntro(&w, debugRequest{Trigger: "offline"})
		return w.string()
	}
	internalBrief := renderBrief(EvolveConfig{AgentRuntime: "c", AgentCC: "https://host.containers.internal:32796"})
	if !strings.Contains(internalBrief, "Agent resolver: system\n") {
		t.Fatalf("internal brief = %q", internalBrief)
	}
	publicSysBrief := renderBrief(EvolveConfig{AgentRuntime: "c", AgentCC: "https://c2.example.com", AgentResolver: "SYSTEM"})
	if !strings.Contains(publicSysBrief, "Agent resolver: system\n") {
		t.Fatalf("public system brief = %q", publicSysBrief)
	}
	publicDoHBrief := renderBrief(EvolveConfig{AgentRuntime: "c", AgentCC: "https://c2.example.com"})
	if !strings.Contains(publicDoHBrief, "Agent resolver: doh\n") {
		t.Fatalf("public DoH brief = %q, want explicit doh label", publicDoHBrief)
	}
}

func TestPreToolUseDoesNotResetDebugEditorBudgetWhenBlocked(t *testing.T) {
	dir := t.TempDir()
	e := &evolver{
		cfg:   EvolveConfig{Module: "mod", ModuleDir: dir, StoreRoot: t.TempDir()},
		roots: mustRoots(t, dir),

		logf: func(logging.Class, string, ...any) {}, debugState: debugState{guest: &fakeGuestRunner{}},
	}
	e.workerBudgetFor(roleDebugEditor).readOnlyCalls.Store(editorReadBudget)
	e.deadlineHit.Store(true)
	var totalCalls, readCalls atomic.Int32
	decision := e.evolveRolesPreToolUseHook(roleDebugger, 0, 0, &totalCalls, &readCalls)(t.Context(), hook.Event{
		ToolName: "Agent",
		Input:    json.RawMessage(`{"agent_type":"editor","prompt":"blocked attempt"}`),
	})
	if decision.Decision != "block" {
		t.Fatalf("expected deadline block, got %+v", decision)
	}
	if got := e.workerBudgetFor(roleDebugEditor).readOnlyCalls.Load(); got != editorReadBudget {
		t.Fatalf("blocked Agent call reset debug-editor budget to %d, want %d", got, editorReadBudget)
	}
}

func TestDebuggerSessionCheckpointHonorsOperatorPrompt(t *testing.T) {
	queue := NewOperatorPromptQueue()
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop-op-prompt", StoreRoot: t.TempDir(), DebuggerTurns: 1,
			RetryBase: time.Millisecond, ToolIdleTimeout: time.Minute, SessionTimeout: time.Minute,
		},

		operatorPrompts: queue,
		logf:            func(logging.Class, string, ...any) {}, debugState: debugState{guest: &fakeGuestRunner{}},
	}
	var calls atomic.Int32
	prov := &callbackScriptProvider{
		calls: &calls,
		onCall: func() string {
			if calls.Load() == 1 {
				_, _ = queue.Add("check resolver first")
			}
			return `{"cause":"done"}`
		},
	}
	c := newCoordinator(e, prov, "scripted", "")
	ws := c.NewWorkerSession(roleDebugger)
	defer ws.close()
	res, err := ws.run(t.Context(), "start", c.DebuggerResume)
	if err != nil {
		t.Fatalf("ws.run: %v", err)
	}
	if res.text != `{"cause":"done"}` || calls.Load() < 2 {
		t.Fatalf("calls=%d text=%q, want operator prompt redirection", calls.Load(), res.text)
	}
}

func TestAfterRoundRetriesRejectedDebuggerAnswer(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	if err := db.SaveRound(ctx, RoundRecord{LoopID: "loop", Round: 1, Verdict: RoundVerdictEvaluated}); err != nil {
		t.Fatal(err)
	}
	guest := &fakeGuestRunner{}
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop", StoreRoot: t.TempDir(), DebuggerPolicy: debuggerPolicyCandidate,
			RetryBase: time.Millisecond,
			Verify:    &stubVerifyOps{},
			Guest:     &GuestSSHConfig{Host: "127.0.0.1", Port: 2222, User: "litterbox", ExcludePath: guestStageDir},
		},
		db: db,

		logf: func(logging.Class, string, ...any) {}, verifyState: verifyState{expectedAgentUUID: "retry-repair-agent"}, debugState: debugState{guest: guest},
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
				`{"cause":"the staging path was missing so the process never started","evidence":["GuestSSH found no candidate process"],"debugger_evidence":{"kind":"guest_inspection","tool":"powershell","command":"` + command + `"},"guest_actions":[],"agent_online_after":true,"source_fix_required":false,"editor_brief":"fix the injection entry","confidence":"medium"}`,
			)}},
		},
	}}
	c := newCoordinator(e, provider, "scripted", "")
	if err := c.AfterRound(ctx); err != nil {
		t.Fatalf("afterRound: %v", err)
	}
	if c.LastDiagnosis == nil || c.LastDiagnosis.EditorBrief != "fix the injection entry" {
		t.Fatalf("diagnosis = %+v, want the valid retried diagnosis", c.LastDiagnosis)
	}
	if strings.Contains(c.PlannerNote, "candidate debugger failed") {
		t.Fatalf("planner note returned to planner after a rejected debugger answer: %q", c.PlannerNote)
	}
	if len(guest.commands) != 1 || guest.commands[0] != command {
		t.Fatalf("debugger guest commands = %v, want one recorded inspection", guest.commands)
	}
}

func TestAfterRoundWithoutOfflineTargetsSkipsDebugger(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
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
		db: db,

		logf: func(logging.Class, string, ...any) {}, debugState: debugState{guest: &fakeGuestRunner{}},
	}
	c := newCoordinator(e, scriptedProvider{answer: `{}`}, "scripted", "")
	if err := c.AfterRound(ctx); err != nil {
		t.Fatalf("afterRound: %v", err)
	}
	if c.LastDiagnosis != nil {
		t.Fatalf("debugger ran without offline targets: %+v", c.LastDiagnosis)
	}
}

func TestDebuggerToolsPartitionForCrashFix(t *testing.T) {
	moduleDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(moduleDir, "config.json"), []byte(`[]`), 0o600); err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg: EvolveConfig{
			Module: "loader_windows", ModuleDir: moduleDir, Platform: platformWindows,
			BuildAgent: func(AgentBuildOptions) (*AgentBuildResult, error) { return nil, nil },
		},
		roots: mustRoots(t, moduleDir),

		logf: func(logging.Class, string, ...any) {}, debugState: debugState{guest: &fakeGuestRunner{}},
	}
	names := func(role evolveRole) map[string]bool {
		out := map[string]bool{}
		for _, candidate := range e.toolsFor(role) {
			out[candidate.Name()] = true
		}
		return out
	}
	debugger := names(roleDebugger)
	for _, want := range []string{"Agent", "DebugRun", "GuestSSH", "GuestSFTP", "SourceRead"} {
		if !debugger[want] {
			t.Fatalf("debugger is missing %s", want)
		}
	}
	for _, forbidden := range []string{"EditSource", "BuildPayload", "RoundEvaluate", "RoundDecision", "LoopMemory", "InspectFeedback", "ComparePayloads", "ElasticRuleSearch", "SignatureDivide"} {
		if debugger[forbidden] {
			t.Fatalf("debugger has forbidden tool %s", forbidden)
		}
	}
	editor := names(roleDebugEditor)
	for _, want := range []string{"EditSource", "SourceWrite", "BuildPayload", "BuildBeacon"} {
		if !editor[want] {
			t.Fatalf("crash-fix editor is missing %s", want)
		}
	}
	for _, forbidden := range []string{
		"Agent", "DebugRun", "GuestSSH", "GuestSFTP", "RoundEvaluate", "RoundDecision", "BuildOptions",
		"LoopMemory", "InspectFeedback", "ComparePayloads", "ElasticRuleSearch", "SignatureDivide",
		"TelemetryQuery", "Payloads", "Pipeline", "KnowledgeSearch", "KnowledgeRead",
		"KnowledgeStats", "KnowledgeList", "GitHistory",
	} {
		if editor[forbidden] {
			t.Fatalf("crash-fix editor has forbidden tool %s", forbidden)
		}
	}
}

func TestAfterRoundSkipsCandidateDebuggerForFinalPolicy(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	if err := db.SaveRound(ctx, RoundRecord{LoopID: "loop", Round: 1, Verdict: RoundVerdictEvaluated}); err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop", StoreRoot: t.TempDir(), DebuggerPolicy: debuggerPolicyFinal,
			Guest: &GuestSSHConfig{Host: "127.0.0.1", Port: 2222, User: "litterbox", ExcludePath: guestStageDir},
		},
		db: db,

		logf: func(logging.Class, string, ...any) {}, debugState: debugState{guest: &fakeGuestRunner{}},
	}
	e.setDebugTargets([]debugTarget{{CandidateID: 1, Name: "offline", Execution: executionOffline, Artifact: "/tmp/a"}})
	c := newCoordinator(e, scriptedProvider{answer: `{"cause":"unexpected"}`}, "scripted", "")
	if err := c.AfterRound(ctx); err != nil {
		t.Fatalf("afterRound: %v", err)
	}
	if c.LastDiagnosis != nil {
		t.Fatalf("final policy ran the candidate debugger: %+v", c.LastDiagnosis)
	}
	if len(e.takeDebugTargets()) != 0 {
		t.Fatal("targets were not cleared")
	}
}

// --- debugger_evidence_test.go ---
func TestDebuggerRejectsEDRKillWithoutPreventionEvidence(t *testing.T) {
	accessViolation := debugDiagnosis{
		Cause:            "payload started (PID 11376) but was killed at runtime by Elastic Defend with STATUS_ACCESS_VIOLATION before the agent could check in",
		EditorBrief:      "Elastic Defend terminates it at runtime with 0xC0000005; fix the selfload staging path",
		Evidence:         []string{"execution exit_code=-1073741819 (0xC0000005), exec_status=killed_by_edr; only a medium Process Termination followed by Deletion alert"},
		DebuggerEvidence: &debuggerEvidence{Kind: "edr_prevention", Tool: "powershell", Command: "Get-MpThreatDetection"},
	}
	err := validatePreventionDiagnosis(accessViolation, false)
	if err == nil || !strings.Contains(err.Error(), "prevention finding") {
		t.Fatalf("EDR attribution without prevention evidence = %v, want rejection", err)
	}

	crash := debugDiagnosis{
		Cause:            "payload started and crashed with STATUS_ACCESS_VIOLATION (0xC0000005); no EDR prevention alert",
		EditorBrief:      "fix the selfload staging crash",
		Evidence:         []string{"exit_code=-1073741819, only medium post-termination cleanup alert"},
		DebuggerEvidence: &debuggerEvidence{Kind: "crash_analysis", Tool: "cdb"},
	}
	if err := validatePreventionDiagnosis(crash, false); err != nil {
		t.Fatalf("crash diagnosis was rejected: %v", err)
	}

	if err := validatePreventionDiagnosis(accessViolation, true); err != nil {
		t.Fatalf("EDR attribution with prevention evidence was rejected: %v", err)
	}
}

func TestNarrativeRejectsUnobservedElasticRule(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	e := &evolver{db: db}
	ctx := t.Context()
	if err := e.validateNarrativeRuleClaims(ctx, "Elastic behavior rule 8fcf2b81 explains the RW to RX transition"); err == nil || !strings.Contains(err.Error(), "8fcf2b81") {
		t.Fatalf("catalog-only rule citation = %v, want rejection", err)
	}
	if _, err := db.SQL().ExecContext(ctx, `
		INSERT INTO payloads (id, payload_key, sha256, module, label, artifact_path, table_name)
		VALUES (1, 'sha256:abc', 'abc', 'loader_windows', 'test', '', 'payload_1');
		INSERT INTO traces (id, payload_id, run_id, source, artifact_sha256, captured_at)
		VALUES (1, 1, 'run', 'rededr', 'abc', 1);
		INSERT INTO findings (trace_pk, payload_id, stage, tool, severity, rule, indicator, detail, signal)
		VALUES (1, 1, 'edr', 'elastic', 'high', 'elastic/malware-prevention-alert', 'Malware Prevention Alert',
			'rule_id=behavior:8fcf2b81-8322-423b-a1b4-6bba722f599a risk=73', 'signal')`); err != nil {
		t.Fatal(err)
	}
	if err := e.validateNarrativeRuleClaims(ctx, "Elastic behavior rule 8fcf2b81 explains the RW to RX transition"); err != nil {
		t.Fatalf("observed rule citation was rejected: %v", err)
	}
}

func TestDebuggerRejectsSpeculativeCrashConclusion(t *testing.T) {
	command := `cdb -z C:\LitterBox\dump.dmp -c ".ecxr; !analyze -v; kb; lm; q"`
	diag := debugDiagnosis{
		Cause:             "payload started and crashed with STATUS_ACCESS_VIOLATION (0xC0000005)",
		Evidence:          []string{"edr_elastic_results.json reports exit_code -1073741819"},
		SourceFixRequired: true,
		EditorBrief:       "fix the selfload staging crash",
		DebuggerEvidence: &debuggerEvidence{
			Kind: "crash_analysis", Tool: "cdb", Command: command,
			DumpPath: `C:\LitterBox\dump.dmp`, ExceptionCode: "0xC0000005",
			FaultingModule: "ntdll.dll", Stack: []string{"ntdll!RtlUserThreadStart"},
		},
	}
	metadataOnly := []debuggerGuestExchange{{
		Command: `Get-Content C:\LitterBox\Results\run\edr_elastic_results.json`,
		Output:  `{"execution":{"exec_status":"killed_by_edr","exit_code":-1073741819}}`,
	}}
	if err := validateDebuggerEvidence(diag, metadataOnly, false); err == nil {
		t.Fatal("crash diagnosis without recorded cdb analysis was accepted")
	}
	noExec := debugDiagnosis{
		Cause:             "process never started",
		SourceFixRequired: true,
		DebuggerEvidence:  &debuggerEvidence{Kind: "no_process", Tool: "powershell", Command: "Start-Process candidate.exe -PassThru"},
	}
	if err := validateDebuggerEvidence(noExec, nil, false); err == nil {
		t.Fatal("source fix without any GuestSSH exec evidence was accepted")
	}
	analyzed := []debuggerGuestExchange{{
		Command: command,
		Output:  "ExceptionCode: c0000005\r\nFAULTING_IP:\r\nntdll!RtlUserThreadStart\r\nSTACK_TEXT:\r\nntdll!RtlUserThreadStart+0x21",
	}}
	if err := validateDebuggerEvidence(diag, analyzed, false); err != nil {
		t.Fatalf("structured crash diagnosis with cdb analysis was rejected: %v", err)
	}
	analysisOnlyCommand := `cdb -cf C:\LitterBox\emp-debug\cdbcmd3.txt C:\LitterBox\emp-debug\candidate.exe`
	analysisOnly := debugDiagnosis{
		Cause: "payload crashed with STATUS_ACCESS_VIOLATION", SourceFixRequired: true,
		DebuggerEvidence: &debuggerEvidence{
			Kind: "crash_analysis", Tool: "cdb", Command: analysisOnlyCommand,
			DumpPath: `C:\LitterBox\dump.dmp`, ExceptionCode: "0xC0000005",
			FaultingModule: "ntdll.dll", Stack: []string{"ntdll!RtlUserThreadStart"},
		},
	}
	withEarlierDump := []debuggerGuestExchange{
		{Command: `cdb -cf C:\LitterBox\emp-debug\dumpcmd.txt`, Output: `Dump written to C:\LitterBox\dump.dmp`},
		{Command: analysisOnlyCommand, Output: "ExceptionCode: c0000005\r\nFAULTING_IP:\r\nntdll!RtlUserThreadStart"},
	}
	if err := validateDebuggerEvidence(analysisOnly, withEarlierDump, false); err != nil {
		t.Fatalf("dump_path captured in an earlier exchange was rejected: %v", err)
	}
	if err := validateDebuggerEvidence(debugDiagnosis{
		Cause: "the payload was killed by EDR", DebuggerEvidence: &debuggerEvidence{
			Kind: "edr_prevention", Tool: "powershell", Command: "Get-MpThreatDetection",
		},
	}, []debuggerGuestExchange{{Command: "Get-MpThreatDetection", Output: "{}"}}, false); err == nil {
		t.Fatal("edr_prevention diagnosis without observed prevention finding was accepted")
	}
}

func TestParseDebugDiagnosisStructuredEvidence(t *testing.T) {
	diag, err := parseDebugDiagnosis(`{"cause":"payload crashed","debugger_evidence":{"kind":"crash_analysis","tool":"cdb","command":"cdb -z C:\\dump.dmp -c \".ecxr; !analyze -v\"","dump_path":"C:\\dump.dmp","exception_code":"0xC0000005","faulting_module":"ntdll.dll","stack":["ntdll!RtlUserThreadStart"]},"source_fix_required":true}`)
	if err != nil {
		t.Fatal(err)
	}
	if diag.DebuggerEvidence == nil || diag.DebuggerEvidence.Kind != "crash_analysis" ||
		diag.DebuggerEvidence.ExceptionCode != "0xC0000005" ||
		diag.DebuggerEvidence.FaultingModule != "ntdll.dll" ||
		len(diag.DebuggerEvidence.Stack) != 1 {
		t.Fatalf("debugger_evidence = %+v", diag.DebuggerEvidence)
	}
}

func TestDebuggerHookRecordsGuestExecEvidence(t *testing.T) {
	e := &evolver{logf: func(logging.Class, string, ...any) {}}
	hooks := e.hooksFor(roleDebugger)
	hooks.PostToolUse(t.Context(), toolGuestSSH,
		[]byte(`{"action":"exec","command":"cdb -z C:\\LitterBox\\dump.dmp -c \".ecxr; !analyze -v\""}`),
		[]byte(`{"exit_code":0,"stdout":"ExceptionCode: c0000005\r\nFAULTING_IP:\r\ntest!main"}`), false)
	evidence := e.debuggerGuestEvidenceSnapshot()
	if len(evidence) != 1 || !strings.Contains(evidence[0].Command, "cdb -z") || !strings.Contains(evidence[0].Output, "c0000005") {
		t.Fatalf("recorded debugger evidence = %+v", evidence)
	}
}

func TestDebuggerRejectsUnobservedCatalogRule(t *testing.T) {
	cleanup := Finding{
		Stage: StageEDR, Severity: "medium", Signal: "baseline",
		Rule:   "elastic/process-termination-followed-by-deletion",
		Detail: "rule_id=some-other-rule",
	}
	catalogOnly := debugDiagnosis{
		Cause:    "process crashed with STATUS_ACCESS_VIOLATION",
		Evidence: []string{"Elastic rule behavior:8fcf2b81 explains the RW to RX transition"},
	}
	err := validateDiagnosisRuleCitations(catalogOnly, []Finding{cleanup})
	if err == nil || !strings.Contains(err.Error(), "8fcf2b81") {
		t.Fatalf("unobserved catalog rule = %v, want rejection", err)
	}

	observed := cleanup
	observed.Detail = "rule_id=behavior:8fcf2b81-8322-423b-a1b4-6bba722f599a risk=73"
	if err := validateDiagnosisRuleCitations(catalogOnly, []Finding{observed}); err != nil {
		t.Fatalf("observed rule was rejected: %v", err)
	}
}

// --- debugger_fix_test.go ---
type debugFixGuest struct {
	*fakeGuestRunner
	runs []string
}

func (g *debugFixGuest) DebugRun(_ context.Context, localPath string) (GuestDebugRun, error) {
	g.runs = append(g.runs, localPath)
	return GuestDebugRun{
		Artifact:  localPath,
		GuestPath: `C:\staging\payload.exe`,
		SHA256:    "abc",
		Command:   `Start-Process payload`,
		Started:   true,
		Exited:    false,
		ExitCode:  0,
	}, nil
}

func TestDebuggerFixesCrashWithEditorSubagentAndDebugRun(t *testing.T) {
	ctx := context.Background()
	moduleDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(moduleDir, "config.json"), []byte(`[{"name":"mod","platform":"windows","agent_config":{"type":"coff"},"parameters":[]}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(moduleDir, "a.c"), []byte("broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := db.SaveRound(ctx, RoundRecord{LoopID: "loop", Round: 1, Verdict: RoundVerdictEvaluated}); err != nil {
		t.Fatal(err)
	}
	artifactPath := filepath.Join(t.TempDir(), "rebuilt.bin")
	build := func(_ string, _ map[string]string) (string, error) {
		body := []byte("fixed payload")
		if err := os.WriteFile(artifactPath, body, 0o600); err != nil {
			return "", err
		}
		return fmt.Sprintf("%s%s (%d bytes)\n", generatedPayloadMarker, artifactPath, len(body)), nil
	}
	roots, err := newSourceRoots("mod", sourceRoot{Name: "mod", Dir: moduleDir, Writable: true})
	if err != nil {
		t.Fatal(err)
	}
	guest := &debugFixGuest{fakeGuestRunner: &fakeGuestRunner{}}
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop", Module: "mod", ModuleDir: moduleDir, Platform: platformWindows,
			StoreRoot: t.TempDir(), Iterations: 5, Turns: 12, EditorTurns: 12, DebuggerTurns: 12,
			DebuggerPolicy: debuggerPolicyCandidate, RetryBase: time.Millisecond,
			ToolIdleTimeout: time.Hour, SessionTimeout: time.Hour,
			Build: build,
			Guest: &GuestSSHConfig{Host: "127.0.0.1", Port: 2222, User: "sandbox", ExcludePath: guestStageDir},
		},
		db: db, roots: roots,
		logf: func(_ logging.Class, format string, args ...any) { t.Logf(format, args...) }, debugState: debugState{guest: guest},
	}
	e.setDebugTargets([]debugTarget{{
		CandidateID: 7, Name: "candidate", Traits: []string{"t"},
		Execution: executionOffline, Verdict: string(CandidateVerdictRejected),
		TracePK: 42, Artifact: "/work/original.bin", ArtifactSHA: "orig",
	}})
	provider := &roleScriptProvider{scripts: map[string][]llm.Message{
		"debugger": {
			toolUseMessage("guest-1", toolGuestSSH, map[string]any{
				"action": "exec", "command": "Get-Process payload",
			}),
			toolUseMessage("agent-1", toolAgent, map[string]any{
				"agent_type": "editor", "prompt": "fix the payload crash",
			}),
			toolUseMessage("run-1", toolDebugRun, map[string]any{}),
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(
				`{"cause":"payload crashed before check-in","evidence":["Get-Process returned no live payload"],"debugger_evidence":{"kind":"no_process","tool":"powershell","command":"Get-Process payload"},"guest_actions":[],"agent_online_after":false,"source_fix_required":true,"editor_brief":"applied fix: corrected the crash in the payload source and rebuilt; DebugRun verified the sample starts","confidence":"high"}`,
			)}},
		},
		"editor": {
			toolUseMessage("edit-1", toolSourceWrite, map[string]any{
				"file": filepath.Join(moduleDir, "a.c"), "content": "fixed\n", "reason": "fix crash",
			}),
			toolUseMessage("build-1", toolBuildPayload, map[string]any{}),
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(
				`{"summary":"fixed the crash","files":["a.c"],"artifact":"rebuilt.bin","prediction":"DebugRun should start the sample"}`,
			)}},
		},
	}}
	c := newCoordinator(e, provider, "scripted", "")
	if err := c.AfterRound(ctx); err != nil {
		t.Fatalf("afterRound: %v", err)
	}
	if c.LastDiagnosis == nil || !c.LastDiagnosis.SourceFixRequired {
		t.Fatalf("diagnosis = %+v, want a verified source-fix diagnosis; note=%q guest_cmds=%v runs=%v edits=%d builds=%d verified=%v", c.LastDiagnosis, c.PlannerNote, guest.commands, guest.runs, e.debuggerSourceEdits.Load(), e.debuggerBuilds.Load(), e.debuggerRunVerified.Load())
	}
	if !strings.Contains(c.PlannerNote, "applied and verified the source crash fix") {
		t.Fatalf("planner note did not report the debugger-owned fix: %q", c.PlannerNote)
	}
	if content, err := os.ReadFile(filepath.Join(moduleDir, "a.c")); err != nil || string(content) != "fixed\n" {
		t.Fatalf("source after debugger fix = %q err=%v", content, err)
	}
	if len(guest.runs) != 1 || guest.runs[0] != artifactPath {
		t.Fatalf("DebugRun artifact = %v, want rebuilt %s", guest.runs, artifactPath)
	}
	if !guest.excluded {
		t.Fatal("debugger did not prepare guest exclusion")
	}
	if targets := e.takeDebugTargets(); len(targets) != 0 {
		t.Fatalf("targets were not consumed: %+v", targets)
	}
}

func TestAdoptDebugFixAdvancesChampionCommit(t *testing.T) {
	ctx := context.Background()
	rec, root := newTraitTestRecorder(t)
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	head, err := rec.ResolveCommit(root, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetChampion(ctx, ChampionState{
		LoopID: "loop", CommitSHA: head.String(), Measured: true, Score: 0.5,
		ScoreModel: "m", Execution: executionBlocked, Traits: []string{"a"},
	}); err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg:   EvolveConfig{LoopID: "loop", Module: "mod", ModuleDir: root.Dir, StoreRoot: t.TempDir()},
		db:    db,
		git:   rec,
		roots: &sourceRoots{Names: []string{root.Name}, Roots: map[string]sourceRoot{root.Name: root}},
		logf:  func(logging.Class, string, ...any) {},
	}
	writeTraitFile(t, root.Dir, "a.c", "fixed\n")
	if err := e.adoptDebugFix(ctx, "staging crash"); err != nil {
		t.Fatalf("adoptDebugFix: %v", err)
	}
	champion, ok, err := db.Champion(ctx, "loop")
	if err != nil || !ok {
		t.Fatalf("champion = %+v ok=%v err=%v", champion, ok, err)
	}
	if champion.CommitSHA == head.String() || champion.Measured || champion.Score != 0 {
		t.Fatalf("champion did not adopt an unmeasured fix commit: %+v (old %s)", champion, head.String())
	}
	live := t.TempDir()
	if err := rec.MaterializeCommit(ctx, root, champion.CommitSHA, live); err != nil {
		t.Fatal(err)
	}
	if body, err := os.ReadFile(filepath.Join(live, "a.c")); err != nil || string(body) != "fixed\n" {
		t.Fatalf("committed fix tree = %q err=%v", body, err)
	}
}

func TestDebuggerRejectsSourceFixClaimWithoutEditorAndDebugRun(t *testing.T) {
	ctx := context.Background()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := db.SaveRound(ctx, RoundRecord{LoopID: "loop", Round: 1, Verdict: RoundVerdictEvaluated}); err != nil {
		t.Fatal(err)
	}
	guest := &fakeGuestRunner{}
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop", StoreRoot: t.TempDir(), DebuggerPolicy: debuggerPolicyCandidate,
			RetryBase: time.Millisecond,
			Guest:     &GuestSSHConfig{Host: "127.0.0.1", Port: 2222, User: "sandbox", ExcludePath: guestStageDir},
		},
		db:   db,
		logf: func(logging.Class, string, ...any) {}, debugState: debugState{guest: guest},
	}
	e.setDebugTargets([]debugTarget{{
		CandidateID: 3, Name: "offline", Execution: executionOffline, Artifact: "/work/candidate.bin",
	}})
	command := "Get-Process payload"
	provider := &roleScriptProvider{scripts: map[string][]llm.Message{
		"debugger": {
			toolUseMessage("guest-1", toolGuestSSH, map[string]any{"action": "exec", "command": command}),
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(
				`{"cause":"payload crashed","evidence":["no process"],"debugger_evidence":{"kind":"no_process","tool":"powershell","command":"` + command + `"},"guest_actions":[],"agent_online_after":false,"source_fix_required":true,"editor_brief":"fix the crash","confidence":"medium"}`,
			)}},
		},
	}}
	c := newCoordinator(e, provider, "scripted", "")
	if err := c.AfterRound(ctx); err != nil {
		t.Fatalf("afterRound: %v", err)
	}
	if c.LastDiagnosis != nil {
		t.Fatalf("unsupported source_fix_required claim was accepted: %+v", c.LastDiagnosis)
	}
	if !strings.Contains(c.PlannerNote, "candidate debugger failed") {
		t.Fatalf("planner note did not report the rejected debugger answer: %q", c.PlannerNote)
	}
}

// --- infra_retry_test.go ---
func TestSandboxHTTPConflictIsInfrastructureFailure(t *testing.T) {
	if !isSandboxInfrastructureError(&SandboxHTTPError{
		Method: http.MethodPost, Path: "/analyze/edr/elastic/abc", Status: http.StatusConflict,
		Body: "lock/acquire returned 409",
	}) {
		t.Fatal("sandbox HTTP 409 lock contention was not classified as infrastructure")
	}
	if isSandboxInfrastructureError(&SandboxHTTPError{Status: http.StatusBadRequest, Body: "bad artifact"}) {
		t.Fatal("sandbox HTTP 400 validation failure was classified as infrastructure")
	}
	if isSandboxInfrastructureError(errors.New("source path missing")) {
		t.Fatal("non-sandbox error was classified as infrastructure")
	}
}

func TestStageDeadlineIsNotSandboxInfrastructureFailure(t *testing.T) {
	deadline := fmt.Errorf("sandbox POST /analyze/dynamic: %w", &url.Error{
		Op: "Post", URL: "http://sandbox/analyze/dynamic", Err: context.DeadlineExceeded,
	})
	if isSandboxInfrastructureError(deadline) {
		t.Fatal("a per-stage analysis deadline was classified as sandbox infrastructure")
	}
	if !isInfrastructureFailure(context.DeadlineExceeded) {
		t.Fatal("a worker session deadline was not classified as retryable infrastructure")
	}
}

func TestRetrySandboxOperationUntilHealthy(t *testing.T) {
	e := &evolver{
		cfg:  EvolveConfig{RetryBase: time.Millisecond},
		logf: func(logging.Class, string, ...any) {},
	}
	attempts := 0
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	err := e.retrySandboxOperation(ctx, "measure candidate test", func() error {
		attempts++
		if attempts < 3 {
			return &SandboxHTTPError{
				Method: http.MethodPost, Path: "/analyze/edr/elastic/test",
				Status: http.StatusConflict, Body: "Resource is already in use",
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("retrySandboxOperation returned %v after sandbox recovered", err)
	}
	if attempts != 3 {
		t.Fatalf("attempts = %d, want the candidate measured again after 2 infrastructure failures", attempts)
	}
}

func TestRetrySandboxOperationStopsOnLoopCancellation(t *testing.T) {
	e := &evolver{
		cfg:  EvolveConfig{RetryBase: time.Millisecond},
		logf: func(logging.Class, string, ...any) {},
	}
	ctx, cancel := context.WithCancel(t.Context())
	attempts := 0
	err := e.retrySandboxOperation(ctx, "measure candidate test", func() error {
		attempts++
		if attempts >= 2 {
			cancel()
		}
		return &SandboxHTTPError{
			Method: http.MethodPost, Path: "/analyze/edr/elastic/test",
			Status: http.StatusServiceUnavailable, Body: "sandbox restarting",
		}
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("retry error = %v, want context.Canceled when the loop stops", err)
	}
	if attempts != 2 {
		t.Fatalf("attempts = %d, want the loop to stop after cancellation", attempts)
	}
}

// --- audit_fixes_test.go ---
func TestExecutionRequiresVerifiedHighAndPromotionFixes(t *testing.T) {
	ctx := t.Context()

	// Verified champion with High=true must not accumulate offline traits into Requires.
	verifiedHigh := ChampionState{
		Traits:    []string{"base-trait"},
		Execution: executionVerified,
		High:      true,
	}
	roundRes := RoundResult{Candidates: []CandidateResult{
		{
			Candidate: Candidate{State: CandidateStateEvaluated, TraitNames: []string{"crashing-trait"}},
			Execution: executionOffline,
		},
	}}
	if got := executionRequires(verifiedHigh, roundRes); len(got) != 0 {
		t.Fatalf("executionRequires on verified high champion = %v, want empty", got)
	}

	// executionRequires filters out DetectionHigh candidates and keeps only the smallest enabler set.
	blocked := ChampionState{Execution: executionBlocked, High: true}
	mixed := RoundResult{Candidates: []CandidateResult{
		{
			Candidate:     Candidate{State: CandidateStateEvaluated, TraitNames: []string{"high-alert-trait"}},
			Execution:     executionOffline,
			DetectionHigh: true,
		},
		{
			Candidate: Candidate{State: CandidateStateEvaluated, TraitNames: []string{"unscored-crash"}},
			Execution: executionOffline,
		},
		{
			Candidate: Candidate{State: CandidateStateEvaluated, TraitNames: []string{"gate-a", "gate-b"}},
			Execution: executionOffline, Summary: replicateSummary{N: 1}, ScoreModel: "endpointpe-v4-model",
		},
		{
			Candidate: Candidate{State: CandidateStateEvaluated, TraitNames: []string{"gate-small"}},
			Execution: executionOffline, Summary: replicateSummary{N: 1}, ScoreModel: "endpointpe-v4-model",
		},
	}}
	if got := executionRequires(blocked, mixed); strings.Join(got, ",") != "gate-small" {
		t.Fatalf("executionRequires = %v, want [gate-small]", got)
	}

	// ExecutionEnablerTraits skips traitless candidates (baseline / build-options).
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	const loopID = "loop-enabler-filter"
	enablerID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Name: "gate-enabler", Round: 1, BaseCommit: "base",
		TraitNames: []string{"gate-enabler"}, State: CandidateStateEvaluated,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: enablerID, Replicate: 0, Model: "endpointpe-v4-model", Score: 0.2,
		Execution: executionOffline, DetectionHigh: false,
	}); err != nil {
		t.Fatal(err)
	}
	crashID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Name: "unmeasured-crash", Round: 3, BaseCommit: "base",
		TraitNames: []string{"crash-only"}, State: CandidateStateEvaluated,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: crashID, Replicate: 0, Execution: executionOffline, DetectionHigh: false,
	}); err != nil {
		t.Fatal(err)
	}
	baselineID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Name: buildOptionsCandidateName, Round: 2, BaseCommit: "base",
		TraitNames: nil, State: CandidateStateEvaluated,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: baselineID, Replicate: 0, Execution: executionOffline, DetectionHigh: false,
	}); err != nil {
		t.Fatal(err)
	}
	enablers, err := db.ExecutionEnablerTraits(ctx, loopID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(enablers, ",") != "gate-enabler" {
		t.Fatalf("ExecutionEnablerTraits = %v, want [gate-enabler]", enablers)
	}

	// backfillChampionRequires does not activate on verified champion with High=true.
	e := &evolver{cfg: EvolveConfig{LoopID: loopID}, db: db, logf: func(logging.Class, string, ...any) {}}
	backfilled, err := e.backfillChampionRequires(ctx, ChampionState{
		LoopID: loopID, CommitSHA: "base", Execution: executionVerified, High: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(backfilled.Requires) != 0 {
		t.Fatalf("backfillChampionRequires on verified high champion = %v, want empty", backfilled.Requires)
	}
}

func TestPromotionClearsRequiresAndAllowsVerifiedSupersede(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-promote-requires"
	engine, db, rec, root := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			if candidate.Name == "fixB" {
				return CandidateEvaluation{Execution: executionOffline}, nil
			}
			return CandidateEvaluation{
				Model: "endpointpe-v4-model", Score: 0.40, Execution: executionVerified, Verified: true,
			}, nil
		})
	defer func() { _ = db.Close() }()
	base := roundTestTraitBase(t, db, loopID)
	commitTestTrait(t, ctx, rec, root, db, loopID, base, "fixB", "b.c", "b1\n")

	// Champion is blocked with a stale prerequisite "old-gate".
	// Candidate "alpha" achieves executionVerified without "old-gate", while "fixB" is offline.
	champion := ChampionState{
		LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.90,
		ScoreModel: "endpointpe-v4-model", Execution: executionBlocked, High: true,
		Requires: []string{"old-gate"},
	}
	result, err := engine.Run(ctx, champion, []plannedCandidate{
		{Name: "alpha", Traits: []string{"alpha"}},
		{Name: "fixB", Traits: []string{"fixB"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	alphaCand := findTestCandidate(t, result, "alpha")
	state, err := engine.ApplyDecision(ctx, result, RoundDecision{
		Champion:  alphaCand.Candidate.ID,
		Keep:      []string{"alpha"},
		Drop:      []string{"fixB"},
		Rationale: "alpha verified directly",
	})
	if err != nil {
		t.Fatalf("verified candidate superseding stale Requires was rejected: %v", err)
	}
	if len(state.Requires) != 0 {
		t.Fatalf("promoted verified champion Requires = %v, want empty (must not leak fixB or old-gate)", state.Requires)
	}
}

func TestMultiTraitRequiresGeneratesRequiredTuples(t *testing.T) {
	champion := ChampionState{Requires: []string{"gate1", "gate2"}}
	specs := applyChampionRequires(champion, []traitSpec{
		{Name: "gate1", Files: []string{"g1.c"}},
		{Name: "gate2", Files: []string{"g2.c"}},
		{Name: "runtime", Files: []string{"r.c"}},
	})
	traits := []Trait{{Name: "gate1"}, {Name: "gate2"}, {Name: "runtime"}}
	planned, failure, ok := planRoundEvaluateCandidates(traits, specs, nil)
	if !ok {
		t.Fatalf("multi-trait requires planning deadlocked: %s", failure.Flatten())
	}
	names := make([]string, 0, len(planned))
	for _, plan := range planned {
		names = append(names, plan.Name)
	}
	if strings.Join(names, ",") != "gate1+gate2,gate1+gate2+runtime" {
		t.Fatalf("planned = %v, want [gate1+gate2 gate1+gate2+runtime]", names)
	}
}

func TestDebuggerJSONGuestOutputDirectRunRetryAndFinalVerification(t *testing.T) {
	ctx := t.Context()
	e := &evolver{logf: func(logging.Class, string, ...any) {}}
	hooks := e.hooksFor(roleDebugger)

	// Failed GuestSSH call must not be recorded.
	hooks.PostToolUse(ctx, toolGuestSSH,
		[]byte(`{"action":"exec","command":"cdb -z C:\\LitterBox\\dump.dmp"}`),
		[]byte(`ssh connection refused`), true)
	if got := e.debuggerGuestEvidenceSnapshot(); len(got) != 0 {
		t.Fatalf("failed GuestSSH call was recorded: %+v", got)
	}

	// Escaped Windows path in GuestSSH JSON stdout must unmarshal so dump_path matches.
	dumpOut, _ := json.Marshal(GuestExecResult{
		ExitCode: 0,
		Stdout:   `Dump written to C:\LitterBox\dump.dmp`,
	})
	hooks.PostToolUse(ctx, toolGuestSSH,
		[]byte(`{"action":"exec","command":"procdump -ma -e candidate.exe"}`),
		dumpOut, false)

	// First cdb run empty, second retry succeeds -> newest matching exchange should validate.
	emptyOut, _ := json.Marshal(GuestExecResult{ExitCode: 0, Stdout: ""})
	goodOut, _ := json.Marshal(GuestExecResult{
		ExitCode: 0,
		Stdout:   "ExceptionCode: c0000005\r\nFAULTING_IP:\r\nntdll!RtlUserThreadStart\r\nntdll!RtlUserThreadStart+0x21",
	})
	cdbCmd := `cdb -cf C:\LitterBox\script.txt C:\LitterBox\candidate.exe`
	cdbInput, _ := json.Marshal(map[string]string{"action": "exec", "command": cdbCmd})
	hooks.PostToolUse(ctx, toolGuestSSH, cdbInput, emptyOut, false)
	hooks.PostToolUse(ctx, toolGuestSSH, cdbInput, goodOut, false)

	// Crash analysis with dump_path from JSON stdout + retried command succeeds.
	diagWithDump := debugDiagnosis{
		Cause:             "access violation",
		SourceFixRequired: true,
		DebuggerEvidence: &debuggerEvidence{
			Kind:           debuggerEvidenceCrash,
			Tool:           "cdb",
			Command:        cdbCmd,
			DumpPath:       `C:\LitterBox\dump.dmp`,
			ExceptionCode:  "0xC0000005",
			FaultingModule: "ntdll.dll",
			Stack:          []string{"ntdll!RtlUserThreadStart"},
		},
	}
	if err := validateDebuggerEvidence(diagWithDump, e.debuggerGuestEvidenceSnapshot(), false); err != nil {
		t.Fatalf("valid JSON-escaped dump_path + retried exchange was rejected: %v", err)
	}

	// Direct debugger run without dump_path (no -z flag) is allowed.
	diagDirect := diagWithDump
	directEv := *diagWithDump.DebuggerEvidence
	directEv.DumpPath = ""
	diagDirect.DebuggerEvidence = &directEv
	if err := validateDebuggerEvidence(diagDirect, e.debuggerGuestEvidenceSnapshot(), false); err != nil {
		t.Fatalf("direct debugger run without dump_path was rejected: %v", err)
	}

	// Using -z without dump_path is still rejected.
	diagMinusZ := diagWithDump
	minusZEv := *diagWithDump.DebuggerEvidence
	minusZEv.Command = `cdb -z C:\LitterBox\dump.dmp -c "kb; q"`
	minusZEv.DumpPath = ""
	diagMinusZ.DebuggerEvidence = &minusZEv
	if err := validateDebuggerEvidence(diagMinusZ, e.debuggerGuestEvidenceSnapshot(), false); err == nil {
		t.Fatal("cdb -z without dump_path was accepted")
	}

	// Final verification (len(req.Targets) == 0) loads findings from the loop's latest trace.
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	const loopID = "loop-final-debug"
	if _, err := db.SQL().ExecContext(ctx, `
		INSERT INTO payloads (id, payload_key, sha256, module, label, artifact_path, table_name)
		VALUES (1, 'sha256:aaa', 'aaa', 'loader_windows', 'test', '', 'payload_1');
		INSERT INTO traces (id, payload_id, run_id, source, artifact_sha256, captured_at, findings_computed)
		VALUES (10, 1, 'run1', 'rededr', 'aaa', 1, 1);
		INSERT INTO findings (trace_pk, payload_id, stage, tool, severity, rule, indicator, detail, signal)
		VALUES (10, 1, 'edr', 'elastic', 'high', 'elastic/malware-prevention-alert', 'Malware Prevention Alert',
			'rule_id=8fcf2b81 blocked_by_av=true', 'signal')`); err != nil {
		t.Fatal(err)
	}
	candID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Name: "cand", Round: 1, BaseCommit: "base", State: CandidateStateEvaluated,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: candID, Replicate: 0, TracePK: 10, Execution: executionBlocked, DetectionHigh: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetChampion(ctx, ChampionState{LoopID: loopID, CommitSHA: "base", Candidate: candID}); err != nil {
		t.Fatal(err)
	}
	coord := &coordinator{e: &evolver{
		cfg:  EvolveConfig{LoopID: loopID},
		db:   db,
		logf: func(logging.Class, string, ...any) {},
	}}
	coord.e.recordDebuggerGuestExchange("Get-MpThreatDetection", `{"exit_code":0,"stdout":"threat"}`)
	finalDiag := debugDiagnosis{
		Cause:    "EDR blocked payload under rule_id=8fcf2b81",
		Evidence: []string{"rule_id=8fcf2b81"},
		DebuggerEvidence: &debuggerEvidence{
			Kind: debuggerEvidenceEDR, Tool: "powershell", Command: "Get-MpThreatDetection",
		},
	}
	if err := coord.ValidateDebugDiagnosis(ctx, debugRequest{Trigger: "final payload verification"}, finalDiag); err != nil {
		t.Fatalf("final verification edr_prevention diagnosis was rejected: %v", err)
	}

	// Prompts/settlements include debugger_evidence.
	if !strings.Contains(linuxDebuggerSystemPrompt, "debugger_evidence") {
		t.Fatal("linuxDebuggerSystemPrompt omits debugger_evidence")
	}
	if msg := e.evolveRolesRequiredAnswer(ctx, roleDebugger, nil); !strings.Contains(msg, "debugger_evidence") {
		t.Fatalf("evolveRolesRequiredAnswer(roleDebugger) = %q, want debugger_evidence", msg)
	}
	if settle := coord.SettlementFor(roleDebugger); settle == nil || !strings.Contains(settle.Prompt, "debugger_evidence") {
		t.Fatalf("settlementFor(roleDebugger) = %+v, want debugger_evidence", settle)
	}
}

func TestRuleObservedScopedToLoopAndUnderscorePattern(t *testing.T) {
	ctx := t.Context()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.SQL().ExecContext(ctx, `
		INSERT INTO payloads (id, payload_key, sha256, module, label, artifact_path, table_name)
		VALUES (1, 'sha256:aaa', 'aaa', 'loader_windows', 'test', '', 'payload_1');
		INSERT INTO traces (id, payload_id, run_id, source, artifact_sha256, captured_at)
		VALUES (1, 1, 'run1', 'rededr', 'aaa', 1);
		INSERT INTO findings (trace_pk, payload_id, stage, tool, severity, rule, indicator, detail, signal)
		VALUES (1, 1, 'edr', 'elastic', 'high', 'elastic/malware-prevention-alert', 'Alert',
			'rule_id=deadbeef risk=73', 'signal')`); err != nil {
		t.Fatal(err)
	}
	candID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: "loop-a", Name: "c1", Round: 1, BaseCommit: "base", State: CandidateStateEvaluated,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: candID, Replicate: 0, TracePK: 1, Execution: executionBlocked,
	}); err != nil {
		t.Fatal(err)
	}

	// rule_id=<hex> must be detected by citedElasticRulePattern.
	loopA := &evolver{db: db, cfg: EvolveConfig{LoopID: "loop-a"}}
	loopB := &evolver{db: db, cfg: EvolveConfig{LoopID: "loop-b"}}
	if err := loopA.validateNarrativeRuleClaims(ctx, "Blocked by rule_id=deadbeef"); err != nil {
		t.Fatalf("loop-a rejected its own observed rule_id=deadbeef: %v", err)
	}
	if err := loopB.validateNarrativeRuleClaims(ctx, "Blocked by rule_id=deadbeef"); err == nil {
		t.Fatal("loop-b accepted rule_id=deadbeef observed only in loop-a")
	}
	if err := loopA.validateNarrativeRuleClaims(ctx, "Blocked by rule_id=12345678"); err == nil {
		t.Fatal("loop-a accepted unobserved rule_id=12345678")
	}
	// LIKE wildcards must be escaped.
	observed, err := db.RuleObserved(ctx, "loop-a", "%")
	if err != nil {
		t.Fatal(err)
	}
	if observed {
		t.Fatal("RuleObserved matched unescaped LIKE wildcard '%'")
	}
}

func TestRoundEvaluateSchemaAndLinuxEditorBuildOptions(t *testing.T) {
	schema := roundEvaluateSchema()
	if req, ok := schema["required"]; ok {
		t.Fatalf("roundEvaluateSchema has required=%v, want traits optional for build-option-only rounds", req)
	}
	if strings.Contains(linuxEditorSystemPrompt, "cannot be composed or scored") {
		t.Fatal("linuxEditorSystemPrompt still claims build-option changes cannot be scored")
	}
}

func TestOperatorPromptLostWakeupToolGateAndDebuggerBudget(t *testing.T) {
	queue := NewOperatorPromptQueue()
	if _, err := queue.Add("change direction now"); err != nil {
		t.Fatal(err)
	}
	// Simulate an earlier watcher consuming Wake() and exiting without draining.
	<-queue.Wake()

	e := &evolver{
		operatorPrompts: queue,
		logf:            func(logging.Class, string, ...any) {},
	}
	coord := &coordinator{e: e}
	done := make(chan struct{})
	defer close(done)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	promptsCh, watchDone := coord.InterruptOnOperatorPrompt(done, cancel)
	select {
	case <-watchDone:
	case <-time.After(2 * time.Second):
		t.Fatal("interruptOnOperatorPrompt blocked indefinitely after Wake() was already consumed")
	}
	select {
	case msg := <-promptsCh:
		if !strings.Contains(msg, "change direction now") {
			t.Fatalf("prompt = %q, want operator instruction", msg)
		}
	default:
		t.Fatal("interruptOnOperatorPrompt did not deliver queued prompt")
	}
	if ctx.Err() == nil {
		t.Fatal("interruptOnOperatorPrompt did not cancel session context")
	}
	// Tool gate must block new tool starts once operatorInterrupt is set.
	if res, blocked := e.evolveRolesDeadlineBlock(roleEditor, toolRoundEvaluate); !blocked || res.Decision != "block" {
		t.Fatalf("PreToolUse after operatorInterrupt = (%+v, %v), want blocked", res, blocked)
	}

	// Verify operator redirects do not burn debugger provider-error attempts.
	// 2 operator redirects followed by 2 provider errors must still allow the 3rd attempt to succeed.
	e2 := &evolver{
		cfg:             EvolveConfig{LoopID: "loop-op-budget", DebuggerTimeout: 5 * time.Second, RetryBase: time.Millisecond},
		operatorPrompts: NewOperatorPromptQueue(),
		logf:            func(logging.Class, string, ...any) {},
	}
	var calls int
	provider := &scriptedProviderFunc{fn: func(ctx context.Context, _ llm.CompletionRequest) ([]llm.StreamEvent, error) {
		calls++
		switch calls {
		case 1, 2:
			_, _ = e2.operatorPrompts.Add("redirect")
			<-ctx.Done()
			return nil, ctx.Err()
		case 3, 4:
			return nil, errors.New("transient provider error")
		default:
			return []llm.StreamEvent{
				{Type: llm.SEMessageStart},
				{Type: llm.SETextDelta, Text: `{"cause":"ok","debugger_evidence":{"kind":"guest_inspection","tool":"bash","command":"ls"}}`},
				{Type: llm.SEMessageDelta, StopReason: "end_turn"},
				{Type: llm.SEMessageStop},
			}, nil
		}
	}}
	coord2 := newCoordinator(e2, provider, "test-model", "")
	text, err := coord2.RunSession(t.Context(), roleDebugger, "start", func(string) string { return "resume" })
	if err != nil {
		t.Fatalf("debugger failed after operator redirects + 2 provider errors: %v", err)
	}
	if !strings.Contains(text, `"cause":"ok"`) {
		t.Fatalf("debugger text = %q, want final JSON", text)
	}
}

type scriptedProviderFunc struct {
	fn func(ctx context.Context, req llm.CompletionRequest) ([]llm.StreamEvent, error)
}

func (s *scriptedProviderFunc) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		events, err := s.fn(ctx, req)
		if err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		for _, ev := range events {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

func (s *scriptedProviderFunc) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, nil
}

func TestFilterKnownBadCandidatesScopingAndGeneratedSkip(t *testing.T) {
	ctx := t.Context()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	// Loss on another module (stager_linux) and loss on pe-shape vs 2 wins on loader.
	if _, err := db.SQL().ExecContext(ctx, `
		INSERT INTO loop_memory_combinations (mechanism, module, traits, wins, losses, updated_at)
		VALUES
			('pe-shape', 'stager_linux', '["a","b"]', 0, 2, 10),
			('pe-shape', 'loader_windows', '["c","d"]', 0, 1, 20),
			('loader', 'loader_windows', '["c","d"]', 2, 0, 30),
			('loader', 'loader_windows', '["x","y"]', 0, 2, 40)`); err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg:  EvolveConfig{LoopID: "loop-kb", Module: "loader_windows"},
		db:   db,
		logf: func(logging.Class, string, ...any) {},
	}
	e.setRoundMechanism("loader")

	// [a, b] lost only on stager_linux -> allowed on loader_windows.
	// [c, d] won on loader -> allowed.
	// [x, y] lost on loader_windows/loader -> skipped when generated, rejected when explicit.
	plans := []plannedCandidate{
		{Name: "a+b", Traits: []string{"a", "b"}},
		{Name: "c+d", Traits: []string{"c", "d"}},
		{Name: "x+y", Traits: []string{"x", "y"}},
	}
	kept, err := e.filterKnownBadCandidates(ctx, plans, true)
	if err != nil {
		t.Fatalf("generated filter rejected whole round: %v", err)
	}
	if len(kept) != 2 || kept[0].Name != "a+b" || kept[1].Name != "c+d" {
		t.Fatalf("kept = %+v, want [a+b c+d]", kept)
	}
	if _, err := e.filterKnownBadCandidates(ctx, plans, false); err == nil {
		t.Fatal("explicit known-bad candidate x+y was accepted")
	}
	// Without mechanism set, net SUM(wins)=2 > SUM(losses)=1 for [c, d] -> still allowed.
	e.setRoundMechanism("")
	if _, err := e.filterKnownBadCandidates(ctx, []plannedCandidate{{Name: "c+d", Traits: []string{"c", "d"}}}, false); err != nil {
		t.Fatalf("stale loss overrode newer wins for c+d: %v", err)
	}

	if _, err := db.SQL().ExecContext(ctx, `
		INSERT INTO loop_memory_techniques (mechanism, name, score_model, module, wins, losses, last_loop, last_iteration, updated_at)
		VALUES ('round-trait', 'trait|bad-single', '', '', 0, 1, 'loop-old', 3, 50)`); err != nil {
		t.Fatal(err)
	}
	kept, err = e.filterKnownBadCandidates(ctx, []plannedCandidate{
		{Name: "bad-single", Traits: []string{"bad-single"}},
		{Name: "bad-single+fresh", Traits: []string{"bad-single", "fresh"}},
	}, true)
	if err != nil {
		t.Fatalf("generated filter rejected mixed stack: %v", err)
	}
	if len(kept) != 1 || kept[0].Name != "bad-single+fresh" {
		t.Fatalf("kept = %+v, want only the new stack containing the trait", kept)
	}
	if _, err := e.filterKnownBadCandidates(ctx, []plannedCandidate{{Name: "bad-single", Traits: []string{"bad-single"}}}, false); err == nil {
		t.Fatal("explicit known-bad single trait was accepted")
	}
}

func TestApplyOptionDecisionUnscoredAndRestoreOptions(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-option-unscored"
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, _ Candidate, _ string) (CandidateEvaluation, error) {
			return CandidateEvaluation{Execution: executionVerified, Verified: true}, nil
		})
	defer func() { _ = db.Close() }()
	base := roundTestTraitBase(t, db, loopID)
	champion := ChampionState{
		LoopID: loopID, CommitSHA: base, Measured: true, Score: 0.85,
		ScoreModel: "endpointpe-v4-model", Execution: executionBlocked, High: true,
		Requires:     []string{"old-gate"},
		BuildOptions: map[string]string{"inject": "apc"},
	}
	result, err := engine.Run(ctx, champion, []plannedCandidate{{
		Name:            buildOptionsCandidateName,
		BuildOptions:    map[string]string{"inject": "self"},
		ProducerOptions: map[string]string{"link_options": "+mutate"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	optCand := findTestCandidate(t, result, buildOptionsCandidateName)
	state, err := engine.ApplyDecision(ctx, result, RoundDecision{
		Champion: optCand.Candidate.ID, Rationale: "verified clean under inject=self",
	})
	if err != nil {
		t.Fatal(err)
	}
	if state.Measured {
		t.Fatalf("unscored option promotion set Measured=true (Score=%v), want Measured=false", state.Score)
	}
	if len(state.Requires) != 0 {
		t.Fatalf("verified option promotion kept Requires=%v, want empty", state.Requires)
	}
	if state.BuildOptions["inject"] != "self" || state.ProducerOptions["link_options"] != "+mutate" {
		t.Fatalf("option promotion options = %v / %v", state.BuildOptions, state.ProducerOptions)
	}
	// restoreLiveChampion must restore options when Candidate > 0 even if Measured == false.
	e := &evolver{
		cfg:   EvolveConfig{LoopID: loopID, Module: "loader_windows", ModuleDir: t.TempDir(), StoreRoot: engine.StoreRoot},
		db:    db,
		git:   engine.Rec,
		roots: &sourceRoots{Roots: map[string]sourceRoot{"loader_windows": engine.Root}, Names: []string{"loader_windows"}}, artifactState: artifactState{activeProducer: "crystal_pack"},
	}
	e.replaceBuildOptions(map[string]string{"inject": "apc"})
	if err := e.restoreLiveChampion(ctx); err != nil {
		t.Fatal(err)
	}
	if got := e.buildOptionsSnapshot()["inject"]; got != "self" {
		t.Fatalf("restoreLiveChampion inject = %q, want self", got)
	}
	if got := e.activeProducerOptions()["link_options"]; got != "+mutate" {
		t.Fatalf("restoreLiveChampion link_options = %q, want +mutate", got)
	}
}

func TestCycleHistoryViewNullFindingsSummaryObjectAndVerdicts(t *testing.T) {
	ctx := t.Context()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.SQL().ExecContext(ctx, `
		INSERT INTO payloads (id, payload_key, sha256, module, label, artifact_path, table_name)
		VALUES (1, 'sha256:abc', 'abc', 'loader_windows', 'test', '', 'payload_1');
		INSERT INTO traces (id, payload_id, run_id, source, artifact_sha256, captured_at)
		VALUES (7, 1, 'run7', 'rededr', 'abc', 100);
		INSERT INTO findings (trace_pk, payload_id, stage, tool, severity, rule, indicator, detail, signal)
		VALUES (7, 1, 'edr', 'elastic', 'high', 'elastic/malware-prevention-alert', 'Alert', 'd', 'signal')`); err != nil {
		t.Fatal(err)
	}
	candID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: "loop-ch", Name: "c1", Round: 1, BaseCommit: "base", State: CandidateStateEvaluated,
	})
	if err != nil {
		t.Fatal(err)
	}
	// SaveEvaluation with nil Findings writes "null".
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: candID, Replicate: 0, ArtifactSHA: "sha256:abc", TracePK: 7,
		Model: "endpointpe-v4-model", Score: 0.75, Execution: executionBlocked, DetectionHigh: true,
		Findings: nil,
	}); err != nil {
		t.Fatal(err)
	}
	var findingsCount, verdicts int
	var summaryRaw string
	if err := db.SQL().QueryRowContext(ctx, `
		SELECT findings, verdicts, summary FROM cycle_history WHERE loop_id = 'loop-ch'`).
		Scan(&findingsCount, &verdicts, &summaryRaw); err != nil {
		t.Fatalf("query cycle_history: %v", err)
	}
	if findingsCount != 0 {
		t.Fatalf("findings = %d, want 0", findingsCount)
	}
	if verdicts != 1 {
		t.Fatalf("verdicts = %d, want 1", verdicts)
	}
	var summary struct {
		Execution string  `json:"execution"`
		MLScore   float64 `json:"ml_score"`
	}
	if err := json.Unmarshal([]byte(summaryRaw), &summary); err != nil {
		t.Fatalf("cycle_history summary is not a JSON object (%q): %v", summaryRaw, err)
	}
	if summary.Execution != executionBlocked || summary.MLScore != 0.75 {
		t.Fatalf("decoded summary = %+v", summary)
	}
}

func TestShadowedBuildOptionsFallbackAndShellParsing(t *testing.T) {
	// Missing config.json must not skip build.sh check; export, ${VAR:-val}, and # comments are parsed.
	storeRoot := t.TempDir()
	loopID := "loop-shell"
	baseline := loopWorkDir(storeRoot, loopID, "baseline")
	live := t.TempDir()
	if err := os.MkdirAll(baseline, 0o700); err != nil {
		t.Fatal(err)
	}
	before := "#!/bin/bash\nexport SMW=\"${SMW:-on}\" # enabled by default\n"
	after := "#!/bin/bash\nexport SMW=\"${SMW:-off}\" # tried to disable\n"
	if err := os.WriteFile(filepath.Join(baseline, "build.sh"), []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(live, "build.sh"), []byte(after), 0o600); err != nil {
		t.Fatal(err)
	}
	x := traitExtraction{
		Root:         sourceRoot{Name: "loader_windows"},
		LoopID:       loopID,
		LiveDir:      live,
		StoreRoot:    storeRoot,
		BuildOptions: map[string]string{"smw": "on"},
	}
	if err := x.CheckShadowedBuildOptions(); err == nil || !strings.Contains(err.Error(), "build.sh") {
		t.Fatalf("checkShadowedBuildOptions = %v, want build.sh shadowed error even without config.json", err)
	}
}

func TestElasticExecStatusFindingKeepsBlockedByAVWhenKilledByEDR(t *testing.T) {
	block := elasticBlock{
		Hostname: "win11",
	}
	block.Execution.ExecStatus = "killed_by_edr"
	block.Execution.Message = "blocked by Defender/Elastic"
	block.Summary.BlockedByAV = true

	finding, ok := elasticExecStatusFinding(block, "elastic")
	if !ok {
		t.Fatal("elasticExecStatusFinding dropped blocked_by_av=true with killed_by_edr")
	}
	if !strings.Contains(finding.Detail, "blocked_by_av=true") {
		t.Fatalf("finding detail = %q, want blocked_by_av=true", finding.Detail)
	}
}

func TestCommitDecisionReturnsBaseOnError(t *testing.T) {
	ctx := t.Context()
	failing := &failingRoundStore{setChampionErr: errors.New("db full")}
	engine := &roundEngine{LoopID: "loop-err", Store: failing}
	base := ChampionState{LoopID: "loop-err", CommitSHA: "base-sha", Score: 0.9}
	mutated := ChampionState{LoopID: "loop-err", CommitSHA: "new-sha", Score: 0.4}
	got, err := engine.CommitDecision(ctx, base, mutated, RoundResult{}, RoundRecord{}, nil, "accepted", 1)
	if err == nil {
		t.Fatal("expected error from SetChampion")
	}
	if got.CommitSHA != "base-sha" {
		t.Fatalf("commitDecision returned %+v on error, want base", got)
	}
}

type failingRoundStore struct {
	roundStore
	setChampionErr error
}

func (f *failingRoundStore) SetTraitStatus(context.Context, string, string, string) error { return nil }

func (f *failingRoundStore) SetChampion(context.Context, ChampionState) error {
	return f.setChampionErr
}

func TestKnowledgeStatsDeduplicatesMethodologyDocs(t *testing.T) {
	ctx := t.Context()
	docs := methodologyDocInfos(platformWindows)
	if len(docs) == 0 {
		t.Fatal("expected built-in methodology docs")
	}
	kdb := openKnowledgeFixture(t)
	addKnowledgeDoc(t, kdb, docs[0].DocRef, "methodology", docs[0].Title, "", "cached", "cached")
	e := &evolver{
		cfg:       EvolveConfig{Platform: platformWindows},
		knowledge: kdb,
	}
	res, err := e.knowledgeStatsTool().Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	var stats KnowledgeStats
	if err := json.Unmarshal([]byte(res.Flatten()), &stats); err != nil {
		t.Fatal(err)
	}
	if stats.Documents != len(docs) {
		t.Fatalf("stats.Documents = %d, want %d (deduplicated)", stats.Documents, len(docs))
	}
}

func TestRecordTraitOutcomesKeepsNeutralSinglesOnPairConflictLoss(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-pair-conflict-loss"
	_, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild, nil)
	defer func() { _ = db.Close() }()
	e := &evolver{
		db:   db,
		cfg:  EvolveConfig{LoopID: loopID},
		logf: func(logging.Class, string, ...any) {},
	}
	for _, name := range []string{"alpha", "beta"} {
		if _, err := db.SaveTrait(ctx, Trait{
			LoopID: loopID, Name: name, Kind: TraitKindSourcePatch, Module: "loader_windows",
			Files: []string{name + ".c"}, Status: TraitStatusCommitted, Round: 1,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SetChampion(ctx, ChampionState{
		LoopID: loopID, CommitSHA: "base", Measured: true, Score: 0.90,
		Execution: executionBlocked,
		Findings:  []string{"high elastic/malware-prevention-alert Malware Prevention Alert"},
	}); err != nil {
		t.Fatal(err)
	}
	e.recordTraitOutcomes(ctx, RoundResult{
		Round: 1, Mechanism: "pe-image",
		Candidates: []CandidateResult{
			{
				Candidate: Candidate{LoopID: loopID, Round: 1, TraitNames: []string{"alpha"}, State: CandidateStateEvaluated},
				Verdict:   CandidateVerdictNeutral, Summary: replicateSummary{Median: 0.90, N: 1},
				Execution: executionBlocked,
			},
			{
				Candidate: Candidate{LoopID: loopID, Round: 1, TraitNames: []string{"beta"}, State: CandidateStateEvaluated},
				Verdict:   CandidateVerdictNeutral, Summary: replicateSummary{Median: 0.90, N: 1},
				Execution: executionBlocked,
			},
			{
				Candidate: Candidate{LoopID: loopID, Round: 1, TraitNames: []string{"alpha", "beta"}, State: CandidateStateEvaluated},
				Verdict:   CandidateVerdictRejected, Summary: replicateSummary{Median: 0.98, N: 1},
				Execution: executionBlocked,
			},
		},
	})
	for _, name := range []string{"trait|alpha", "trait|beta"} {
		techs, err := e.memorySearch(ctx, "", "", name, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(techs) != 1 || techs[0].Wins != 0 || techs[0].Losses != 0 || techs[0].Neutral != 1 {
			t.Fatalf("%s = %+v, want 0 wins/0 losses/1 neutral", name, techs)
		}
	}
	combos, err := e.memoryCombinationSearch(ctx, "", "", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(combos) != 1 || combos[0].Losses != 1 || combos[0].Wins != 0 {
		t.Fatalf("combination = %+v, want 1 loss/0 wins", combos)
	}
}

// --- audit_regressions_test.go ---
func TestExecutionEnablerPrefersSmallestSetAndRejectsAnyDetectionHigh(t *testing.T) {
	ctx := t.Context()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	const loopID = "loop-enabler-smallest"

	// Older single-trait enabler.
	singleID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Name: "gate-small", Round: 1, BaseCommit: "base",
		TraitNames: []string{"gate-small"}, State: CandidateStateEvaluated,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: singleID, Replicate: 0, Model: "endpointpe-v4-model", Score: 0.25,
		Execution: executionOffline, DetectionHigh: false,
	}); err != nil {
		t.Fatal(err)
	}

	// Newer pair enabler (higher c.id) must not overwrite the smaller single.
	pairID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Name: "gate-small+bad-trait", Round: 2, BaseCommit: "base",
		TraitNames: []string{"gate-small", "bad-trait"}, State: CandidateStateEvaluated,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: pairID, Replicate: 0, Model: "endpointpe-v4-model", Score: 0.30,
		Execution: executionOffline, DetectionHigh: false,
	}); err != nil {
		t.Fatal(err)
	}

	// Newer single with one clean replicate and one detection_high replicate must be excluded.
	mixedHighID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Name: "flaky-high", Round: 3, BaseCommit: "base",
		TraitNames: []string{"flaky-high"}, State: CandidateStateEvaluated,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: mixedHighID, Replicate: 0, Model: "endpointpe-v4-model", Score: 0.10,
		Execution: executionVerified, Verified: true, DetectionHigh: false,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: mixedHighID, Replicate: 1, Model: "endpointpe-v4-model", Score: 0.90,
		Execution: executionVerified, Verified: true, DetectionHigh: true,
	}); err != nil {
		t.Fatal(err)
	}

	got, err := db.ExecutionEnablerTraits(ctx, loopID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "gate-small" {
		t.Fatalf("ExecutionEnablerTraits = %v, want [gate-small]", got)
	}

	e := &evolver{
		cfg:  EvolveConfig{LoopID: loopID, StoreRoot: t.TempDir()},
		db:   db,
		logf: func(logging.Class, string, ...any) {},
	}
	blocked := ChampionState{
		LoopID: loopID, CommitSHA: "base", Execution: executionBlocked, High: true,
		Requires: []string{"gate-small"},
	}
	if err := db.SetChampion(ctx, blocked); err != nil {
		t.Fatal(err)
	}
	backfilled, err := e.backfillChampionRequires(ctx, blocked)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(backfilled.Requires, ",") != "gate-small" {
		t.Fatalf("backfillChampionRequires = %v, want [gate-small]", backfilled.Requires)
	}
	if brief := e.championRequirementBrief(); !strings.Contains(brief, "gate-small") || strings.Contains(brief, "bad-trait") {
		t.Fatalf("championRequirementBrief = %q, want only gate-small", brief)
	}

	// Non-blocked, non-verified champion retains its existing pruned prerequisites.
	offlineChamp := ChampionState{
		LoopID: loopID, CommitSHA: "base", Execution: executionOffline,
		Traits: []string{"carried"}, Requires: []string{"carried", "gate-small"},
	}
	if err := db.SetChampion(ctx, offlineChamp); err != nil {
		t.Fatal(err)
	}
	retained, err := e.backfillChampionRequires(ctx, offlineChamp)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(retained.Requires, ",") != "gate-small" {
		t.Fatalf("non-blocked backfillChampionRequires = %v, want [gate-small]", retained.Requires)
	}
	if brief := e.championRequirementBrief(); !strings.Contains(brief, "gate-small") {
		t.Fatalf("non-blocked championRequirementBrief = %q, want gate-small", brief)
	}
}

func TestCombinationSearchRanksScoredAheadOfUnscored(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-combo-null-order"
	_, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild, nil)
	defer func() { _ = db.Close() }()
	e := &evolver{
		db:   db,
		cfg:  EvolveConfig{LoopID: loopID},
		logf: func(logging.Class, string, ...any) {},
	}
	now := time.Now().UnixMilli()
	// Insert unscored combination (best_ml_score=0, avg_score=0) and scored combination
	// with identical wins/losses/neutral.
	for _, row := range []struct {
		traits  string
		bestML  float64
		avg     float64
		updated int64
	}{
		{`["unscored_a","unscored_b"]`, 0, 0, now + 100},
		{`["scored_a","scored_b"]`, 0.35, 0.40, now},
		{`["avg_unscored_a","avg_unscored_b"]`, 0.35, 0, now + 200},
	} {
		if _, err := db.SQL().ExecContext(ctx, `
			INSERT INTO loop_memory_combinations
				(mechanism, module, traits, note, samples, wins, losses, neutral,
				 avg_score, best_score, last_score, last_loop, last_iteration,
				 last_execution, last_ml_score, best_ml_score, updated_at)
			VALUES('pe-image', 'loader_windows', ?, 'note', 1, 1, 0, 0, ?, ?, ?, ?, 1, 'blocked', ?, ?, ?)`,
			row.traits, row.avg, row.bestML, row.bestML, loopID, row.bestML, row.bestML, row.updated); err != nil {
			t.Fatal(err)
		}
	}
	got, err := e.memoryCombinationSearch(ctx, "", "pe-image", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d combinations, want 3", len(got))
	}
	wantOrder := []string{"scored_a+scored_b", "avg_unscored_a+avg_unscored_b", "unscored_a+unscored_b"}
	for i, want := range wantOrder {
		if gotKey := strings.Join(got[i].Traits, "+"); gotKey != want {
			t.Fatalf("rank %d = %s, want %s (full order: %+v)", i, gotKey, want, got)
		}
	}
}

func TestCoordinatorDebugBoundsRetriesAndStopsOnExhaustedToolBudget(t *testing.T) {
	t.Run("bounds repeated invalid debugger answers", func(t *testing.T) {
		ctx := t.Context()
		guest := &fakeGuestRunner{}
		e := &evolver{
			cfg: EvolveConfig{
				LoopID: "loop-debug-bound", StoreRoot: t.TempDir(),
				DebuggerPolicy: debuggerPolicyCandidate, RetryBase: time.Millisecond,
				Guest: &GuestSSHConfig{Host: "127.0.0.1", Port: 2222, User: "litterbox", ExcludePath: guestStageDir},
			},

			logf: func(logging.Class, string, ...any) {}, debugState: debugState{guest: guest},
		}
		var calls atomic.Int32
		provider := &countingScriptProvider{
			calls: &calls,
			reply: "not valid json",
		}
		c := newCoordinator(e, provider, "scripted", "")
		_, err := c.Debug(ctx, debugRequest{
			Trigger: "round 1 offline",
			Targets: []debugTarget{{CandidateID: 1, Name: "c1", Execution: executionOffline, Artifact: "/tmp/c1.exe"}},
		})
		if err == nil {
			t.Fatal("debug succeeded on invalid JSON")
		}
		// Each attempt gets an initial turn plus one Stop-hook JSON repair turn.
		wantCalls := int32((maxDebugRetries + 1) * 2)
		if got := calls.Load(); got != wantCalls {
			t.Fatalf("debugger calls = %d, want %d (bounded by maxDebugRetries)", got, wantCalls)
		}
	})

	t.Run("stops after maxDebugContinuations when beacon stays offline", func(t *testing.T) {
		ctx := t.Context()
		guest := &fakeGuestRunner{}
		e := &evolver{
			cfg: EvolveConfig{
				LoopID: "loop-debug-cont-bound", StoreRoot: t.TempDir(),
				DebuggerPolicy: debuggerPolicyCandidate, RetryBase: time.Millisecond,
				Verify: &stubVerifyOps{offline: true},
				Guest:  &GuestSSHConfig{Host: "127.0.0.1", Port: 2222, User: "litterbox", ExcludePath: guestStageDir},
			},

			logf: func(logging.Class, string, ...any) {}, verifyState: verifyState{expectedAgentUUID: "still-offline-uuid"}, debugState: debugState{guest: guest},
		}
		command := "Get-Process candidate"
		offlineJSON := `{"cause":"still offline","evidence":["no process"],"debugger_evidence":{"kind":"no_process","tool":"powershell","command":"` + command + `"},"guest_actions":[],"agent_online_after":false,"source_fix_required":false,"confidence":"low"}`
		msgs := []llm.Message{
			toolUseMessage("t1", toolGuestSSH, map[string]any{"action": "exec", "command": command}),
		}
		for range maxDebugContinuations + 3 {
			msgs = append(msgs, llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(offlineJSON)}})
		}
		var calls atomic.Int32
		provider := &sequenceScriptProvider{calls: &calls, messages: msgs}
		c := newCoordinator(e, provider, "scripted", "")
		_, err := c.Debug(ctx, debugRequest{
			Trigger: "round 1 offline",
			Targets: []debugTarget{{CandidateID: 1, Name: "c1", Execution: executionOffline, Artifact: "/tmp/c1.exe"}},
		})
		if !errors.Is(err, errDebuggerFixUnverified) {
			t.Fatalf("Debug error = %v, want errDebuggerFixUnverified", err)
		}
		// 1 tool call + (maxDebugContinuations + 1) offline JSON answers.
		wantCalls := int32(1 + maxDebugContinuations + 1)
		if got := calls.Load(); got != wantCalls {
			t.Fatalf("debugger model calls = %d, want %d (bounded by maxDebugContinuations)", got, wantCalls)
		}
	})
}

func TestPlanFailureFinalDoesNotReenterPlanning(t *testing.T) {
	ctx := t.Context()

	// Synthetic planFailureFinal must not be rejected by dispatchPlan into extra planner sessions.
	e2 := &evolver{
		cfg:  EvolveConfig{Module: "loader_windows", Iterations: 5, RetryBase: time.Millisecond},
		logf: func(logging.Class, string, ...any) {},
	}
	var calls atomic.Int32
	c2 := newCoordinator(e2, &countingScriptProvider{calls: &calls, reply: "not json"}, "scripted", "")
	final, err := c2.Run(ctx)
	if err != nil {
		t.Fatalf("coordinator run: %v", err)
	}
	if c2.Plans != 1 {
		t.Fatalf("coordinator plans = %d, want 1 (synthetic planFailureFinal must not re-enter planning)", c2.Plans)
	}
	if calls.Load() != int32((maxPlanRetries+1)*2) {
		t.Fatalf("planner calls = %d, want %d (single planner session)", calls.Load(), (maxPlanRetries+1)*2)
	}
	if _, ok := final["parse_error"]; !ok {
		t.Fatalf("final lost planFailureFinal parse_error: %+v", final)
	}
}

func TestPICOSMWInvalidationAndSpoofProviderForPlan(t *testing.T) {
	ctx := t.Context()
	storeRoot := t.TempDir()
	pico1 := filepath.Join(storeRoot, "pico1.bin")
	if err := os.WriteFile(pico1, make([]byte, minAgentShellcodeBytes+16), 0o600); err != nil {
		t.Fatal(err)
	}
	var builtSpoofs []string
	buildCount := 0
	cfg := EvolveConfig{
		Platform:                  platformWindows,
		AgentArch:                 "amd64",
		AgentRuntime:              "c",
		AgentKind:                 builder.BeaconKindPICO,
		AgentType:                 builder.PayloadTypeWindowsPICO,
		Shellcode:                 pico1,
		InitialAgentArtifact:      pico1,
		InitialShellcodeGenerated: true,
		ExpectedAgentUUID:         "uuid-init",
		StoreRoot:                 storeRoot,
		SMW:                       "on",
		Logf:                      func(logging.Class, string, ...any) {},
		BuildAgent: func(opts AgentBuildOptions) (*AgentBuildResult, error) {
			buildCount++
			builtSpoofs = append(builtSpoofs, opts.Spoof)
			path := filepath.Join(storeRoot, fmt.Sprintf("pico-rot-%d.bin", buildCount))
			if err := os.WriteFile(path, make([]byte, minAgentShellcodeBytes+16), 0o600); err != nil {
				return nil, err
			}
			return &AgentBuildResult{
				ArtifactPath:  path,
				ShellcodePath: path,
				AgentUUID:     fmt.Sprintf("uuid-%d", buildCount),
			}, nil
		},
	}
	e := newEvolverFromConfig(cfg, &Loop{})
	// Unspent PICO with matching smw=on must be reused without rebuilding.
	if err := e.ensureFreshAgent(ctx); err != nil {
		t.Fatalf("ensureFreshAgent (matching smw): %v", err)
	}
	if len(builtSpoofs) != 0 {
		t.Fatalf("rebuilt PICO unexpectedly when smw did not change: %v", builtSpoofs)
	}
	// Toggling smw=off must invalidate the unspent PICO and rebuild with Spoof="none".
	e.buildOpts.Store("smw", "off")
	if err := e.ensureFreshAgent(ctx); err != nil {
		t.Fatalf("ensureFreshAgent (smw=off): %v", err)
	}
	if !reflect.DeepEqual(builtSpoofs, []string{"none"}) {
		t.Fatalf("built spoofs after smw=off = %v, want [none]", builtSpoofs)
	}
	// Calling again without changing smw must reuse the rebuilt PICO.
	if err := e.ensureFreshAgent(ctx); err != nil {
		t.Fatalf("ensureFreshAgent (steady smw=off): %v", err)
	}
	if len(builtSpoofs) != 1 {
		t.Fatalf("unexpected extra rebuild: %v", builtSpoofs)
	}
	// Restoring champion options with smw=on must invalidate and rebuild with Spoof="smw".
	e.replaceBuildOptions(map[string]string{"smw": "on"})
	if err := e.ensureFreshAgent(ctx); err != nil {
		t.Fatalf("ensureFreshAgent (restore smw=on): %v", err)
	}
	if !reflect.DeepEqual(builtSpoofs, []string{"none", "smw"}) {
		t.Fatalf("built spoofs after restore = %v, want [none smw]", builtSpoofs)
	}

	// AgentSpoofProvider respects explicit platform/arch arguments.
	if got := AgentSpoofProvider(platformWindows, "386", "on"); got != "" {
		t.Fatalf("AgentSpoofProvider(windows, 386, on) = %q, want empty", got)
	}
	if got := AgentSpoofProvider(platformWindows, "amd64", "off"); got != "none" {
		t.Fatalf("AgentSpoofProvider(windows, amd64, off) = %q, want none", got)
	}
}

func TestSandboxRetriesBoundedInterruptibleAndRotateUUID(t *testing.T) {
	t.Run("waitSandbox bounds attempts on broken sandbox", func(t *testing.T) {
		var probes atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			probes.Add(1)
			http.Error(w, "down", http.StatusServiceUnavailable)
		}))
		defer srv.Close()
		loop, err := NewLoop(LoopConfig{SandboxURL: srv.URL, StoreRoot: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		e := &evolver{
			cfg:  EvolveConfig{Platform: platformWindows, RetryBase: time.Millisecond},
			loop: loop,
			logf: func(logging.Class, string, ...any) {},
		}
		_, err = e.waitSandbox(t.Context())
		if !errors.Is(err, ErrSandboxUnreachable) {
			t.Fatalf("waitSandbox err = %v, want ErrSandboxUnreachable", err)
		}
		if probes.Load() < int32(maxSandboxWaitAttempts) {
			t.Fatalf("probes = %d, want at least %d", probes.Load(), maxSandboxWaitAttempts)
		}
	})

	t.Run("retrySandboxOperation bounds attempts", func(t *testing.T) {
		e := &evolver{
			cfg:  EvolveConfig{RetryBase: time.Millisecond},
			logf: func(logging.Class, string, ...any) {},
		}
		attempts := 0
		err := e.retrySandboxOperation(t.Context(), "measure test", func() error {
			attempts++
			return &SandboxHTTPError{Status: http.StatusServiceUnavailable, Body: "down"}
		})
		if !errors.Is(err, ErrSandboxUnreachable) {
			t.Fatalf("retry err = %v, want ErrSandboxUnreachable", err)
		}
		if attempts != maxSandboxRetries {
			t.Fatalf("attempts = %d, want %d", attempts, maxSandboxRetries)
		}
	})

	t.Run("operator prompt interrupts sandbox backoff promptly", func(t *testing.T) {
		queue := NewOperatorPromptQueue()
		e := &evolver{
			cfg:             EvolveConfig{RetryBase: 10 * time.Second},
			operatorPrompts: queue,
			logf:            func(logging.Class, string, ...any) {},
		}
		go func() {
			time.Sleep(50 * time.Millisecond)
			_, _ = queue.Add("stop retrying and check status")
		}()
		start := time.Now()
		err := e.retrySandboxOperation(t.Context(), "measure test", func() error {
			return &SandboxHTTPError{Status: http.StatusServiceUnavailable, Body: "down"}
		})
		if !errors.Is(err, ErrSandboxUnreachable) {
			t.Fatalf("retry err = %v, want ErrSandboxUnreachable", err)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("operator prompt took %s to interrupt sandbox retry, want <2s", elapsed)
		}
		// Ensure queue.Drain still sees the queued prompt (token was not lost).
		if drained := queue.Drain(); len(drained) != 1 {
			t.Fatalf("drained prompts = %v, want 1", drained)
		}
	})

	t.Run("retrying replicate rotates spent UUID and rebuilds artifact", func(t *testing.T) {
		ctx := t.Context()
		const loopID = "loop-tofu-retry"
		var (
			prepareCount int
			detonateArgs []string
			seenUUIDs    []string
		)
		engine, db, _, _ := newRoundTestEngine(t, loopID,
			func(_ context.Context, candidate Candidate, _ string) (string, error) {
				path := filepath.Join(t.TempDir(), candidate.AgentUUID+".exe")
				if err := os.WriteFile(path, []byte("artifact-"+candidate.AgentUUID), 0o600); err != nil {
					return "", err
				}
				return path, nil
			},
			func(_ context.Context, candidate Candidate, artifact string) (CandidateEvaluation, error) {
				detonateArgs = append(detonateArgs, filepath.Base(artifact))
				seenUUIDs = append(seenUUIDs, candidate.AgentUUID)
				if len(detonateArgs) == 1 {
					return CandidateEvaluation{}, &SandboxHTTPError{
						Method: http.MethodGet, Path: "/api/results/edr/elastic/x",
						Status: http.StatusServiceUnavailable, Body: "transient 503 after check-in",
					}
				}
				return CandidateEvaluation{
					Model: "endpointpe-v4-model", Score: 0.30,
					Execution: executionVerified, Verified: true,
				}, nil
			})
		defer func() { _ = db.Close() }()
		engine.Replicates = 1
		engine.Prepare = func(context.Context) (CandidateIdentity, error) {
			prepareCount++
			return CandidateIdentity{
				AgentUUID:    fmt.Sprintf("uuid-%d", prepareCount),
				ShellcodeSHA: fmt.Sprintf("sha-%d", prepareCount),
			}, nil
		}
		e := &evolver{
			cfg:  EvolveConfig{RetryBase: time.Millisecond},
			logf: func(logging.Class, string, ...any) {},
		}
		engine.Retry = e.retrySandboxOperation

		base := roundTestTraitBase(t, db, loopID)
		champ := ChampionState{
			LoopID: loopID, CommitSHA: base, Measured: true,
			Score: 0.85, ScoreModel: "endpointpe-v4-model", Execution: executionBlocked,
		}
		if err := db.SetChampion(ctx, champ); err != nil {
			t.Fatal(err)
		}
		res, err := engine.Run(ctx, champ, []plannedCandidate{{Name: "alpha", Traits: []string{"alpha"}}})
		if err != nil {
			t.Fatalf("engine.Run: %v", err)
		}
		if len(seenUUIDs) != 2 || seenUUIDs[0] == seenUUIDs[1] {
			t.Fatalf("detonated UUIDs = %v, want two distinct UUIDs across retry", seenUUIDs)
		}
		if len(detonateArgs) != 2 || detonateArgs[0] == detonateArgs[1] {
			t.Fatalf("detonated artifacts = %v, want rebuilt artifact on retry", detonateArgs)
		}
		if len(res.Candidates) != 1 || res.Candidates[0].Execution != executionVerified {
			t.Fatalf("candidate result = %+v, want verified after retry", res.Candidates)
		}
	})
}

func TestObserveArtifactDoesNotPassDLLArgsForEXEWhenFormatOptionDiverges(t *testing.T) {
	var mu sync.Mutex
	var gotArgs []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/health":
			_, _ = fmt.Fprint(w, `{"scanners":{"rows":[{"group":"dynamic","name":"rededr","status":"ok","enabled":true,"exists":true}]},"edr_agents":{"agents":[]},"issues":[]}`)
		case r.URL.Path == "/api/edr/profiles":
			_, _ = fmt.Fprint(w, `{"profiles":[]}`)
		case r.URL.Path == "/upload":
			_, _ = io.Copy(io.Discard, r.Body)
			_, _ = fmt.Fprint(w, `{"file_info":{"md5":"deadbeef","sha256":"deadbeef"}}`)
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/analyze/dynamic/"):
			var req struct {
				Args []string `json:"args"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			gotArgs = append([]string(nil), req.Args...)
			mu.Unlock()
			_, _ = fmt.Fprint(w, `{"status":"success"}`)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/results/dynamic/"):
			_, _ = fmt.Fprint(w, `{"status":"completed","scanners":{}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	storeRoot := t.TempDir()
	loop, err := NewLoop(LoopConfig{SandboxURL: server.URL, StoreRoot: storeRoot})
	if err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop-exe-args", Module: "loader_windows", ModuleDir: t.TempDir(),
			Platform: platformWindows, Stages: []string{"dynamic"}, StoreRoot: storeRoot,
		},
		loop: loop,
		db:   loop.Telemetry,
		logf: func(logging.Class, string, ...any) {},
	}
	// Deliberately diverge buildOpts format=dll while detonating an .exe artifact.
	e.buildOpts.Store("format", "dll")
	exePath := filepath.Join(t.TempDir(), "loader.exe")
	if err := os.WriteFile(exePath, []byte("MZexe"), 0o600); err != nil {
		t.Fatal(err)
	}
	art, err := InspectArtifact(exePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.observeArtifact(t.Context(), art, 1, hypothesis{}, PEValidation{}, ""); err != nil {
		t.Fatalf("observeArtifact: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(gotArgs) != 0 {
		t.Fatalf("non-DLL artifact received args %v, want empty", gotArgs)
	}
}

func TestLoggingProviderPrefixesEveryLineInMultilineChunk(t *testing.T) {
	var logged []string
	provider := (&loggingProvider{
		next: scriptedProvider{answer: ""},
		logf: func(_ logging.Class, format string, a ...any) {
			logged = append(logged, fmt.Sprintf(format, a...))
		},
	}).WithRole(rolePlanner).(*loggingProvider)

	provider.observe(llm.StreamEvent{Type: llm.SETextDelta, Text: "line one\nline two\nline three\n"})
	provider.observe(llm.StreamEvent{Type: llm.SEThinkingDelta, Text: "think a\r\nthink b\n"})
	provider.flush()

	if len(logged) != 2 {
		t.Fatalf("logged blocks = %+v, want 2", logged)
	}
	wantText := "planner: line one\nplanner: line two\nplanner: line three"
	if logged[0] != wantText {
		t.Fatalf("text block = %q, want %q", logged[0], wantText)
	}
	wantThink := "planner: think a\nplanner: think b"
	if logged[1] != wantThink {
		t.Fatalf("thinking block = %q, want %q", logged[1], wantThink)
	}
}

type countingScriptProvider struct {
	calls *atomic.Int32
	reply string
}

func (p *countingScriptProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.calls.Add(1)
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: p.reply}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop, StopReason: "end_turn"}, nil)
	}
}

func (p *countingScriptProvider) Complete(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls.Add(1)
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(p.reply)}}, "end_turn", llm.Usage{}, nil
}

type sequenceScriptProvider struct {
	calls    *atomic.Int32
	messages []llm.Message
}

func (p *sequenceScriptProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		idx := int(p.calls.Add(1)) - 1
		if idx >= len(p.messages) {
			idx = len(p.messages) - 1
		}
		emitScriptedMessage(yield, p.messages[idx])
	}
}

func (p *sequenceScriptProvider) Complete(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	idx := int(p.calls.Add(1)) - 1
	if idx >= len(p.messages) {
		idx = len(p.messages) - 1
	}
	return p.messages[idx], "end_turn", llm.Usage{}, nil
}

// --- bugfix_regression_test.go ---
func TestCycleHistoryAndPayloadsIncludeRoundEvaluations(t *testing.T) {
	ctx := t.Context()
	db := openTestTelemetry(t)
	const loopID = "loop-round-history"
	if _, err := db.SQL().ExecContext(ctx, `INSERT INTO payloads(id, payload_key, sha256, module, label, table_name) VALUES(9001, 'sha256:abc', 'abc', 'loader_windows', 'candidate', 'payload_9001')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SQL().ExecContext(ctx, `INSERT INTO traces(id, payload_id, run_id, source, artifact_sha256, captured_at) VALUES(9101, 9001, 'loader_windows-abc', 'rededr', 'abc', 1000)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SQL().ExecContext(ctx, `INSERT INTO loop_candidates(id, loop_id, name, round, base_commit) VALUES(9201, ?, 'alpha', 3, 'deadbeef')`, loopID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SQL().ExecContext(ctx, `INSERT INTO loop_evaluations(candidate_id, replicate, artifact_sha256, trace_pk, ml_model, ml_score, execution, detection_high, verified, findings, created_at) VALUES(9201, 0, 'sha256:abc', 9101, 'endpointpe-v4-model', 0.8125, 'blocked', 1, 0, '["high rule"]', 1000)`); err != nil {
		t.Fatal(err)
	}
	var payloadID int64
	var score float64
	if err := db.SQL().QueryRowContext(ctx, `SELECT payload_id, score FROM cycle_history WHERE loop_id = ? AND iteration = 3`, loopID).Scan(&payloadID, &score); err != nil {
		t.Fatalf("cycle_history did not expose the round evaluation: %v", err)
	}
	if payloadID != 9001 || score != 0.8125 {
		t.Fatalf("cycle_history payload/score = %d/%.4f, want 9001/0.8125", payloadID, score)
	}
	payloads, err := db.ListPayloads(ctx, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(payloads) == 0 || payloads[0].ID != 9001 || payloads[0].Score != 0.8125 || payloads[0].TraceID != 9101 {
		t.Fatalf("ListPayloads = %+v, want payload 9001 with score 0.8125 and trace 9101", payloads)
	}
}

func TestValidateRoundEvaluateAllowsOnlyChangedBuildOptions(t *testing.T) {
	db := openTestTelemetry(t)
	e := &evolver{
		cfg: EvolveConfig{LoopID: "loop", Module: "loader_windows", Stages: []string{"dynamic"}},
		db:  db,
	}
	e.replaceBuildOptions(map[string]string{"smw": "off"})
	if err := db.SetChampion(t.Context(), ChampionState{
		LoopID: "loop", CommitSHA: "deadbeef", Measured: true,
		BuildOptions: map[string]string{"smw": "off"},
	}); err != nil {
		t.Fatal(err)
	}
	if failure, ok := e.validateRoundEvaluate(t.Context(), roundEvaluateArgs{}); ok || !failure.IsError {
		t.Fatalf("unchanged empty-trait RoundEvaluate = ok:%v failure:%v, want rejected", ok, failure)
	}
	if got := e.buildOptionsSnapshot()["smw"]; got != "off" {
		t.Fatalf("build options were clobbered by a rejected validation: smw=%q", got)
	}
	e.replaceBuildOptions(map[string]string{"smw": "on"})
	if failure, ok := e.validateRoundEvaluate(t.Context(), roundEvaluateArgs{}); !ok {
		t.Fatalf("changed-option RoundEvaluate rejected: %v", failure)
	}
	if got := e.buildOptionsSnapshot()["smw"]; got != "on" {
		t.Fatalf("build options were clobbered by validation: smw=%q", got)
	}
}

func TestTraitRejectsShadowedBuildOptionDefault(t *testing.T) {
	const loopID = "loop-shadow"
	storeRoot := t.TempDir()
	baseline := loopWorkDir(storeRoot, loopID, "baseline")
	live := t.TempDir()
	for _, dir := range []string{baseline, live} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	baseConfig := strings.Replace(loaderBuildOptionConfig, `"default": "on"`, `"default": "on"`, 1)
	liveConfig := strings.Replace(loaderBuildOptionConfig, `"name": "smw", "type": "string", "default": "on"`, `"name": "smw", "type": "string", "default": "off"`, 1)
	if err := os.WriteFile(filepath.Join(baseline, "config.json"), []byte(baseConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(live, "config.json"), []byte(liveConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	x := traitExtraction{
		Root: sourceRoot{Name: "loader_windows"}, LoopID: loopID,
		LiveDir: live, StoreRoot: storeRoot,
		BuildOptions: map[string]string{"smw": "on"},
	}
	if err := x.CheckShadowedBuildOptions(); err == nil || !strings.Contains(err.Error(), "shadows") {
		t.Fatalf("shadowed default check = %v, want shadowing error", err)
	}
}

func TestKnowledgeListExposesMethodologyDocs(t *testing.T) {
	docs := methodologyDocInfos("windows")
	if len(docs) == 0 {
		t.Fatal("methodologyDocInfos returned no documents")
	}
	found := false
	for _, doc := range docs {
		if doc.Notebook == "methodology" && strings.HasPrefix(doc.DocRef, "methodology/") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("methodology documents missing from list: %+v", docs)
	}
}

package loopmem

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/telemetry"
)

func TestStoreNilSafeAndLoopIDResolution(t *testing.T) {
	var nilStore *Store
	if got := nilStore.RoundLoopID(); got != "" {
		t.Fatalf("nil Store.RoundLoopID() = %q, want empty", got)
	}
	if got := nilStore.ActiveScoreModel(context.Background()); got != "" {
		t.Fatalf("nil Store.ActiveScoreModel() = %q, want empty", got)
	}
	if got := nilStore.CurrentRoundMechanism(); got != "" {
		t.Fatalf("nil Store.CurrentRoundMechanism() = %q, want empty", got)
	}

	s := &Store{Cfg: evolvecore.EvolveConfig{LoopID: "loop-a", BaseLoopID: "base-a"}}
	if got := s.RoundLoopID(); got != "base-a" {
		t.Fatalf("RoundLoopID() = %q, want base-a", got)
	}
	s.RoundLoopIDFn = func() string { return "override-loop" }
	if got := s.RoundLoopID(); got != "override-loop" {
		t.Fatalf("RoundLoopID() with callback = %q, want override-loop", got)
	}
}

func TestStoreMemorySearchEmptyDB(t *testing.T) {
	ctx := context.Background()
	db, err := telemetry.OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	s := &Store{DB: db, Cfg: evolvecore.EvolveConfig{LoopID: "loop-search"}}
	items, err := s.MemorySearchTechniques(ctx, "pe/entropy", "", "", "", 10)
	if err != nil {
		t.Fatalf("MemorySearchTechniques error: %v", err)
	}
	if len(items) != 0 {
		t.Fatalf("items = %+v, want empty", items)
	}
}

func TestTraitOutcomeLinesExcludeUnmeasuredTrait(t *testing.T) {
	good, bad, neutral := memoryTraitOutcomeLines([]traitOutcome{{
		Name: "certificate-table", Status: model.TraitStatusDropped, Round: 2,
	}})
	if len(good) != 0 || len(bad) != 0 || len(neutral) != 0 {
		t.Fatalf("unmeasured trait outcomes = good %v bad %v neutral %v, want none", good, bad, neutral)
	}
	if memoryCandidateMeasured(model.CandidateResult{
		Candidate: model.Candidate{State: model.CandidateStateInvalid},
		Verdict:   model.CandidateVerdictRejected,
	}) {
		t.Fatal("invalid build counted as a measured candidate")
	}
	if !memoryCandidateMeasured(model.CandidateResult{
		Candidate: model.Candidate{State: model.CandidateStateEvaluated},
		Verdict:   model.CandidateVerdictRejected,
		Execution: model.ExecutionBlocked,
	}) {
		t.Fatal("blocked endpoint evaluation not counted as measured")
	}
}

func TestKnownBadOptionAcrossLoops(t *testing.T) {
	ctx := context.Background()
	db, err := telemetry.OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	const (
		loopID     = "loop-options-current"
		priorLoop  = "loop-options-prior"
		module     = "loader_windows"
		scoreModel = "endpointpe-v4-model@4.0.74000"
	)
	champion := model.ChampionState{
		LoopID: loopID, CommitSHA: "current-base", Measured: true, Score: 0.738,
		ScoreModel: scoreModel, Execution: "blocked",
		BuildOptions: map[string]string{"format": "dll", "inject": "apc", "smw": "on"},
	}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	// A prior loop rejected exe/self; the current loop must treat it as a
	// known-bad option set even though it was never measured on this champion.
	exeSelf := map[string]string{"format": "exe", "inject": "self", "smw": "on"}
	rejectedID, err := db.SaveCandidate(ctx, model.Candidate{
		LoopID: priorLoop, Round: 16, Name: model.BuildOptionsCandidateName,
		BaseCommit: "prior-base", BuildOptions: exeSelf,
		State: model.CandidateStateEvaluated, Verdict: string(model.CandidateVerdictRejected),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, model.CandidateEvaluation{
		CandidateID: rejectedID, Replicate: 0, TracePK: optionTracePK(t, db, "rejected-self", module),
		Model: scoreModel, Score: 0.816, Execution: "blocked",
	}); err != nil {
		t.Fatal(err)
	}
	exeRemote := map[string]string{"format": "exe", "inject": "apc", "smw": "on"}
	remoteID, err := db.SaveCandidate(ctx, model.Candidate{
		LoopID: priorLoop, Round: 15, Name: model.BuildOptionsCandidateName,
		BaseCommit: "prior-base", BuildOptions: exeRemote,
		State: model.CandidateStateEvaluated, Verdict: string(model.CandidateVerdictRejected),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, model.CandidateEvaluation{
		CandidateID: remoteID, Replicate: 0, TracePK: optionTracePK(t, db, "rejected-remote", module),
		Model: scoreModel, Score: 0.979, Execution: "blocked",
	}); err != nil {
		t.Fatal(err)
	}
	acceptedID, err := db.SaveCandidate(ctx, model.Candidate{
		LoopID: priorLoop, Round: 1, Name: model.BuildOptionsCandidateName,
		BaseCommit: "prior-base", BuildOptions: map[string]string{"format": "service", "inject": "apc", "smw": "on"},
		State: model.CandidateStateEvaluated, Verdict: string(model.CandidateVerdictAccepted),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, model.CandidateEvaluation{
		CandidateID: acceptedID, Replicate: 0, TracePK: optionTracePK(t, db, "accepted-prior", module),
		Model: scoreModel, Score: 0.60, Execution: "blocked",
	}); err != nil {
		t.Fatal(err)
	}

	s := &Store{DB: db, Cfg: evolvecore.EvolveConfig{LoopID: loopID, Module: module}}
	outcome, bad := s.KnownBadOptionOutcome(ctx, exeSelf, nil)
	if !bad {
		t.Fatal("exe/self was not recognized as known-bad from prior-loop history")
	}
	if outcome.LoopID != priorLoop || outcome.Round != 16 || outcome.Score != 0.816 {
		t.Fatalf("known-bad outcome = %+v", outcome)
	}
	exeCT := map[string]string{"format": "exe", "inject": "ct", "smw": "on"}
	shapeOutcome, bad := s.KnownBadOptionOutcome(ctx, exeCT, nil)
	if !bad || shapeOutcome.Round != 15 || shapeOutcome.Score != 0.979 {
		t.Fatalf("equivalent file-shape outcome = %+v bad=%v, want prior exe/apc rejection", shapeOutcome, bad)
	}
	if _, bad := s.KnownBadOptionOutcome(ctx, map[string]string{"format": "service", "inject": "apc", "smw": "on"}, nil); bad {
		t.Fatal("accepted option set was reported as known-bad")
	}
	// A newer accepted result supersedes an older regression for the same set.
	if id, err := db.SaveCandidate(ctx, model.Candidate{
		LoopID: loopID, Round: 20, Name: model.BuildOptionsCandidateName,
		BaseCommit: "current-base", BuildOptions: exeSelf,
		State: model.CandidateStateEvaluated, Verdict: string(model.CandidateVerdictAccepted),
	}); err != nil {
		t.Fatal(err)
	} else if err := db.SaveEvaluation(ctx, model.CandidateEvaluation{
		CandidateID: id, Replicate: 0, TracePK: optionTracePK(t, db, "accepted-current", module),
		Model: scoreModel, Score: 0.50, Execution: "blocked",
	}); err != nil {
		t.Fatal(err)
	}
	if _, bad := s.KnownBadOptionOutcome(ctx, exeSelf, nil); bad {
		t.Fatal("newer accepted option set was still reported as known-bad")
	}
	guard := s.MemoryGuardBrief(ctx)
	if !strings.Contains(guard, "Rejected option sets (avoid)") || !strings.Contains(guard, "format=exe inject=apc smw=on") {
		t.Fatalf("MemoryGuardBrief should name rejected option sets: %q", guard)
	}
	if strings.Contains(guard, "format=exe inject=self") {
		t.Fatalf("MemoryGuardBrief listed a superseded rejected option set: %q", guard)
	}
}

func TestVerifiedChampionsCarryRecordedBuildOptions(t *testing.T) {
	ctx := context.Background()
	db, err := telemetry.OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	const currentLoop, priorLoop, priorAltLoop, priorHighLoop = "loop-current", "loop-prior-clean", "loop-prior-alt", "loop-prior-high"
	const sharedCommit = "7817e2dd1868ba5b5e16c0bf6eea70379b392601"
	if err := db.SetChampion(ctx, model.ChampionState{
		LoopID: currentLoop, Module: "loader_windows", CommitSHA: "current-base", Measured: true, Score: 0.7,
		ScoreModel: "endpointpe-v4-model@4.0.74000", Execution: "blocked",
		BuildOptions: map[string]string{"format": "dll", "inject": "apc", "smw": "on"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetChampion(ctx, model.ChampionState{
		LoopID: priorLoop, Module: "loader_windows", CommitSHA: sharedCommit,
		Candidate: 10, Traits: []string{"raw-binary-overlay", "version-info-identity"},
		ScoreModel: "endpointpe-v4-model@4.0.74000", Execution: "verified", High: false,
		BuildOptions:    map[string]string{"format": "exe", "inject": "self", "smw": "on", "debug": "false"},
		ProducerOptions: map[string]string{"packer": "none"},
	}); err != nil {
		t.Fatal(err)
	}
	// Same commit under a different container and older score model must not be
	// deduplicated away, and should be marked stale against the current model.
	if err := db.SetChampion(ctx, model.ChampionState{
		LoopID: priorAltLoop, Module: "loader_windows", CommitSHA: sharedCommit,
		Candidate: 11, Traits: []string{"raw-binary-overlay"},
		ScoreModel: "endpointpe-v4-model@3.9.0", Execution: "verified", High: false,
		BuildOptions: map[string]string{"format": "dll", "inject": "self"},
	}); err != nil {
		t.Fatal(err)
	}
	// High-detection prior champions must be excluded.
	if err := db.SetChampion(ctx, model.ChampionState{
		LoopID: "loop-other-module", Module: "agent_dll_test", CommitSHA: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		Candidate: 30, Execution: "verified", High: false,
		BuildOptions: map[string]string{"format": "exe"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetChampion(ctx, model.ChampionState{
		LoopID: priorHighLoop, Module: "loader_windows", CommitSHA: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Candidate: 12, Execution: "verified", High: true,
		BuildOptions: map[string]string{"format": "exe", "inject": "self"},
	}); err != nil {
		t.Fatal(err)
	}
	s := &Store{DB: db, Cfg: evolvecore.EvolveConfig{LoopID: currentLoop, Module: "loader_windows"}}
	winners := s.verifiedChampionsForModel(ctx, "endpointpe-v4-model@4.0.74000")
	if len(winners) != 2 {
		t.Fatalf("verified winners = %+v, want 2 prior clean champions", winners)
	}
	var foundPrimary, foundAlt bool
	for _, winner := range winners {
		switch winner.LoopID {
		case priorLoop:
			foundPrimary = true
			if winner.CommitSHA != sharedCommit || winner.StaleModel {
				t.Fatalf("primary winner = %+v", winner)
			}
			if winner.BuildOptions["format"] != "exe" || winner.BuildOptions["inject"] != "self" || winner.BuildOptions["debug"] != "false" {
				t.Fatalf("winner build options = %+v, want recorded exe/self container", winner.BuildOptions)
			}
			if winner.ProducerOptions["packer"] != "none" {
				t.Fatalf("winner producer options = %+v, want recorded packer=none", winner.ProducerOptions)
			}
		case priorAltLoop:
			foundAlt = true
			if !winner.StaleModel {
				t.Fatalf("alt winner = %+v, want StaleModel=true", winner)
			}
		default:
			t.Fatalf("unexpected winner loop %q: %+v", winner.LoopID, winner)
		}
	}
	if !foundPrimary || !foundAlt {
		t.Fatalf("missing expected winners: primary=%v alt=%v (%+v)", foundPrimary, foundAlt, winners)
	}
	for _, winner := range winners {
		if winner.Module != "loader_windows" {
			t.Fatalf("winner from another module leaked into loader_windows memory: %+v", winner)
		}
	}
	brief := s.MemoryGuardBrief(ctx)
	for _, want := range []string{
		"Verified prior winners", priorLoop, priorAltLoop, "7817e2dd1868",
		"raw-binary-overlay + version-info-identity", "format=exe inject=self",
		"producer_options packer=none", "score_model endpointpe-v4-model@3.9.0, stale",
	} {
		if !strings.Contains(brief, want) {
			t.Fatalf("MemoryGuardBrief missing %q:\n%s", want, brief)
		}
	}
}

func optionTracePK(t *testing.T, db *telemetry.TelemetryDB, key, module string) int64 {
	t.Helper()
	res, err := db.SQL().Exec(`INSERT INTO payloads(payload_key, module) VALUES(?, ?)`, key, module)
	if err != nil {
		t.Fatal(err)
	}
	payloadID, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	res, err = db.SQL().Exec(`INSERT INTO traces(payload_id, run_id, module, source) VALUES(?, ?, ?, 'test')`,
		payloadID, "run-"+key, module)
	if err != nil {
		t.Fatal(err)
	}
	traceID, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	return traceID
}

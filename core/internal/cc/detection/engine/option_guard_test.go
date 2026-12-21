package engine

import (
	"context"
	"strings"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

func TestBaselineChampionBriefShowsEvaluationThreshold(t *testing.T) {
	ctx := context.Background()
	const loopID = "loop-baseline-threshold"
	_, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild, nil)
	defer func() { _ = db.Close() }()

	const commitSHA = "00d0855788d9da0f922a2068d7cc681a752229cb"
	baselineID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Round: 1, Name: baselineCandidateName, BaseCommit: commitSHA,
		State: CandidateStateEvaluated, Verdict: string(CandidateVerdictBaseline),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: baselineID, Replicate: 0, Model: "endpointpe-v4-model@4.0.74000",
		Score: 0.738, Threshold: 0.58, Execution: executionBlocked, DetectionHigh: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetChampion(ctx, ChampionState{
		LoopID: loopID, CommitSHA: commitSHA, Candidate: 0, Measured: true,
		Score: 0.738, ScoreModel: "endpointpe-v4-model@4.0.74000", Execution: executionBlocked,
		Findings: []string{"high elastic/malware-prevention-alert Malware Prevention Alert"},
	}); err != nil {
		t.Fatal(err)
	}
	e := &evolver{db: db, cfg: EvolveConfig{LoopID: loopID}, logf: func(logging.Class, string, ...any) {}}
	if got := e.championEvaluationThreshold(ctx, ChampionState{
		LoopID: loopID, CommitSHA: commitSHA, Candidate: 0, Measured: true,
	}); got != 0.58 {
		t.Fatalf("championEvaluationThreshold = %v, want 0.58", got)
	}
	brief := e.championBrief(ctx)
	if !strings.Contains(brief, "threshold 0.580") || !strings.Contains(brief, "gap +0.158") {
		t.Fatalf("championBrief missing threshold/gap:\n%s", brief)
	}
}

func TestPlannerAndEditorRejectKnownBadOptionSetAcrossLoops(t *testing.T) {
	ctx := context.Background()
	const (
		loopID     = "loop-option-guard"
		priorLoop  = "loop-option-guard-prior"
		module     = "loader_windows"
		scoreModel = "endpointpe-v4-model@4.0.74000"
	)
	_, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild, nil)
	defer func() { _ = db.Close() }()

	const commitSHA = "00d0855788d9da0f922a2068d7cc681a752229cb"
	champion := ChampionState{
		LoopID: loopID, CommitSHA: commitSHA, Measured: true, Score: 0.738,
		ScoreModel: scoreModel, Execution: executionBlocked, High: true,
		BuildOptions: map[string]string{"format": "dll", "inject": "apc", "smw": "on"},
		Findings:     []string{"high elastic/malware-prevention-alert Malware Prevention Alert"},
	}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	badID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: priorLoop, Round: 4, Name: buildOptionsCandidateName,
		BaseCommit: "prior-base", BuildOptions: map[string]string{"format": "exe", "inject": "self", "smw": "on"},
		State: CandidateStateEvaluated, Verdict: string(CandidateVerdictRejected),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: badID, Replicate: 0, TracePK: optionTracePK(t, db, "guard-self", module),
		Model: scoreModel, Score: 0.997, Execution: executionBlocked,
	}); err != nil {
		t.Fatal(err)
	}
	remoteID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: priorLoop, Round: 5, Name: buildOptionsCandidateName,
		BaseCommit: "prior-base", BuildOptions: map[string]string{"format": "exe", "inject": "apc", "smw": "on"},
		State: CandidateStateEvaluated, Verdict: string(CandidateVerdictRejected),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: remoteID, Replicate: 0, TracePK: optionTracePK(t, db, "guard-remote", module),
		Model: scoreModel, Score: 0.979, Execution: executionBlocked,
	}); err != nil {
		t.Fatal(err)
	}

	e := &evolver{
		db:   db,
		cfg:  EvolveConfig{LoopID: loopID, Module: module},
		logf: func(logging.Class, string, ...any) {},
	}
	if outcomes := e.memory().OptionOutcomes(ctx); len(outcomes) == 0 {
		t.Fatalf("setup: option history is empty for model %q module %q", e.memory().ActiveScoreModel(ctx), e.cfg.Module)
	}
	c := newCoordinator(e, scriptedProvider{answer: `{}`}, "scripted", "")
	plan := plannerPlan{
		Action: "test", Mechanism: "pe-image", Technique: "container-format-exe-self",
		EditorBrief: "switch to exe/self", BuildOptions: map[string]string{"format": "exe", "inject": "self"},
	}
	if err := c.ValidatePlannerPlan(ctx, plan); err == nil || !strings.Contains(err.Error(), "already measured as rejected") {
		t.Fatalf("ValidatePlannerPlan = %v, want known-bad option rejection", err)
	}
	plan.BuildOptions = map[string]string{"format": "exe", "inject": "ct"}
	if err := c.ValidatePlannerPlan(ctx, plan); err == nil || !strings.Contains(err.Error(), "already measured as rejected") {
		t.Fatalf("ValidatePlannerPlan(equivalent apc->ct) = %v, want known-bad option rejection", err)
	}
	plan.BuildOptions = map[string]string{"format": "dll", "inject": "ct"}
	if err := c.ValidatePlannerPlan(ctx, plan); err == nil || !strings.Contains(err.Error(), "runtime-only build options") {
		t.Fatalf("ValidatePlannerPlan(runtime-only) = %v, want static-block rejection", err)
	}
	plan.BuildOptions = map[string]string{"format": "dll", "inject": "self"}
	if err := c.ValidatePlannerPlan(ctx, plan); err != nil {
		t.Fatalf("file-shape change rejected: %v", err)
	}
	plan.BuildOptions = map[string]string{"format": "service", "inject": "apc"}
	if err := c.ValidatePlannerPlan(ctx, plan); err != nil {
		t.Fatalf("untested option set rejected: %v", err)
	}
	plan.BuildOptions = map[string]string{"format": "dll", "inject": "self", "arch": "x64"}
	if err := c.ValidatePlannerPlan(ctx, plan); err == nil || !strings.Contains(err.Error(), "filled in by the host") {
		t.Fatalf("ValidatePlannerPlan(host-managed arch) = %v, want host-managed rejection", err)
	}
	// A fresh loop has no local champion yet, but prior-loop option outcomes are
	// still authoritative: the planner must not commit an already rejected set.
	fresh := &evolver{
		db:   db,
		cfg:  EvolveConfig{LoopID: "loop-option-guard-fresh", Module: "loader_windows"},
		logf: func(logging.Class, string, ...any) {},
	}
	fresh.replaceBuildOptions(map[string]string{"format": "dll", "inject": "apc", "smw": "on"})
	freshCoordinator := newCoordinator(fresh, scriptedProvider{answer: `{}`}, "scripted", "")
	freshPlan := plannerPlan{
		Action: "test", Mechanism: "pe-image", Technique: "container-format-exe-apc",
		EditorBrief: "switch to exe/apc",
		BuildOptions: map[string]string{
			"format": "exe", "inject": "apc", "smw": "on", "debug": "false",
		},
	}
	if err := freshCoordinator.ValidatePlannerPlan(ctx, freshPlan); err == nil || !strings.Contains(err.Error(), "already measured as rejected") {
		t.Fatalf("fresh ValidatePlannerPlan = %v, want known-bad option rejection", err)
	}
	fresh.replaceBuildOptions(map[string]string{"format": "exe", "inject": "apc", "smw": "on"})
	if err := fresh.validateOptionOnlyRound(ctx); err == nil || !strings.Contains(err.Error(), "already measured as rejected") {
		t.Fatalf("fresh validateOptionOnlyRound = %v, want known-bad option rejection", err)
	}
	e.replaceBuildOptions(map[string]string{"format": "exe", "inject": "self", "smw": "on"})
	if err := e.validateOptionOnlyRound(ctx); err == nil || !strings.Contains(err.Error(), "already measured as rejected") {
		t.Fatalf("validateOptionOnlyRound = %v, want cross-loop known-bad rejection", err)
	}
	e.replaceBuildOptions(map[string]string{"format": "exe", "inject": "ct", "smw": "on"})
	if err := e.validateOptionOnlyRound(ctx); err == nil || !strings.Contains(err.Error(), "already measured as rejected") {
		t.Fatalf("validateOptionOnlyRound(apc->ct) = %v, want equivalent known-bad rejection", err)
	}
	e.replaceBuildOptions(map[string]string{"format": "service", "inject": "apc", "smw": "on"})
	if err := e.validateOptionOnlyRound(ctx); err != nil {
		t.Fatalf("untested option-only round rejected: %v", err)
	}

	// A runtime-only option change cannot clear a pre-execution static ML block.
	champion.ScoreModel = "endpointpe-v4-model@4.0.74000"
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	e.replaceBuildOptions(map[string]string{"format": "dll", "inject": "ct", "smw": "on"})
	if err := e.validateOptionOnlyRound(ctx); err == nil || !strings.Contains(err.Error(), "runtime-only build options") {
		t.Fatalf("runtime-only option change = %v, want static-block rejection", err)
	}
}

func TestParsePlannerPlanAcceptsStructuredOptions(t *testing.T) {
	plan, err := parsePlannerPlan(`{"action":"test","mechanism":"pe-image","technique":"container-pivot","prediction":"score drops","build_options":{"format":"exe","inject":"self"},"producer_options":{"link_options":"+mutate"}}`)
	if err != nil {
		t.Fatalf("parsePlannerPlan error: %v", err)
	}
	if !model.OptionsEqual(plan.BuildOptions, map[string]string{"format": "exe", "inject": "self"}) {
		t.Fatalf("BuildOptions = %v", plan.BuildOptions)
	}
	if !model.OptionsEqual(plan.ProducerOptions, map[string]string{"link_options": "+mutate"}) {
		t.Fatalf("ProducerOptions = %v", plan.ProducerOptions)
	}
	e := &evolver{cfg: EvolveConfig{LoopID: "loop-options-brief"}, logf: func(logging.Class, string, ...any) {}}
	c := newCoordinator(e, scriptedProvider{answer: `{}`}, "scripted", "")
	brief := c.EditorBrief(plan)
	if !strings.Contains(brief, "Planned build options:") || !strings.Contains(brief, "format=exe") {
		t.Fatalf("EditorBrief missing planned build options:\n%s", brief)
	}
	if !strings.Contains(brief, "Planned producer options:") || !strings.Contains(brief, "link_options=+mutate") {
		t.Fatalf("EditorBrief missing planned producer options:\n%s", brief)
	}
}

func TestPlannedOptionTargetsMergeChampionOptions(t *testing.T) {
	ctx := context.Background()
	_, db, _, _ := newRoundTestEngine(t, "loop-planned-options", roundTestBuild, nil)
	defer func() { _ = db.Close() }()
	champion := ChampionState{
		LoopID: "loop-planned-options", CommitSHA: "base", Measured: true, Score: 0.8,
		ScoreModel: "endpointpe-v4-model", Execution: executionBlocked,
		BuildOptions: map[string]string{"format": "dll", "inject": "apc", "smw": "on"},
	}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	e := &evolver{db: db, cfg: EvolveConfig{LoopID: champion.LoopID, Module: "loader_windows"}, logf: func(logging.Class, string, ...any) {}}
	buildOpts, producerOpts, gotChampion, measured, err := e.plannedOptionTargets(ctx, plannerPlan{
		Action: "test", BuildOptions: map[string]string{"format": "exe", "inject": "self"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !measured || gotChampion.CommitSHA != "base" {
		t.Fatalf("champion = %+v measured=%v", gotChampion, measured)
	}
	if !model.OptionsEqual(buildOpts, map[string]string{"format": "exe", "inject": "self", "smw": "on"}) {
		t.Fatalf("merged build options = %v", buildOpts)
	}
	if len(producerOpts) != 0 {
		t.Fatalf("producer options = %v, want empty", producerOpts)
	}
}

func TestSameFileShapeCollapsesRemoteInjectionOnly(t *testing.T) {
	if !model.SameFileShape(
		map[string]string{"format": "dll", "inject": "apc", "smw": "on"},
		map[string]string{"format": "dll", "inject": "ct", "smw": "off"},
	) {
		t.Fatal("apc and ct with runtime knobs differ, want same file shape")
	}
	if model.SameFileShape(
		map[string]string{"format": "dll", "inject": "apc"},
		map[string]string{"format": "dll", "inject": "self"},
	) {
		t.Fatal("self-load reported as same file shape as remote injection")
	}
}

func optionTracePK(t *testing.T, db *TelemetryDB, key, module string) int64 {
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

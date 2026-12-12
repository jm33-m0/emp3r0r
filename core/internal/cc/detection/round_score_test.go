package detection

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

func TestExtractRoundScorePriority(t *testing.T) {
	t.Run("edr ml verdict wins over findings", func(t *testing.T) {
		stages := []StageResult{{
			Kind: StageEDR, Status: "completed",
			Raw: json.RawMessage(`{"alerts":[{"severity":"high","raw":{"file":{"Ext":{"malware_classification":{"identifier":"endpointpe-v4-model","score":0.87,"threshold":0.58}}}}}]}`),
		}}
		findings := []Finding{
			{Stage: StageDynamic, Tool: "moneta", Severity: "high", Rule: "moneta/private-exec"},
		}
		model, score, threshold := extractRoundScore(stages, findings)
		if model != "endpointpe-v4-model" || score != 0.87 || threshold != 0.58 {
			t.Fatalf("got (%q, %v, %v), want (endpointpe-v4-model, 0.87, 0.58)", model, score, threshold)
		}
	})

	t.Run("detection findings fallback skips cleanup and noise", func(t *testing.T) {
		findings := []Finding{
			{Stage: StageDynamic, Tool: "falco", Severity: "high", Rule: "falco/memfd"},
			{Stage: StageDynamic, Tool: "tracee", Severity: "medium", Rule: "tracee/ptrace"},
			{Stage: StageEDR, Tool: "elastic", Severity: "medium", Rule: elasticHarnessCleanupFinding},
			{Stage: StageDynamic, Tool: "tracee", Severity: "high", Rule: "tracee/noise", Signal: "noise"},
			{Stage: StageStatic, Tool: "pe-info", Severity: "medium", Rule: "pe/sections"},
		}
		model, score, _ := extractRoundScore(nil, findings)
		if model != scoreModelFindingsDetection || score != 5.5 {
			t.Fatalf("got (%q, %v), want (%q, 5.5)", model, score, scoreModelFindingsDetection)
		}
	})

	t.Run("hygiene findings fallback when detections are zero", func(t *testing.T) {
		findings := []Finding{
			{Stage: StageStatic, Tool: "pe-info", Severity: "medium", Rule: "pe/sections"},
			{Stage: StageStatic, Tool: "pe-info", Severity: "low", Rule: "pe/checksum"},
		}
		model, score, _ := extractRoundScore(nil, findings)
		if model != scoreModelFindingsHygiene || score != 2.0 {
			t.Fatalf("got (%q, %v), want (%q, 2.0)", model, score, scoreModelFindingsHygiene)
		}
	})

	t.Run("clean run returns empty model", func(t *testing.T) {
		model, score, _ := extractRoundScore(nil, nil)
		if model != "" || score != 0 {
			t.Fatalf("got (%q, %v), want empty", model, score)
		}
	})
}

func TestRoundFindingsScoreUsesFindingsBandAndCoverageParity(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-findings-score"
	fullCov := &TelemetryCoverage{
		Delivered: []string{"tracee", "falco"},
		Analyzers: map[string]string{"tracee": "ok", "falco": "ok"},
	}
	degradedCov := &TelemetryCoverage{
		Delivered: []string{"tracee"},
		Analyzers: map[string]string{"tracee": "ok", "falco": "failed"},
	}
	engine, db, rec, root := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			switch candidate.Name {
			case baselineCandidateName:
				return CandidateEvaluation{
					Model: scoreModelFindingsDetection, Score: 8.0,
					Execution: executionBlocked, DetectionHigh: true, Coverage: fullCov,
				}, nil
			case "alpha":
				return CandidateEvaluation{
					Model: scoreModelFindingsDetection, Score: 4.0,
					Execution: executionBlocked, DetectionHigh: true, Coverage: fullCov,
				}, nil
			case "beta":
				return CandidateEvaluation{
					Model: scoreModelFindingsDetection, Score: 7.5,
					Execution: executionBlocked, DetectionHigh: true, Coverage: fullCov,
				}, nil
			default: // gamma: lower score only because falco failed
				return CandidateEvaluation{
					Model: scoreModelFindingsDetection, Score: 4.0,
					Execution: executionBlocked, DetectionHigh: true, Coverage: degradedCov,
				}, nil
			}
		})
	defer db.Close()
	base := roundTestTraitBase(t, db, loopID)
	commitTestTrait(t, ctx, rec, root, db, loopID, base, "beta", "b.c", "b1\n")
	commitTestTrait(t, ctx, rec, root, db, loopID, base, "gamma", "g.c", "g1\n")
	champion := ChampionState{LoopID: loopID, CommitSHA: base}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}

	result, err := engine.Run(ctx, champion, []plannedCandidate{
		{Name: "alpha", Traits: []string{"alpha"}},
		{Name: "beta", Traits: []string{"beta"}},
		{Name: "gamma", Traits: []string{"gamma"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Band < findingsBandFloor {
		t.Fatalf("band = %v, want >= %v for findings score model", result.Band, findingsBandFloor)
	}
	if got := findTestCandidate(t, result, "alpha").Verdict; got != CandidateVerdictAccepted {
		t.Fatalf("alpha verdict = %q, want accepted", got)
	}
	if got := findTestCandidate(t, result, "beta").Verdict; got != CandidateVerdictNeutral {
		t.Fatalf("beta verdict = %q, want neutral (delta 0.5 < findings band 1.0)", got)
	}
	if got := findTestCandidate(t, result, "gamma").Verdict; got != CandidateVerdictNeutral {
		t.Fatalf("gamma verdict = %q, want neutral (missing falco coverage)", got)
	}
}

func TestRoundCrossModelTierTransition(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-tier-transition"
	engine, db, _, _ := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, _ Candidate, _ string) (CandidateEvaluation, error) {
			return CandidateEvaluation{
				Model: scoreModelFindingsHygiene, Score: 3.0,
				Execution: executionVerified, Verified: true,
			}, nil
		})
	defer db.Close()
	base := roundTestTraitBase(t, db, loopID)
	champion := ChampionState{
		LoopID: loopID, CommitSHA: base, Measured: true,
		Score: 0.80, ScoreModel: "endpointpe-v4-model",
		Execution: executionBlocked, High: true,
	}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}

	result, err := engine.Run(ctx, champion, []plannedCandidate{{Name: "alpha", Traits: []string{"alpha"}}})
	if err != nil {
		t.Fatal(err)
	}
	alpha := findTestCandidate(t, result, "alpha")
	if alpha.Verdict != CandidateVerdictAccepted {
		t.Fatalf("alpha verdict = %q, want accepted on the tier drop from an ML alert to hygiene findings", alpha.Verdict)
	}
	state, err := engine.ApplyDecision(ctx, result, RoundDecision{
		Champion: alpha.Candidate.ID, Keep: []string{"alpha"}, Rationale: "bypassed ML verdict",
	})
	if err != nil {
		t.Fatal(err)
	}
	if state.ScoreModel != scoreModelFindingsHygiene || state.Score != 3.0 {
		t.Fatalf("promoted champion = model:%q score:%v, want %q / 3.0", state.ScoreModel, state.Score, scoreModelFindingsHygiene)
	}
	stored, ok, err := db.Champion(ctx, loopID)
	if err != nil || !ok {
		t.Fatalf("stored champion = %v %v", ok, err)
	}
	if stored.ScoreModel != scoreModelFindingsHygiene {
		t.Fatalf("stored ScoreModel = %q, want %q", stored.ScoreModel, scoreModelFindingsHygiene)
	}
}

func TestRoundCleanCandidateAccepted(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-clean-accepted"
	fullCov := &TelemetryCoverage{
		Delivered: []string{"rededr", "elastic"},
		Analyzers: map[string]string{"rededr": "ok", "elastic": "ok"},
	}
	degradedCov := &TelemetryCoverage{
		Delivered: []string{"rededr"},
		Analyzers: map[string]string{"rededr": "ok", "elastic": "failed"},
	}
	engine, db, rec, root := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			switch candidate.Name {
			case baselineCandidateName:
				return CandidateEvaluation{
					Model: "endpointpe-v4-model", Score: 0.85,
					Execution: executionBlocked, DetectionHigh: true, Coverage: fullCov,
				}, nil
			case "alpha":
				// Clean verified run: zero ML verdicts, zero findings, preserved coverage.
				return CandidateEvaluation{
					Execution: executionVerified, Verified: true,
					DetectionHigh: false, Coverage: fullCov,
				}, nil
			case "beta":
				// Verified run that still triggered an unscored high detection.
				return CandidateEvaluation{
					Execution: executionVerified, Verified: true,
					DetectionHigh: true, Coverage: fullCov,
				}, nil
			default: // gamma: zero findings only because elastic failed
				return CandidateEvaluation{
					Execution: executionVerified, Verified: true,
					DetectionHigh: false, Coverage: degradedCov,
				}, nil
			}
		})
	defer db.Close()
	base := roundTestTraitBase(t, db, loopID)
	commitTestTrait(t, ctx, rec, root, db, loopID, base, "beta", "b.c", "b1\n")
	commitTestTrait(t, ctx, rec, root, db, loopID, base, "gamma", "g.c", "g1\n")
	champion := ChampionState{LoopID: loopID, CommitSHA: base}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}

	result, err := engine.Run(ctx, champion, []plannedCandidate{
		{Name: "alpha", Traits: []string{"alpha"}},
		{Name: "beta", Traits: []string{"beta"}},
		{Name: "gamma", Traits: []string{"gamma"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := findTestCandidate(t, result, "alpha").Verdict; got != CandidateVerdictAccepted {
		t.Fatalf("alpha verdict = %q, want accepted for clean verified candidate", got)
	}
	if got := findTestCandidate(t, result, "beta").Verdict; got != CandidateVerdictNeutral {
		t.Fatalf("beta verdict = %q, want neutral when detection high persists", got)
	}
	if got := findTestCandidate(t, result, "gamma").Verdict; got != CandidateVerdictNeutral {
		t.Fatalf("gamma verdict = %q, want neutral when scanner coverage degraded", got)
	}
}

func TestRoundReplicateDegradedCoverageNotMasked(t *testing.T) {
	ctx := t.Context()
	const loopID = "loop-replicate-coverage"
	fullCov := &TelemetryCoverage{
		Delivered: []string{"tracee", "falco"},
		Analyzers: map[string]string{"tracee": "ok", "falco": "ok"},
	}
	degradedCov := &TelemetryCoverage{
		Delivered: []string{"tracee"},
		Analyzers: map[string]string{"tracee": "ok", "falco": "failed"},
	}
	calls := map[string]int{}
	engine, db, rec, root := newRoundTestEngine(t, loopID, roundTestBuild,
		func(_ context.Context, candidate Candidate, _ string) (CandidateEvaluation, error) {
			calls[candidate.Name]++
			n := calls[candidate.Name]
			switch candidate.Name {
			case baselineCandidateName:
				return CandidateEvaluation{
					Model: scoreModelFindingsDetection, Score: 8.0,
					Execution: executionBlocked, DetectionHigh: true, Coverage: fullCov,
				}, nil
			case "alpha":
				// Replicate 1 full (8.0), replicate 2 degraded (4.0) -> median 6.0.
				if n == 1 {
					return CandidateEvaluation{
						Model: scoreModelFindingsDetection, Score: 8.0,
						Execution: executionBlocked, DetectionHigh: true, Coverage: fullCov,
					}, nil
				}
				return CandidateEvaluation{
					Model: scoreModelFindingsDetection, Score: 4.0,
					Execution: executionBlocked, DetectionHigh: true, Coverage: degradedCov,
				}, nil
			case "beta":
				// Replicate 1 degraded (4.0), replicate 2 full (8.0) -> median 6.0.
				if n == 1 {
					return CandidateEvaluation{
						Model: scoreModelFindingsDetection, Score: 4.0,
						Execution: executionBlocked, DetectionHigh: true, Coverage: degradedCov,
					}, nil
				}
				return CandidateEvaluation{
					Model: scoreModelFindingsDetection, Score: 8.0,
					Execution: executionBlocked, DetectionHigh: true, Coverage: fullCov,
				}, nil
			default: // gamma: both replicates full (4.0)
				return CandidateEvaluation{
					Model: scoreModelFindingsDetection, Score: 4.0,
					Execution: executionBlocked, DetectionHigh: true, Coverage: fullCov,
				}, nil
			}
		})
	defer db.Close()
	engine.replicates = 2
	base := roundTestTraitBase(t, db, loopID)
	commitTestTrait(t, ctx, rec, root, db, loopID, base, "beta", "b.c", "b1\n")
	commitTestTrait(t, ctx, rec, root, db, loopID, base, "gamma", "g.c", "g1\n")
	champion := ChampionState{LoopID: loopID, CommitSHA: base}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}

	result, err := engine.Run(ctx, champion, []plannedCandidate{
		{Name: "alpha", Traits: []string{"alpha"}},
		{Name: "beta", Traits: []string{"beta"}},
		{Name: "gamma", Traits: []string{"gamma"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := findTestCandidate(t, result, "alpha").Verdict; got != CandidateVerdictNeutral {
		t.Fatalf("alpha verdict = %q, want neutral when replicate 2 lost falco", got)
	}
	if got := findTestCandidate(t, result, "beta").Verdict; got != CandidateVerdictNeutral {
		t.Fatalf("beta verdict = %q, want neutral when replicate 1 lost falco", got)
	}
	if got := findTestCandidate(t, result, "gamma").Verdict; got != CandidateVerdictAccepted {
		t.Fatalf("gamma verdict = %q, want accepted when both replicates kept full coverage", got)
	}
}

func TestSelectScoreModelSkipsEmptySlices(t *testing.T) {
	scoresByModel := map[string][]float64{
		"endpointpe-v4-model":       {},
		scoreModelFindingsDetection: {5.0, 6.0},
	}
	order := []string{"endpointpe-v4-model", scoreModelFindingsDetection}
	model, scores, dropped := selectScoreModel(scoresByModel, order)
	if model != scoreModelFindingsDetection || len(scores) != 2 || dropped != 0 {
		t.Fatalf("selectScoreModel = (%q, %v, %d), want (%q, [5 6], 0)", model, scores, dropped, scoreModelFindingsDetection)
	}
}

func TestCreateRunnablePlanChecksConfiguredStagesAndUsesRetryBase(t *testing.T) {
	var probes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health":
			probes.Add(1)
			_, _ = w.Write([]byte(`{"status":"ok","scanners":{"static":{"yara":true},"dynamic":{}}}`))
		case "/api/edr/profiles":
			// EDR profiles fail to probe on every attempt.
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	artifact := filepath.Join(t.TempDir(), "test.exe")
	if err := os.WriteFile(artifact, []byte("MZ\x90\x00test"), 0o644); err != nil {
		t.Fatal(err)
	}
	loop, err := NewLoop(LoopConfig{SandboxURL: srv.URL, StoreRoot: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		loop: loop,
		cfg: EvolveConfig{
			Module:    "loader_windows",
			Platform:  platformWindows,
			Stages:    []string{"static", "edr"},
			RetryBase: time.Millisecond,
		},
	}
	start := time.Now()
	_, err = e.createRunnablePlan(t.Context(), Request{
		Module: "loader_windows", Platform: platformWindows, ArtifactPath: artifact,
	}, true, false, true)
	elapsed := time.Since(start)
	if !errors.Is(err, ErrSandboxUnreachable) {
		t.Fatalf("err = %v, want ErrSandboxUnreachable when EDR stage is not runnable", err)
	}
	if probes.Load() != planProbeAttempts {
		t.Fatalf("probes = %d, want %d retries", probes.Load(), planProbeAttempts)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("createRunnablePlan took %v, want fast RetryBase backoff", elapsed)
	}
}

func TestAgentOnlyModulePipelineAndBuildPayload(t *testing.T) {
	modDir := t.TempDir()
	manifest := `[{"name":"agent_only","build":"bash ./build.sh","is_local":true,"parameters":[{"name":"output","type":"string"}]}]`
	if err := os.WriteFile(filepath.Join(modDir, "config.json"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	artifactPath := filepath.Join(t.TempDir(), "agent.bin")
	if err := os.WriteFile(artifactPath, []byte("raw-agent-payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg: EvolveConfig{
			Module:    "agent_only",
			ModuleDir: modDir,
			Platform:  platformLinux,
			Stages:    []string{"dynamic"},
			Build: func(_ string, values map[string]string) (string, error) {
				if _, has := values["shellcode"]; has {
					t.Errorf("unexpected shellcode flag passed to agent-only module")
				}
				if _, has := values["agent-pic"]; has {
					t.Errorf("unexpected agent-pic flag passed to agent-only module")
				}
				return "[+] generated payload: " + artifactPath + " (17 bytes)\n", nil
			},
		},
		logf: func(logging.Class, string, ...any) {},
	}

	pipeRes, err := e.pipelineTool().Call(t.Context(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	var pipeOut map[string]any
	if err := json.Unmarshal([]byte(pipeRes.Flatten()), &pipeOut); err != nil {
		t.Fatalf("unmarshal pipeline output: %v", err)
	}
	carrier, _ := pipeOut["carrier"].(map[string]any)
	if runnable, _ := carrier["runnable"].(bool); !runnable {
		t.Fatalf("carrier = %v, want runnable=true for agent-only module without shellcode", carrier)
	}

	buildRes, err := e.buildPayloadTool().Call(t.Context(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	buildText := buildRes.Flatten()
	if buildRes.IsError || strings.Contains(buildText, "no active shellcode") {
		t.Fatalf("buildPayloadTool failed on agent-only module: %+v (%s)", buildRes, buildText)
	}
	var buildOut map[string]any
	if err := json.Unmarshal([]byte(buildText), &buildOut); err != nil {
		t.Fatalf("unmarshal buildPayload output: %v (%s)", err, buildText)
	}
	if runnable, _ := buildOut["runnable"].(bool); !runnable {
		t.Fatalf("buildPayload output = %v, want runnable=true", buildOut)
	}
}

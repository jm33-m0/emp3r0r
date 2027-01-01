package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/report"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/sandbox"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/telemetry"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/workspace"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
)

// RunEvolve builds a baseline artifact, then lets a Norma agent drive the
// iteration. Bulk feedback, builds, and telemetry stay in SQLite; the model
// context carries instructions and bounded tool results only.
func RunEvolve(ctx context.Context, cfg EvolveConfig) (*EvolveResult, error) {
	if err := NormalizeEvolveConfig(&cfg); err != nil {
		return nil, err
	}
	provider, modelName, err := resolveEvolveProvider(cfg)
	if err != nil {
		return nil, err
	}
	loop, err := openEvolveLoop(cfg)
	if err != nil {
		return nil, err
	}
	defer func() { _ = loop.Telemetry.Close() }()
	rs, isLocalRules, err := model.LoadAndActivateRules(cfg.StoreRoot, cfg.RulesFile)
	if err != nil {
		return nil, fmt.Errorf("load telemetry rules: %w", err)
	}
	if isLocalRules && loop.Client != nil && rs != nil && len(rs.RawYAML) > 0 {
		pushCtx, cancelPush := context.WithTimeout(ctx, 5*time.Second)
		_ = loop.Client.PushRules(pushCtx, rs.RawYAML, false)
		cancelPush()
	} else if !isLocalRules && loop.Client != nil {
		syncCtx, cancelSync := context.WithTimeout(ctx, 5*time.Second)
		if synced, syncErr := loop.Client.FetchRules(syncCtx); syncErr == nil && synced != nil {
			model.SetActiveRuleSet(synced)
			rs = synced
		}
		cancelSync()
	}
	e := newEvolverFromConfig(cfg, loop)
	e.localRulesOverride = isLocalRules
	if rs != nil {
		e.activeRulesSHA = rs.SHA256
		e.log("telemetry rules: %s (sha256=%.12s, %d rules, %d correlations)", rs.Source, rs.SHA256, len(rs.Rules), len(rs.Correlations))
	}
	guest, closeGuest, err := openEvolveGuest(cfg)
	if err != nil {
		return nil, err
	}
	if guest != nil {
		e.guest = guest
		defer closeGuest()
	}
	if err := e.initAttempt(ctx); err != nil {
		return nil, err
	}
	if err := e.checkRoundBudget(cfg.Iterations); err != nil {
		return nil, err
	}
	e.backfillLoopMemory(ctx)
	e.logEvolveStart(cfg, modelName)
	e.started = time.Now()
	progressDone := make(chan struct{})
	go e.progressLoop(ctx, progressDone)
	defer close(progressDone)
	completed := false
	defer func() {
		if !completed {
			e.persistPartial()
		}
	}()
	e.openKnowledge()
	if e.knowledge != nil {
		defer func() { _ = e.knowledge.Close() }()
	}
	e.openElasticRules()
	if e.rules != nil {
		defer func() { _ = e.rules.Close() }()
	}
	provider = wrapEvolveProvider(provider, e.logf, cfg.StreamIdleTimeout)
	c := newCoordinator(e, provider, modelName, e.knowledgeState(ctx))
	answer, err := c.Run(ctx)
	if err != nil {
		return nil, err
	}
	answer = e.completeAnswer(ctx, cfg, c, answer)
	e.applyFinalVerification(ctx, cfg, c, answer)
	verified, _ := answer["payload_verified"].(bool)
	answer["agent_online_seen"] = e.agentSeenOnline.Load()
	usage := e.usage.Snapshot(cfg.Pricing)
	answer["token_usage"] = usage
	encoded, err := json.Marshal(answer)
	if err != nil {
		return nil, fmt.Errorf("encode loop answer: %w", err)
	}
	report, err := e.publishEvolveOutputs(ctx, cfg, answer, encoded)
	if err != nil {
		return nil, err
	}
	completed = true
	return &EvolveResult{
		LoopID: cfg.LoopID, BaseLoopID: e.baseLoopID, Attempt: e.attempt,
		GlobalCycles: e.usedRounds(), SourceTreeHash: e.sourceTreeHash,
		Answer: encoded, Report: report,
		PayloadVerified: verified, AgentOnlineSeen: e.agentSeenOnline.Load(),
		ExpectedAgentUUID: e.expectedAgentUUID, TokenUsage: usage,
	}, nil
}

func resolveEvolveProvider(cfg EvolveConfig) (llm.Provider, string, error) {
	provider := cfg.Provider
	model := cfg.Model
	if provider == nil {
		var err error
		provider, model, err = report.ConfiguredProvider()
		if err != nil {
			return nil, "", err
		}
	}
	if provider == nil {
		return nil, "", fmt.Errorf("detection loop has no model: set EMP3R0R_DETECTION_MODEL and the provider API key")
	}
	if model == "" {
		model = "configured"
	}
	return provider, model, nil
}

func openEvolveLoop(cfg EvolveConfig) (*Loop, error) {
	loop, err := NewLoop(LoopConfig{SandboxURL: cfg.SandboxURL, Platform: cfg.Platform, StoreRoot: cfg.StoreRoot})
	if err != nil {
		return nil, err
	}
	if loop.Telemetry == nil {
		return nil, fmt.Errorf("telemetry database is not configured")
	}
	return loop, nil
}

func newEvolverFromConfig(cfg EvolveConfig, loop *Loop) *evolver {
	e := &evolver{
		cfg: cfg, loop: loop, db: loop.Telemetry, logf: cfg.Logf, artifactState: artifactState{
			shellcode:                 cfg.Shellcode,
			agentArtifact:             strings.TrimSpace(cfg.InitialAgentArtifact),
			initialShellcodeGenerated: cfg.InitialShellcodeGenerated,
			shellcodeGenerated:        cfg.InitialShellcodeGenerated,
			activeProducer:            strings.ToLower(strings.TrimSpace(cfg.InitialProducer)),

			agentGlibc:    strings.TrimSpace(cfg.AgentGlibc),
			agentDynload:  strings.TrimSpace(cfg.AgentDynload),
			agentLibc:     strings.TrimSpace(cfg.AgentLibc),
			agentResolver: strings.ToLower(strings.TrimSpace(cfg.AgentResolver)),
		}, verifyState: verifyState{expectedAgentUUID: strings.TrimSpace(cfg.ExpectedAgentUUID)},
	}
	if e.logf == nil {
		e.logf = func(logging.Class, string, ...any) {}
	}
	e.initBuildOptions(initialBuildOptions(cfg))
	if e.shellcodeGenerated || strings.TrimSpace(e.expectedAgentUUID) != "" {
		e.setActiveAgentSpoof(e.evolverAgentSpoofProvider())
	}
	return e
}

func openEvolveGuest(cfg EvolveConfig) (model.GuestRunner, func(), error) {
	switch {
	case cfg.GuestRunner != nil:
		return cfg.GuestRunner, func() { _ = cfg.GuestRunner.Close() }, nil
	case cfg.Guest != nil:
		guest, err := sandbox.NewGuestSSH(*cfg.Guest, cfg.StoreRoot)
		if err != nil {
			return nil, nil, fmt.Errorf("guest SSH: %w", err)
		}
		return guest, func() { _ = guest.Close() }, nil
	}
	return nil, nil, nil
}

func (e *evolver) initAttempt(ctx context.Context) error {
	e.baseLoopID = strings.TrimSpace(e.cfg.BaseLoopID)
	if e.baseLoopID == "" {
		e.baseLoopID = e.cfg.LoopID
	}
	e.attempt = e.cfg.Attempt
	if e.attempt < 1 {
		e.attempt = 1
	}
	e.operatorPrompts = e.cfg.Prompts
	e.roots = e.sourceRoots()
	if err := e.initGitRecorder(ctx); err != nil {
		return err
	}
	e.sourceTreeHash = e.computeSourceTreeHash()
	if e.attempt > 1 || e.baseLoopID != e.cfg.LoopID {
		if err := e.loadAttemptState(ctx); err != nil {
			return err
		}
	}
	e.restoreRetainedChampion(ctx)
	return nil
}

func (e *evolver) initGitRecorder(ctx context.Context) error {
	recorder, gitErr := func() (*workspace.Recorder, error) {
		var allRoots []model.SourceRoot
		if e.roots != nil {
			for _, name := range e.roots.Names {
				allRoots = append(allRoots, e.roots.Roots[name])
			}
		}
		return workspace.NewRecorder(e.cfg.StoreRoot, e.baseLoopID, allRoots, e.logf)
	}()
	if gitErr != nil {
		return gitErr
	}
	if initErr := recorder.Init(ctx); initErr != nil {
		return fmt.Errorf("git init: %w", initErr)
	}
	e.git = recorder
	return nil
}

// restoreRetainedChampion makes a resumed attempt start from the retained
// champion, never from the half-applied source a crash left behind.
func (e *evolver) restoreRetainedChampion(ctx context.Context) {
	if e.git == nil {
		return
	}
	_, ok, err := e.db.Champion(ctx, e.roundLoopID())
	if err != nil {
		e.logClass(logging.ClassWarning, "read retained champion: %v", err)
		return
	}
	if !ok {
		return
	}
	if err := e.restoreLiveChampion(ctx); err != nil {
		e.logClass(logging.ClassWarning, "restore retained champion: %v", err)
	}
}

func (e *evolver) checkRoundBudget(iterations int) error {
	if e.usedRounds() < iterations {
		return nil
	}
	return fmt.Errorf("%w: %d of %d rounds used across attempts", ErrRoundBudgetExhausted, e.usedRounds(), iterations)
}

func (e *evolver) backfillLoopMemory(ctx context.Context) {
	if repaired, err := e.memory().BackfillChampionCombinations(ctx); err != nil {
		e.logClass(logging.ClassWarning, "loop memory: backfill champion combinations: %v", err)
	} else if repaired > 0 {
		e.log("loop memory: backfilled %d historical champion combinations", repaired)
	}
}

func (e *evolver) logEvolveStart(cfg EvolveConfig, model string) {
	e.log("detection loop %s: base=%s attempt=%d module=%s model=%s shellcode=%s",
		cfg.LoopID, e.baseLoopID, e.attempt, cfg.Module, model, cfg.Shellcode)
	e.logClass(logging.ClassWarning, "the loop executes model-chosen builds on this host; source review and prompt rules do not contain the model, so run it in a dedicated, disposable VM with no host credentials")
	if roots := e.roots.Describe(); roots != "" {
		e.log("source roots: %s", roots)
	}
	if e.sourceTreeHash != "" {
		e.log("source tree: %s", e.sourceTreeHash)
	}
}

func wrapEvolveProvider(provider llm.Provider, logf func(logging.Class, string, ...any), streamIdle time.Duration) llm.Provider {
	rp := NewResilientProvider(provider, logf)
	if streamIdle > 0 {
		rp.IdleTimeout = streamIdle
	}
	return &loggingProvider{next: rp, logf: logf}
}

func (e *evolver) knowledgeState(ctx context.Context) string {
	if e.knowledge == nil {
		return "unavailable; ask the operator to run detect_loop knowledge-sync"
	}
	stats, statsErr := e.knowledge.Stats(ctx)
	if statsErr != nil {
		return "available: " + e.knowledge.Path() + " (coverage query failed; KnowledgeSearch still works)"
	}
	if stats.Documents == 0 {
		return "empty at " + e.knowledge.Path() + "; continue with telemetry and source evidence, and ask the operator to run detect_loop knowledge-sync"
	}
	notebooks := make([]string, 0, 6)
	for _, item := range stats.Notebooks {
		if len(notebooks) >= 6 {
			notebooks = append(notebooks, "...")
			break
		}
		notebooks = append(notebooks, fmt.Sprintf("%s %d/%d content", item.Notebook, item.Contents, item.Documents))
	}
	return fmt.Sprintf("available: %d documents at %s (%d summaries, %d content); notebooks: %s; call KnowledgeStats before searching an unfamiliar surface",
		stats.Documents, e.knowledge.Path(), stats.Summaries, stats.Contents, strings.Join(notebooks, ", "))
}

func (e *evolver) completeAnswer(ctx context.Context, cfg EvolveConfig, coord *coordinator, answer map[string]any) map[string]any {
	if answer == nil {
		answer = map[string]any{
			"summary":  "the coordinator returned no answer",
			"edits":    []any{},
			"residual": []string{"no final answer"},
		}
	}
	if coord.LastDiagnosis != nil {
		answer["debugger_diagnosis"] = coord.LastDiagnosis
	}
	if e.git != nil {
		if commits, gitErr := e.git.CommitAll(ctx, "final"); gitErr != nil {
			e.logClass(logging.ClassWarning, "git final commit: %v", gitErr)
		} else {
			answer["git_heads"] = commits
			answer["git_dir"] = e.git.BaseDir()
		}
	}
	answer["loop_id"] = cfg.LoopID
	answer["base_loop_id"] = e.baseLoopID
	answer["attempt"] = e.attempt
	answer["global_cycles"] = e.usedRounds()
	answer["expected_agent_uuid"] = e.expectedAgentUUID
	answer["shellcode"] = e.activeShellcode()
	answer["producer"] = e.activeProducer
	answer["shellcode_generated"] = e.shellcodeGenerated
	e.sourceTreeHash = e.computeSourceTreeHash()
	if e.sourceTreeHash != "" {
		answer["source_tree_hash"] = e.sourceTreeHash
	}
	return answer
}

func (e *evolver) applyFinalVerification(ctx context.Context, cfg EvolveConfig, coord *coordinator, answer map[string]any) {
	runtimeGate := cfg.Verify != nil && e.dynamicEnabled()
	if cfg.FinalVerify == nil && !runtimeGate {
		return
	}
	if e.expectedAgentUUID == "" {
		answer["payload_verified"] = false
		answer["payload_verification_error"] = "no expected agent UUID"
		return
	}
	verified, output, verifyErr, runtime := e.evaluateFinalPayload(ctx, cfg)
	if runtime != nil {
		answer["runtime_verification"] = runtime
		answer["runtime_verified"] = runtime.Verified
	} else if runtimeGate {
		answer["runtime_verified"] = false
	}
	payloadSeen := e.payloadSeenOnline.Load()
	if verified && runtime != nil && !runtime.Verified {
		answer["payload_verification_note"] = "payload checked in; runtime validation is informational and non-gating — partial probe failures (such as reconnect/pwd) typically occur when the sandbox execution window ends before late probes complete"
	} else if verified && !runtimeGate && (verifyErr != nil || strings.TrimSpace(output) == "") {
		answer["payload_verification_note"] = "this payload checked in; BOF output is not required because the sandbox terminates the beacon after the capture window"
	}
	if !verified && e.guest != nil && !payloadSeen && coord.DebuggerPolicy() == debuggerPolicyFinal {
		// A fresh agent restart cannot fix a guest-side execution fault. Let
		// the debugger inspect the sandbox first, then retry the final check
		// once when it reports a fix.
		verified, output, verifyErr, runtime = e.retryFinalVerification(ctx, cfg, coord, answer, verified, output, verifyErr)
		if runtime != nil {
			answer["runtime_verification"] = runtime
			answer["runtime_verified"] = runtime.Verified
			if verified && !runtime.Verified {
				answer["payload_verification_note"] = "payload checked in; runtime validation is informational and non-gating — partial probe failures (such as reconnect/pwd) typically occur when the sandbox execution window ends before late probes complete"
			}
		} else if runtimeGate {
			answer["runtime_verified"] = false
		}
	}
	answer["payload_verified"] = verified
	if verified {
		e.agentSeenOnline.Store(true)
	}
	answer["payload_verification_output"] = analysis.Clip(output, 4000)
	if verifyErr != nil {
		answer["payload_verification_error"] = verifyErr.Error()
	}
	e.logClass(logging.ClassCycle, "final payload verification for %s: verified=%v", e.expectedAgentUUID, verified)
	if runtime != nil {
		e.logClass(logging.ClassCycle, "runtime validation (informational) for %s: %s",
			e.expectedAgentUUID, runtimeVerificationSummary(runtime))
	}
}

func (e *evolver) retryFinalVerification(ctx context.Context, cfg EvolveConfig, coord *coordinator, answer map[string]any, verified bool, output string, verifyErr error) (bool, string, error, *model.RuntimeVerification) {
	diag, diagErr := coord.Debug(ctx, debugRequest{Trigger: "final payload verification"})
	if diagErr != nil {
		e.logClass(logging.ClassWarning, "final debugger: %v", diagErr)
	}
	if diag == nil {
		return verified, output, verifyErr, nil
	}
	answer["final_diagnosis"] = diag
	if !diag.AgentOnlineAfter {
		return verified, output, verifyErr, nil
	}
	// A debugger relaunch can bring the payload back under the same UUID; drop
	// a cached failed probe result so the retry tests the live agent again.
	if uuid := strings.TrimSpace(e.expectedAgentUUID); uuid != "" {
		e.runtimeResults.Delete(uuid)
	}
	return e.evaluateFinalPayload(ctx, cfg)
}

// evaluateFinalPayload collects informational runtime probes when configured
// for a dynamic loop and verifies payload execution strictly by live C2
// check-in. Partial runtime probe failures never fail payload_verified.
func (e *evolver) evaluateFinalPayload(ctx context.Context, cfg EvolveConfig) (verified bool, output string, verifyErr error, runtime *model.RuntimeVerification) {
	if cfg.Verify != nil && e.dynamicEnabled() {
		runtime = e.finalRuntimeVerification(ctx)
		if runtime != nil {
			output = runtimeVerificationSummary(runtime)
			return true, output, nil, runtime
		}
		if cfg.FinalVerify != nil {
			onlineOutput, onlineErr := cfg.FinalVerify(ctx, e.expectedAgentUUID)
			if finalPayloadVerified(onlineOutput, onlineErr, e.payloadSeenOnline.Load()) {
				return true, onlineOutput, nil, nil
			}
			if onlineErr != nil {
				return false, onlineOutput, onlineErr, nil
			}
			return false, onlineOutput, fmt.Errorf("payload %s never checked in", e.expectedAgentUUID), nil
		}
		if e.payloadSeenOnline.Load() {
			return true, "", nil, nil
		}
		return false, "", fmt.Errorf("payload %s never checked in (runtime validation did not run)", e.expectedAgentUUID), nil
	}
	if cfg.FinalVerify == nil {
		return false, "", nil, nil
	}
	output, verifyErr = cfg.FinalVerify(ctx, e.expectedAgentUUID)
	verified = finalPayloadVerified(output, verifyErr, e.payloadSeenOnline.Load())
	return verified, output, verifyErr, nil
}

func (e *evolver) publishEvolveOutputs(ctx context.Context, cfg EvolveConfig, answer map[string]any, encoded []byte) (string, error) {
	edits, _ := e.db.LoopEdits(ctx, cfg.LoopID)
	report := e.loopReport(ctx, answer, edits)
	reportPath, reportErr := model.WriteLoopReport(cfg.StoreRoot, cfg.LoopID, report)
	if reportErr != nil {
		e.logClass(logging.ClassError, "write report: %v", reportErr)
	} else {
		e.logClass(logging.ClassAnswer, "final report: %s", reportPath)
	}
	summary := e.loopSummary(ctx, answer, edits)
	if summaryPath, summaryErr := model.WriteLoopSummary(cfg.StoreRoot, cfg.LoopID, summary); summaryErr != nil {
		e.logClass(logging.ClassError, "write executive summary: %v", summaryErr)
	} else {
		e.logClass(logging.ClassAnswer, "executive summary: %s", summaryPath)
	}
	e.logClass(logging.ClassReport, "%s", report)
	if _, err := e.db.SQL().ExecContext(ctx, `
		INSERT INTO loop_results(loop_id, answer, report, created_at) VALUES(?, ?, ?, ?)
		ON CONFLICT(loop_id) DO UPDATE SET answer = excluded.answer, report = excluded.report, created_at = excluded.created_at`,
		cfg.LoopID, string(encoded), report, time.Now().UTC().UnixMilli()); err != nil {
		return "", fmt.Errorf("save loop result: %w", err)
	}
	return report, nil
}

// persistPartial records whatever answer and rounds exist when the loop exits
// without a final answer, so a canceled operator session keeps its report.
func (e *evolver) persistPartial() {
	if e == nil || e.db == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if e.git != nil {
		if _, gitErr := e.git.CommitAll(ctx, "partial"); gitErr != nil {
			e.logClass(logging.ClassWarning, "git partial commit: %v", gitErr)
		}
	}
	answer := map[string]any{}
	for key, value := range e.lastAnswer {
		answer[key] = value
	}
	if summary := report.AnswerString(answer, "summary"); summary == "" {
		answer["summary"] = "the detection loop stopped before returning a final answer"
	}
	if _, ok := answer["residual"]; !ok {
		answer["residual"] = []string{"the loop stopped before the final JSON object; inspect the last round"}
	}
	answer["parse_error"] = "partial result: the loop stopped before the final answer"
	answer["loop_id"] = e.cfg.LoopID
	answer["base_loop_id"] = e.baseLoopID
	answer["attempt"] = e.attempt
	answer["global_cycles"] = e.usedRounds()
	answer["token_usage"] = e.usage.Snapshot(e.cfg.Pricing)
	if e.sourceTreeHash != "" {
		answer["source_tree_hash"] = e.sourceTreeHash
	}
	encoded, err := json.Marshal(answer)
	if err != nil {
		return
	}
	edits, _ := e.db.LoopEdits(ctx, e.cfg.LoopID)
	rendered := e.loopReport(ctx, answer, edits)
	if reportPath, reportErr := model.WriteLoopReport(e.cfg.StoreRoot, e.cfg.LoopID, rendered); reportErr == nil {
		e.logClass(logging.ClassWarning, "partial report saved: %s", reportPath)
	}
	summary := e.loopSummary(ctx, answer, edits)
	if summaryPath, summaryErr := model.WriteLoopSummary(e.cfg.StoreRoot, e.cfg.LoopID, summary); summaryErr == nil {
		e.logClass(logging.ClassWarning, "partial executive summary saved: %s", summaryPath)
	}
	if _, err := e.db.SQL().ExecContext(ctx, `
		INSERT INTO loop_results(loop_id, answer, report, created_at) VALUES(?, ?, ?, ?)
		ON CONFLICT(loop_id) DO UPDATE SET answer = excluded.answer, report = excluded.report, created_at = excluded.created_at`,
		e.cfg.LoopID, string(encoded), rendered, time.Now().UTC().UnixMilli()); err != nil {
		e.logClass(logging.ClassError, "save partial result: %v", err)
	}
}

// progressLoop emits a heartbeat so a long model session does not look stuck.
// It reads only atomics, so it cannot race the loop's mutable dossier state.
func (e *evolver) progressLoop(ctx context.Context, done <-chan struct{}) {
	ticker := time.NewTicker(model.DefaultProgressInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-done:
			return
		case <-ticker.C:
			e.logClass(logging.ClassProgress, "%s", e.progressSummary())
		}
	}
}

// progressSummary renders the heartbeat fields, including the token-cost
// estimate. It is separate so the display can be tested without a ticker.
func (e *evolver) progressSummary() string {
	reason := "none"
	if value := e.lastReason.Load(); value != nil {
		reason = model.HeaderOrNone(value.(string))
	}
	usage := e.usage.Snapshot(e.cfg.Pricing)
	return fmt.Sprintf(
		"[progress] elapsed=%s rounds=%d/%d tools=%d sessions=%d in=%d out=%d cache_read=%d cache_write=%d cost=%s reason=%s",
		time.Since(e.started).Round(time.Second), e.usedRounds(), e.cfg.Iterations,
		e.toolCalls.Load(), e.sessions.Load(), usage.Input, usage.Output,
		usage.CacheRead, usage.CacheWrite, model.CostLabel(usage),
		reason)
}

// ErrRoundBudgetExhausted means the logical loop has used its whole round budget
// across attempts and a restart cannot run another baseline.
var ErrRoundBudgetExhausted = errors.New("detection loop round budget exhausted")

// loadAttemptState seeds a restart with prior attempts' round count, answer,
// and pending edits from loop_rounds / loop_results / loop_edits.
func (e *evolver) loadAttemptState(ctx context.Context) error {
	rounds, err := e.db.RoundsForLogicalLoop(ctx, e.baseLoopID)
	if err != nil {
		return err
	}
	e.globalUsed = len(rounds)

	loopIDs, err := e.db.PriorAttemptLoopIDs(ctx, e.baseLoopID, e.cfg.LoopID, e.attempt)
	if err != nil {
		e.logClass(logging.ClassWarning, "read prior attempt ids: %v", err)
	}
	if len(loopIDs) > 0 {
		answer, err := e.db.LastAnswerForLoops(ctx, loopIDs)
		if err != nil {
			e.logClass(logging.ClassWarning, "read prior attempt answer: %v", err)
		} else if answer != nil {
			e.priorAnswer = answer
			if uuid, ok := answer["expected_agent_uuid"].(string); ok && strings.TrimSpace(uuid) != "" {
				e.testedAgentUUIDs.Store(uuid, struct{}{})
			}
			if sc, ok := answer["shellcode"].(string); ok && strings.TrimSpace(sc) != "" {
				e.testedShellcodes.Store(sc, struct{}{})
			}
		}
	}

	for _, loopID := range loopIDs {
		edits, err := e.db.UncycledEdits(ctx, loopID)
		if err != nil {
			e.logClass(logging.ClassWarning, "read pending edits for %s: %v", loopID, err)
			continue
		}
		e.pendingEdits = append(e.pendingEdits, edits...)
	}
	sort.SliceStable(e.pendingEdits, func(i, j int) bool {
		return e.pendingEdits[i].CreatedAt.After(e.pendingEdits[j].CreatedAt)
	})
	e.log("attempt %d (%s): carried %d prior rounds, %d pending edits, build options %s",
		e.attempt, model.AttemptLabel(e.attempt), e.globalUsed, len(e.pendingEdits),
		model.FormatBuildOptions(e.buildOptionsSnapshot()))
	return nil
}

func (e *evolver) usedRounds() int {
	return e.globalUsed + e.iteration()
}

// iteration reports the completed round count. The tool goroutine increments
// it; briefs and the coordinator read it through this accessor.
func (e *evolver) iteration() int {
	return int(e.iter.Load())
}

// normalizeTechnique reduces a free-form technique label to a stable key. The
// planner may phrase it as prose; the key must survive a round trip through
// stored summaries.
func normalizeTechnique(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	var b strings.Builder
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-', r == '_', r == ' ', r == '/', r == '.':
			b.WriteRune('-')
		}
	}
	key := strings.Trim(b.String(), "-")
	for strings.Contains(key, "--") {
		key = strings.ReplaceAll(key, "--", "-")
	}
	return analysis.Clip(key, 60)
}

func (e *evolver) pendingEditLines(limit int) []string {
	if len(e.pendingEdits) == 0 {
		return nil
	}
	lines := make([]string, 0, min(limit, len(e.pendingEdits)))
	for _, edit := range e.pendingEdits {
		path := edit.File
		if edit.Module != "" {
			path = edit.Module + "/" + edit.File
		}
		reason := strings.TrimSpace(sanitize.SanitizeOneLine(edit.Reason))
		label := "pending source edit"
		if telemetry.EditKind(edit.Kind) == model.EditKindRestore || strings.HasPrefix(strings.ToLower(reason), "revert to payload") {
			label = "pending revert"
		}
		line := fmt.Sprintf("%s: %s", label, path)
		if reason != "" {
			line += " — " + reason
		}
		line += "; no round recorded"
		lines = append(lines, model.ClipUTF8(line, 300))
		if len(lines) >= limit {
			break
		}
	}
	return lines
}

// computeSourceTreeHash hashes the editable source and dependency roots. It
// records the state that produced a payload without storing the tree itself.
func (e *evolver) computeSourceTreeHash() string {
	if e.roots == nil {
		return ""
	}
	names := append([]string(nil), e.roots.Names...)
	sort.Strings(names)
	h := sha256.New()
	wrote := false
	for _, name := range names {
		root, ok := e.roots.Roots[name]
		if !ok {
			continue
		}
		_ = model.WalkSourceFiles(root.Dir, func(rel, path string) error {
			data, err := os.ReadFile(path)
			if err != nil {
				return nil
			}
			_, _ = fmt.Fprintf(h, "%s/%s\x00", name, rel)
			_, _ = h.Write(data)
			_, _ = h.Write([]byte{0})
			wrote = true
			return nil
		})
	}
	if !wrote {
		return ""
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

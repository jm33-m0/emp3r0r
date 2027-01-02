package engine

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jm33-m0/emp3r0r/core/lib/logging"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/sandbox"
)

// artifactObservation is one artifact's detonation: the run, its normalized
// feedback, and the execution classification that the cycle summary and the
// round gate both read.
type artifactObservation struct {
	Run             model.Run
	Feedback        analysis.Feedback
	Execution       string
	Online          *bool
	NetworkEvents   int
	EDR             bool
	EDRDetected     bool
	DetectionReason string
	TraceID         int64
	Runtime         *model.RuntimeVerification
	CrashReason        string
	RuntimeLiveFailure bool
}

// planProbeAttempts bounds the transient sandbox-probe retries before a
// detonation. A probe failure must abort as an infrastructure error, not become
// a rejected trait: the candidate was never measured.
const planProbeAttempts = 3

// createRunnablePlan builds the plan and retries a transient probe failure. A
// plan missing a required configured stage means the sandbox was unreachable or
// failed to probe that stage at plan time; the error is retryable and carries
// ErrSandboxUnreachable.
func (e *evolver) createRunnablePlan(ctx context.Context, req sandbox.Request, static, dynamic, edr bool) (model.Plan, error) {
	var last model.Plan
	for attempt := 1; attempt <= planProbeAttempts; attempt++ {
		plan, err := e.loop.CreatePlan(ctx, req)
		if err != nil {
			return model.Plan{}, fmt.Errorf("create plan: %w", err)
		}
		if plan.StagesRunnable(static, dynamic, edr) {
			return plan, nil
		}
		last = plan
		if attempt == planProbeAttempts {
			break
		}
		select {
		case <-ctx.Done():
			return model.Plan{}, ctx.Err()
		case <-time.After(e.probeRetryDelay(attempt)):
		}
	}
	return model.Plan{}, fmt.Errorf("%w: sandbox %s planned no runnable stage for configured stages", sandbox.ErrSandboxUnreachable, last.Sandbox.URL)
}

// observeRunTimeouts scales the dynamic, EDR, and outer detonation budgets to
// outlast execTimeout plus teardown and alert correlation.
func observeRunTimeouts(execTimeout time.Duration) (stageTimeout, edrTimeout, runBudget time.Duration) {
	if execTimeout < 0 {
		execTimeout = 0
	}
	if execTimeout > sandbox.MaxAnalysisExecTimeout {
		execTimeout = sandbox.MaxAnalysisExecTimeout
	}
	stageTimeout = max(defaultStageTimeout, execTimeout+5*time.Minute)
	edrTimeout = max(defaultEDRTimeout, execTimeout+9*time.Minute)
	runBudget = max(16*time.Minute, max(stageTimeout, edrTimeout)+6*time.Minute)
	return stageTimeout, edrTimeout, runBudget
}

// observeArtifact detonates one built artifact and classifies the result. The
// cycle path and the round path share it, so a round candidate is measured
// exactly like the payload the loop would have shipped.
func (e *evolver) observeArtifact(ctx context.Context, artifact model.Artifact, iteration int, h hypothesis,
	peValidation analysis.PEValidation, shellcode string,
) (artifactObservation, error) {
	return e.observeArtifactWithOptions(ctx, artifact, iteration, h, peValidation, shellcode, e.cfg.SandboxExecTimeout, false)
}

func (e *evolver) observeArtifactWithOptions(ctx context.Context, artifact model.Artifact, iteration int, h hypothesis,
	peValidation analysis.PEValidation, shellcode string, execTimeout time.Duration, deferRuntimeVerify bool,
) (artifactObservation, error) {
	observation := artifactObservation{}
	static, dynamic, edr, err := model.ParseEvolveStages(e.cfg.Stages)
	if err != nil {
		return observation, err
	}
	plan, err := e.createRunnablePlan(ctx, sandbox.Request{
		Module: e.cfg.Module, ModuleDir: e.cfg.ModuleDir,
		AgentSourceDir: e.cfg.AgentSourceDir,
		ArtifactPath:   artifact.Path,
	}, static, dynamic, edr)
	if err != nil {
		return observation, err
	}
	observation.EDR = edr
	parentKey := ""
	if dynamic || edr {
		// Record the attempt before detonation: even a failed run has spent
		// this agent identity, so the next cycle must rotate it.
		e.markActiveAgentUsed()
	}
	// Watch the C2 while the payload runs. A transient check-in is only
	// accepted as verified when the process survives the sandbox window and
	// passes runtime liveness checks rather than crashing right after check-in.
	runFinished := &atomic.Bool{}
	watch := e.watchAgentOnlineMode(ctx, e.expectedAgentUUID, !deferRuntimeVerify, runFinished)
	// The run budget must outlast the EDR stage (EDRTimeout+30s) plus the
	// static and dynamic stages; otherwise a slow analyzer fetch is cut by
	// the outer context before the stage can report its own result.
	stageTimeout, edrTimeout, runBudget := observeRunTimeouts(execTimeout)
	runCtx, cancel := context.WithTimeout(ctx, runBudget)
	run, runErr := e.loop.RunPlan(runCtx, plan, model.RunOptions{
		Static: static, Dynamic: dynamic, EDR: edr, ApproveExecution: true,
		Timeout: stageTimeout, EDRTimeout: edrTimeout,
		SandboxExecTimeout: execTimeout, ParentKey: parentKey,
	})
	cancel()
	runFinished.Store(true)
	if watch != nil {
		if watch.stop != nil {
			watch.stop()
		}
		if watch.done != nil {
			<-watch.done
		}
	}
	seenOnline := watch.seen
	observation.Run = run
	if runErr != nil {
		if sandbox.IsSandboxInfrastructureError(runErr) {
			return observation, fmt.Errorf("%w: detection run %s: %w (%s)", sandbox.ErrSandboxUnreachable, model.HeaderOrNone(run.ID), runErr, model.RunDiagnostics(run))
		}
		return observation, fmt.Errorf("detection run %s: %w (%s)", model.HeaderOrNone(run.ID), runErr, model.RunDiagnostics(run))
	}
	if run.Telemetry == nil {
		return observation, fmt.Errorf("detection run %s produced no telemetry: %s", model.HeaderOrNone(run.ID), model.RunDiagnostics(run))
	}
	// An unattributed trace is still usable evidence: the model sees the
	// attribution finding and the run notes, and can query the stored events.
	// Re-running the same payload without model feedback only repeats the
	// failure, so the trace is kept and reported instead of retried here.
	if run.Telemetry.Attribution == "unknown" {
		if e.platform() == platformLinux {
			e.logClass(logging.ClassWarning,
				"run %s has no payload process; keeping trace %d (%d events) for the model",
				model.HeaderOrNone(run.ID), run.Telemetry.TraceID, run.Telemetry.Events)
		} else {
			e.logClass(logging.ClassWarning,
				"run %s has no payload PEB; keeping trace %d (%d events) for the model",
				model.HeaderOrNone(run.ID), run.Telemetry.TraceID, run.Telemetry.Events)
		}
	}
	feedback := analysis.BuildFeedback(run)
	feedback.Findings = append(feedback.Findings, peValidation.Findings()...)
	model.AttributeFindingOwners(feedback.Findings, shellcode)
	analysis.SortFindings(feedback.Findings)
	observation.Feedback = feedback
	if (dynamic || edr) && !run.Executed {
		return observation, fmt.Errorf("dynamic or EDR stages were selected but the sandbox did not execute the artifact: %s",
			model.RunDiagnostics(run))
	}
	if run.Telemetry != nil {
		observation.TraceID = run.Telemetry.TraceID
	}
	if edr {
		edrBlocked, blockReason := analysis.EDRBlockedExecution(run.Stages)
		edrAlerted, alertReason := analysis.EDRDetection(run.Stages)
		observation.EDRDetected = edrBlocked || edrAlerted
		observation.DetectionReason = analysis.FirstNonEmpty(blockReason, alertReason)
	}
	if observation.EDRDetected {
		e.logClass(logging.ClassWarning, "cycle %d: EDR detected the payload: %s",
			iteration, analysis.Clip(observation.DetectionReason, 300))
	}
	execution, online, networkEvents := e.checkExecution(ctx, observation.TraceID, dynamic || edr, seenOnline, observation.EDRDetected)
	observation.Execution = execution
	observation.Online = online
	observation.NetworkEvents = networkEvents
	if (dynamic || edr) && e.cfg.Verify != nil && !deferRuntimeVerify {
		observation.Runtime = e.latchedRuntimeVerification(e.expectedAgentUUID)
		if observation.Runtime == nil && observation.Execution == executionVerified {
			// The post-run poll can observe a check-in that landed after the
			// watcher's last tick. Probe the live agent before rejecting it.
			observation.Runtime = e.finalRuntimeVerification(ctx)
		}
	}
	// A crashing agent can check in transiently and die before memory scanners
	// or post-sleep probes finish, artificially dropping its detection score.
	// Downgrade verified runs when the sandbox recorded premature exit or when
	// runtime verification failed liveness checks.
	if (dynamic || edr) && observation.Execution == executionVerified {
		var downgradeReasons []string
		prematureExit := false
		if exited, reason := analysis.RunPrematureExit(run.Stages, observation.EDRDetected); exited {
			prematureExit = true
			downgradeReasons = append(downgradeReasons, reason)
		}
		runtimeReason := ""
		if observation.Runtime != nil && !observation.Runtime.LivenessOK() {
			runtimeReason = observation.Runtime.LivenessFailureReason()
			downgradeReasons = append(downgradeReasons, "runtime: "+runtimeReason)
		}
		if len(downgradeReasons) > 0 {
			observation.CrashReason = strings.Join(downgradeReasons, "; ")
			observation.RuntimeLiveFailure = !prematureExit && runtimeReason != "" && !runtimeFailureLooksLikeCrash(runtimeReason)
			e.payloadSeenOnline.Store(false)
			offline := false
			observation.Online = &offline
			if observation.EDRDetected {
				observation.Execution = executionBlocked
				e.logClass(logging.ClassWarning, "cycle %d: agent checked in then died under EDR detection (%s); classifying as blocked",
					iteration, analysis.Clip(observation.CrashReason, 300))
			} else if observation.RuntimeLiveFailure {
				observation.Execution = executionOffline
				e.logClass(logging.ClassWarning, "cycle %d: agent stayed online after check-in but failed runtime validation (%s); downgrading from verified to offline",
					iteration, analysis.Clip(observation.CrashReason, 300))
			} else {
				observation.Execution = executionOffline
				e.logClass(logging.ClassWarning, "cycle %d: agent checked in transiently then crashed (%s); downgrading from verified to offline",
					iteration, analysis.Clip(observation.CrashReason, 300))
			}
		}
	}
	if err := e.linkEdits(ctx, iteration, run.Telemetry.PayloadID); err != nil {
		e.logClass(logging.ClassError, "link edits: %v", err)
	}
	return observation, nil
}

// runtimeFailureLooksLikeCrash distinguishes a dead/unresponsive agent
// (timeout, disconnect, not online) from a live agent that actively returned a
// command/module error (for example `agent reported "module: run failed"`).
func runtimeFailureLooksLikeCrash(reason string) bool {
	lower := strings.ToLower(strings.TrimSpace(reason))
	if lower == "" {
		return false
	}
	if strings.Contains(lower, "agent reported") {
		return false
	}
	for _, marker := range []string{
		"went offline", "not online", "not running", "deadline exceeded", "timed out", "timeout",
		"eof", "closed", "disconnected", "reset by peer", "broken pipe",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// probeRetryDelay returns the backoff before the next transient sandbox probe
// attempt, honoring e.cfg.RetryBase so tests can use a short delay.
func (e *evolver) probeRetryDelay(attempt int) time.Duration {
	base := e.cfg.RetryBase
	if base <= 0 {
		base = 2 * time.Second
	}
	return time.Duration(attempt) * base
}

const (
	// maxSandboxWaitAttempts bounds health probes before a round starts so a
	// permanently unavailable sandbox fails cleanly instead of hanging.
	maxSandboxWaitAttempts = 8
	// maxSandboxRetries bounds transient sandbox retries per replicate.
	maxSandboxRetries = 6
)

func (e *evolver) operatorPromptPending() bool {
	return e != nil && e.operatorPrompts != nil && e.operatorPrompts.Len() > 0
}

func (e *evolver) backoffDelay(attempt int) time.Duration {
	delay := e.cfg.RetryBase
	if delay <= 0 {
		delay = 2 * time.Second
	}
	for i := 0; i < attempt && delay < 30*time.Second; i++ {
		delay = delay * 3 / 2
	}
	if delay > 30*time.Second {
		delay = 30 * time.Second
	}
	return delay
}

// sandboxBackoff waits like backoff while yielding promptly if an operator
// instruction arrives so RoundEvaluate does not block prompt interruption.
func (e *evolver) sandboxBackoff(ctx context.Context, attempt int, reason string) error {
	if e.operatorPromptPending() {
		return fmt.Errorf("%w: interrupted by operator prompt while %s", sandbox.ErrSandboxUnreachable, reason)
	}
	delay := e.backoffDelay(attempt)
	e.logClass(logging.ClassWarning, "%s (attempt %d); retrying in %s", reason, attempt+1, delay)
	timer := time.NewTimer(delay)
	defer timer.Stop()
	if e.operatorPrompts == nil {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		}
	}
	poll := time.NewTicker(min(delay, 100*time.Millisecond))
	defer poll.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		case <-poll.C:
			if e.operatorPromptPending() {
				return fmt.Errorf("%w: interrupted by operator prompt while %s", sandbox.ErrSandboxUnreachable, reason)
			}
		}
	}
}

// waitSandbox probes until the sandbox is healthy again or the retry bound is
// reached. A round must never become an invalid candidate because the
// infrastructure was busy, nor hang indefinitely if the sandbox stays down.
func (e *evolver) waitSandbox(ctx context.Context) (sandbox.Health, error) {
	var lastReason string
	for attempt := 1; attempt <= maxSandboxWaitAttempts; attempt++ {
		if e.operatorPromptPending() {
			return sandbox.Health{}, fmt.Errorf("%w: interrupted by operator prompt while waiting for sandbox", sandbox.ErrSandboxUnreachable)
		}
		health := e.loop.AvailableFor(ctx, e.platform())
		if health.Available {
			return health, nil
		}
		reason := strings.TrimSpace(health.Error)
		if reason == "" {
			reason = strings.Join(health.Issues, "; ")
		}
		if reason == "" {
			reason = "health probe failed"
		}
		lastReason = reason
		if attempt >= maxSandboxWaitAttempts {
			break
		}
		if err := e.sandboxBackoff(ctx, attempt, "waiting for sandbox: "+reason); err != nil {
			return sandbox.Health{}, err
		}
	}
	return sandbox.Health{}, fmt.Errorf("%w: sandbox unavailable after %d attempts: %s", sandbox.ErrSandboxUnreachable, maxSandboxWaitAttempts, lastReason)
}

// recover logs a failure and waits before the caller retries. Callers bound
// the number of attempts; recover returns false only when the context is done.
func (e *evolver) recover(ctx context.Context, attempt int, what string, err error) bool {
	return e.backoff(ctx, attempt, fmt.Sprintf("%s failed: %v", what, err))
}

// backoff waits before the next session so a model that keeps returning
// without progress cannot spin the loop. It returns false only when the loop
// context is done.
func (e *evolver) backoff(ctx context.Context, attempt int, reason string) bool {
	delay := e.backoffDelay(attempt)
	e.logClass(logging.ClassWarning, "%s (attempt %d); retrying in %s", reason, attempt+1, delay)
	select {
	case <-ctx.Done():
		return false
	case <-time.After(delay):
		return true
	}
}

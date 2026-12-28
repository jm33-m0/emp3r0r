package engine

import (
	"context"
	"fmt"
	"time"

	"github.com/jm33-m0/emp3r0r/core/lib/logging"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/pe"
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
// outlast execTimeout plus teardown and alert correlation while preserving the
// existing 10m/10m/16m defaults at the standard 60s execution window.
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
	peValidation pe.PEValidation, shellcode string,
) (artifactObservation, error) {
	return e.observeArtifactWithOptions(ctx, artifact, iteration, h, peValidation, shellcode, e.cfg.SandboxExecTimeout, false)
}

func (e *evolver) observeArtifactWithOptions(ctx context.Context, artifact model.Artifact, iteration int, h hypothesis,
	peValidation pe.PEValidation, shellcode string, execTimeout time.Duration, deferRuntimeVerify bool,
) (artifactObservation, error) {
	observation := artifactObservation{}
	static, dynamic, edr, err := evolvecore.ParseEvolveStages(e.cfg.Stages)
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
	// Watch the C2 while the payload runs. A sandbox beacon can check in and
	// die before the post-run AgentStatus poll; seeing it once is proof that
	// the payload executed and must not be downgraded to offline afterwards.
	watch := e.watchAgentOnlineMode(ctx, e.expectedAgentUUID, !deferRuntimeVerify)
	// The run budget must outlast the EDR stage (EDRTimeout+30s) plus the
	// static and dynamic stages; otherwise a slow analyzer fetch is cut by
	// the outer context before the stage can report its own result.
	stageTimeout, edrTimeout, runBudget := observeRunTimeouts(execTimeout)
	runCtx, cancel := context.WithTimeout(ctx, runBudget)
	run, runErr := e.loop.RunPlan(runCtx, plan, evolvecore.RunOptions{
		Static: static, Dynamic: dynamic, EDR: edr, ApproveExecution: true,
		Timeout: stageTimeout, EDRTimeout: edrTimeout,
		SandboxExecTimeout: execTimeout, ParentKey: parentKey,
	})
	cancel()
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
			return observation, fmt.Errorf("%w: detection run %s: %w (%s)", sandbox.ErrSandboxUnreachable, evolvecore.HeaderOrNone(run.ID), runErr, evolvecore.RunDiagnostics(run))
		}
		return observation, fmt.Errorf("detection run %s: %w (%s)", evolvecore.HeaderOrNone(run.ID), runErr, evolvecore.RunDiagnostics(run))
	}
	if run.Telemetry == nil {
		return observation, fmt.Errorf("detection run %s produced no telemetry: %s", evolvecore.HeaderOrNone(run.ID), evolvecore.RunDiagnostics(run))
	}
	// An unattributed trace is still usable evidence: the model sees the
	// attribution finding and the run notes, and can query the stored events.
	// Re-running the same payload without model feedback only repeats the
	// failure, so the trace is kept and reported instead of retried here.
	if run.Telemetry.Attribution == "unknown" {
		if e.platform() == platformLinux {
			e.logClass(logging.ClassWarning,
				"run %s has no payload process; keeping trace %d (%d events) for the model",
				evolvecore.HeaderOrNone(run.ID), run.Telemetry.TraceID, run.Telemetry.Events)
		} else {
			e.logClass(logging.ClassWarning,
				"run %s has no payload PEB; keeping trace %d (%d events) for the model",
				evolvecore.HeaderOrNone(run.ID), run.Telemetry.TraceID, run.Telemetry.Events)
		}
	}
	feedback := analysis.BuildFeedback(run)
	feedback.Findings = append(feedback.Findings, peValidation.Findings()...)
	evolvecore.AttributeFindingOwners(feedback.Findings, shellcode)
	analysis.SortFindings(feedback.Findings)
	observation.Feedback = feedback
	if (dynamic || edr) && !run.Executed {
		return observation, fmt.Errorf("dynamic or EDR stages were selected but the sandbox did not execute the artifact: %s",
			evolvecore.RunDiagnostics(run))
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
	if err := e.linkEdits(ctx, iteration, run.Telemetry.PayloadID); err != nil {
		e.logClass(logging.ClassError, "link edits: %v", err)
	}
	return observation, nil
}

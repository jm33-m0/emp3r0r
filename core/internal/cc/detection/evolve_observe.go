package detection

import (
	"context"
	"fmt"
	"time"

	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

// artifactObservation is one artifact's detonation: the run, its normalized
// feedback, and the execution classification that the cycle summary and the
// round gate both read.
type artifactObservation struct {
	Run             Run
	Feedback        Feedback
	Execution       string
	Online          *bool
	NetworkEvents   int
	EDR             bool
	EDRDetected     bool
	DetectionReason string
	TraceID         int64
}

// planProbeAttempts bounds the transient sandbox-probe retries before a
// detonation. A probe failure must abort as an infrastructure error, not become
// a rejected trait: the candidate was never measured.
const planProbeAttempts = 3

// createRunnablePlan builds the plan and retries a transient probe failure. A
// plan missing a required configured stage means the sandbox was unreachable or
// failed to probe that stage at plan time; the error is retryable and carries
// ErrSandboxUnreachable.
func (e *evolver) createRunnablePlan(ctx context.Context, req Request, static, dynamic, edr bool) (Plan, error) {
	var last Plan
	for attempt := 1; attempt <= planProbeAttempts; attempt++ {
		plan, err := e.loop.CreatePlan(ctx, req)
		if err != nil {
			return Plan{}, fmt.Errorf("create plan: %w", err)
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
			return Plan{}, ctx.Err()
		case <-time.After(e.probeRetryDelay(attempt)):
		}
	}
	return Plan{}, fmt.Errorf("%w: sandbox %s planned no runnable stage for configured stages", ErrSandboxUnreachable, last.Sandbox.URL)
}

// observeArtifact detonates one built artifact and classifies the result. The
// cycle path and the round path share it, so a round candidate is measured
// exactly like the payload the loop would have shipped.
func (e *evolver) observeArtifact(ctx context.Context, artifact Artifact, iteration int, h hypothesis,
	peValidation PEValidation, shellcode string,
) (artifactObservation, error) {
	observation := artifactObservation{}
	static, dynamic, edr, err := parseEvolveStages(e.cfg.Stages)
	if err != nil {
		return observation, err
	}
	plan, err := e.createRunnablePlan(ctx, Request{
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
	watchCtx, stopWatch := context.WithCancel(ctx)
	seenOnline := e.watchAgentOnline(watchCtx, e.expectedAgentUUID)
	// The run budget must outlast the EDR stage (EDRTimeout+30s) plus the
	// static and dynamic stages; otherwise a slow analyzer fetch is cut by
	// the outer context before the stage can report its own result.
	runCtx, cancel := context.WithTimeout(ctx, 16*time.Minute)
	run, runErr := e.loop.RunPlan(runCtx, plan, RunOptions{
		Static: static, Dynamic: dynamic, EDR: edr, ApproveExecution: true,
		Timeout: 10 * time.Minute, ParentKey: parentKey,
	})
	cancel()
	stopWatch()
	observation.Run = run
	if runErr != nil {
		if isSandboxInfrastructureError(runErr) {
			return observation, fmt.Errorf("%w: detection run %s: %w (%s)", ErrSandboxUnreachable, headerOrNone(run.ID), runErr, runDiagnostics(run))
		}
		return observation, fmt.Errorf("detection run %s: %w (%s)", headerOrNone(run.ID), runErr, runDiagnostics(run))
	}
	if run.Telemetry == nil {
		return observation, fmt.Errorf("detection run %s produced no telemetry: %s", headerOrNone(run.ID), runDiagnostics(run))
	}
	// An unattributed trace is still usable evidence: the model sees the
	// attribution finding and the run notes, and can query the stored events.
	// Re-running the same payload without model feedback only repeats the
	// failure, so the trace is kept and reported instead of retried here.
	if run.Telemetry.Attribution == "unknown" {
		if e.platform() == platformLinux {
			e.logClass(logging.ClassWarning,
				"run %s has no payload process; keeping trace %d (%d events) for the model",
				headerOrNone(run.ID), run.Telemetry.TraceID, run.Telemetry.Events)
		} else {
			e.logClass(logging.ClassWarning,
				"run %s has no payload PEB; keeping trace %d (%d events) for the model",
				headerOrNone(run.ID), run.Telemetry.TraceID, run.Telemetry.Events)
		}
	}
	feedback := BuildFeedback(run)
	feedback.Findings = append(feedback.Findings, peValidation.Findings()...)
	attributeFindingOwners(feedback.Findings, shellcode)
	sortFindings(feedback.Findings)
	observation.Feedback = feedback
	if (dynamic || edr) && !run.Executed {
		return observation, fmt.Errorf("dynamic or EDR stages were selected but the sandbox did not execute the artifact: %s",
			runDiagnostics(run))
	}
	if run.Telemetry != nil {
		observation.TraceID = run.Telemetry.TraceID
	}
	if edr {
		edrBlocked, blockReason := edrBlockedExecution(run.Stages)
		edrAlerted, alertReason := edrDetection(run.Stages)
		observation.EDRDetected = edrBlocked || edrAlerted
		observation.DetectionReason = firstNonEmpty(blockReason, alertReason)
	}
	if observation.EDRDetected {
		e.logClass(logging.ClassWarning, "cycle %d: EDR detected the payload: %s",
			iteration, clip(observation.DetectionReason, 300))
	}
	execution, online, networkEvents := e.checkExecution(ctx, observation.TraceID, dynamic || edr, seenOnline, observation.EDRDetected)
	observation.Execution = execution
	observation.Online = online
	observation.NetworkEvents = networkEvents
	if err := e.linkEdits(ctx, iteration, run.Telemetry.PayloadID); err != nil {
		e.logClass(logging.ClassError, "link edits: %v", err)
	}
	return observation, nil
}

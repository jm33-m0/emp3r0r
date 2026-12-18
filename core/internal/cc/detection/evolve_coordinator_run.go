package detection

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

func (c *coordinator) run(ctx context.Context) (map[string]any, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		c.plans++
		if c.plans > c.e.cfg.Iterations*4+10 {
			return c.planningBudgetFinal(), nil
		}
		plan, retry, final, err := c.nextPlan(ctx)
		if err != nil {
			return nil, err
		}
		if final != nil {
			return final, nil
		}
		if retry {
			continue
		}
		final, err = c.dispatchPlan(ctx, plan)
		if err != nil {
			return nil, err
		}
		if final != nil {
			return final, nil
		}
	}
}

func (c *coordinator) planningBudgetFinal() map[string]any {
	final := c.failureFinal("the coordinator exceeded its planning budget", fmt.Errorf("the planner repeated or produced plans without completing a cycle"))
	if c.lastEditorError != "" {
		appendFinalResidual(final, "last editor error: "+clip(c.lastEditorError, 600))
	}
	return final
}

// nextPlan obtains the plan for one loop step. retry reports a handled
// infrastructure failure that should simply start the next plan attempt.
func (c *coordinator) nextPlan(ctx context.Context) (plan plannerPlan, retry bool, final map[string]any, err error) {
	if c.pendingPlan != nil {
		plan = *c.pendingPlan
		c.pendingPlan = nil
		return plan, false, nil, nil
	}
	plan, err = c.plan(ctx)
	if err == nil {
		c.infraFailures = 0
		c.buildRetries = 0
		c.editorNote = ""
		return plan, false, nil, nil
	}
	if ctx.Err() != nil {
		return plannerPlan{}, false, nil, ctx.Err()
	}
	if !isInfrastructureFailure(err) {
		return plannerPlan{}, false, nil, err
	}
	c.infraFailures++
	c.e.logClass(logging.ClassWarning, "planner infrastructure failure: %v", err)
	if c.infraFailures >= maxInfraFailures {
		return plannerPlan{}, false, c.failureFinal("the planner worker could not produce a plan", err), nil
	}
	c.plannerNote = "The previous planner session ended without a plan: " + clip(err.Error(), 400)
	if !c.e.backoff(ctx, c.infraFailures, "planner infrastructure failure") {
		return plannerPlan{}, false, nil, ctx.Err()
	}
	return plannerPlan{}, true, nil, nil
}

func (c *coordinator) dispatchPlan(ctx context.Context, plan plannerPlan) (map[string]any, error) {
	if plan.syntheticFinal {
		return plan.Final, nil
	}
	if err := c.validateRequiredDebugFixPlan(plan); err != nil {
		c.rejectedPlans++
		c.plannerNote = err.Error() + ". Return one corrected planner JSON plan now."
		c.e.logClass(logging.ClassWarning, "planner plan rejected: %v", err)
		if c.rejectedPlans >= maxRejectedPlans {
			return c.coordinatorStopFinal("the planner refused to fix the debugger-reported failure: " + clip(err.Error(), 500)), nil
		}
		return nil, nil
	}
	switch plan.Action {
	case "stop":
		return c.stopPlanFinal(ctx, plan)
	case "test":
		return c.testPlan(ctx, plan)
	default:
		return nil, nil
	}
}

func (c *coordinator) stopPlanFinal(ctx context.Context, plan plannerPlan) (map[string]any, error) {
	final := plan.Final
	if final == nil {
		final = map[string]any{}
	}
	if _, ok := final["summary"]; !ok {
		final["summary"] = "the planner stopped the loop"
	}
	c.e.lastAnswer = final
	if c.e.usedRounds() < c.e.cfg.Iterations && c.e.needsMoreWork(ctx) {
		if c.stopResumes >= maxForcedResumes {
			c.e.logClass(logging.ClassWarning, "planner stopped again with work remaining; accepting the stop")
			return final, nil
		}
		c.stopResumes++
		c.e.logClass(logging.ClassWarning, "planner stopped with work remaining; resuming")
		c.plannerNote = "an unmeasured round, an undecided round, or a reducible finding remains against the champion; continue with RoundEvaluate and RoundDecision."
		c.editorFailures = 0
		if !c.e.backoff(ctx, c.editorFailures, "the plan stopped while work remains") {
			return nil, ctx.Err()
		}
		return nil, nil
	}
	return final, nil
}

func (c *coordinator) testPlan(ctx context.Context, plan plannerPlan) (map[string]any, error) {
	if c.e.usedRounds() >= c.e.cfg.Iterations {
		c.plannerNote = "the round budget is exhausted; return action=stop with the final JSON"
		return nil, nil
	}
	if reason := c.producerMechanismUnavailable(plan.Mechanism); reason != "" {
		c.rejectedPlans++
		c.plannerNote = reason + " Choose an available mechanism; do not ask the editor to use a producer the loop does not have."
		c.e.logClass(logging.ClassWarning, "planner chose an unavailable producer mechanism: %s", reason)
		if c.rejectedPlans >= maxRejectedPlans {
			return c.coordinatorStopFinal("the planner chose an unavailable producer mechanism"), nil
		}
		return nil, nil
	}
	before := c.e.iteration()
	if err := c.edit(ctx, plan); err != nil {
		return c.testPlanEditError(ctx, plan, err)
	}
	return c.finishTestPlan(ctx, before)
}

func (c *coordinator) testPlanEditError(ctx context.Context, plan plannerPlan, err error) (map[string]any, error) {
	c.lastEditorError = err.Error()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if errors.Is(err, errBuildFailed) && c.buildRetries < maxBuildRetries {
		c.buildRetries++
		c.editorFailures = 0
		c.editorNote = "The previous edit failed to build. The host restored the live source from the champion. Reapply a change that compiles, or choose a different fix; never resubmit the same change against a broken tree."
		c.e.logClass(logging.ClassWarning,
			"editor build failed (%d/%d); restored source, retrying the same plan",
			c.buildRetries, maxBuildRetries)
		c.pendingPlan = &plan
		return nil, nil
	}
	if isInfrastructureFailure(err) {
		c.infraFailures++
		c.e.logClass(logging.ClassWarning, "editor infrastructure failure: %v", err)
		if c.infraFailures >= maxInfraFailures {
			return c.editorFailureFinal(err), nil
		}
		if !c.e.backoff(ctx, c.infraFailures, "editor infrastructure failure") {
			return nil, ctx.Err()
		}
		// The hypothesis is still valid; retry the same plan after
		// the host recovers instead of spending a planner session.
		c.pendingPlan = &plan
		return nil, nil
	}
	c.editorFailures++
	c.e.logClass(logging.ClassWarning, "editor worker: %v", err)
	if c.editorFailures >= maxEditorFailures {
		return c.editorFailureFinal(err), nil
	}
	return nil, nil
}

func (c *coordinator) finishTestPlan(ctx context.Context, before int) (map[string]any, error) {
	if c.e.iteration() == before {
		c.lastEditorError = "the editor returned without a completed " + toolRoundEvaluate
		c.editorFailures++
		c.e.logClass(logging.ClassWarning, "editor worker: %s", c.lastEditorError)
		if c.editorFailures >= maxEditorFailures {
			return c.editorFailureFinal(fmt.Errorf("%s", c.lastEditorError)), nil
		}
		return nil, nil
	}
	c.lastEditorError = ""
	c.editorFailures = 0
	c.buildRetries = 0
	c.editorNote = ""
	c.infraFailures = 0
	c.rejectedPlans = 0
	if err := c.afterRound(ctx); err != nil {
		return nil, err
	}
	return nil, nil
}

func (c *coordinator) syncChampionRequires(ctx context.Context) {
	if c.e.db == nil {
		return
	}
	champion, ok, err := c.e.db.Champion(ctx, c.e.roundLoopID())
	if err != nil || !ok {
		return
	}
	if _, err := c.e.backfillChampionRequires(ctx, champion); err != nil {
		c.e.logClass(logging.ClassWarning, "backfill champion requirements: %v", err)
	}
}

// the same session, so the planner keeps the evidence it already read.
func (c *coordinator) plan(ctx context.Context) (plannerPlan, error) {
	c.syncChampionRequires(ctx)
	c.refreshKnowledge(ctx, "")
	ws := c.newWorkerSession(rolePlanner)
	defer ws.close()
	prompt := c.plannerBrief(ctx)
	for attempt := 0; ; attempt++ {
		result, err := ws.run(ctx, prompt, c.plannerResume)
		c.recordWorkerResult(ctx, rolePlanner, prompt, result, err)
		if err != nil {
			return plannerPlan{}, err
		}
		plan, parseErr := parsePlannerPlan(result.text)
		if parseErr == nil {
			parseErr = c.e.validateNarrativeRuleClaims(ctx, plan.narrative())
		}
		if parseErr == nil {
			parseErr = c.validateRequiredDebugFixPlan(plan)
		}
		if parseErr == nil {
			c.e.logClass(logging.ClassCycle, "planner: action=%s mechanism=%s technique=%s", plan.Action, headerOrNone(plan.Mechanism), headerOrNone(plan.Technique))
			return plan, nil
		}
		c.e.logClass(logging.ClassWarning, "planner answer was rejected: %v", parseErr)
		if attempt >= maxPlanRetries || (c.e.cfg.Iterations > 0 && c.e.usedRounds() >= c.e.cfg.Iterations) {
			return plannerPlan{Action: "stop", Final: c.planFailureFinal(result.text, parseErr), syntheticFinal: true}, nil
		}
		if !c.e.backoff(ctx, attempt, "invalid planner answer") {
			return plannerPlan{}, ctx.Err()
		}
		prompt = "Your previous answer was rejected: " + parseErr.Error() + ". Return exactly one valid planner JSON object now; cite only rules observed in findings telemetry."
	}
}

func (c *coordinator) planFailureFinal(text string, err error) map[string]any {
	summary := strings.TrimSpace(text)
	if summary == "" {
		summary = "the planner did not return a plan"
	}
	residual := []string{"the planner did not return the required JSON object: " + clip(err.Error(), 1000)}
	if req := c.e.requiredDebugFix(); req != nil {
		residual = append(residual, "the debugger required a source fix that was not planned: "+req.summary())
	}
	final := map[string]any{
		"summary":     clip(summary, 4000),
		"edits":       []any{},
		"residual":    residual,
		"parse_error": "the planner did not return the required JSON object",
	}
	c.e.lastAnswer = final
	return final
}

// validateRequiredDebugFixPlan rejects a plan that abandons or cannot apply
// the source fix the candidate debugger briefed. The planner must return a
// test plan with a source-editing mechanism and an editor brief.
func (c *coordinator) validateRequiredDebugFixPlan(plan plannerPlan) error {
	req := c.e.requiredDebugFix()
	if req == nil {
		return nil
	}
	if plan.Action == "stop" && c.e.cfg.Iterations > 0 && c.e.usedRounds() >= c.e.cfg.Iterations {
		return nil
	}
	if plan.Action != "test" {
		return fmt.Errorf("the debugger reported a required source fix (%s); the next plan must be action=test to fix it, not %q", clip(req.summary(), 400), plan.Action)
	}
	if strings.TrimSpace(plan.EditorBrief) == "" {
		return fmt.Errorf("the debugger reported a required source fix (%s); the plan must include editor_brief describing that fix", clip(req.summary(), 400))
	}
	if !mechanismAppliesSourceFix(plan.Mechanism) {
		return fmt.Errorf("the debugger reported a required source fix (%s); mechanism %q cannot apply a source fix", clip(req.summary(), 400), plan.Mechanism)
	}
	return nil
}

func (c *coordinator) edit(ctx context.Context, plan plannerPlan) error {
	prevMechanism := c.e.currentRoundMechanism()
	c.currentPlan = plan
	c.e.setRoundMechanism(plan.Mechanism)
	c.refreshKnowledge(ctx, plan.Mechanism)
	c.e.sessionCycles.Store(0)
	c.e.sessionPayloadUpdated.Store(false)
	defer func() {
		if c.e.sessionCycles.Load() == 0 {
			c.e.setRoundMechanism(prevMechanism)
		}
	}()
	c.syncChampionRequires(ctx)
	prompt := c.editorBrief(plan)
	ws := c.newWorkerSession(roleEditor)
	defer ws.close()
	result, err := ws.run(ctx, prompt, c.editorResume)
	c.recordWorkerResult(ctx, roleEditor, prompt, result, err)
	if err != nil {
		return err
	}
	c.e.logClass(logging.ClassAnswer, "%s", clip(result.text, 6000))
	if c.e.sessionCycles.Load() == 0 {
		return fmt.Errorf("the editor returned without running %s", toolRoundEvaluate)
	}
	return nil
}

// debugRequest describes one debugger pass. Targets names the round
// candidates that produced no verified check-in; the final verification pass
// carries none.
type debugRequest struct {
	Trigger string
	Targets []debugTarget
}

func (c *coordinator) debug(ctx context.Context, req debugRequest) (*debugDiagnosis, error) {
	if c.e.guest == nil {
		return nil, fmt.Errorf("guest SSH is not configured")
	}
	c.e.resetDebuggerEvidence()
	var exclusion string
	status, exclusionErr := c.e.guest.EnsureExclusion(ctx)
	if exclusionErr != nil {
		exclusion = "staging preparation failed: " + clip(exclusionErr.Error(), 400)
	} else {
		exclusion = fmt.Sprintf("%s present (added=%v)", status.Path, status.Added)
		c.e.audit("guest_exclusion", c.e.guestAddr(), fmt.Sprintf("path=%s added=%v", status.Path, status.Added))
	}
	c.e.logClass(logging.ClassLine, "guest debug staging: %s", exclusion)
	prompt := c.debuggerBrief(ctx, req) + "\nGuest staging: " + exclusion
	ws := c.newWorkerSession(roleDebugger)
	defer ws.close()
	for attempt := 0; ; attempt++ {
		result, err := ws.run(ctx, prompt, c.debuggerResume)
		if err != nil {
			c.recordWorkerResult(ctx, roleDebugger, prompt, result, err)
			return nil, err
		}
		diag, jsonErr := parseDebugDiagnosis(result.text)
		validationErr := jsonErr
		if jsonErr == nil {
			validationErr = c.validateDebugDiagnosis(ctx, req, diag)
		}
		c.recordWorkerResult(ctx, roleDebugger, prompt, result, validationErr)
		if validationErr == nil {
			if len(req.Targets) > 0 {
				c.sanitizeCandidateDiagnosis(ctx, &diag)
			}
			c.lastDiagnosis = &diag
			c.e.logClass(logging.ClassCycle, "debugger: cause=%s source_fix=%v online=%v",
				clip(diag.Cause, 200), diag.SourceFixRequired, diag.AgentOnlineAfter)
			return &diag, nil
		}
		c.e.logClass(logging.ClassWarning, "debugger answer was rejected: %v", validationErr)
		if attempt >= maxDebugRetries || c.debuggerCannotGatherMoreEvidence(jsonErr, validationErr) {
			return nil, validationErr
		}
		if !c.e.backoff(ctx, attempt, "invalid debugger answer") {
			return nil, ctx.Err()
		}
		if jsonErr != nil {
			prompt = "Your previous answer was not the required debugger JSON object: " + jsonErr.Error() + ". Return exactly one JSON object now."
		} else {
			prompt = "Your previous diagnosis violates the evidence rules: " + validationErr.Error() +
				". Re-read the observed trace evidence and return exactly one corrected JSON object."
		}
	}
}

// debuggerCannotGatherMoreEvidence reports when retrying the debugger cannot
// succeed because its tool budget is exhausted and no guest evidence exists.
func (c *coordinator) debuggerCannotGatherMoreEvidence(jsonErr, validationErr error) bool {
	if jsonErr != nil || validationErr == nil {
		return false
	}
	budget := c.e.cfg.DebuggerToolBudget
	if budget <= 0 || int(c.e.debuggerToolCalls.Load()) < budget {
		return false
	}
	return len(c.e.debuggerGuestEvidenceSnapshot()) == 0
}

// sanitizeCandidateDiagnosis strips any debug-assisted check-in from a
// candidate debugger pass and forgets the pinned agent UUID if the debugger
// relaunched a payload under it, preventing a debug-only check-in from
// contaminating later execution verification.
func (c *coordinator) sanitizeCandidateDiagnosis(ctx context.Context, diag *debugDiagnosis) {
	uuid := strings.TrimSpace(c.e.expectedAgentUUID)
	contaminated := diag.AgentOnlineAfter
	if !contaminated && c.e.cfg.Verify != nil && uuid != "" {
		if status, err := c.e.cfg.Verify.AgentStatus(ctx, uuid); err == nil && status != nil && status.Online {
			contaminated = true
		}
	}
	diag.AgentOnlineAfter = false
	if !contaminated {
		return
	}
	c.e.markActiveAgentUsed()
	if uuid != "" {
		c.e.logClass(logging.ClassWarning, "candidate debugger checked in pinned agent %s; forgetting contaminated identity", uuid)
		if err := c.e.forgetAgent(ctx, uuid); err != nil {
			c.e.logClass(logging.ClassWarning, "candidate debugger cleanup: forget %s: %v", uuid, err)
			c.e.audit("cleanup_agent_denied", uuid, err.Error())
		} else {
			c.e.audit("cleanup_agent", uuid, "candidate debugger contamination")
		}
	}
}

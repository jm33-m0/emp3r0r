package detection

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

const (
	maxEditorFailures = 3
	// maxBuildRetries bounds editor retries after a broken build. The host
	// restores the last executing source before each retry, so it must not
	// spend the editor's hypothesis budget on a source tree it can repair.
	maxBuildRetries = 2
	// maxInfraFailures bounds consecutive empty/provider failures. They are
	// not hypothesis failures, so they do not end the loop on the first one.
	maxInfraFailures = 3
	// maxPlanRetries bounds parse repair inside one planner session.
	maxPlanRetries = 2
	// maxForcedResumes bounds how many times a stopping planner is sent back
	// because actionable findings remain.
	maxForcedResumes = 4
	// maxRejectedPlans bounds consecutive plans that ask for an action the
	// host cannot run (for example a debugger with no sessions left).
	maxRejectedPlans = 2
)

// coordinator owns the role sequencing and the structural decisions. The
// workers only reason over their own tool sets.
type coordinator struct {
	e        *evolver
	provider llm.Provider
	model    string

	knowledgeState string

	plannerNote     string
	knowledgeBrief  string
	lastEditorError string
	lastDiagnosis   *debugDiagnosis
	editorFailures  int
	buildRetries    int
	editorNote      string
	infraFailures   int
	rejectedPlans   int
	stopResumes     int
	plans           int
	currentPlan     plannerPlan
	pendingPlan     *plannerPlan
}

func newCoordinator(e *evolver, provider llm.Provider, model string, knowledgeState string) *coordinator {
	return &coordinator{
		e: e, provider: provider, model: model,
		knowledgeState: knowledgeState,
	}
}

// refreshKnowledge retrieves a bounded set of reference documents for the
// current finding and mechanism. The host does the search so a model with a
// small read budget still starts from relevant techniques instead of guessing.
func (c *coordinator) refreshKnowledge(ctx context.Context, mechanism string) {
	c.knowledgeBrief = ""
	query := c.e.knowledgeQuery(mechanism)
	if query == "" {
		return
	}
	qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	hits := c.e.searchKnowledge(qctx, query, "", 3)
	if len(hits) == 0 {
		return
	}
	var b strings.Builder
	for _, hit := range hits {
		fmt.Fprintf(&b, "- %s [%s]: %s\n",
			sanitizeLine(hit.Title), sanitizeLine(hit.DocRef), clip(sanitizeLine(hit.Snippet), 300))
	}
	c.knowledgeBrief = b.String()
}

func (c *coordinator) run(ctx context.Context) (map[string]any, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		c.plans++
		if c.plans > c.e.cfg.Iterations*4+10 {
			final := c.failureFinal("the coordinator exceeded its planning budget", fmt.Errorf("the planner repeated or produced plans without completing a cycle"))
			if c.lastEditorError != "" {
				appendFinalResidual(final, "last editor error: "+clip(c.lastEditorError, 600))
			}
			return final, nil
		}
		var (
			plan plannerPlan
			err  error
		)
		if c.pendingPlan != nil {
			plan = *c.pendingPlan
			c.pendingPlan = nil
		} else {
			plan, err = c.plan(ctx)
			if err != nil {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				if !isInfrastructureFailure(err) {
					return nil, err
				}
				c.infraFailures++
				c.e.logClass(logging.ClassWarning, "planner infrastructure failure: %v", err)
				if c.infraFailures >= maxInfraFailures {
					return c.failureFinal("the planner worker could not produce a plan", err), nil
				}
				c.plannerNote = "The previous planner session ended without a plan: " + clip(err.Error(), 400)
				if !c.e.backoff(ctx, c.infraFailures, "planner infrastructure failure") {
					return nil, ctx.Err()
				}
				continue
			}
			c.infraFailures = 0
			c.buildRetries = 0
			c.editorNote = ""
		}
		switch plan.Action {
		case "stop":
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
				continue
			}
			return final, nil
		case "test":
			if c.e.usedRounds() >= c.e.cfg.Iterations {
				c.plannerNote = "the round budget is exhausted; return action=stop with the final JSON"
				continue
			}
			if c.producerSwapUnavailable(plan.Mechanism) {
				c.rejectedPlans++
				c.plannerNote = fmt.Sprintf("mechanism=producer-swap is unavailable: configured producers are %s and no producer other than the active %s is configured. Choose mechanism=producer to edit the active producer, or another available mechanism; do not ask the editor to swap in a producer the loop does not have.",
					strings.Join(c.e.producerNames(), ", "), headerOrNone(c.e.activeProducer))
				c.e.logClass(logging.ClassWarning, "planner chose producer-swap without a configured alternative")
				if c.rejectedPlans >= maxRejectedPlans {
					final := c.coordinatorStopFinal("the planner chose producer-swap with no configured alternative producer")
					return final, nil
				}
				continue
			}
			before := c.e.iteration()
			if err := c.edit(ctx, plan); err != nil {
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
					continue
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
					continue
				}
				c.editorFailures++
				c.e.logClass(logging.ClassWarning, "editor worker: %v", err)
				if c.editorFailures >= maxEditorFailures {
					return c.editorFailureFinal(err), nil
				}
				continue
			}
			if c.e.iteration() == before {
				c.lastEditorError = "the editor returned without a completed " + toolRoundEvaluate
				c.editorFailures++
				c.e.logClass(logging.ClassWarning, "editor worker: %s", c.lastEditorError)
				if c.editorFailures >= maxEditorFailures {
					return c.editorFailureFinal(fmt.Errorf("%s", c.lastEditorError)), nil
				}
				continue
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
		}
	}
}

func (c *coordinator) editorFailureFinal(err error) map[string]any {
	return c.failureFinal("the editor worker could not complete a cycle", err)
}

// failureFinal reports the worker that actually stopped the loop. The final
// answer must name the coordinator, planner, or editor failure instead of
// blaming the editor for every path.
func (c *coordinator) failureFinal(summary string, err error) map[string]any {
	detail := "the loop stopped before a completed cycle"
	if err != nil {
		detail = err.Error()
	}
	final := map[string]any{
		"summary": summary, "edits": []any{},
		"residual":    []string{summary + ": " + clip(detail, 1000)},
		"parse_error": summary,
	}
	c.e.lastAnswer = final
	c.e.logClass(logging.ClassError, "%s: %s", summary, clip(detail, 400))
	return final
}

func (c *coordinator) coordinatorStopFinal(reason string) map[string]any {
	final := map[string]any{
		"summary":     "the coordinator stopped the loop: " + reason,
		"edits":       []any{},
		"residual":    []string{reason},
		"parse_error": "coordinator stopped the loop",
	}
	c.e.lastAnswer = final
	c.e.logClass(logging.ClassError, "%s", final["summary"])
	return final
}

// debuggerPolicy returns the normalized scheduling policy. An unset or unknown
// policy behaves like final, the historical default.
func (c *coordinator) debuggerPolicy() string {
	switch strings.ToLower(strings.TrimSpace(c.e.cfg.DebuggerPolicy)) {
	case debuggerPolicyOff:
		return debuggerPolicyOff
	case debuggerPolicyCandidate:
		return debuggerPolicyCandidate
	}
	return debuggerPolicyFinal
}

// producerSwapTarget names a configured producer the loop has not used. A
// swap needs a fresh agent artifact in the producer's expected format.
func (c *coordinator) producerSwapTarget() string {
	if c.e.cfg.BuildAgent == nil {
		return ""
	}
	for _, name := range c.e.producerNames() {
		if !strings.EqualFold(strings.TrimSpace(c.e.activeProducer), name) {
			return name
		}
	}
	return ""
}

// producerSwapUnavailable reports a plan that asks for a producer swap with no
// configured producer other than the active one. Reject it before the editor
// starts; the editor cannot install a producer the loop does not have.
func (c *coordinator) producerSwapUnavailable(mechanism string) bool {
	return strings.EqualFold(strings.TrimSpace(mechanism), "producer-swap") && c.producerSwapTarget() == ""
}

// appendFinalResidual adds one line to the planner's final answer without
// assuming the JSON array arrived as []any or []string.
func appendFinalResidual(final map[string]any, item string) {
	switch existing := final["residual"].(type) {
	case []any:
		final["residual"] = append(existing, item)
	case []string:
		values := make([]any, 0, len(existing)+1)
		for _, value := range existing {
			values = append(values, value)
		}
		final["residual"] = append(values, item)
	case nil:
		final["residual"] = []any{item}
	default:
		final["residual"] = []any{fmt.Sprintf("%v", existing), item}
	}
}

// the same session, so the planner keeps the evidence it already read.
func (c *coordinator) plan(ctx context.Context) (plannerPlan, error) {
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
			c.e.logClass(logging.ClassCycle, "planner: action=%s mechanism=%s technique=%s", plan.Action, headerOrNone(plan.Mechanism), headerOrNone(plan.Technique))
			return plan, nil
		}
		c.e.logClass(logging.ClassWarning, "planner answer was not a valid plan: %v", parseErr)
		if attempt >= maxPlanRetries || c.e.usedRounds() >= c.e.cfg.Iterations {
			return plannerPlan{Action: "stop", Final: c.planFailureFinal(result.text, parseErr)}, nil
		}
		if !c.e.backoff(ctx, attempt, "invalid planner answer") {
			return plannerPlan{}, ctx.Err()
		}
		prompt = "Your previous answer was not the required planner JSON object: " + parseErr.Error() + ". Return exactly one JSON object now; do not call tools."
	}
}

func (c *coordinator) planFailureFinal(text string, err error) map[string]any {
	summary := strings.TrimSpace(text)
	if summary == "" {
		summary = "the planner did not return a plan"
	}
	final := map[string]any{
		"summary":     clip(summary, 4000),
		"edits":       []any{},
		"residual":    []string{"the planner did not return the required JSON object: " + clip(err.Error(), 1000)},
		"parse_error": "the planner did not return the required JSON object",
	}
	c.e.lastAnswer = final
	return final
}

func (c *coordinator) edit(ctx context.Context, plan plannerPlan) error {
	c.currentPlan = plan
	c.refreshKnowledge(ctx, plan.Mechanism)
	c.e.sessionCycles.Store(0)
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
		diag, parseErr := parseDebugDiagnosis(result.text)
		c.recordWorkerResult(ctx, roleDebugger, prompt, result, parseErr)
		if parseErr == nil {
			if len(req.Targets) > 0 {
				c.sanitizeCandidateDiagnosis(ctx, &diag)
			}
			c.lastDiagnosis = &diag
			c.e.logClass(logging.ClassCycle, "debugger: cause=%s source_fix=%v online=%v",
				clip(diag.Cause, 200), diag.SourceFixRequired, diag.AgentOnlineAfter)
			return &diag, nil
		}
		c.e.logClass(logging.ClassWarning, "debugger answer was not valid JSON: %v", parseErr)
		if attempt >= 1 {
			return nil, parseErr
		}
		prompt = "Your previous answer was not the required debugger JSON object: " + parseErr.Error() + ". Return exactly one JSON object now."
	}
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

func (c *coordinator) watchdog(ctx context.Context, cancel context.CancelFunc, done <-chan struct{}, hardSession bool, sessionTimeout, idleTimeout time.Duration, started time.Time, sessionExpired, idleExpired *atomic.Bool) {
	tick := idleTimeout / 4
	if tick > time.Minute {
		tick = time.Minute
	}
	if tick < time.Second {
		tick = time.Second
	}
	next := func() time.Duration {
		wait := tick
		if c.e.activeTools.Load() == 0 {
			wait = min(wait, idleTimeout-time.Since(time.Unix(0, c.e.lastToolCall.Load())))
			wait = min(wait, sessionTimeout-time.Since(started))
		}
		if wait < 10*time.Millisecond {
			wait = 10 * time.Millisecond
		}
		return wait
	}
	timer := time.NewTimer(next())
	defer timer.Stop()
	for {
		select {
		case <-done:
			return
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		c.e.toolGate.Lock()
		tools := c.e.activeTools.Load()
		idleFor := time.Since(time.Unix(0, c.e.lastToolCall.Load()))
		if hardSession && time.Since(started) >= sessionTimeout {
			c.e.deadlineHit.Store(true)
			sessionExpired.Store(true)
			cancel()
			c.e.toolGate.Unlock()
			return
		}
		if tools == 0 && idleFor >= idleTimeout {
			c.e.deadlineHit.Store(true)
			idleExpired.Store(true)
			cancel()
			c.e.toolGate.Unlock()
			return
		}
		if tools == 0 && time.Since(started) >= sessionTimeout {
			c.e.deadlineHit.Store(true)
			sessionExpired.Store(true)
			cancel()
			c.e.toolGate.Unlock()
			return
		}
		c.e.toolGate.Unlock()
		timer.Reset(next())
	}
}

func limitCalls(n int, unlimited string) string {
	if n > 0 {
		return fmt.Sprintf("%d calls", n)
	}
	return unlimited
}

func (c *coordinator) turns(role evolveRole) int {
	switch role {
	case rolePlanner:
		if c.e.cfg.PlannerTurns > 0 {
			return c.e.cfg.PlannerTurns
		}
	case roleEditor:
		if c.e.cfg.EditorTurns > 0 {
			return c.e.cfg.EditorTurns
		}
	case roleDebugger:
		if c.e.cfg.DebuggerTurns > 0 {
			return c.e.cfg.DebuggerTurns
		}
	}
	return c.e.cfg.Turns
}

func (c *coordinator) sessionTimeout(role evolveRole) time.Duration {
	switch role {
	case roleDebugger:
		if c.e.cfg.DebuggerTimeout > 0 {
			return c.e.cfg.DebuggerTimeout
		}
		return defaultDebuggerTimeout
	case roleEditor:
		if c.e.cfg.EditorTimeout > 0 {
			return c.e.cfg.EditorTimeout
		}
		return defaultEditorTimeout
	}
	if c.e.cfg.SessionTimeout > 0 {
		return c.e.cfg.SessionTimeout
	}
	return defaultSessionTimeout
}

func (c *coordinator) idleTimeout(role evolveRole) time.Duration {
	if role == roleDebugger {
		return c.sessionTimeout(role)
	}
	if c.e.cfg.ToolIdleTimeout > 0 {
		return c.e.cfg.ToolIdleTimeout
	}
	return defaultToolIdleTimeout
}

func (c *coordinator) modelFor(role evolveRole) string {
	if model := strings.TrimSpace(c.e.cfg.WorkerModels[string(role)]); model != "" {
		return model
	}
	return c.model
}

func (c *coordinator) recordWorkerResult(ctx context.Context, role evolveRole, prompt string, result workerResult, err error) {
	if c.e.db == nil {
		return
	}
	status := "ok"
	detail := ""
	if err != nil {
		status = "error"
		detail = err.Error()
	}
	saveCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if saveErr := c.e.db.SaveWorker(saveCtx, WorkerRun{
		LoopID: c.e.cfg.LoopID, Iteration: c.e.iteration(), Role: string(role),
		Model: c.modelFor(role), Prompt: prompt, Output: result.text, Status: status, Error: detail,
		Reason: string(result.reason), Turns: result.turns,
		TokensIn: result.usage.InputTokens, TokensOut: result.usage.OutputTokens,
	}); saveErr != nil {
		c.e.logClass(logging.ClassWarning, "record %s worker: %v", role.label(), saveErr)
	}
}

func (c *coordinator) plannerResume(reason string) string {
	switch reason {
	case "session":
		return "The planner decision window expired. Return exactly one JSON plan now; do not call more tools."
	case "idle":
		return "The previous planner turn made no tool call. Return one plan now, or action=stop with the final JSON."
	case "empty":
		return "Your last turn produced no content and no tool call. Return exactly one planner JSON object now: action=test or action=stop."
	default:
		return "The previous model call failed. Continue from the evidence in this session and return exactly one JSON plan now."
	}
}

func (c *coordinator) editorResume(reason string) string {
	switch reason {
	case "session":
		if c.e.sessionCycles.Load() >= 1 {
			return "The editor window expired after a completed round. Return the result JSON now."
		}
		return "The editor window expired. Apply the edit and declare the traits with RoundEvaluate now; do not read more files."
	case "idle":
		return "Your last turn made no tool call. Apply the edit, then call RoundEvaluate once with one trait per technique."
	case "empty":
		return "Your last turn produced no content. Finish the edit and call RoundEvaluate once with one trait per technique."
	default:
		return "Continue from the current source state, finish the edit, and call RoundEvaluate once."
	}
}

func (c *coordinator) debuggerResume(reason string) string {
	switch reason {
	case "empty":
		return "Your last turn produced no content. Return exactly one debugger JSON object now with the cause, evidence, and guest actions you already have."
	case "session":
		return "The debugger window elapsed. Return exactly one debugger JSON object now."
	case "idle":
		return "The previous debugger turn made no tool call. Return the debugger JSON object now."
	default:
		return "The previous model call failed. Continue from the evidence you gathered and return exactly one debugger JSON object now."
	}
}

func (c *coordinator) plannerBrief(ctx context.Context) string {
	var b strings.Builder
	objective := c.e.roundObjective()
	fmt.Fprintf(&b, "Objective for this run: %s\n", objective)
	if brief := c.e.roundTableBrief(ctx); brief != "" {
		b.WriteString(brief)
	}
	fmt.Fprintf(&b, "Loop ID: %s\nBase loop ID: %s\nAttempt: %d (%s)\n", c.e.cfg.LoopID, c.e.baseLoopID, c.e.attempt, attemptLabel(c.e.attempt))
	fmt.Fprintf(&b, "Module: %s\nModule source: %s\nGoal: %s\n", c.e.cfg.Module, c.e.cfg.ModuleDir, headerOrNone(c.e.cfg.Goal))
	fmt.Fprintf(&b, "Agent C2: %s\nExpected agent UUID: %s\nAgent type: %s\n", headerOrNone(c.e.cfg.AgentCC), headerOrNone(c.e.expectedAgentUUID), headerOrNone(c.e.cfg.AgentType))
	fmt.Fprintf(&b, "Active shellcode: %s\nActive producer: %s\nSource roots: %s\n", c.e.shellcode, headerOrNone(c.e.activeProducer), c.e.roots.describe())
	if agentSource := c.e.agentSourceBrief(); agentSource != "" {
		b.WriteString(agentSource + "\n")
	}
	fmt.Fprintf(&b, "Build options requested: %s\nProducer options (%s): %s\n",
		formatBuildOptions(c.e.buildOptionsSnapshot()), headerOrNone(c.e.activeProducer),
		formatBuildOptions(c.e.activeProducerOptions()))
	if choices := c.e.buildOptionChoiceBrief(); choices != "" {
		fmt.Fprintf(&b, "Build option choices: %s\n", choices)
	}
	if backlog := c.e.hygieneLines(); len(backlog) > 0 {
		if strings.HasPrefix(objective, "Reduce the remaining static findings") {
			b.WriteString("Static hygiene backlog (this run's objective; deterministic items first, then high/medium scanner rows):\n")
		} else {
			b.WriteString("Static backlog (not this run's objective; use an item only as evidence for the active detection):\n")
		}
		for _, item := range backlog {
			fmt.Fprintf(&b, "- %s\n", item)
		}
	}
	if target := c.producerSwapTarget(); target != "" {
		fmt.Fprintf(&b, "Producer swap: %s is configured and not active; %s. A source edit of the active producer is mechanism=producer, not a swap.\n",
			target, c.e.producerSwapHelp(target))
	} else {
		fmt.Fprintf(&b, "Producer swap: unavailable; configured producers are %s. No producer other than the active %s is configured, so mechanism=producer-swap cannot execute. Use mechanism=producer for a source edit of the active producer, or another available mechanism.\n",
			strings.Join(c.e.producerNames(), ", "), headerOrNone(c.e.activeProducer))
	}
	fmt.Fprintf(&b, "Round budget: %d total; %d used; %d remain\nStages: %s\n",
		c.e.cfg.Iterations, c.e.usedRounds(), max(0, c.e.cfg.Iterations-c.e.usedRounds()), strings.Join(stageNames(c.e.cfg.Stages), ", "))
	b.WriteString(priorityBrief(c.e.edrSelected()) + "\n")
	b.WriteString(c.retainedStateBrief())
	fmt.Fprintf(&b, "Execution gate: %s\nKnowledge cache: %s\n", c.e.executionHint(), c.knowledgeState)
	if c.e.edrSelected() {
		rules := c.e.rulesState
		if rules == "" {
			rules = "unavailable; run detect_loop elastic-rules-sync"
		}
		fmt.Fprintf(&b, "Elastic rules: %s\n", rules)
	}
	if hint := c.e.coverageHint(); hint != "" {
		b.WriteString(hint + "\n")
	}
	if outcomes := c.e.traitOutcomeBrief(); outcomes != "" {
		b.WriteString(outcomes + "\n")
	}
	if memory := c.e.loopMemoryBrief(); memory != "" {
		b.WriteString(memory + "\n")
	}
	b.WriteString("\n" + c.e.mechanismCatalogBrief())
	if c.knowledgeBrief != "" {
		fmt.Fprintf(&b, "\nRetrieved knowledge (host-side; read a summary before searching):\n%s", c.knowledgeBrief)
	}
	switch {
	case c.e.guest == nil:
		b.WriteString("Guest debugger: disabled (no --guest-ssh).\n")
	case c.debuggerPolicy() == debuggerPolicyOff:
		b.WriteString("Guest debugger: disabled by --debugger-policy off.\n")
	default:
		b.WriteString("Guest debugger: runs once at final payload verification when the agent did not check in; it is not available to plans.\n")
	}
	fmt.Fprintf(&b, "Host limits: %s read-only; %d planner turns; %s decision window. The host blocks read-only calls at the budget and requires the planner JSON at the window; do not count calls yourself.\n", limitCalls(c.e.cfg.PlannerReadBudget, "no read-only cap"), c.turns(rolePlanner), c.e.cfg.PlannerTimeout)
	if c.e.cfg.Verify == nil {
		b.WriteString("C2 verification: disabled; execution is unverified.\n")
	}
	b.WriteString("\nDossier:\n")
	b.WriteString(c.e.dossier())
	if c.lastEditorError != "" {
		fmt.Fprintf(&b, "\nLast editor error: %s\n", clip(c.lastEditorError, 1200))
	}
	if c.lastDiagnosis != nil {
		fmt.Fprintf(&b, "\nLast debugger diagnosis: cause=%s source_fix=%v online_after=%v\n",
			clip(c.lastDiagnosis.Cause, 600), c.lastDiagnosis.SourceFixRequired, c.lastDiagnosis.AgentOnlineAfter)
		for i, item := range c.lastDiagnosis.Evidence {
			if i >= 6 {
				break
			}
			fmt.Fprintf(&b, "  evidence: %s\n", clip(sanitizeLine(item), 300))
		}
		if c.lastDiagnosis.EditorBrief != "" {
			fmt.Fprintf(&b, "  editor brief: %s\n", clip(c.lastDiagnosis.EditorBrief, 800))
		}
		if len(c.lastDiagnosis.GuestActions) > 0 {
			fmt.Fprintf(&b, "  guest actions: %s\n", clip(strings.Join(limitStrings(c.lastDiagnosis.GuestActions, 8), "; "), 800))
			b.WriteString("The debugger changed the guest; this round is debug-assisted, not a clean detection baseline. Plan a fresh round.\n")
		}
	}
	if c.plannerNote != "" {
		fmt.Fprintf(&b, "\nCoordinator note: %s\n", c.plannerNote)
		c.plannerNote = ""
	}
	prompts := c.e.takeOperatorPrompts()
	if len(prompts) > 0 {
		b.WriteString("\n")
		b.WriteString(FormatOperatorPrompts(prompts))
	}
	b.WriteString("\nReturn one planner JSON object now.")
	return b.String()
}

// retainedStateBrief names the payload whose source tree the next edit will
// change. Without it the model reads "Baseline" (cycle 1) and believes every
// earlier win was lost, then re-derives work the host already kept.
func (c *coordinator) retainedStateBrief() string {
	retained := c.e.retainedFindingBaseline()
	if retained == nil {
		return ""
	}
	var summary cycleSummary
	_ = json.Unmarshal([]byte(retained.Summary), &summary)
	label := "retained source"
	if c.e.bestEDR != nil && sameCycle(retained, c.e.bestEDR) {
		label = "best endpoint source"
	}
	line := fmt.Sprintf("Retained source: %s from cycle %d (payload %s, execution %s",
		label, retained.Iteration, headerOrNone(retained.PayloadKey), headerOrNone(summary.Execution))
	if summary.MLScore > 0 {
		line += fmt.Sprintf(", endpoint score %.3f", summary.MLScore)
	}
	line += "). Edit this tree; earlier wins it contains are already applied and must not be re-added."
	var edits []string
	if c.e.db != nil && retained.PayloadKey != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if records, err := c.e.db.EditsForPayload(ctx, retained.PayloadKey); err == nil {
			for _, edit := range records {
				if len(edits) >= 8 {
					break
				}
				edits = append(edits, fmt.Sprintf("%s: %s", edit.File, clip(sanitizeLine(edit.Reason), 160)))
			}
		}
	}
	if len(edits) > 0 {
		line += " Its edits: " + strings.Join(edits, "; ") + "."
	}
	return line + "\n"
}

func (c *coordinator) editorBrief(plan plannerPlan) string {
	var b strings.Builder
	objective := c.e.roundObjective()
	fmt.Fprintf(&b, "Objective for this run: %s\n", objective)
	fmt.Fprintf(&b, "Execute this plan as the editor worker.\nLoop ID: %s (attempt %d)\n", c.e.cfg.LoopID, c.e.attempt)
	if plan.Action != "" {
		fmt.Fprintf(&b, "Plan: action=%s mechanism=%s technique=%s\nPrediction: %s\nReason: %s\n",
			plan.Action, headerOrNone(plan.Mechanism), headerOrNone(plan.Technique),
			headerOrNone(plan.Prediction), headerOrNone(plan.Reason))
		if plan.EditorBrief != "" {
			fmt.Fprintf(&b, "Editor brief: %s\n", plan.EditorBrief)
		}
	} else {
		b.WriteString("Plan: continue the current hypothesis from the dossier.\n")
	}
	fmt.Fprintf(&b, "Round budget: %d total; %d used; %d remain\n", c.e.cfg.Iterations, c.e.usedRounds(), max(0, c.e.cfg.Iterations-c.e.usedRounds()))
	fmt.Fprintf(&b, "Execution gate: %s\n", c.e.executionHint())
	if agentSource := c.e.agentSourceBrief(); agentSource != "" {
		b.WriteString(agentSource + "\n")
	}
	fmt.Fprintf(&b, "Build options requested: %s\nProducer options (%s): %s\n",
		formatBuildOptions(c.e.buildOptionsSnapshot()), headerOrNone(c.e.activeProducer),
		formatBuildOptions(c.e.activeProducerOptions()))
	if backlog := c.e.hygieneLines(); len(backlog) > 0 {
		if strings.HasPrefix(objective, "Reduce the remaining static findings") {
			b.WriteString("Static hygiene backlog (this run's objective; fix deterministic items with EditSource first; pe/checksum and pe/sections are build/source fixes, not BuildOptions; high/medium scanner rows need a container-shape change):\n")
		} else {
			b.WriteString("Static backlog (not this run's objective; use an item only as evidence for the active detection):\n")
		}
		for _, item := range backlog {
			fmt.Fprintf(&b, "- %s\n", item)
		}
	}
	if help := c.e.activeProducerHelp(); help != "" {
		fmt.Fprintf(&b, "Producer contract (%s): %s\n", c.e.activeProducer, help)
	}
	if c.editorNote != "" {
		fmt.Fprintf(&b, "\nHost note: %s\n", c.editorNote)
	}
	if hint := c.e.coverageHint(); hint != "" {
		b.WriteString(hint + "\n")
	}
	if outcomes := c.e.traitOutcomeBrief(); outcomes != "" {
		b.WriteString(outcomes + "\n")
	}
	if memory := c.e.loopMemoryBrief(); memory != "" {
		b.WriteString(memory + "\n")
	}
	if plan.Mechanism != "" {
		b.WriteString("\n" + c.e.mechanismBrief(plan.Mechanism))
	}
	if c.knowledgeBrief != "" {
		fmt.Fprintf(&b, "\nRetrieved knowledge (host-side; read a summary before searching):\n%s", c.knowledgeBrief)
	}
	if c.lastDiagnosis != nil {
		fmt.Fprintf(&b, "Debugger diagnosis: cause=%s source_fix=%v\n", clip(c.lastDiagnosis.Cause, 600), c.lastDiagnosis.SourceFixRequired)
		if c.lastDiagnosis.EditorBrief != "" {
			fmt.Fprintf(&b, "Debugger editor brief: %s\n", clip(c.lastDiagnosis.EditorBrief, 1000))
		}
	}
	fmt.Fprintf(&b, "\nDossier:\n%s\n", c.e.dossier())
	if c.e.cfg.BuildAgent == nil {
		b.WriteString("\nBuildBeacon is disabled for this run; reuse the supplied shellcode or edit and rebuild an existing producer.\n")
	}
	if !c.e.verifyEnabled() {
		b.WriteString("\nC2 verification is disabled; execution is unverified.\n")
	}
	fmt.Fprintf(&b, "\nHost limits: %s read-only without an edit; %d editor turns; %s decision window. The host blocks reading at the read budget; mutation, build, and cycle tools remain available.", limitCalls(c.e.cfg.EditorReadBudget, "no read-only cap"), c.turns(roleEditor), c.sessionTimeout(roleEditor))
	fmt.Fprintf(&b, "\nApply every edit the change needs, then call %s exactly once. End with the required JSON object.", toolRoundEvaluate)
	return b.String()
}

func (c *coordinator) debuggerBrief(ctx context.Context, req debugRequest) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Trigger: %s\nLoop ID: %s (attempt %d)\n", req.Trigger, c.e.cfg.LoopID, c.e.attempt)
	fmt.Fprintf(&b, "Expected agent UUID: %s\nAgent C2: %s\n", headerOrNone(c.e.expectedAgentUUID), headerOrNone(c.e.cfg.AgentCC))
	fmt.Fprintf(&b, "Module: %s\nActive shellcode: %s\nProducer: %s\n", c.e.cfg.Module, c.e.shellcode, headerOrNone(c.e.activeProducer))
	if c.e.cfg.Guest != nil {
		fmt.Fprintf(&b, "Guest: %s port %d user %s; staging/exclusion: %s\n",
			c.e.cfg.Guest.Host, c.e.cfg.Guest.Port, c.e.cfg.Guest.User, c.e.cfg.Guest.ExcludePath)
	}
	b.WriteString(c.retainedStateBrief())
	if len(req.Targets) > 0 {
		b.WriteString("\nCandidates that produced no verified check-in:\n")
		for _, target := range req.Targets {
			fmt.Fprintf(&b, "- candidate %d `%s` traits [%s] execution=%s verdict=%s trace=%d artifact=%s sha=%s payload=%s\n",
				target.CandidateID, headerOrNone(target.Name),
				headerOrNone(strings.Join(target.Traits, ", ")), headerOrNone(target.Execution),
				headerOrNone(target.Verdict), target.TracePK, headerOrNone(target.Artifact),
				headerOrNone(clip(target.ArtifactSHA, 16)), headerOrNone(target.PayloadKey))
		}
		b.WriteString("Query the sandbox telemetry for each trace (TelemetryQuery) and verify the guest staging before proposing a fix. The candidates were rejected without a measurement, so the cause must come from the guest evidence, not the round table. Do not relaunch a payload under the pinned agent UUID.")
	}
	fmt.Fprintf(&b, "\nDossier:\n%s\n", c.e.dossier())
	fmt.Fprintf(&b, "Host limits: %s; %d debugger turns; %s decision window. ", limitCalls(c.e.cfg.DebuggerToolBudget, "no total tool cap"), c.turns(roleDebugger), c.sessionTimeout(roleDebugger))
	if len(req.Targets) > 0 {
		b.WriteString("\nStart with GuestSSH action=ensure_exclusion, then inspect the guest (Defender exclusion on Windows, staging directory on Linux) and the failed candidate's trace. Report why it never checked in and the smallest source fix that makes the next round measurable. Do not repeat a command that already failed.")
	} else {
		b.WriteString("\nStart with GuestSSH action=ensure_exclusion, then inspect the guest (Defender exclusion on Windows, staging directory on Linux). This is the final verification pass. Do not repeat a command that already failed.")
	}
	return b.String()
}

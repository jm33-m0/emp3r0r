package detection

import (
	"context"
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
	// maxDebugRetries bounds parse and evidence repair inside one debugger pass.
	maxDebugRetries = 3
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

// producerMechanismUnavailable reports why a producer mechanism cannot run in
// this loop, or an empty string when the planner may use it.
func (c *coordinator) producerMechanismUnavailable(mechanism string) string {
	if strings.EqualFold(strings.TrimSpace(mechanism), "producer") && !c.e.hasProducerPipeline() {
		return "mechanism=producer is unavailable: this loop has no shellcode producer; its active payload is already shellcode"
	}
	if !c.producerSwapUnavailable(mechanism) {
		return ""
	}
	if !c.e.hasProducerPipeline() {
		return "mechanism=producer-swap is unavailable: no shellcode producer is configured"
	}
	return fmt.Sprintf("mechanism=producer-swap is unavailable: configured producers are %s and no producer other than the active %s is configured; choose mechanism=producer to edit the active producer",
		strings.Join(c.e.producerNames(), ", "), headerOrNone(c.e.activeProducer))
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
	case "operator":
		return "The previous planner turn was interrupted by an operator instruction. Follow it and return exactly one JSON plan now."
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
	case "operator":
		return "The previous editor turn was interrupted by an operator instruction. Follow it, finish the edit, and call RoundEvaluate once."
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
	case "operator":
		return "The previous debugger turn was interrupted by an operator instruction. Follow it and return exactly one debugger JSON object now."
	default:
		return "The previous model call failed. Continue from the evidence you gathered and return exactly one debugger JSON object now."
	}
}

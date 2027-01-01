package engine

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/norma/llm"

	"github.com/jm33-m0/emp3r0r/core/lib/logging"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/knowledge"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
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
	maxPlanRetries = 5
	// maxDebugRetries bounds parse and evidence repair inside one debugger pass.
	maxDebugRetries = 3
	// maxDebugContinuations bounds checkpoint/unverified-fix continuations inside
	// one debugger pass so an unreachable C2 or unfixable fault cannot loop forever.
	maxDebugContinuations = 6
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
	Provider llm.Provider
	Model    string

	KnowledgeState string

	PlannerNote     string
	KnowledgeBrief  string
	LastEditorError string
	LastDiagnosis   *debugDiagnosis
	EditorFailures  int
	BuildRetries    int
	EditorNote      string
	InfraFailures   int
	RejectedPlans   int
	StopResumes     int
	Plans           int
	CurrentPlan     plannerPlan
	PendingPlan     *plannerPlan
}

func newCoordinator(e *evolver, provider llm.Provider, model string, knowledgeState string) *coordinator {
	c := &coordinator{
		e: e, Provider: provider, Model: model,
		KnowledgeState: knowledgeState,
	}
	e.providerForRole = c.WorkerProvider
	return c
}

// RefreshKnowledge retrieves a bounded set of reference documents for the
// current findings, platform, and mechanism. When knowledge.db is available,
// structured finding-to-technique recommendation runs first and deprioritizes
// already-tried trait families; FTS search is used as fallback.
func (c *coordinator) RefreshKnowledge(ctx context.Context, mechanism string) {
	e := c.e
	c.KnowledgeBrief = ""
	qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	var hits []knowledge.KnowledgeHit
	if e.knowledge != nil {
		state := e.loadRoundState(qctx)
		var triedTerms []string
		triedTerms = append(triedTerms, state.Champion.Traits...)
		if e.db != nil {
			if traits, err := e.db.TraitsInLoop(qctx, e.roundLoopID()); err == nil {
				for _, trait := range traits {
					if name := strings.TrimSpace(trait.Name); name != "" {
						triedTerms = append(triedTerms, name)
					}
				}
			}
		}
		if rec, err := e.knowledge.RecommendForFindings(qctx, state.Champion.Findings, mechanism, e.cfg.Platform, triedTerms, 4); err == nil && len(rec) > 0 {
			hits = rec
		}
	}
	if len(hits) == 0 {
		query := e.knowledgeQuery(mechanism)
		if query == "" {
			return
		}
		hits = e.searchKnowledge(qctx, query, "", 4)
	}
	if len(hits) == 0 {
		return
	}
	var b strings.Builder
	for _, hit := range hits {
		meta := ""
		if len(hit.APIs) > 0 {
			apis := hit.APIs
			if len(apis) > 4 {
				apis = apis[:4]
			}
			meta = " (APIs: " + strings.Join(apis, ", ") + ")"
		}
		fmt.Fprintf(&b, "- %s [%s]%s: %s\n",
			sanitize.SanitizeOneLine(hit.Title), sanitize.SanitizeOneLine(hit.DocRef), meta, analysis.Clip(sanitize.SanitizeOneLine(hit.Snippet), 300))
	}
	c.KnowledgeBrief = b.String()
}

func (c *coordinator) EditorFailureFinal(err error) map[string]any {
	return c.FailureFinal("the editor worker could not complete a cycle", err)
}

// failureFinal reports the worker that actually stopped the loop. The final
// answer must name the coordinator, planner, or editor failure instead of
// blaming the editor for every path.
func (c *coordinator) FailureFinal(summary string, err error) map[string]any {
	e := c.e
	detail := "the loop stopped before a completed cycle"
	if err != nil {
		detail = err.Error()
	}
	final := map[string]any{
		"summary": summary, "edits": []any{},
		"residual":    []string{summary + ": " + analysis.Clip(detail, 1000)},
		"parse_error": summary,
	}
	e.lastAnswer = final
	e.logClass(logging.ClassError, "%s: %s", summary, analysis.Clip(detail, 400))
	return final
}

func (c *coordinator) CoordinatorStopFinal(reason string) map[string]any {
	e := c.e
	final := map[string]any{
		"summary":     "the coordinator stopped the loop: " + reason,
		"edits":       []any{},
		"residual":    []string{reason},
		"parse_error": "coordinator stopped the loop",
	}
	e.lastAnswer = final
	e.logClass(logging.ClassError, "%s", final["summary"])
	return final
}

// debuggerPolicy returns the normalized scheduling policy. An unset or unknown
// policy uses the package default: candidate diagnosis.
func (c *coordinator) DebuggerPolicy() string {
	e := c.e
	switch strings.ToLower(strings.TrimSpace(e.cfg.DebuggerPolicy)) {
	case debuggerPolicyOff:
		return debuggerPolicyOff
	case debuggerPolicyFinal:
		return debuggerPolicyFinal
	case debuggerPolicyCandidate:
		return debuggerPolicyCandidate
	}
	return debuggerPolicyCandidate
}

// producerSwapTarget names a configured producer the loop has not used. A
// swap needs a fresh agent artifact in the producer's expected format.
func (c *coordinator) ProducerSwapTarget() string {
	e := c.e
	if e.cfg.BuildAgent == nil {
		return ""
	}
	for _, name := range e.producerNames() {
		if !strings.EqualFold(strings.TrimSpace(e.activeProducer), name) {
			return name
		}
	}
	return ""
}

// producerSwapUnavailable reports a plan that asks for a producer swap with no
// configured producer other than the active one. Reject it before the editor
// starts; the editor cannot install a producer the loop does not have.
func (c *coordinator) ProducerSwapUnavailable(mechanism string) bool {
	return strings.EqualFold(strings.TrimSpace(mechanism), "producer-swap") && c.ProducerSwapTarget() == ""
}

// producerMechanismUnavailable reports why a producer mechanism cannot run in
// this loop, or an empty string when the planner may use it.
func (c *coordinator) ProducerMechanismUnavailable(mechanism string) string {
	e := c.e
	if strings.EqualFold(strings.TrimSpace(mechanism), "producer") && !e.hasProducerPipeline() {
		return "mechanism=producer is unavailable: this loop has no shellcode producer; its active payload is already shellcode"
	}
	if !c.ProducerSwapUnavailable(mechanism) {
		return ""
	}
	if !e.hasProducerPipeline() {
		return "mechanism=producer-swap is unavailable: no shellcode producer is configured"
	}
	return fmt.Sprintf("mechanism=producer-swap is unavailable: configured producers are %s and no producer other than the active %s is configured; choose mechanism=producer to edit the active producer",
		strings.Join(e.producerNames(), ", "), model.HeaderOrNone(e.activeProducer))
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

func (c *coordinator) Watchdog(ctx context.Context, cancel context.CancelFunc, done <-chan struct{}, hardSession bool, sessionTimeout, idleTimeout time.Duration, started time.Time, busyAtStart time.Duration, sessionExpired, idleExpired *atomic.Bool) {
	e := c.e
	tick := time.Minute
	if idleTimeout > 0 {
		tick = min(tick, idleTimeout/4)
	}
	if sessionTimeout > 0 {
		tick = min(tick, sessionTimeout/2)
	}
	if tick < 50*time.Millisecond {
		tick = 50 * time.Millisecond
	}
	nonToolElapsed := func(now time.Time) time.Duration {
		busy := e.toolBusyElapsedLocked(now) - busyAtStart
		if busy < 0 {
			busy = 0
		}
		elapsed := now.Sub(started) - busy
		if elapsed < 0 {
			return 0
		}
		return elapsed
	}
	next := func() time.Duration {
		wait := tick
		e.toolGate.Lock()
		now := time.Now()
		tools := e.activeTools.Load()
		if tools == 0 {
			if idleTimeout > 0 {
				wait = min(wait, idleTimeout-now.Sub(time.Unix(0, e.lastToolCall.Load())))
			}
			if sessionTimeout > 0 {
				if hardSession {
					wait = min(wait, sessionTimeout-now.Sub(started))
				} else {
					wait = min(wait, sessionTimeout-nonToolElapsed(now))
				}
			}
		} else if hardSession && sessionTimeout > 0 {
			wait = min(wait, sessionTimeout-now.Sub(started))
		}
		e.toolGate.Unlock()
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
		e.toolGate.Lock()
		now := time.Now()
		tools := e.activeTools.Load()
		idleFor := now.Sub(time.Unix(0, e.lastToolCall.Load()))
		if hardSession && sessionTimeout > 0 && now.Sub(started) >= sessionTimeout {
			e.deadlineHit.Store(true)
			sessionExpired.Store(true)
			cancel()
			e.toolGate.Unlock()
			return
		}
		if tools == 0 && idleTimeout > 0 && idleFor >= idleTimeout {
			e.deadlineHit.Store(true)
			idleExpired.Store(true)
			cancel()
			e.toolGate.Unlock()
			return
		}
		if tools == 0 && sessionTimeout > 0 && nonToolElapsed(now) >= sessionTimeout {
			e.deadlineHit.Store(true)
			sessionExpired.Store(true)
			cancel()
			e.toolGate.Unlock()
			return
		}
		e.toolGate.Unlock()
		timer.Reset(next())
	}
}

func limitCalls(n int, unlimited string) string {
	if n > 0 {
		return fmt.Sprintf("%d calls", n)
	}
	return unlimited
}

func (c *coordinator) Turns(role evolveRole) int {
	e := c.e
	switch role {
	case rolePlanner:
		if e.cfg.PlannerTurns > 0 {
			return e.cfg.PlannerTurns
		}
	case roleEditor:
		if e.cfg.EditorTurns > 0 {
			return e.cfg.EditorTurns
		}
	case roleDebugger:
		if e.cfg.DebuggerTurns > 0 {
			return e.cfg.DebuggerTurns
		}
	}
	return e.cfg.Turns
}

func (c *coordinator) SessionTimeout(role evolveRole) time.Duration {
	e := c.e
	switch role {
	case roleDebugger:
		if e.cfg.DebuggerTimeout > 0 {
			return e.cfg.DebuggerTimeout
		}
		return model.DefaultDebuggerTimeout
	case roleEditor:
		if e.cfg.EditorTimeout > 0 {
			return e.cfg.EditorTimeout
		}
		return model.DefaultEditorTimeout
	}
	if e.cfg.SessionTimeout > 0 {
		return e.cfg.SessionTimeout
	}
	return model.DefaultSessionTimeout
}

func (c *coordinator) IdleTimeout(role evolveRole) time.Duration {
	e := c.e
	if role == roleDebugger {
		return c.SessionTimeout(role)
	}
	if e.cfg.ToolIdleTimeout > 0 {
		return e.cfg.ToolIdleTimeout
	}
	return model.DefaultToolIdleTimeout
}

func (c *coordinator) ModelFor(role evolveRole) string {
	e := c.e
	if model := strings.TrimSpace(e.cfg.WorkerModels[string(role)]); model != "" {
		return model
	}
	if role == roleDebugEditor {
		if model := strings.TrimSpace(e.cfg.WorkerModels[string(roleEditor)]); model != "" {
			return model
		}
	}
	return c.Model
}

func (c *coordinator) RecordWorkerResult(ctx context.Context, role evolveRole, prompt string, result workerResult, err error) {
	e := c.e
	if e.db == nil {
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
	if saveErr := e.db.SaveWorker(saveCtx, model.WorkerRun{
		LoopID: e.cfg.LoopID, Iteration: e.iteration(), Role: string(role),
		Model: c.ModelFor(role), Prompt: prompt, Output: result.text, Status: status, Error: detail,
		Reason: string(result.reason), Turns: result.turns,
		TokensIn: result.usage.InputTokens, TokensOut: result.usage.OutputTokens,
	}); saveErr != nil {
		e.logClass(logging.ClassWarning, "record %s worker: %v", role.Label(), saveErr)
	}
}

func (c *coordinator) PlannerResume(reason string) string {
	switch reason {
	case "session":
		return "The planner decision window expired. Return exactly one JSON plan now (call " + model.ToolRoundDecision + " first if a measured round is undecided); do not call read-only tools."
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

func (c *coordinator) EditorResume(reason string) string {
	e := c.e
	switch reason {
	case "session":
		if e.sessionCycles.Load() >= 1 {
			return "The editor window expired after a completed round. Return the result JSON now."
		}
		if e.sessionEvaluateBlocked.Load() {
			return model.ToolRoundEvaluate + " is blocked by host state (an undecided round or exhausted round budget). Return the result JSON now."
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

func (c *coordinator) DebuggerResume(reason string) string {
	switch reason {
	case "empty":
		return "Your last turn produced no content. Continue debugging toward a verified fix; do not return until the expected agent checks in (AgentStatus online). Then return exactly one debugger JSON object with the cause, evidence, and guest actions."
	case "session":
		return "The debugger checkpoint window elapsed. The session continues: do not wrap up unless the fix is verified and the expected agent checks in (AgentStatus online). Continue debugging now."
	case "idle":
		return "The previous debugger turn made no tool call. Continue debugging: inspect the guest and C2 connectivity, apply the fix through Agent, verify with DebugRun and AgentStatus online, then return exactly one debugger JSON object with the cause, evidence, and guest actions."
	case "operator":
		return "The previous debugger turn was interrupted by an operator instruction. Follow it and return exactly one debugger JSON object now."
	default:
		return "The previous model call failed. Continue from the evidence you gathered and return exactly one debugger JSON object now."
	}
}

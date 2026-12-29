package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/transcript"

	"github.com/jm33-m0/emp3r0r/core/lib/logging"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/compactor"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/pathutil"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/promptqueue"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/sandbox"
)

const (
	// maxWorkerTokens covers reasoning plus the required answer. A reasoning
	// model that spends its whole per-turn budget thinking would otherwise
	// return a truncated turn, which the loop cannot distinguish from a
	// deliberate empty answer.
	maxWorkerTokens = 32768
	// maxEmptyTurns bounds in-session recovery from a model that keeps
	// returning no text and no tool call.
	maxEmptyTurns = 2
	// maxSessionRestarts bounds retries of one worker step after deadlines or
	// provider failures. The loop then reports an infrastructure failure
	// instead of starting another indistinguishable session.
	maxSessionRestarts = 4
	// maxDebuggerSessionRestarts bounds watchdog checkpoint renewals inside one
	// debugger run call so an idle or timed-out pass cannot spin forever.
	maxDebuggerSessionRestarts = 6
)

var (
	// errWorkerEmpty marks a worker step that produced no usable answer after
	// in-session recovery. The coordinator treats it as infrastructure, not as
	// a failed hypothesis.
	errWorkerEmpty = errors.New("model worker returned no answer")
	// errSessionRestarts marks a worker step that could not complete after its
	// retry budget.
	errSessionRestarts = errors.New("model session did not complete")
)

// workerAbortState lets a fatal tool failure cancel the active worker session
// and hand a definite error back to the coordinator.
type workerAbortState struct {
	role    evolveRole
	cancel  context.CancelFunc
	err     error
	aborted bool
}

// workerResult is the terminal state of one model turn.
type workerResult struct {
	text   string
	reason harness.TerminalReason
	turns  int
	usage  llm.Usage
	err    error
}

func (r workerResult) empty() bool {
	return strings.TrimSpace(r.text) == ""
}

// workerSession owns one agentcore session for one logical worker step. The
// session keeps its conversation across deadline retries, so a forced answer
// continues from the evidence already read instead of re-reading the dossier
// from scratch. The caller closes it when the step is decided.
type workerSession struct {
	c    *coordinator
	role evolveRole
	sess *agentcore.Session
}

func (c *coordinator) WorkerProvider(role evolveRole) llm.Provider {
	if provider, ok := c.Provider.(interface{ WithRole(evolveRole) llm.Provider }); ok {
		return provider.WithRole(role)
	}
	return c.Provider
}

func (c *coordinator) NewWorkerSession(role evolveRole) *workerSession {
	e := c.e
	opts := agentcore.Options{
		Provider:               c.WorkerProvider(role),
		SystemPrompt:           []string{e.systemPrompt(role)},
		Tools:                  e.toolsFor(role),
		PermissionMode:         permission.ModeDontAsk,
		Hooks:                  e.hooksFor(role),
		WorkingDir:             e.cfg.ModuleDir,
		MaxTurns:               c.Turns(role),
		MaxTokens:              maxWorkerTokens,
		EscalateMaxTokens:      true,
		DisableBackgroundTasks: true,
		Compactor:              compactor.NewWorkerCompactor(c.Provider, maxWorkerTokens),
		Settlement:             c.SettlementFor(role),
		OnWarn:                 func(line string) { e.logf(logging.ClassWarning, "%s: %s", role.Label(), line) },
	}
	if timeout := c.SessionTimeout(role); timeout > 0 && role == rolePlanner {
		// Norma derives toolCtx from MaxDuration, which interrupts long tools
		// mid-run. Only the planner (read-only tools) uses MaxDuration; the
		// editor and debugger rely on Watchdog so running tools such as
		// RoundEvaluate and DebugRun suspend the decision window.
		opts.MaxDuration = timeout
	}
	if store := c.TranscriptStore(); store != nil {
		opts.Transcript = store
	}
	return &workerSession{c: c, role: role, sess: agentcore.NewSession(opts)}
}

func (ws *workerSession) close() {
	_ = ws.sess.Close()
}

func (e *evolver) beginWorkerAttempt(role evolveRole, cancel context.CancelFunc) *workerAbortState {
	state := &workerAbortState{role: role, cancel: cancel}
	e.workerMu.Lock()
	e.workerState = state
	e.workerMu.Unlock()
	return state
}

func (e *evolver) endWorkerAttempt(state *workerAbortState) error {
	e.workerMu.Lock()
	if e.workerState == state {
		e.workerState = nil
	}
	err := state.err
	aborted := state.aborted
	e.workerMu.Unlock()
	if aborted {
		return err
	}
	return nil
}

func (e *evolver) restoreEditorSource(ctx context.Context) {
	if e == nil || e.db == nil || e.git == nil || e.roots == nil {
		return
	}
	restoreCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer stop()
	if err := e.restoreLiveChampion(restoreCtx); err != nil {
		e.logClass(logging.ClassWarning, "restore live source after editor failure: %v", err)
	}
}

// abortEditorBuild reverts the live source and stops the active editor session.
// Build failures are not a loop to grind through in one session with an
// exhausted read budget; the coordinator starts a fresh attempt from champion.
func (e *evolver) abortEditorBuild(ctx context.Context, cause error) bool {
	e.workerMu.Lock()
	state := e.workerState
	if state == nil || state.role != roleEditor || state.aborted {
		e.workerMu.Unlock()
		return false
	}
	state.aborted = true
	if errors.Is(cause, evolvecore.ErrBuildFailed) {
		state.err = cause
	} else {
		state.err = fmt.Errorf("%w: %v", evolvecore.ErrBuildFailed, cause)
	}
	cancel := state.cancel
	e.workerMu.Unlock()
	e.restoreEditorSource(ctx)
	cancel()
	return true
}

// run executes one prompt and retries the same session when it is cut by a
// deadline, provider error, or empty turn. Deadline and empty retries continue
// the conversation; they never create a fresh session.
func (ws *workerSession) run(ctx context.Context, prompt string, resume func(reason string) string) (workerResult, error) {
	c := ws.c
	e := c.e
	sessionTimeout := c.SessionTimeout(ws.role)
	hardSession := ws.role == rolePlanner
	if hardSession && e.cfg.PlannerTimeout > 0 {
		sessionTimeout = e.cfg.PlannerTimeout
	}
	idleTimeout := c.IdleTimeout(ws.role)
	emptyTurns := 0
	restarts := 0
	providerErrors := 0
	stepStarted := time.Now()
	busyAtStart := e.toolBusyElapsed()
	forced := false
	for {
		e.sessions.Add(1)
		sessionCtx, cancel := context.WithCancel(ctx)
		attemptState := e.beginWorkerAttempt(ws.role, cancel)
		var sessionExpired, idleExpired atomic.Bool
		e.deadlineHit.Store(false)
		e.operatorInterrupt.Store(false)
		attemptTimeout := sessionTimeout
		if forced {
			attemptTimeout = min(sessionTimeout, 5*time.Minute)
		}
		e.lastToolCall.Store(time.Now().UnixNano())
		watchdogDone := make(chan struct{})
		watchdogExited := make(chan struct{})
		go func() {
			defer close(watchdogExited)
			c.Watchdog(sessionCtx, cancel, watchdogDone, hardSession, attemptTimeout, idleTimeout, stepStarted, busyAtStart, &sessionExpired, &idleExpired)
		}()
		promptDone := make(chan struct{})
		operatorPrompts, operatorWatchDone := c.InterruptOnOperatorPrompt(promptDone, cancel)
		result, err := ws.prompt(sessionCtx, prompt)
		close(watchdogDone)
		<-watchdogExited
		close(promptDone)
		<-operatorWatchDone
		cancel()
		abortErr := e.endWorkerAttempt(attemptState)
		if abortErr != nil {
			return result, abortErr
		}
		var operatorPrompt string
		if operatorPrompts != nil {
			select {
			case operatorPrompt = <-operatorPrompts:
			default:
			}
		}
		e.recordWorkerUsage(ws.role, result)
		e.logClass(logging.ClassLine, "%s session ended: reason=%s turns=%d in=%d out=%d cache_read=%d cache_write=%d",
			ws.role.Label(), evolvecore.HeaderOrNone(string(result.reason)), result.turns,
			result.usage.InputTokens, result.usage.OutputTokens,
			result.usage.CacheReadTokens, result.usage.CacheWriteTokens)

		if ctx.Err() != nil {
			return result, ctx.Err()
		}
		if operatorPrompt != "" {
			e.logClass(logging.ClassWarning, "%s: operator prompt received; redirecting the session", ws.role.Label())
			prompt = operatorPrompt + "\n\n" + resume("operator")
			continue
		}

		var halted string
		switch {
		case sessionExpired.Load():
			halted = "session"
			e.logClass(logging.ClassWarning,
				"%s: decision window elapsed after %s; forcing the required output", ws.role.Label(), sessionTimeout)
		case idleExpired.Load():
			halted = "idle"
			e.logClass(logging.ClassWarning, "%s: session made no tool call for %s", ws.role.Label(), idleTimeout)
		}
		if halted != "" {
			if ws.role == roleDebugger {
				restarts++
				if restarts > maxDebuggerSessionRestarts {
					return result, fmt.Errorf("%w: %s stopped %d times (%s)", errSessionRestarts, ws.role.Label(), restarts, halted)
				}
				e.logClass(logging.ClassWarning, "%s: %s checkpoint %d/%d reached; continuing until the fix is verified", ws.role.Label(), halted, restarts, maxDebuggerSessionRestarts)
				stepStarted = time.Now()
				busyAtStart = e.toolBusyElapsed()
				prompt = resume(halted)
				continue
			}
			restarts++
			if restarts > maxSessionRestarts {
				return result, fmt.Errorf("%w: %s stopped %d times (%s)", errSessionRestarts, ws.role.Label(), restarts, halted)
			}
			// The forced-answer continuation gets a fresh, shorter window;
			// provider errors before the deadline keep stepStarted so they
			// cannot reset the overall step clock.
			forced = true
			stepStarted = time.Now()
			busyAtStart = e.toolBusyElapsed()
			prompt = resume(halted)
			continue
		}

		if err == nil && result.err == nil && ws.role == roleDebugger && (result.reason == harness.ReasonMaxTurns || result.reason == harness.ReasonTimeout) {
			if prompts := e.takeOperatorPrompts(); len(prompts) > 0 {
				e.logClass(logging.ClassWarning, "%s: operator prompt received; redirecting the session", ws.role.Label())
				prompt = promptqueue.FormatOperatorPrompts(prompts) + "\n\n" + resume("operator")
				continue
			}
			return result, nil
		}
		if err == nil && !result.empty() && result.err == nil {
			if prompts := e.takeOperatorPrompts(); len(prompts) > 0 {
				e.logClass(logging.ClassWarning, "%s: operator prompt received; redirecting the session", ws.role.Label())
				prompt = promptqueue.FormatOperatorPrompts(prompts) + "\n\n" + resume("operator")
				continue
			}
			return result, nil
		}
		if err == nil {
			err = result.err
		}
		if err != nil {
			if ws.role == roleDebugger && providerErrors >= 2 {
				return result, fmt.Errorf("debugger session failed: %w", err)
			}
			restarts++
			if restarts > maxSessionRestarts {
				return result, fmt.Errorf("%w: %v", errSessionRestarts, err)
			}
			if !e.recover(ctx, providerErrors, ws.role.Label()+" session", err) {
				return result, ctx.Err()
			}
			providerErrors++
			prompt = resume("provider")
			continue
		}

		emptyTurns++
		if emptyTurns > maxEmptyTurns {
			return result, fmt.Errorf("%w: %s returned %s with no text and no tool call",
				errWorkerEmpty, ws.role.Label(), evolvecore.HeaderOrNone(string(result.reason)))
		}
		e.logClass(logging.ClassWarning,
			"%s: empty model turn (%s); asking for the required output", ws.role.Label(), evolvecore.HeaderOrNone(string(result.reason)))
		prompt = resume("empty")
	}
}

// interruptOnOperatorPrompt cancels one active model stream as soon as the
// operator queues an instruction. It waits for a running tool to finish so a
// build or detonation is not cut in half, and it sends the drained instruction
// even when the stream completes concurrently.
func (c *coordinator) InterruptOnOperatorPrompt(done <-chan struct{}, cancel context.CancelFunc) (<-chan string, <-chan struct{}) {
	e := c.e
	finished := make(chan struct{})
	queue := e.operatorPrompts
	if queue == nil {
		close(finished)
		return nil, finished
	}
	prompts := make(chan string, 1)
	go func() {
		defer close(finished)
		for queue.Len() == 0 {
			select {
			case <-queue.Wake():
			case <-done:
				return
			}
		}
		if !c.WaitToolsIdle(done) {
			return
		}
		drained := e.takeOperatorPrompts()
		if len(drained) == 0 {
			return
		}
		select {
		case prompts <- promptqueue.FormatOperatorPrompts(drained):
		default:
		}
		c.CancelOnToolsIdle(done, cancel)
	}()
	return prompts, finished
}

func (c *coordinator) CancelOnToolsIdle(done <-chan struct{}, cancel context.CancelFunc) {
	e := c.e
	for {
		if !c.WaitToolsIdle(done) {
			return
		}
		e.toolGate.Lock()
		if e.activeTools.Load() == 0 {
			e.operatorInterrupt.Store(true)
			cancel()
			e.toolGate.Unlock()
			return
		}
		e.toolGate.Unlock()
	}
}

func (c *coordinator) WaitToolsIdle(done <-chan struct{}) bool {
	e := c.e
	for e.activeTools.Load() > 0 {
		idle := e.toolIdleWait()
		if e.activeTools.Load() == 0 {
			return true
		}
		select {
		case <-idle:
		case <-done:
			return false
		}
	}
	return true
}

func (e *evolver) toolIdleWait() <-chan struct{} {
	e.toolIdleMu.Lock()
	defer e.toolIdleMu.Unlock()
	if e.toolIdleCh == nil {
		e.toolIdleCh = make(chan struct{}, 1)
	}
	return e.toolIdleCh
}

func (e *evolver) notifyToolsIdle() {
	e.toolIdleMu.Lock()
	defer e.toolIdleMu.Unlock()
	if e.toolIdleCh == nil {
		return
	}
	select {
	case e.toolIdleCh <- struct{}{}:
	default:
	}
}

// prompt runs one model turn and captures the terminal state. A terminal event
// is delivered even when the context is cancelled, so the conversation is
// retained for the next attempt.
func (ws *workerSession) prompt(ctx context.Context, input string) (workerResult, error) {
	var out workerResult
	var terminal bool
	var streamErr error
	for event, err := range ws.sess.Prompt(ctx, input) {
		if err != nil {
			streamErr = err
			break
		}
		switch event.Kind {
		case harness.KindUsage:
			if event.Usage != nil {
				out.usage = *event.Usage
			}
		case harness.KindResult:
			if event.Terminal != nil {
				out.text = event.Terminal.Text
				out.reason = event.Terminal.Reason
				out.turns = event.Terminal.Turns
				out.usage = event.Terminal.Usage
				out.err = event.Terminal.Err
				terminal = true
			}
		}
	}
	if !terminal {
		if streamErr != nil {
			return out, fmt.Errorf("model session ended without a terminal event: %w", streamErr)
		}
		return out, fmt.Errorf("model session ended without a terminal event")
	}
	return out, streamErr
}

// runSession is the single-step helper used by tests and by callers that do
// not need to continue a session after a parse error.
func (c *coordinator) RunSession(ctx context.Context, role evolveRole, prompt string, resume func(reason string) string) (string, error) {
	ws := c.NewWorkerSession(role)
	defer ws.close()
	result, err := ws.run(ctx, prompt, resume)
	return result.text, err
}

// settlementFor forces the worker contract when MaxTurns or MaxDuration is
// reached. The read-only tools are hidden so the model must answer with the
// action or JSON it already has.
func (c *coordinator) SettlementFor(role evolveRole) *harness.Settlement {
	switch role {
	case rolePlanner:
		return &harness.Settlement{
			Prompt:   "The planner budget is exhausted. If a measured round is undecided, call " + evolvecore.ToolRoundDecision + " first, then return exactly one planner JSON object now: action=test or action=stop. Do not call read-only tools.",
			MaxTurns: 2, DisabledTools: readOnlyToolNames(),
		}
	case roleEditor:
		return &harness.Settlement{
			Prompt:   "The editor budget is exhausted. Apply the remaining edit with EditSource now and call " + evolvecore.ToolRoundEvaluate + " exactly once. If you cannot, return the result JSON. Do not read more files.",
			MaxTurns: 2, DisabledTools: readOnlyToolNames(),
		}
	case roleDebugger:
		return &harness.Settlement{
			Prompt:   "The debugger budget checkpoint elapsed before a verified fix. Do not wrap up: keep debugging in this session until the expected agent checks in (AgentStatus online). Only then return exactly one debugger JSON object with cause, evidence, debugger_evidence (kind, tool, command, and crash fields when applicable), guest_actions, agent_online_after, source_fix_required, and confidence.",
			MaxTurns: 2,
		}
	}
	return nil
}

// transcriptStore persists every worker session so a failed or empty turn can
// be inspected after the fact. The store lives under the detection root, which
// is already private to the operator.
func (c *coordinator) TranscriptStore() *transcript.Store {
	e := c.e
	root := strings.TrimSpace(e.cfg.StoreRoot)
	if root == "" {
		return nil
	}
	name := pathutil.SanitizeName(e.cfg.LoopID)
	if name == "" {
		name = "loop"
	}
	dir := filepath.Join(root, "transcripts", name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		e.logClass(logging.ClassWarning, "create transcript directory: %v", err)
		return nil
	}
	return transcript.NewStore(dir)
}

// recordWorkerUsage folds one terminal usage into the loop counters used by
// the progress heartbeat and the worker audit row.
func (e *evolver) recordWorkerUsage(role evolveRole, result workerResult) {
	e.usage.Add(string(role), result.usage)
	if result.reason != "" {
		e.lastReason.Store(string(result.reason))
	}
}

// readOnlyToolNames lists the tools that do not change source, artifacts, or
// the guest. The editor and planner lose these at the settlement boundary.
func readOnlyToolNames() []string {
	return []string{
		evolvecore.ToolSourceList, evolvecore.ToolSourceRead, evolvecore.ToolSourceSearch, evolvecore.ToolTelemetryQuery,
		evolvecore.ToolInspectFeedback, evolvecore.ToolPayloads, evolvecore.ToolComparePayloads, evolvecore.ToolGitHistory,
		evolvecore.ToolKnowledgeSearch, evolvecore.ToolKnowledgeRead, evolvecore.ToolKnowledgeStats, evolvecore.ToolKnowledgeList,
		evolvecore.ToolElasticRule, evolvecore.ToolSignatureLocate, evolvecore.ToolSignatureDivide,
		evolvecore.ToolAgentStatus,
	}
}

// isInfrastructureFailure reports a worker failure that says nothing about the
// hypothesis: an empty turn, a provider error, or a session that could not be
// restarted. These are retried with backoff instead of ending the loop.
func isInfrastructureFailure(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, errWorkerEmpty) ||
		errors.Is(err, errSessionRestarts) ||
		errors.Is(err, context.DeadlineExceeded) ||
		sandbox.IsSandboxInfrastructureError(err)
}

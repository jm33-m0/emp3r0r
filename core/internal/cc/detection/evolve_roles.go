package detection

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/norma/hook"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/tool"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

// evolveRole is one model worker. Each role runs in its own session with its
// own system prompt and tool set; the coordinator sequences them.
type evolveRole string

const (
	rolePlanner  evolveRole = "planner"
	roleEditor   evolveRole = "editor"
	roleDebugger evolveRole = "debugger"
)

func (r evolveRole) label() string {
	switch r {
	case rolePlanner:
		return "planner"
	case roleEditor:
		return "editor"
	case roleDebugger:
		return "debugger"
	default:
		return string(r)
	}
}

// plannerPlan is the coordinator's instruction. The planner never mutates
// source or runs a cycle; it chooses the hypothesis and the next worker.
type plannerPlan struct {
	Action         string         `json:"action"`
	Reason         string         `json:"reason,omitempty"`
	Mechanism      string         `json:"mechanism,omitempty"`
	Technique      string         `json:"technique,omitempty"`
	Prediction     string         `json:"prediction,omitempty"`
	EditorBrief    string         `json:"editor_brief,omitempty"`
	Final          map[string]any `json:"final,omitempty"`
	syntheticFinal bool
}

func (plan plannerPlan) narrative() string {
	return strings.Join([]string{plan.Reason, plan.Prediction, plan.EditorBrief}, "\n")
}

// debugDiagnosis is the debugger's structured result. GuestActions is the
// audit record of what changed inside the sandbox.
type debugDiagnosis struct {
	Cause             string            `json:"cause"`
	Evidence          []string          `json:"evidence,omitempty"`
	DebuggerEvidence  *debuggerEvidence `json:"debugger_evidence,omitempty"`
	GuestActions      []string          `json:"guest_actions,omitempty"`
	AgentOnlineAfter  bool              `json:"agent_online_after,omitempty"`
	SourceFixRequired bool              `json:"source_fix_required,omitempty"`
	EditorBrief       string            `json:"editor_brief,omitempty"`
	Confidence        string            `json:"confidence,omitempty"`
}

// workerRun is one persisted model session. Full prompts and outputs stay in
// SQLite so a later session can cite the coordinator's history without
// replaying it in context.
type WorkerRun struct {
	LoopID    string `json:"loop_id"`
	Iteration int    `json:"iteration"`
	Role      string `json:"role"`
	Model     string `json:"model,omitempty"`
	Prompt    string `json:"prompt,omitempty"`
	Output    string `json:"output,omitempty"`
	Status    string `json:"status,omitempty"`
	Error     string `json:"error,omitempty"`
	Reason    string `json:"reason,omitempty"`
	Turns     int    `json:"turns,omitempty"`
	TokensIn  int    `json:"tokens_in,omitempty"`
	TokensOut int    `json:"tokens_out,omitempty"`
	CreatedAt int64  `json:"created_at,omitempty"`
}

// toolsFor returns only the capabilities the role needs. The planner never
// gets a mutation tool; the editor never gets the guest; the debugger never
// gets a source or build tool.
func (e *evolver) toolsFor(role evolveRole) []tool.CoreTool {
	tools := []tool.CoreTool{
		sourceTreeTool(e.roots),
		moduleListTool(e.roots),
		moduleReadTool(e.roots, e),
		moduleSearchTool(e.roots),
		analystTelemetryTool(e.db),
		e.loopMemoryTool(),
		e.inspectFeedbackTool(),
		e.payloadsTool(),
		e.comparePayloadsTool(),
		e.pipelineTool(),
	}
	// Methodology entries are built in, so search/read must be callable even
	// when no external knowledge database is configured.
	tools = append(tools, e.knowledgeSearchTool(), e.knowledgeReadTool())
	if e.knowledge != nil {
		tools = append(tools, e.knowledgeStatsTool(), e.knowledgeListTool())
	}
	if e.edrSelected() && (role == rolePlanner || role == roleEditor) {
		tools = append(tools, e.elasticRuleSearchTool(), e.signatureLocateTool())
	}
	if (e.edrSelected() || stageConfigured(e.cfg.Stages, "static")) && (role == rolePlanner || role == roleEditor) {
		tools = append(tools, e.signatureDivideTool())
	}
	if e.git != nil {
		tools = append(tools, e.gitHistoryTool())
	}
	switch role {
	case rolePlanner:
		if e.verifyEnabled() {
			tools = append(tools, e.agentStatusTool())
		}
		tools = append(tools, e.roundDecisionTool())
	case roleEditor:
		tools = append(tools, e.editSourceTool(), e.sourceWriteTool(), e.sourceMultiEditTool(), e.sourceDeleteTool(), e.sourceMoveTool(),
			e.buildOptionsTool(), e.buildShellcodeTool(), e.buildPayloadTool(), e.revertPayloadTool())
		tools = append(tools, e.roundEvaluateTool())
		if e.cfg.BuildAgent != nil {
			tools = append(tools, e.buildBeaconTool())
		}
	case roleDebugger:
		if e.verifyEnabled() {
			tools = append(tools, e.agentStatusTool(), e.cleanupAgentTool())
			if e.platform() == platformWindows {
				tools = append(tools, e.runModuleTool())
			}
		}
		if e.guest != nil {
			tools = append(tools, e.guestSSHTool())
		}
	}
	return tools
}

// tools is the union used by tests and diagnostics. The loop itself always
// selects a role-specific set.
func (e *evolver) tools() []tool.CoreTool {
	seen := make(map[string]struct{})
	var out []tool.CoreTool
	for _, role := range []evolveRole{rolePlanner, roleEditor, roleDebugger} {
		for _, candidate := range e.toolsFor(role) {
			if _, ok := seen[candidate.Name()]; ok {
				continue
			}
			seen[candidate.Name()] = struct{}{}
			out = append(out, candidate)
		}
	}
	return out
}

func (e *evolver) allowToolHookFor(role evolveRole, toolName string) hook.Result {
	for _, candidate := range e.toolsFor(role) {
		if candidate.Name() == toolName {
			return hook.Result{}
		}
	}
	return hook.Result{Decision: "block", Message: "tool is not part of the " + role.label() + " worker"}
}

// allowToolHook is the union check kept for diagnostics and tests. A tool is
// allowed when at least one worker owns it.
func (e *evolver) allowToolHook(toolName string) hook.Result {
	for _, role := range []evolveRole{rolePlanner, roleEditor, roleDebugger} {
		if e.allowToolHookFor(role, toolName).Decision != "block" {
			return hook.Result{}
		}
	}
	return hook.Result{Decision: "block", Message: "tool is not part of the detection loop"}
}

const (
	// plannerReadBudget is how many read-only calls the planner gets before the
	// host requires the plan. The planner decides; it does not need to
	// re-prove the same baseline.
	plannerReadBudget = 12
	// editorReadBudget is how many read-only calls the editor gets without a
	// mutation. The host then blocks reading and requires an action.
	editorReadBudget = 24
)

func readOnlyToolName(name string) bool {
	switch name {
	case "SourceTree", "SourceList", "SourceRead", "SourceSearch", "TelemetryQuery", "Pipeline",
		"InspectFeedback", "Payloads", "ComparePayloads", "GitHistory",
		"KnowledgeSearch", "KnowledgeRead", "KnowledgeStats", "KnowledgeList", "ElasticRuleSearch", "SignatureLocate", "SignatureDivide",
		"AgentStatus":
		return true
	}
	return false
}

// mutatingToolName reports a tool that changes source, artifacts, or the
// guest. A call to one of these ends the read-only streak.
func mutatingToolName(name string) bool {
	switch name {
	case toolEditSource, toolSourceWrite, toolSourceMultiEdit, toolSourceDelete, toolSourceMove,
		toolBuildOptions, toolBuildShellcode, toolBuildPayload, toolRevertPayload,
		toolRoundEvaluate, toolRoundDecision,
		toolBuildBeacon, toolRunModule, toolCleanupAgent:
		return true
	}
	return false
}

func lastAssistantText(messages []llm.Message) string {
	for i := len(messages) - 1; i >= 0; i-- {
		if messages[i].Role == llm.RoleAssistant {
			return messages[i].Text()
		}
	}
	return ""
}

func (e *evolver) hooksFor(role evolveRole) *hook.Registry {
	plannerRead := e.cfg.PlannerReadBudget
	if plannerRead == 0 {
		plannerRead = plannerReadBudget
	}
	editorRead := e.cfg.EditorReadBudget
	if editorRead == 0 {
		editorRead = editorReadBudget
	}
	debuggerTools := e.cfg.DebuggerToolBudget
	var totalCalls, readOnlyCalls atomic.Int32
	hooks := hook.NewRegistry()
	// A queued operator prompt must reach the model at the next turn, not only
	// at the next worker session. UserPromptSubmit covers session starts and
	// deadline/provider retries; the Stop hook covers a model that pauses in
	// the middle of a session.
	hooks.On(hook.UserPromptSubmit, e.evolveRolesPromptHook())
	hooks.On(hook.PreToolUse, e.evolveRolesPreToolUseHook(role, plannerRead, editorRead, debuggerTools, &totalCalls, &readOnlyCalls))
	hooks.On(hook.PostToolUse, e.evolveRolesPostToolUseHook(role, &readOnlyCalls))
	hooks.On(hook.Stop, e.evolveRolesStopHook(role))
	return hooks
}

func (e *evolver) evolveRolesPromptHook() func(context.Context, hook.Event) hook.Result {
	return func(_ context.Context, _ hook.Event) hook.Result {
		if prompts := e.takeOperatorPrompts(); len(prompts) > 0 {
			return hook.Result{AdditionalContext: FormatOperatorPrompts(prompts)}
		}
		return hook.Result{}
	}
}

func (e *evolver) evolveRolesPreToolUseHook(role evolveRole, plannerRead, editorRead, debuggerTools int, totalCalls, readOnlyCalls *atomic.Int32) func(context.Context, hook.Event) hook.Result {
	return func(_ context.Context, event hook.Event) hook.Result {
		decision := e.allowToolHookFor(role, event.ToolName)
		if decision.Decision == "block" {
			e.logClass(logging.ClassWarning, "%s worker blocked tool %s: %s", role.label(), event.ToolName, decision.Message)
			return decision
		}
		if result, blocked := e.evolveRolesBudgetBlock(role, event.ToolName, plannerRead, editorRead, debuggerTools, totalCalls, readOnlyCalls); blocked {
			return result
		}
		e.toolGate.Lock()
		defer e.toolGate.Unlock()
		if result, blocked := e.evolveRolesDeadlineBlock(role, event.ToolName); blocked {
			return result
		}
		e.lastToolCall.Store(time.Now().UnixNano())
		e.activeTools.Add(1)
		totalCalls.Add(1)
		if role == roleDebugger {
			e.debuggerToolCalls.Add(1)
		}
		if readOnlyToolName(event.ToolName) {
			readOnlyCalls.Add(1)
		}
		return decision
	}
}

func (e *evolver) evolveRolesBudgetBlock(role evolveRole, toolName string, plannerRead, editorRead, debuggerTools int, totalCalls, readOnlyCalls *atomic.Int32) (hook.Result, bool) {
	switch role {
	case rolePlanner:
		if plannerRead > 0 && readOnlyToolName(toolName) && readOnlyCalls.Load() >= int32(plannerRead) {
			return e.blockTool(role, toolName, "you have read enough evidence; return one JSON plan now instead of another query"), true
		}
	case roleEditor:
		if editorRead > 0 && readOnlyToolName(toolName) && readOnlyCalls.Load() >= int32(editorRead) {
			return e.blockTool(role, toolName, "the editor read budget is exhausted; apply the edit with EditSource and call "+toolRoundEvaluate+" now"), true
		}
	case roleDebugger:
		if debuggerTools > 0 && totalCalls.Load() >= int32(debuggerTools) {
			return e.blockTool(role, toolName, "the debugger tool budget is exhausted; return the debugger JSON object now with the cause you have"), true
		}
	}
	return hook.Result{}, false
}

func (e *evolver) evolveRolesDeadlineBlock(role evolveRole, toolName string) (hook.Result, bool) {
	if e.operatorInterrupt.Load() {
		e.logClass(logging.ClassWarning, "%s worker blocked tool %s: an operator prompt interrupted this turn", role.label(), toolName)
		return hook.Result{
			Decision: "block",
			Message:  "an operator prompt interrupted this turn; the loop will continue this session with the new instruction",
		}, true
	}
	if !e.deadlineHit.Load() {
		return hook.Result{}, false
	}
	e.logClass(logging.ClassWarning, "%s worker blocked tool %s: the session deadline expired", role.label(), toolName)
	return hook.Result{
		Decision: "block",
		Message:  "the session deadline expired; the loop will continue this session with the required output",
	}, true
}

func (e *evolver) evolveRolesPostToolUseHook(role evolveRole, readOnlyCalls *atomic.Int32) func(context.Context, hook.Event) hook.Result {
	return func(_ context.Context, event hook.Event) hook.Result {
		if role == roleDebugger && event.ToolName == toolGuestSSH && !event.IsError {
			var args struct {
				Action  string `json:"action"`
				Command string `json:"command"`
			}
			if json.Unmarshal(event.Input, &args) == nil && strings.EqualFold(strings.TrimSpace(args.Action), "exec") {
				e.recordDebuggerGuestExchange(args.Command, string(event.Result))
			}
		}
		e.lastToolCall.Store(time.Now().UnixNano())
		e.toolCalls.Add(1)
		e.evolveRolesReleaseActiveTool()
		if mutatingToolName(event.ToolName) {
			// A mutation attempt ends the read-only streak even when it failed:
			// the model may need one corrective read to fix the edit.
			readOnlyCalls.Store(0)
		}
		e.evolveRolesLogToolResult(role, event)
		return hook.Result{}
	}
}

func (e *evolver) evolveRolesReleaseActiveTool() {
	for {
		active := e.activeTools.Load()
		if active <= 0 {
			return
		}
		if e.activeTools.CompareAndSwap(active, active-1) {
			if active == 1 {
				e.notifyToolsIdle()
			}
			return
		}
	}
}

func (e *evolver) evolveRolesLogToolResult(role evolveRole, event hook.Event) {
	status := "ok"
	if event.IsError {
		status = "error"
	}
	preview := clip(sanitizeLine(string(event.Result)), 300)
	if preview == "" {
		preview = "(no output)"
	}
	class := logging.ClassToolResult
	if event.IsError {
		class = logging.ClassError
	}
	e.logClass(class, "%s %s %s: %s", role.label(), event.ToolName, status, preview)
}

func (e *evolver) evolveRolesStopHook(role evolveRole) func(context.Context, hook.Event) hook.Result {
	return func(_ context.Context, event hook.Event) hook.Result {
		required := e.evolveRolesRequiredAnswer(role, event.Messages)
		promptContext := ""
		if prompts := e.takeOperatorPrompts(); len(prompts) > 0 {
			promptContext = FormatOperatorPrompts(prompts)
		}
		switch {
		case required != "" && promptContext != "":
			return hook.Result{Decision: "block", AdditionalContext: promptContext + "\n" + required}
		case required != "":
			return hook.Result{Decision: "block", AdditionalContext: required}
		case promptContext != "":
			return hook.Result{Decision: "block", AdditionalContext: promptContext}
		}
		return hook.Result{}
	}
}

func (e *evolver) evolveRolesRequiredAnswer(role evolveRole, messages []llm.Message) string {
	text := lastAssistantText(messages)
	var required string
	switch role {
	case roleEditor:
		if e.sessionCycles.Load() == 0 {
			required = "You have not called " + toolRoundEvaluate + ". Apply the remaining source edit with EditSource now, " +
				"then call " + toolRoundEvaluate + " exactly once. Do not end this session without it."
		}
	case rolePlanner:
		if _, err := parsePlannerPlan(text); err != nil {
			required = "Your answer is not the required planner JSON object (" + err.Error() + "). " +
				"Return exactly one JSON object now: action=test or action=stop. Do not call tools."
		}
	case roleDebugger:
		if _, err := parseDebugDiagnosis(text); err != nil {
			required = "Your answer is not the required debugger JSON object (" + err.Error() + "). " +
				"Return exactly one JSON object now with cause, evidence, debugger_evidence (kind, tool, command, and crash fields when applicable), guest_actions, agent_online_after, source_fix_required, and confidence."
		}
	}
	return required
}

func (e *evolver) blockTool(role evolveRole, toolName, message string) hook.Result {
	e.logClass(logging.ClassWarning, "%s worker blocked tool %s: %s", role.label(), toolName, message)
	return hook.Result{Decision: "block", Message: message}
}

// hooks is the union hook registry used by diagnostics and tests.
func (e *evolver) hooks() *hook.Registry {
	return e.hooksFor(roleEditor)
}

// --- parsing --------------------------------------------------------------

// jsonObject extracts the first JSON object from a model answer. Fenced code
// blocks and prose around it are ignored.
func jsonObject(text string) (map[string]any, error) {
	text = strings.TrimSpace(text)
	start := strings.Index(text, "{")
	end := strings.LastIndex(text, "}")
	if start < 0 || end <= start {
		return nil, fmt.Errorf("answer is not a JSON object")
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(text[start:end+1]), &obj); err != nil {
		return nil, fmt.Errorf("decode JSON object: %w", err)
	}
	return obj, nil
}

func parsePlannerPlan(text string) (plannerPlan, error) {
	obj, err := jsonObject(text)
	if err != nil {
		return plannerPlan{}, err
	}
	var plan plannerPlan
	if value, ok := obj["action"].(string); ok {
		plan.Action = strings.ToLower(strings.TrimSpace(value))
	}
	if value, ok := obj["reason"].(string); ok {
		plan.Reason = clip(value, 2000)
	}
	if value, ok := obj["mechanism"].(string); ok {
		plan.Mechanism = clip(strings.ToLower(strings.TrimSpace(value)), 80)
	}
	if value, ok := obj["technique"].(string); ok {
		plan.Technique = normalizeTechnique(value)
	}
	if value, ok := obj["prediction"].(string); ok {
		plan.Prediction = clip(value, 2000)
	}
	if value, ok := obj["editor_brief"].(string); ok {
		plan.EditorBrief = clip(value, 8000)
	}
	if value, ok := obj["final"].(map[string]any); ok {
		plan.Final = value
	}
	if plan.Action == "" {
		// A bare final answer is still a stop decision; this keeps older
		// prompts and scripted providers working.
		plan.Action = "stop"
	}
	switch plan.Action {
	case "test", "stop":
	default:
		return plannerPlan{}, fmt.Errorf("unknown planner action %q; use test or stop", plan.Action)
	}
	if plan.Action == "stop" && plan.Final == nil {
		plan.Final = obj
	}
	if plan.Final != nil {
		encoded, err := json.Marshal(plan.Final)
		if err != nil {
			return plannerPlan{}, fmt.Errorf("encode final answer: %w", err)
		}
		if len(encoded) > maxPlannerFinalBytes {
			return plannerPlan{}, fmt.Errorf("final answer is %d bytes; the maximum is %d", len(encoded), maxPlannerFinalBytes)
		}
	}
	if plan.Action == "test" {
		if plan.Technique == "" || plan.Technique == "none" {
			return plannerPlan{}, fmt.Errorf("a test plan must name its technique in the technique field; the field is empty")
		}
		plan.Mechanism = strings.ToLower(strings.TrimSpace(plan.Mechanism))
		if !evolveMechanisms[plan.Mechanism] {
			plan.Mechanism = "other"
		}
	}
	return plan, nil
}

// evolveMechanisms is the planner's mechanism vocabulary: the catalog plus the
// baseline cycle the host runs before any plan. It is derived once from the
// catalog so a new mechanism needs no second list.
var evolveMechanisms = func() map[string]bool {
	out := make(map[string]bool, len(mechanismSpecs)+1)
	for name := range mechanismSpecs {
		out[name] = true
	}
	out["baseline"] = true
	return out
}()

func parseDebugDiagnosis(text string) (debugDiagnosis, error) {
	obj, err := jsonObject(text)
	if err != nil {
		return debugDiagnosis{}, err
	}
	var diag debugDiagnosis
	if value, ok := obj["cause"].(string); ok {
		diag.Cause = strings.TrimSpace(value)
	}
	if values, ok := obj["evidence"].([]any); ok {
		for _, value := range values {
			if text, ok := value.(string); ok && strings.TrimSpace(text) != "" {
				diag.Evidence = append(diag.Evidence, text)
			}
		}
	}
	if values, ok := obj["guest_actions"].([]any); ok {
		for _, value := range values {
			if text, ok := value.(string); ok && strings.TrimSpace(text) != "" {
				diag.GuestActions = append(diag.GuestActions, text)
			}
		}
	}
	diag.DebuggerEvidence = parseDebuggerEvidence(obj["debugger_evidence"])
	if value, ok := obj["agent_online_after"].(bool); ok {
		diag.AgentOnlineAfter = value
	}
	if value, ok := obj["source_fix_required"].(bool); ok {
		diag.SourceFixRequired = value
	}
	if value, ok := obj["editor_brief"].(string); ok {
		diag.EditorBrief = value
	}
	if value, ok := obj["confidence"].(string); ok {
		diag.Confidence = value
	}
	if diag.Cause == "" && len(diag.Evidence) == 0 {
		return debugDiagnosis{}, fmt.Errorf("debugger answer names no cause or evidence")
	}
	if diag.Cause == "" {
		diag.Cause = "unknown"
	}
	return diag, nil
}

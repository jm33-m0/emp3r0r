package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/norma/hook"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/subagent"
	"github.com/Autumn-27/norma/tool"

	"github.com/jm33-m0/emp3r0r/core/lib/logging"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/telemetry"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/workspace"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
)

type evolveRole = model.EvolveRole

const (
	rolePlanner     = model.RolePlanner
	roleEditor      = model.RoleEditor
	roleDebugger    = model.RoleDebugger
	roleDebugEditor = model.RoleDebugEditor
)

// plannerPlan is the coordinator's instruction. The planner never mutates
// source or runs a cycle; it chooses the hypothesis and the next worker.
type plannerPlan struct {
	Action          string            `json:"action"`
	Reason          string            `json:"reason,omitempty"`
	Mechanism       string            `json:"mechanism,omitempty"`
	Technique       string            `json:"technique,omitempty"`
	Prediction      string            `json:"prediction,omitempty"`
	EditorBrief     string            `json:"editor_brief,omitempty"`
	BuildOptions    map[string]string `json:"build_options,omitempty"`
	ProducerOptions map[string]string `json:"producer_options,omitempty"`
	Final           map[string]any    `json:"final,omitempty"`
	syntheticFinal  bool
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

// toolsFor returns only the capabilities the role needs. The planner never
// gets a mutation tool; the editor never gets the guest; the debugger never
// gets a direct source build tool and delegates crash fixes to its editor
// subagent. The crash-fix editor subagent gets only source/search, edit, and
// build tools and no detection or evasion surface.
func (e *evolver) toolsFor(role evolveRole) []tool.CoreTool {
	sourceTools := []tool.CoreTool{
		workspace.SourceTreeTool(e.roots),
		workspace.ModuleListTool(e.roots),
		workspace.ModuleReadTool(e.roots, e.recordProducerRead),
		workspace.ModuleSearchTool(e.roots),
	}
	if role == roleDebugEditor {
		tools := append(sourceTools,
			e.editSourceTool(), e.sourceWriteTool(), e.sourceMultiEditTool(), e.sourceDeleteTool(), e.sourceMoveTool(),
			e.buildShellcodeTool(), e.buildPayloadTool())
		if e.cfg.BuildAgent != nil {
			tools = append(tools, e.buildBeaconTool())
		}
		return tools
	}
	tools := append(sourceTools,
		telemetry.QueryTool(e.db),
		e.payloadsTool(),
		e.pipelineTool(),
	)
	if role == rolePlanner || role == roleEditor {
		tools = append(tools, e.memory().LoopMemoryTool(), e.inspectFeedbackTool(), e.comparePayloadsTool())
	}
	// Methodology entries are built in, so search/read must be callable even
	// when no external knowledge database is configured.
	tools = append(tools, e.knowledgeSearchTool(), e.knowledgeReadTool())
	if e.knowledge != nil {
		tools = append(tools, e.knowledgeStatsTool(), e.knowledgeListTool())
	}
	if e.edrSelected() && (role == rolePlanner || role == roleEditor) {
		tools = append(tools, e.elasticRuleSearchTool(), workspace.SignatureLocateTool(e.rules, e.signatureArtifact))
	}
	if (e.edrSelected() || model.StageConfigured(e.cfg.Stages, "static")) && (role == rolePlanner || role == roleEditor) {
		tools = append(tools, workspace.SignatureDivideTool(e.loop.ClientFor(e.platform()), e.signatureArtifact))
	}
	if e.git != nil {
		tools = append(tools, workspace.GitHistoryTool(e.git, e.cfg.Module))
	}
	switch role {
	case rolePlanner:
		if e.verifyEnabled() {
			tools = append(tools, e.agentStatusTool())
		}
		tools = append(tools, e.roundDecisionTool())
	case roleEditor:
		tools = append(tools, e.editSourceTool(), e.sourceWriteTool(), e.sourceMultiEditTool(), e.sourceDeleteTool(), e.sourceMoveTool(),
			e.replayCommitTool(), e.buildOptionsTool(), e.buildShellcodeTool(), e.buildPayloadTool(), e.revertPayloadTool())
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
			tools = append(tools, e.guestInspectTool(), e.debugAnalyzeDumpTool(), e.guestSFTPTool(), e.debugRunTool())
		}
		tools = append(tools, e.debugAgentTool())
	}
	return tools
}

// debugAgentTool exposes the crash-fix editor subagent to the debugger. The
// child receives only source/search, edit, and build tools and never the guest,
// round tools, loop memory, or detection-scoring tools.
func (e *evolver) debugAgentTool() tool.CoreTool {
	turns := e.cfg.EditorTurns
	if turns <= 0 {
		turns = e.cfg.Turns
	}
	cfg := subagent.Config{
		ParentTools: tool.NewRegistry(e.toolsFor(roleDebugEditor)...),
		Agents: map[string]subagent.Definition{
			"editor": {
				Description:    "crash-fix editor: apply the smallest source fix for a payload crash or execution failure and rebuild the payload; it does not attempt evasion",
				Prompt:         []string{e.systemPrompt(roleDebugEditor)},
				PermissionMode: permission.ModeDontAsk,
				MaxTurns:       turns,
			},
		},
		MaxDepth: 1,
		Hooks:    e.hooksFor(roleDebugEditor),
	}
	if e.providerForRole != nil {
		cfg.Provider = e.providerForRole(roleDebugEditor)
	} else {
		cfg.Provider = e.cfg.Provider
	}
	return subagent.NewTool(cfg)
}

// tools is the union used by tests and diagnostics. The loop itself always
// selects a role-specific set.
func (e *evolver) tools() []tool.CoreTool {
	seen := make(map[string]struct{})
	var out []tool.CoreTool
	for _, role := range []evolveRole{rolePlanner, roleEditor, roleDebugger, roleDebugEditor} {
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
	return hook.Result{Decision: "block", Message: "tool is not part of the " + role.Label() + " worker"}
}

// allowToolHook is the union check kept for diagnostics and tests. A tool is
// allowed when at least one worker owns it.
func (e *evolver) allowToolHook(toolName string) hook.Result {
	for _, role := range []evolveRole{rolePlanner, roleEditor, roleDebugger, roleDebugEditor} {
		if e.allowToolHookFor(role, toolName).Decision != "block" {
			return hook.Result{}
		}
	}
	return hook.Result{Decision: "block", Message: "tool is not part of the detection loop"}
}

// canonicalReadOnlyTools is the single source of truth for non-mutating
// detection-loop tools used by tool-budget gating, settlement tool-stripping,
// and MicroCompact result clearing.
var canonicalReadOnlyTools = []string{
	model.ToolSourceTree,
	model.ToolSourceList,
	model.ToolSourceRead,
	model.ToolSourceSearch,
	model.ToolTelemetryQuery,
	model.ToolPipeline,
	model.ToolInspectFeedback,
	model.ToolPayloads,
	model.ToolComparePayloads,
	model.ToolGitHistory,
	model.ToolKnowledgeSearch,
	model.ToolKnowledgeRead,
	model.ToolKnowledgeStats,
	model.ToolKnowledgeList,
	model.ToolElasticRule,
	model.ToolSignatureLocate,
	model.ToolSignatureDivide,
	model.ToolLoopMemory,
	model.ToolAgentStatus,
}

func readOnlyToolName(name string) bool {
	return slices.Contains(canonicalReadOnlyTools, name)
}

func lastAssistantText(messages []llm.Message) string {
	for i := len(messages) - 1; i >= 0; i-- {
		if messages[i].Role == llm.RoleAssistant {
			return messages[i].Text()
		}
	}
	return ""
}

type workerToolBudget struct {
	totalCalls    atomic.Int32
	readOnlyCalls atomic.Int32
}

func (e *evolver) workerBudgetFor(role evolveRole) *workerToolBudget {
	if existing, ok := e.workerBudgets.Load(role); ok {
		return existing.(*workerToolBudget)
	}
	budget := &workerToolBudget{}
	actual, _ := e.workerBudgets.LoadOrStore(role, budget)
	return actual.(*workerToolBudget)
}

func (e *evolver) resetWorkerBudget(role evolveRole) {
	budget := e.workerBudgetFor(role)
	budget.totalCalls.Store(0)
	budget.readOnlyCalls.Store(0)
}

func (e *evolver) hooksFor(role evolveRole) *hook.Registry {
	// The crash-fix editor subagent has its own hook registry and label, so
	// its tool calls never consume the debugger's guest budget.
	plannerRead := e.cfg.PlannerReadBudget
	if plannerRead == 0 {
		plannerRead = model.PlannerReadBudget
	}
	editorRead := e.cfg.EditorReadBudget
	if editorRead == 0 || (role == roleDebugEditor && editorRead == model.EditorReadBudget) {
		if role == roleDebugEditor {
			editorRead = model.DebugEditorReadBudget
		} else {
			editorRead = model.EditorReadBudget
		}
	}
	budget := e.workerBudgetFor(role)
	hooks := hook.NewRegistry()
	// A queued operator prompt must reach the model at the next turn, not only
	// at the next worker session. UserPromptSubmit covers session starts and
	// deadline/provider retries; the Stop hook covers a model that pauses in
	// the middle of a session.
	hooks.On(hook.UserPromptSubmit, e.evolveRolesPromptHook())
	hooks.On(hook.PreToolUse, e.evolveRolesPreToolUseHook(role, plannerRead, editorRead, &budget.totalCalls, &budget.readOnlyCalls))
	hooks.On(hook.PostToolUse, e.evolveRolesPostToolUseHook(role, &budget.readOnlyCalls))
	hooks.On(hook.Stop, e.evolveRolesStopHook(role))
	return hooks
}

func (e *evolver) evolveRolesPromptHook() func(context.Context, hook.Event) hook.Result {
	return func(_ context.Context, _ hook.Event) hook.Result {
		if prompts := e.takeOperatorPrompts(); len(prompts) > 0 {
			return hook.Result{AdditionalContext: model.FormatOperatorPrompts(prompts)}
		}
		return hook.Result{}
	}
}

func (e *evolver) evolveRolesPreToolUseHook(role evolveRole, plannerRead, editorRead int, totalCalls, readOnlyCalls *atomic.Int32) func(context.Context, hook.Event) hook.Result {
	return func(_ context.Context, event hook.Event) hook.Result {
		decision := e.allowToolHookFor(role, event.ToolName)
		if decision.Decision == "block" {
			e.logClass(logging.ClassWarning, "%s worker blocked tool %s: %s", role.Label(), event.ToolName, decision.Message)
			return decision
		}
		if result, blocked := e.evolveRolesBudgetBlock(role, event.ToolName, plannerRead, editorRead, readOnlyCalls); blocked {
			return result
		}
		e.toolGate.Lock()
		defer e.toolGate.Unlock()
		if result, blocked := e.evolveRolesDeadlineBlock(role, event.ToolName); blocked {
			return result
		}
		// Reset the crash-fix editor budget and the debugger's investigation
		// budget when delegating a fix, so a failed fix gets a fresh window.
		if role == roleDebugger && event.ToolName == "Agent" {
			var args struct {
				AgentType string `json:"agent_type"`
			}
			if json.Unmarshal(event.Input, &args) == nil && strings.EqualFold(strings.TrimSpace(args.AgentType), "editor") {
				e.resetWorkerBudget(roleDebugEditor)
				readOnlyCalls.Store(0)
			}
		}
		now := time.Now()
		e.lastToolCall.Store(now.UnixNano())
		if e.activeTools.Add(1) == 1 {
			e.toolBusySince = now
		}
		totalCalls.Add(1)
		if (role == roleDebugger && debuggerInvestigationTool(event.ToolName)) ||
			(role != roleDebugger && readOnlyToolName(event.ToolName)) {
			readOnlyCalls.Add(1)
		}
		return decision
	}
}

const debuggerReadBudget = 16

func debuggerInvestigationTool(name string) bool {
	if name == model.ToolAgentStatus {
		return false
	}
	return readOnlyToolName(name) || name == model.ToolDebugAnalyzeDump || name == model.ToolGuestInspect
}

func (e *evolver) evolveRolesBudgetBlock(role evolveRole, toolName string, plannerRead, editorRead int, readOnlyCalls *atomic.Int32) (hook.Result, bool) {
	switch role {
	case rolePlanner:
		if plannerRead > 0 && readOnlyToolName(toolName) && readOnlyCalls.Load() >= int32(plannerRead) {
			return e.blockTool(role, toolName, "you have read enough evidence; return one JSON plan now instead of another query"), true
		}
	case roleEditor:
		if editorRead > 0 && readOnlyToolName(toolName) && readOnlyCalls.Load() >= int32(editorRead) {
			return e.blockTool(role, toolName, "the editor read budget is exhausted; apply the edit with EditSource and call "+model.ToolRoundEvaluate+" now"), true
		}
	case roleDebugEditor:
		if editorRead > 0 && readOnlyToolName(toolName) && readOnlyCalls.Load() >= int32(editorRead) {
			return e.blockTool(role, toolName, "the crash-fix editor read budget is exhausted; apply the source fix with EditSource and rebuild the payload now"), true
		}
	case roleDebugger:
		if debuggerInvestigationTool(toolName) && readOnlyCalls.Load() >= debuggerReadBudget {
			return e.blockTool(role, toolName, "the debugger investigation budget is exhausted; delegate your best source fix to Agent (agent_type=editor) and verify with DebugRun and AgentStatus now instead of more read-only queries"), true
		}
	}
	return hook.Result{}, false
}

func (e *evolver) evolveRolesDeadlineBlock(role evolveRole, toolName string) (hook.Result, bool) {
	if e.operatorInterrupt.Load() {
		e.logClass(logging.ClassWarning, "%s worker blocked tool %s: an operator prompt interrupted this turn", role.Label(), toolName)
		return hook.Result{
			Decision: "block",
			Message:  "an operator prompt interrupted this turn; the loop will continue this session with the new instruction",
		}, true
	}
	if !e.deadlineHit.Load() {
		return hook.Result{}, false
	}
	e.logClass(logging.ClassWarning, "%s worker blocked tool %s: the session deadline expired", role.Label(), toolName)
	return hook.Result{
		Decision: "block",
		Message:  "the session deadline expired; the loop will continue this session with the required output",
	}, true
}

func (e *evolver) evolveRolesPostToolUseHook(role evolveRole, readOnlyCalls *atomic.Int32) func(context.Context, hook.Event) hook.Result {
	return func(_ context.Context, event hook.Event) hook.Result {
		if role == roleDebugEditor && !event.IsError {
			switch event.ToolName {
			case model.ToolEditSource, model.ToolSourceWrite, model.ToolSourceMultiEdit, model.ToolSourceDelete, model.ToolSourceMove:
				e.debuggerSourceEdits.Add(1)
				e.clearDebugBuiltArtifact()
			case model.ToolBuildPayload, model.ToolBuildBeacon, model.ToolBuildShellcode:
				e.debuggerBuilds.Add(1)
			}
		}
		e.toolCalls.Add(1)
		e.evolveRolesReleaseActiveTool()
		e.evolveRolesLogToolResult(role, event)
		return hook.Result{}
	}
}

func (e *evolver) evolveRolesReleaseActiveTool() {
	now := time.Now()
	e.toolGate.Lock()
	e.lastToolCall.Store(now.UnixNano())
	becameIdle := false
	for {
		active := e.activeTools.Load()
		if active <= 0 {
			break
		}
		if e.activeTools.CompareAndSwap(active, active-1) {
			if active == 1 {
				if !e.toolBusySince.IsZero() {
					if delta := now.Sub(e.toolBusySince); delta > 0 {
						e.toolBusyTotal += delta
					}
					e.toolBusySince = time.Time{}
				}
				becameIdle = true
			}
			break
		}
	}
	e.toolGate.Unlock()
	if becameIdle {
		e.notifyToolsIdle()
	}
}

func (e *evolver) evolveRolesLogToolResult(role evolveRole, event hook.Event) {
	status := "ok"
	if event.IsError {
		status = "error"
	}
	preview := analysis.Clip(sanitize.SanitizeOneLine(string(event.Result)), 300)
	if preview == "" {
		preview = "(no output)"
	}
	class := logging.ClassToolResult
	if event.IsError {
		class = logging.ClassError
	}
	e.logClass(class, "%s %s %s: %s", role.Label(), event.ToolName, status, preview)
}

const maxEvaluateStopNudges = 2

func (e *evolver) evolveRolesStopHook(role evolveRole) func(context.Context, hook.Event) hook.Result {
	return func(ctx context.Context, event hook.Event) hook.Result {
		required := e.evolveRolesRequiredAnswer(ctx, role, event.Messages)
		promptContext := ""
		if prompts := e.takeOperatorPrompts(); len(prompts) > 0 {
			promptContext = model.FormatOperatorPrompts(prompts)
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

func (e *evolver) evolveRolesRequiredAnswer(ctx context.Context, role evolveRole, messages []llm.Message) string {
	text := lastAssistantText(messages)
	var required string
	switch role {
	case roleEditor:
		if e.sessionCycles.Load() == 0 && !e.sessionEvaluateBlocked.Load() {
			if lastErr := e.lastEvaluateError(); lastErr != "" {
				if e.sessionEvaluateStopNudges.Add(1) <= maxEvaluateStopNudges {
					required = "Your previous " + model.ToolRoundEvaluate + " call was rejected: " + lastErr + ". " +
						"Fix the issue and call " + model.ToolRoundEvaluate + " again."
				}
			} else {
				required = "You have not called " + model.ToolRoundEvaluate + ". Apply the remaining source edit with EditSource now, " +
					"then call " + model.ToolRoundEvaluate + " exactly once. Do not end this session without it."
			}
		}
	case rolePlanner:
		if round, ok, err := e.hasUndecidedRound(ctx); err == nil && ok {
			required = fmt.Sprintf("Round %d was measured and is undecided. Call %s with champion, keep/drop traits, and rationale first, then return one planner JSON object.",
				round, model.ToolRoundDecision)
		} else if _, err := parsePlannerPlan(text); err != nil {
			required = "Your answer is not the required planner JSON object (" + err.Error() + "). " +
				"Return exactly one JSON object now: action=test or action=stop. Do not call read-only tools."
		}
	case roleDebugger:
		if _, err := parseDebugDiagnosis(text); err != nil {
			required = "Your answer is not the required debugger JSON object (" + err.Error() + "). " +
				"Return exactly one JSON object now with cause, evidence, debugger_evidence (kind, tool, command, and crash fields when applicable), guest_actions, agent_online_after, source_fix_required, and confidence."
		}
	case roleDebugEditor:
		if _, err := jsonObject(text); err != nil {
			required = "Return exactly one JSON object now describing the crash fix, the changed files, and the rebuilt artifact: " + err.Error() + "."
		}
	}
	return required
}

func (e *evolver) blockTool(role evolveRole, toolName, message string) hook.Result {
	e.logClass(logging.ClassWarning, "%s worker blocked tool %s: %s", role.Label(), toolName, message)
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
		plan.Reason = analysis.Clip(value, 2000)
	}
	if value, ok := obj["mechanism"].(string); ok {
		plan.Mechanism = analysis.Clip(strings.ToLower(strings.TrimSpace(value)), 80)
	}
	if value, ok := obj["technique"].(string); ok {
		plan.Technique = normalizeTechnique(value)
	}
	if value, ok := obj["prediction"].(string); ok {
		plan.Prediction = analysis.Clip(value, 2000)
	}
	if value, ok := obj["editor_brief"].(string); ok {
		plan.EditorBrief = analysis.Clip(value, 8000)
	}
	plan.BuildOptions = decodePlanOptions(obj["build_options"])
	plan.ProducerOptions = decodePlanOptions(obj["producer_options"])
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
		if len(encoded) > model.MaxPlannerFinalBytes {
			return plannerPlan{}, fmt.Errorf("final answer is %d bytes; the maximum is %d", len(encoded), model.MaxPlannerFinalBytes)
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
	out := make(map[string]bool, len(model.Specs)+1)
	for name := range model.Specs {
		out[name] = true
	}
	out["baseline"] = true
	return out
}()

// decodePlanOptions normalizes an optional planner option map. Only scalar
// string values are accepted; an empty value clears an inherited option.
func decodePlanOptions(value any) map[string]string {
	raw, ok := value.(map[string]any)
	if !ok || len(raw) == 0 {
		return nil
	}
	out := make(map[string]string, min(len(raw), 64))
	for name, item := range raw {
		if len(out) >= 64 {
			break
		}
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" || len(name) > 80 {
			continue
		}
		text, ok := item.(string)
		if !ok {
			continue
		}
		text = strings.TrimSpace(text)
		if len(text) > 400 {
			text = model.ClipUTF8(text, 400)
		}
		out[name] = text
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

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

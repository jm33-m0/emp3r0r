package detection

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// coordinatorBriefBuilder accumulates coordinator prompt sections in order.
type coordinatorBriefBuilder struct {
	b strings.Builder
}

func (w *coordinatorBriefBuilder) printf(format string, args ...any) {
	fmt.Fprintf(&w.b, format, args...)
}

func (w *coordinatorBriefBuilder) write(text string) {
	w.b.WriteString(text)
}

func (w *coordinatorBriefBuilder) string() string {
	return w.b.String()
}

func (c *coordinator) plannerBrief(ctx context.Context) string {
	w := &coordinatorBriefBuilder{}
	objective := c.e.roundObjective()
	w.printf("Objective for this run: %s\n", objective)
	if brief := c.e.roundTableBrief(ctx); brief != "" {
		w.write(brief)
	}
	c.plannerBriefIdentity(w)
	c.plannerBriefBuild(w, objective)
	c.plannerBriefBudget(w)
	c.writeExecutionPrerequisites(w, "Every planned candidate that must run must include these prerequisite traits alongside the new technique; the editor must reproduce their source changes and declare their files.")
	c.plannerBriefSignals(ctx, w)
	c.plannerBriefDossier(w)
	c.plannerBriefDiagnosis(w)
	c.plannerBriefHistory(w)
	w.write("\nReturn one planner JSON object now.")
	return w.string()
}

func (c *coordinator) plannerBriefIdentity(w *coordinatorBriefBuilder) {
	w.printf("Loop ID: %s\nBase loop ID: %s\nAttempt: %d (%s)\n", c.e.cfg.LoopID, c.e.baseLoopID, c.e.attempt, attemptLabel(c.e.attempt))
	w.printf("Module: %s\nModule source: %s\nGoal: %s\n", c.e.cfg.Module, c.e.cfg.ModuleDir, headerOrNone(c.e.cfg.Goal))
	w.printf("Agent C2: %s\nExpected agent UUID: %s\nAgent type: %s\n", headerOrNone(c.e.cfg.AgentCC), headerOrNone(c.e.expectedAgentUUID), headerOrNone(c.e.cfg.AgentType))
	w.printf("Active shellcode: %s\nActive producer: %s\nSource roots: %s\n", c.e.shellcode, headerOrNone(c.e.activeProducer), c.e.roots.describe())
	if agentSource := c.e.agentSourceBrief(); agentSource != "" {
		w.write(agentSource + "\n")
	}
	w.printf("Build options requested: %s\nProducer options (%s): %s\n",
		formatBuildOptions(c.e.buildOptionsSnapshot()), headerOrNone(c.e.activeProducer),
		formatBuildOptions(c.e.activeProducerOptions()))
	if choices := c.e.buildOptionChoiceBrief(); choices != "" {
		w.printf("Build option choices: %s\n", choices)
	}
}

func (c *coordinator) plannerBriefBuild(w *coordinatorBriefBuilder, objective string) {
	if backlog := c.e.hygieneLines(); len(backlog) > 0 {
		if strings.HasPrefix(objective, "Reduce the remaining static findings") {
			w.write("Static hygiene backlog (this run's objective; deterministic items first, then high/medium scanner rows):\n")
		} else {
			w.write("Static backlog (not this run's objective; use an item only as evidence for the active detection):\n")
		}
		for _, item := range backlog {
			w.printf("- %s\n", item)
		}
	}
	if target := c.producerSwapTarget(); target != "" {
		w.printf("Producer swap: %s is configured and not active; %s. A source edit of the active producer is mechanism=producer, not a swap.\n",
			target, c.e.producerSwapHelp(target))
	} else if !c.e.hasProducerPipeline() {
		w.write("Producer stage: none. This loop's active payload is already shellcode, so it has no shellcode producer; mechanism=producer and producer-swap are unavailable.\n")
	} else {
		w.printf("Producer swap: unavailable; configured producers are %s. No producer other than the active %s is configured, so mechanism=producer-swap cannot execute. Use mechanism=producer for a source edit of the active producer, or another available mechanism.\n",
			strings.Join(c.e.producerNames(), ", "), headerOrNone(c.e.activeProducer))
	}
}

func (c *coordinator) plannerBriefBudget(w *coordinatorBriefBuilder) {
	w.printf("Round budget: %d total; %d used; %d remain\nStages: %s\n",
		c.e.cfg.Iterations, c.e.usedRounds(), max(0, c.e.cfg.Iterations-c.e.usedRounds()), strings.Join(stageNames(c.e.cfg.Stages), ", "))
	w.write(priorityBrief(c.e.edrSelected()) + "\n")
	w.write(c.retainedStateBrief())
	w.printf("Execution gate: %s\nKnowledge cache: %s\n", c.e.executionHint(), c.knowledgeState)
	if c.e.edrSelected() {
		rules := c.e.rulesState
		if rules == "" {
			rules = "unavailable; run detect_loop elastic-rules-sync"
		}
		w.printf("Elastic rules: %s\n", rules)
	}
}

func (c *coordinator) plannerBriefSignals(ctx context.Context, w *coordinatorBriefBuilder) {
	if hint := c.e.coverageHint(); hint != "" {
		w.write(hint + "\n")
	}
	if outcomes := c.e.traitOutcomeBrief(); outcomes != "" {
		w.write(outcomes + "\n")
	}
	if plateau := c.e.plateauBrief(ctx); plateau != "" {
		w.write(plateau + "\n")
	}
	if memory := c.e.loopMemoryBrief(); memory != "" {
		w.write(memory + "\n")
	}
	w.write("\n" + c.e.mechanismCatalogBrief())
	if c.knowledgeBrief != "" {
		w.printf("\nRetrieved knowledge (host-side; read a summary before searching):\n%s", c.knowledgeBrief)
	}
	switch {
	case c.e.guest == nil:
		w.write("Guest debugger: disabled (no --guest-ssh).\n")
	case c.debuggerPolicy() == debuggerPolicyOff:
		w.write("Guest debugger: disabled by --debugger-policy off.\n")
	default:
		w.write("Guest debugger: runs once at final payload verification when the agent did not check in; it is not available to plans.\n")
	}
	w.printf("Host limits: %s read-only; %d planner turns; %s decision window. The host blocks read-only calls at the budget and requires the planner JSON at the window; do not count calls yourself.\n", limitCalls(c.e.cfg.PlannerReadBudget, "no read-only cap"), c.turns(rolePlanner), c.e.cfg.PlannerTimeout)
	if c.e.cfg.Verify == nil {
		w.write("C2 verification: disabled; execution is unverified.\n")
	}
}

func (c *coordinator) plannerBriefDossier(w *coordinatorBriefBuilder) {
	w.write("\nDossier:\n")
	w.write(c.e.dossier())
}

func (c *coordinator) plannerBriefDiagnosis(w *coordinatorBriefBuilder) {
	if c.lastEditorError != "" {
		w.printf("\nLast editor error: %s\n", clip(c.lastEditorError, 1200))
	}
	if req := c.e.requiredDebugFix(); req != nil {
		w.printf("\nRequired debugger fix: %s\n", req.summary())
		w.write("The host requires the next plan to fix this failure before any other mechanism: action=test, a source-editing mechanism, and a non-empty editor_brief. Build-option-only, static-hygiene, producer-swap, and stop plans are rejected until the fix is measured.\n")
	}
	if c.lastDiagnosis == nil {
		return
	}
	w.printf("\nLast debugger diagnosis: cause=%s source_fix=%v online_after=%v\n",
		clip(c.lastDiagnosis.Cause, 600), c.lastDiagnosis.SourceFixRequired, c.lastDiagnosis.AgentOnlineAfter)
	for i, item := range c.lastDiagnosis.Evidence {
		if i >= 6 {
			break
		}
		w.printf("  evidence: %s\n", clip(sanitizeLine(item), 300))
	}
	if c.lastDiagnosis.EditorBrief != "" {
		w.printf("  editor brief: %s\n", clip(c.lastDiagnosis.EditorBrief, 800))
	}
	if len(c.lastDiagnosis.GuestActions) > 0 {
		w.printf("  guest actions: %s\n", clip(strings.Join(limitStrings(c.lastDiagnosis.GuestActions, 8), "; "), 800))
		w.write("The debugger changed the guest; this round is debug-assisted, not a clean detection baseline. Plan a fresh round.\n")
	}
}

func (c *coordinator) plannerBriefHistory(w *coordinatorBriefBuilder) {
	if c.plannerNote != "" {
		w.printf("\nCoordinator note: %s\n", c.plannerNote)
		c.plannerNote = ""
	}
	prompts := c.e.takeOperatorPrompts()
	if len(prompts) > 0 {
		w.write("\n")
		w.write(FormatOperatorPrompts(prompts))
	}
}

func (e *evolver) resolvedChampionRequires(ctx context.Context, champion ChampionState) ([]string, error) {
	if champion.Execution == executionVerified {
		return nil, nil
	}
	if champion.Execution != executionBlocked {
		return pruneRequires(champion.Requires, champion.Traits), nil
	}
	if e.db == nil {
		return pruneRequires(champion.Requires, champion.Traits), nil
	}
	enablers, err := e.db.executionEnablerTraitsFor(ctx, e.roundLoopID(), champion.Traits)
	if err != nil {
		return nil, fmt.Errorf("load execution enabler traits: %w", err)
	}
	return enablers, nil
}

// backfillChampionRequires derives execution prerequisites from the smallest
// qualifying candidate that ran past the static gate. It runs before worker
// briefs so the planner and editor see the prerequisites from the start of the
// round.
func (e *evolver) backfillChampionRequires(ctx context.Context, champion ChampionState) (ChampionState, error) {
	if e.db == nil {
		return champion, nil
	}
	requires, err := e.resolvedChampionRequires(ctx, champion)
	if err != nil {
		return champion, err
	}
	if slices.Equal(requires, champion.Requires) {
		return champion, nil
	}
	champion.Requires = requires
	if err := e.db.SetChampion(ctx, champion); err != nil {
		return champion, fmt.Errorf("persist champion requirements: %w", err)
	}
	return champion, nil
}

func (e *evolver) championRequirementBrief() string {
	if e.db == nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	champion, ok, err := e.db.Champion(ctx, e.roundLoopID())
	if err != nil || !ok {
		return ""
	}
	requires, err := e.resolvedChampionRequires(ctx, champion)
	if err != nil || len(requires) == 0 {
		return ""
	}
	descriptions := make([]string, 0, len(requires))
	for _, name := range requires {
		description := name
		if trait, ok, err := e.db.TraitByName(ctx, e.roundLoopID(), name); err == nil && ok {
			var details []string
			if len(trait.Files) > 0 {
				details = append(details, "files: "+strings.Join(trait.Files, ", "))
			}
			if trait.EffectClass != "" {
				details = append(details, "effect: "+trait.EffectClass)
			}
			if trait.Note != "" {
				details = append(details, "note: "+clip(sanitizeLine(trait.Note), 240))
			}
			if len(details) > 0 {
				description += " (" + strings.Join(details, "; ") + ")"
			}
		}
		descriptions = append(descriptions, description)
	}
	return strings.Join(descriptions, "; ")
}

func (c *coordinator) writeExecutionPrerequisites(w *coordinatorBriefBuilder, guidance string) {
	if requires := c.e.championRequirementBrief(); requires != "" {
		w.printf("Execution prerequisites: %s. %s\n", requires, guidance)
	}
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
	w := &coordinatorBriefBuilder{}
	objective := c.e.roundObjective()
	w.printf("Objective for this run: %s\n", objective)
	c.editorBriefPlan(w, plan)
	c.editorBriefEnvironment(w, objective)
	c.editorBriefGuidance(w, plan)
	c.editorBriefDossier(w)
	w.printf("\nHost limits: %s read-only without an edit; %d editor turns; %s decision window. The host blocks reading at the read budget; mutation, build, and cycle tools remain available.", limitCalls(c.e.cfg.EditorReadBudget, "no read-only cap"), c.turns(roleEditor), c.sessionTimeout(roleEditor))
	w.printf("\nApply every edit the change needs, then call %s exactly once. End with the required JSON object.", toolRoundEvaluate)
	return w.string()
}

func (c *coordinator) editorBriefPlan(w *coordinatorBriefBuilder, plan plannerPlan) {
	w.printf("Execute this plan as the editor worker.\nLoop ID: %s (attempt %d)\n", c.e.cfg.LoopID, c.e.attempt)
	if plan.Action != "" {
		w.printf("Plan: action=%s mechanism=%s technique=%s\nPrediction: %s\nReason: %s\n",
			plan.Action, headerOrNone(plan.Mechanism), headerOrNone(plan.Technique),
			headerOrNone(plan.Prediction), headerOrNone(plan.Reason))
		if plan.EditorBrief != "" {
			w.printf("Editor brief: %s\n", plan.EditorBrief)
		}
	} else {
		w.write("Plan: continue the current hypothesis from the dossier.\n")
	}
}

func (c *coordinator) editorBriefEnvironment(w *coordinatorBriefBuilder, objective string) {
	w.printf("Round budget: %d total; %d used; %d remain\n", c.e.cfg.Iterations, c.e.usedRounds(), max(0, c.e.cfg.Iterations-c.e.usedRounds()))
	w.printf("Execution gate: %s\n", c.e.executionHint())
	c.writeExecutionPrerequisites(w, "Include these prerequisite traits, with their own files and source changes, in every candidate that must run; the host rejects a round that omits them.")
	if agentSource := c.e.agentSourceBrief(); agentSource != "" {
		w.write(agentSource + "\n")
	}
	w.printf("Build options requested: %s\nProducer options (%s): %s\n",
		formatBuildOptions(c.e.buildOptionsSnapshot()), headerOrNone(c.e.activeProducer),
		formatBuildOptions(c.e.activeProducerOptions()))
	if backlog := c.e.hygieneLines(); len(backlog) > 0 {
		if strings.HasPrefix(objective, "Reduce the remaining static findings") {
			w.write("Static hygiene backlog (this run's objective; fix deterministic items with EditSource first; pe/checksum and pe/sections are build/source fixes, not BuildOptions; high/medium scanner rows need a container-shape change):\n")
		} else {
			w.write("Static backlog (not this run's objective; use an item only as evidence for the active detection):\n")
		}
		for _, item := range backlog {
			w.printf("- %s\n", item)
		}
	}
	if help := c.e.activeProducerHelp(); help != "" {
		w.printf("Producer contract (%s): %s\n", c.e.activeProducer, help)
	}
	if c.editorNote != "" {
		w.printf("\nHost note: %s\n", c.editorNote)
	}
}

func (c *coordinator) editorBriefGuidance(w *coordinatorBriefBuilder, plan plannerPlan) {
	if hint := c.e.coverageHint(); hint != "" {
		w.write(hint + "\n")
	}
	if outcomes := c.e.traitOutcomeBrief(); outcomes != "" {
		w.write(outcomes + "\n")
	}
	if plateau := c.e.plateauBrief(context.Background()); plateau != "" {
		w.write(plateau + "\n")
	}
	if memory := c.e.loopMemoryBrief(); memory != "" {
		w.write(memory + "\n")
	}
	if plan.Mechanism != "" {
		w.write("\n" + c.e.mechanismBrief(plan.Mechanism))
	}
	if c.knowledgeBrief != "" {
		w.printf("\nRetrieved knowledge (host-side; read a summary before searching):\n%s", c.knowledgeBrief)
	}
	if req := c.e.requiredDebugFix(); req != nil {
		w.printf("Host requirement: fix the debugger-reported failure before any other mechanism: %s\n", req.summary())
		w.write("Declare at least one non-hygiene source trait in this round; build-option-only and static-hygiene rounds are rejected.\n")
	}
	if c.lastDiagnosis == nil {
		return
	}
	w.printf("Debugger diagnosis: cause=%s source_fix=%v\n", clip(c.lastDiagnosis.Cause, 600), c.lastDiagnosis.SourceFixRequired)
	if c.lastDiagnosis.EditorBrief != "" {
		w.printf("Debugger editor brief: %s\n", clip(c.lastDiagnosis.EditorBrief, 1000))
	}
}

func (c *coordinator) editorBriefDossier(w *coordinatorBriefBuilder) {
	w.printf("\nDossier:\n%s\n", c.e.dossier())
	if c.e.cfg.BuildAgent == nil {
		w.write("\nBuildBeacon is disabled for this run; reuse the supplied shellcode or edit and rebuild an existing producer.\n")
	}
	if !c.e.verifyEnabled() {
		w.write("\nC2 verification is disabled; execution is unverified.\n")
	}
}

func (c *coordinator) debuggerBrief(ctx context.Context, req debugRequest) string {
	w := &coordinatorBriefBuilder{}
	c.debuggerBriefIntro(w, req)
	c.debuggerBriefTargets(w, req)
	w.printf("\nDossier:\n%s\n", c.e.dossier())
	c.debuggerBriefLimits(w, req)
	return w.string()
}

func (c *coordinator) debuggerBriefIntro(w *coordinatorBriefBuilder, req debugRequest) {
	w.printf("Trigger: %s\nLoop ID: %s (attempt %d)\n", req.Trigger, c.e.cfg.LoopID, c.e.attempt)
	w.printf("Expected agent UUID: %s\nAgent C2: %s\n", headerOrNone(c.e.expectedAgentUUID), headerOrNone(c.e.cfg.AgentCC))
	w.printf("Module: %s\nActive shellcode: %s\nProducer: %s\n", c.e.cfg.Module, c.e.shellcode, headerOrNone(c.e.activeProducer))
	if c.e.cfg.Guest != nil {
		w.printf("Guest: %s port %d user %s; staging/exclusion: %s\n",
			c.e.cfg.Guest.Host, c.e.cfg.Guest.Port, c.e.cfg.Guest.User, c.e.cfg.Guest.ExcludePath)
	}
	w.write(c.retainedStateBrief())
}

func (c *coordinator) debuggerBriefTargets(w *coordinatorBriefBuilder, req debugRequest) {
	if len(req.Targets) == 0 {
		return
	}
	w.write("\nCandidates that produced no verified check-in:\n")
	for _, target := range req.Targets {
		w.printf("- candidate %d `%s` traits [%s] execution=%s verdict=%s trace=%d artifact=%s sha=%s payload=%s\n",
			target.CandidateID, headerOrNone(target.Name),
			headerOrNone(strings.Join(target.Traits, ", ")), headerOrNone(target.Execution),
			headerOrNone(target.Verdict), target.TracePK, headerOrNone(target.Artifact),
			headerOrNone(clip(target.ArtifactSHA, 16)), headerOrNone(target.PayloadKey))
	}
	w.write("Query the sandbox telemetry for each trace (TelemetryQuery) and verify the guest staging before proposing a fix. The candidates were rejected without a measurement, so the cause must come from the guest evidence, not the round table. Do not relaunch a payload under the pinned agent UUID.")
}

func (c *coordinator) debuggerBriefLimits(w *coordinatorBriefBuilder, req debugRequest) {
	w.printf("Host limits: %s; %d debugger turns; %s decision window. ", limitCalls(c.e.cfg.DebuggerToolBudget, "no total tool cap"), c.turns(roleDebugger), c.sessionTimeout(roleDebugger))
	if len(req.Targets) > 0 {
		w.write("\nStart with GuestSSH action=ensure_exclusion, then inspect the guest (Defender exclusion on Windows, staging directory on Linux) and the failed candidate's trace. If the payload process started and died, capture or run it under cdb/windbg/gdb and analyze the crash (exception code, faulting module, stack) before returning a diagnosis. Report why it never checked in and the smallest source fix that makes the next round measurable. Do not repeat a command that already failed.")
	} else {
		w.write("\nStart with GuestSSH action=ensure_exclusion, then inspect the guest (Defender exclusion on Windows, staging directory on Linux). This is the final verification pass. Do not repeat a command that already failed.")
	}
}

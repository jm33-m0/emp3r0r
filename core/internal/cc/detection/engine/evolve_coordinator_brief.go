package engine

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/builder"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/report"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/workspace"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
)

const cAgentDefaultDoHServer = "https://1.1.1.1/dns-query"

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

func (c *coordinator) PlannerBrief(ctx context.Context) string {
	e := c.e
	w := &coordinatorBriefBuilder{}
	objective := e.roundObjective()
	w.printf("Objective for this run: %s\n", objective)
	if brief := e.roundTableBrief(ctx); brief != "" {
		w.write(brief)
	}
	c.PlannerBriefIdentity(w)
	c.PlannerBriefBuild(w, objective)
	c.PlannerBriefBudget(w)
	c.WriteExecutionPrerequisites(w, "Every planned candidate that must run must include these prerequisite traits alongside the new technique; the editor must reproduce their source changes and declare their files.")
	c.PlannerBriefSignals(ctx, w)
	c.PlannerBriefDossier(w)
	c.PlannerBriefDiagnosis(w)
	c.PlannerBriefHistory(w)
	w.write("\nReturn one planner JSON object now.")
	return w.string()
}

func (c *coordinator) PlannerBriefIdentity(w *coordinatorBriefBuilder) {
	e := c.e
	w.printf("Loop ID: %s\nBase loop ID: %s\nAttempt: %d (%s)\n", e.cfg.LoopID, e.baseLoopID, e.attempt, model.AttemptLabel(e.attempt))
	w.printf("Module: %s\nModule source: %s\nGoal: %s\n", e.cfg.Module, e.cfg.ModuleDir, model.HeaderOrNone(e.cfg.Goal))
	w.printf("Agent C2: %s\nExpected agent UUID: %s\nAgent type: %s\n", model.HeaderOrNone(e.cfg.AgentCC), model.HeaderOrNone(e.expectedAgentUUID), model.HeaderOrNone(e.cfg.AgentType))
	w.printf("Active shellcode: %s\nActive producer: %s\nSource roots: %s\n", e.shellcode, model.HeaderOrNone(e.activeProducer), e.roots.Describe())
	if agentSource := e.agentSourceBrief(); agentSource != "" {
		w.write(agentSource + "\n")
	}
	w.printf("Current build options: %s\nProducer options (%s): %s\n",
		model.FormatBuildOptions(e.buildOptionsSnapshot()), model.HeaderOrNone(e.activeProducer),
		model.FormatBuildOptions(e.activeProducerOptions()))
	if choices := e.buildOptionChoiceBrief(); choices != "" {
		w.printf("Build option choices: %s\n", choices)
	}
}

func (c *coordinator) PlannerBriefBuild(w *coordinatorBriefBuilder, objective string) {
	e := c.e
	if target := c.ProducerSwapTarget(); target != "" {
		w.printf("Producer swap: %s is configured and not active; %s. A source edit of the active producer is mechanism=producer, not a swap.\n",
			target, e.producerSwapHelp(target))
	} else if !e.hasProducerPipeline() {
		w.write("Producer stage: none. This loop's active payload is already shellcode, so it has no shellcode producer; mechanism=producer and producer-swap are unavailable.\n")
	} else {
		w.printf("Producer swap: unavailable; configured producers are %s. No producer other than the active %s is configured, so mechanism=producer-swap cannot execute. Use mechanism=producer for a source edit of the active producer, or another available mechanism.\n",
			strings.Join(e.producerNames(), ", "), model.HeaderOrNone(e.activeProducer))
	}
}

func (c *coordinator) PlannerBriefBudget(w *coordinatorBriefBuilder) {
	e := c.e
	w.printf("Round budget: %d total; %d used; %d remain\nStages: %s\n",
		e.cfg.Iterations, e.usedRounds(), max(0, e.cfg.Iterations-e.usedRounds()), strings.Join(report.StageNames(e.cfg.Stages), ", "))
	w.write(analysis.PriorityBrief(e.edrSelected()) + "\n")
	w.printf("Execution gate: %s\nKnowledge cache: %s\n", e.executionHint(), c.KnowledgeState)
	if e.edrSelected() {
		rules := e.rulesState
		if rules == "" {
			rules = "unavailable; run detect_loop elastic-rules-sync"
		}
		w.printf("Elastic rules: %s\n", rules)
	}
}

func (c *coordinator) PlannerBriefSignals(ctx context.Context, w *coordinatorBriefBuilder) {
	e := c.e
	if recent := e.recentRoundsBrief(ctx); recent != "" {
		w.write(recent + "\n")
	}
	if guard := e.memory().MemoryGuardBrief(ctx); guard != "" {
		w.write(guard + "\n")
	}
	if plateau := e.plateauBrief(ctx); plateau != "" {
		w.write(plateau + "\n")
	}
	w.write("\n" + e.mechanismCatalogBrief())
	if c.KnowledgeBrief != "" {
		w.printf("\nRetrieved knowledge (host-side; read a summary before searching):\n%s", c.KnowledgeBrief)
	}
	switch {
	case e.guest == nil:
		w.write("Guest debugger: disabled (no --guest-ssh).\n")
	case c.DebuggerPolicy() == debuggerPolicyOff:
		w.write("Guest debugger: disabled by --debugger-policy off.\n")
	default:
		w.write("Guest debugger: fixes execution crashes inside its own session after offline candidates (candidate policy) or final verification; it delegates source edits to its crash-fix editor subagent, verifies the rebuilt sample in the guest exclusion directory with DebugRun, and never attempts evasion.\n")
	}
	w.printf("Host limits: %s read-only; %d planner turns; %s decision window. The host blocks read-only calls only with an explicit read-budget error and requires the planner JSON at the window; do not count calls yourself.\n", limitCalls(e.cfg.PlannerReadBudget, "no read-only cap"), c.Turns(rolePlanner), e.cfg.PlannerTimeout)
	if e.cfg.Verify == nil {
		w.write("C2 verification: disabled; execution is unverified.\n")
	}
}

func (c *coordinator) PlannerBriefDossier(w *coordinatorBriefBuilder) {
	e := c.e
	w.write("\nDossier:\n")
	w.write(e.dossier())
}

func (c *coordinator) PlannerBriefDiagnosis(w *coordinatorBriefBuilder) {
	if c.LastEditorError != "" {
		w.printf("\nLast editor error: %s\n", analysis.Clip(c.LastEditorError, 1200))
	}
	if c.LastDiagnosis == nil {
		return
	}
	w.printf("\nLast debugger diagnosis: cause=%s source_fix_applied=%v online_after=%v\n",
		analysis.Clip(c.LastDiagnosis.Cause, 600), c.LastDiagnosis.SourceFixRequired, c.LastDiagnosis.AgentOnlineAfter)
	for i, item := range c.LastDiagnosis.Evidence {
		if i >= 6 {
			break
		}
		w.printf("  evidence: %s\n", analysis.Clip(sanitize.SanitizeOneLine(item), 300))
	}
	if c.LastDiagnosis.EditorBrief != "" {
		w.printf("  editor brief: %s\n", analysis.Clip(c.LastDiagnosis.EditorBrief, 800))
	}
	if len(c.LastDiagnosis.GuestActions) > 0 {
		w.printf("  guest actions: %s\n", analysis.Clip(strings.Join(model.LimitStrings(c.LastDiagnosis.GuestActions, 8), "; "), 800))
		w.write("The debugger changed the guest; this round is debug-assisted, not a clean detection baseline. Plan a fresh round.\n")
	}
}

func (c *coordinator) PlannerBriefHistory(w *coordinatorBriefBuilder) {
	e := c.e
	if c.PlannerNote != "" {
		w.printf("\nCoordinator note: %s\n", c.PlannerNote)
		c.PlannerNote = ""
	}
	prompts := e.takeOperatorPrompts()
	if len(prompts) > 0 {
		w.write("\n")
		w.write(model.FormatOperatorPrompts(prompts))
	}
}

func (e *evolver) resolvedChampionRequires(ctx context.Context, champion model.ChampionState) ([]string, error) {
	if champion.Execution == executionVerified {
		return nil, nil
	}
	if champion.Execution != executionBlocked {
		return model.PruneRequires(champion.Requires, champion.Traits), nil
	}
	if e.db == nil {
		return model.PruneRequires(champion.Requires, champion.Traits), nil
	}
	enablers, err := e.db.ExecutionEnablerTraitsFor(ctx, e.roundLoopID(), champion.Traits)
	if err != nil {
		return nil, fmt.Errorf("load execution enabler traits: %w", err)
	}
	return enablers, nil
}

// backfillChampionRequires derives execution prerequisites from the smallest
// qualifying candidate that ran past the static gate. It runs before worker
// briefs so the planner and editor see the prerequisites from the start of the
// round.
func (e *evolver) backfillChampionRequires(ctx context.Context, champion model.ChampionState) (model.ChampionState, error) {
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
	champion.Module = e.cfg.Module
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
				details = append(details, "note: "+analysis.Clip(sanitize.SanitizeOneLine(trait.Note), 240))
			}
			if len(details) > 0 {
				description += " (" + strings.Join(details, "; ") + ")"
			}
		}
		descriptions = append(descriptions, description)
	}
	return strings.Join(descriptions, "; ")
}

func (c *coordinator) WriteExecutionPrerequisites(w *coordinatorBriefBuilder, guidance string) {
	e := c.e
	if requires := e.championRequirementBrief(); requires != "" {
		w.printf("Execution prerequisites: %s. %s\n", requires, guidance)
	}
}

func (c *coordinator) EditorBrief(plan plannerPlan) string {
	e := c.e
	w := &coordinatorBriefBuilder{}
	objective := e.roundObjective()
	w.printf("Objective for this run: %s\n", objective)
	c.EditorBriefPlan(w, plan)
	c.EditorBriefEnvironment(w, objective)
	c.EditorBriefGuidance(w, plan)
	c.EditorBriefDossier(w)
	w.printf("\nHost limits: %s read-only per plan; %d editor turns; %s decision window. The read budget is a total for the plan and is preserved across provider retries; edits and builds do not reset it. The host blocks a read only with an explicit read-budget error; do not assume the budget is exhausted and never edit from memory to save reads. Mutation, build, and cycle tools remain available.", limitCalls(e.cfg.EditorReadBudget, "no read-only cap"), c.Turns(roleEditor), c.SessionTimeout(roleEditor))
	w.printf("\nApply every edit the change needs, then call %s exactly once. A build preflight error reverts the live source to the champion and ends this editor session without consuming the round. End with the required JSON object.", model.ToolRoundEvaluate)
	return w.string()
}

func (c *coordinator) EditorBriefPlan(w *coordinatorBriefBuilder, plan plannerPlan) {
	e := c.e
	w.printf("Execute this plan as the editor worker.\nLoop ID: %s (attempt %d)\n", e.cfg.LoopID, e.attempt)
	if plan.Action != "" {
		w.printf("Plan: action=%s mechanism=%s technique=%s\nPrediction: %s\nReason: %s\n",
			plan.Action, model.HeaderOrNone(plan.Mechanism), model.HeaderOrNone(plan.Technique),
			model.HeaderOrNone(plan.Prediction), model.HeaderOrNone(plan.Reason))
		if plan.EditorBrief != "" {
			w.printf("Editor brief: %s\n", plan.EditorBrief)
		}
		if len(plan.BuildOptions) > 0 {
			w.printf("Planned build options: %s\n", model.FormatBuildOptions(plan.BuildOptions))
		}
		if len(plan.ProducerOptions) > 0 {
			w.printf("Planned producer options: %s\n", model.FormatBuildOptions(plan.ProducerOptions))
		}
	} else {
		w.write("Plan: continue the current hypothesis from the dossier.\n")
	}
}

func (c *coordinator) EditorBriefEnvironment(w *coordinatorBriefBuilder, objective string) {
	e := c.e
	w.printf("Round budget: %d total; %d used; %d remain\n", e.cfg.Iterations, e.usedRounds(), max(0, e.cfg.Iterations-e.usedRounds()))
	w.printf("Execution gate: %s\n", e.executionHint())
	c.WriteExecutionPrerequisites(w, "Include these prerequisite traits, with their own files and source changes, in every candidate that must run; the host rejects a round that omits them.")
	if agentSource := e.agentSourceBrief(); agentSource != "" {
		w.write(agentSource + "\n")
	}
	w.printf("Current build options: %s\nProducer options (%s): %s\n",
		model.FormatBuildOptions(e.buildOptionsSnapshot()), model.HeaderOrNone(e.activeProducer),
		model.FormatBuildOptions(e.activeProducerOptions()))
	if help := e.activeProducerHelp(); help != "" {
		w.printf("Producer contract (%s): %s\n", e.activeProducer, help)
	}
	if c.EditorNote != "" {
		w.printf("\nHost note: %s\n", c.EditorNote)
	}
}

func (c *coordinator) EditorBriefGuidance(w *coordinatorBriefBuilder, plan plannerPlan) {
	e := c.e
	if plan.Mechanism != "" {
		w.write("\n" + e.mechanismBrief(plan.Mechanism))
	}
	if c.KnowledgeBrief != "" {
		w.printf("\nRetrieved knowledge (host-side; read a summary before searching):\n%s", c.KnowledgeBrief)
	}
	if c.LastDiagnosis == nil {
		return
	}
	w.printf("Debugger diagnosis: cause=%s source_fix_applied=%v\n", analysis.Clip(c.LastDiagnosis.Cause, 600), c.LastDiagnosis.SourceFixRequired)
	if c.LastDiagnosis.EditorBrief != "" {
		w.printf("Debugger editor brief: %s\n", analysis.Clip(c.LastDiagnosis.EditorBrief, 1000))
	}
}

func (c *coordinator) EditorBriefDossier(w *coordinatorBriefBuilder) {
	e := c.e
	w.printf("\nDossier:\n%s\n", e.dossier())
	if e.cfg.BuildAgent == nil {
		w.write("\nBuildBeacon is disabled for this run; reuse the supplied shellcode or edit and rebuild an existing producer.\n")
	}
	if !e.verifyEnabled() {
		w.write("\nC2 verification is disabled; execution is unverified.\n")
	}
}

func (c *coordinator) DebuggerBrief(ctx context.Context, req debugRequest) string {
	e := c.e
	w := &coordinatorBriefBuilder{}
	c.DebuggerBriefIntro(w, req)
	c.DebuggerBriefTargets(w, req)
	w.printf("\nDossier:\n%s\n", e.dossier())
	c.DebuggerBriefLimits(w, req)
	return w.string()
}

func (c *coordinator) DebuggerBriefIntro(w *coordinatorBriefBuilder, req debugRequest) {
	e := c.e
	w.printf("Trigger: %s\nLoop ID: %s (attempt %d)\n", req.Trigger, e.cfg.LoopID, e.attempt)
	w.printf("Expected agent UUID: %s\nAgent C2: %s\n", model.HeaderOrNone(e.expectedAgentUUID), model.HeaderOrNone(e.cfg.AgentCC))
	w.printf("Module: %s\nActive shellcode: %s\nProducer: %s\n", e.cfg.Module, e.shellcode, model.HeaderOrNone(e.activeProducer))
	if strings.EqualFold(strings.TrimSpace(e.cfg.AgentRuntime), "c") {
		if resolver := e.activeAgentResolver(); resolver == "system" {
			if workspace.IsInternalC2Host(e.cfg.AgentCC) {
				w.write("Agent resolver: system (OS resolver). The C2 host is internal/container-only, so public DoH cannot resolve it; the build already uses the OS resolver.\n")
			} else {
				w.write("Agent resolver: system (OS resolver). The build already uses the OS resolver.\n")
			}
		} else {
			active := resolver
			if active == "" {
				active = builder.CAgentResolverProviders[0]
			}
			w.printf("Agent resolver: %s (public DoH, %s). Public DoH cannot resolve internal/container hostnames such as host.containers.internal, *.internal, *.local, or single-label names. Test guest OS DNS and C2 TCP/TLS before blaming loader source when the process survives without a check-in.\n", active, cAgentDefaultDoHServer)
		}
	}
	if e.cfg.Guest != nil {
		w.printf("Guest: %s port %d user %s; staging/exclusion: %s\n",
			e.cfg.Guest.Host, e.cfg.Guest.Port, e.cfg.Guest.User, e.cfg.Guest.ExcludePath)
	}
}

func (c *coordinator) DebuggerBriefTargets(w *coordinatorBriefBuilder, req debugRequest) {
	if len(req.Targets) == 0 {
		return
	}
	w.write("\nCandidates that produced no verified check-in:\n")
	for _, target := range req.Targets {
		w.printf("- candidate %d `%s` traits [%s] execution=%s verdict=%s trace=%d artifact=%s sha=%s payload=%s\n",
			target.CandidateID, model.HeaderOrNone(target.Name),
			model.HeaderOrNone(strings.Join(target.Traits, ", ")), model.HeaderOrNone(target.Execution),
			model.HeaderOrNone(target.Verdict), target.TracePK, model.HeaderOrNone(target.Artifact),
			model.HeaderOrNone(analysis.Clip(target.ArtifactSHA, 16)), model.HeaderOrNone(target.PayloadKey))
	}
	w.write("Query the sandbox telemetry for each trace (TelemetryQuery) and verify the guest staging before changing source. The candidates were rejected without a measurement, so the cause must come from the guest evidence, not the round table. Delegate a source crash fix to the editor subagent with Agent agent_type=editor, rebuild the payload, then call DebugRun to verify the rebuilt sample starts in the exclusion directory and confirm AgentStatus reports the expected agent online (the host cleans up the debug check-in before the next round). Do not attempt evasion. The live source tree is materialized from the first target candidate; apply the fix there so the candidate traits and the fix are committed together for re-measurement. Do not return a diagnosis until the expected agent checks in (AgentStatus online) after a verified fix, unless observed EDR prevention findings prove the payload was blocked.")
}

func (c *coordinator) DebuggerBriefLimits(w *coordinatorBriefBuilder, req debugRequest) {
	w.printf("Host limits: %d debugger turns per checkpoint; %s decision checkpoint window. A checkpoint renews the window; it does not end the pass. ", c.Turns(roleDebugger), c.SessionTimeout(roleDebugger))
	if len(req.Targets) > 0 {
		w.write("\nStart with GuestSSH action=ensure_exclusion, then inspect the guest (staging directory on Windows and Linux) and the failed candidate's trace. If the payload process started and died, capture or run it under cdb/windbg/gdb and analyze the crash (exception code, faulting module, stack). If the process survives or exits cleanly without checking in, test C2 DNS/DoH and TCP/TLS reachability from inside the guest first; an internal C2 hostname cannot resolve through public DoH. Do not change detection settings or attempt evasion. When the cause is source-level, call Agent with agent_type=editor to apply the smallest fix and rebuild, then call DebugRun to launch the rebuilt sample in the exclusion directory; confirm AgentStatus online before returning. Report source_fix_required=true only after the rebuilt sample runs and the expected agent is online. Do not stop at a budget checkpoint and do not repeat a command that already failed.")
	} else {
		w.write("\nStart with GuestSSH action=ensure_exclusion, then inspect the guest (Defender exclusion on Windows, staging directory on Linux). This is the final verification pass. Test C2 DNS/DoH and TCP/TLS reachability from the guest when the process survives. Do not return until AgentStatus reports the expected agent online. Do not stop at a budget checkpoint and do not repeat a command that already failed.")
	}
}

// dossier is the compact state carried into a fresh agent session. It spans
// attempts so a restart sees the logical loop's history, not just its own
// baseline.
func (e *evolver) dossier() string {
	if hash := e.computeSourceTreeHash(); hash != "" {
		e.sourceTreeHash = hash
	}
	var b strings.Builder
	e.dossierWriteAttempt(&b)
	e.dossierWritePriorAnswer(&b)
	e.dossierWritePendingEdits(&b)
	e.dossierWriteEnvironment(&b)
	e.dossierWriteLastAnswer(&b)
	return b.String()
}

func (e *evolver) dossierWriteAttempt(b *strings.Builder) {
	fmt.Fprintf(b, "- logical loop: %s; attempt %d (%s)\n", e.baseLoopID, e.attempt, model.AttemptLabel(e.attempt))
	fmt.Fprintf(b, "- rounds used: %d of %d global; %d in this attempt\n", e.usedRounds(), e.cfg.Iterations, e.iteration())
	if e.globalUsed > 0 {
		fmt.Fprintf(b, "- prior attempts used %d rounds before this attempt\n", e.globalUsed)
	}
	if e.sourceTreeHash != "" {
		fmt.Fprintf(b, "- source tree: %s\n", e.sourceTreeHash)
	}
	priorHash := report.AnswerString(e.priorAnswer, "source_tree_hash")
	if priorHash != "" && priorHash != e.sourceTreeHash {
		fmt.Fprintf(b, "- prior attempt source tree: %s\n", priorHash)
	}
}

func (e *evolver) dossierWritePriorAnswer(b *strings.Builder) {
	if len(e.priorAnswer) == 0 {
		return
	}
	if summary := report.AnswerString(e.priorAnswer, "summary"); summary != "" {
		fmt.Fprintf(b, "- prior attempt summary: %s\n", analysis.Clip(sanitize.SanitizeOneLine(summary), 600))
	}
	if residual, ok := e.priorAnswer["residual"]; ok {
		fmt.Fprintf(b, "- prior attempt residuals: %s\n", analysis.Clip(fmt.Sprintf("%v", residual), 600))
	}
	if verifyErr := report.AnswerString(e.priorAnswer, "payload_verification_error"); verifyErr != "" {
		fmt.Fprintf(b, "- prior attempt verification error: %s\n", analysis.Clip(sanitize.SanitizeOneLine(verifyErr), 400))
	}
}

func (e *evolver) dossierWritePendingEdits(b *strings.Builder) {
	for _, line := range e.pendingEditLines(6) {
		fmt.Fprintf(b, "- %s\n", line)
	}
}

func (e *evolver) dossierWriteEnvironment(b *strings.Builder) {
	fmt.Fprintf(b, "- active shellcode: %s\n", e.shellcode)
	fmt.Fprintf(b, "- active shellcode producer: %s\n", model.HeaderOrNone(e.activeProducer))
	fmt.Fprintf(b, "- build options: %s\n", model.FormatBuildOptions(e.buildOptionsSnapshot()))
	if producer := strings.TrimSpace(e.activeProducer); producer != "" {
		fmt.Fprintf(b, "- producer options (%s): %s\n", producer, model.FormatBuildOptions(e.activeProducerOptions()))
	}
	if names := e.producerNames(); len(names) > 0 {
		fmt.Fprintf(b, "- producers: %s\n", strings.Join(names, ", "))
	}
	fmt.Fprintf(b, "- editable roots: %s\n", e.roots.Describe())
}

func (e *evolver) dossierWriteLastAnswer(b *strings.Builder) {
	if len(e.lastAnswer) == 0 {
		return
	}
	if mechanism, ok := e.lastAnswer["mechanism"]; ok {
		fmt.Fprintf(b, "- last mechanism: %s\n", analysis.Clip(fmt.Sprintf("%v", mechanism), 80))
	}
	if summary, ok := e.lastAnswer["summary"]; ok {
		fmt.Fprintf(b, "- last answer summary: %s\n", analysis.Clip(fmt.Sprintf("%v", summary), 600))
	}
	if residual, ok := e.lastAnswer["residual"]; ok {
		fmt.Fprintf(b, "- decided residuals: %s\n", analysis.Clip(fmt.Sprintf("%v", residual), 600))
	}
}

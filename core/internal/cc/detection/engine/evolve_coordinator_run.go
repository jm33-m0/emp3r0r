package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/norma/harness"

	"github.com/jm33-m0/emp3r0r/core/lib/logging"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/knowledge"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/workspace"
)

func (c *coordinator) Run(ctx context.Context) (map[string]any, error) {
	e := c.e
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if e.roundObjectiveMet(ctx) {
			return c.ObjectiveMetFinal(ctx), nil
		}
		c.Plans++
		if c.Plans > e.cfg.Iterations*4+10 {
			return c.PlanningBudgetFinal(), nil
		}
		plan, retry, final, err := c.NextPlan(ctx)
		if err != nil {
			return nil, err
		}
		if final != nil {
			return final, nil
		}
		if retry {
			continue
		}
		final, err = c.DispatchPlan(ctx, plan)
		if err != nil {
			return nil, err
		}
		if final != nil {
			return final, nil
		}
	}
}

func (c *coordinator) PlanningBudgetFinal() map[string]any {
	final := c.FailureFinal("the coordinator exceeded its planning budget", fmt.Errorf("the planner repeated or produced plans without completing a cycle"))
	if c.LastEditorError != "" {
		appendFinalResidual(final, "last editor error: "+analysis.Clip(c.LastEditorError, 600))
	}
	return final
}

// nextPlan obtains the plan for one loop step. retry reports a handled
// infrastructure failure that should simply start the next plan attempt.
func (c *coordinator) NextPlan(ctx context.Context) (plan plannerPlan, retry bool, final map[string]any, err error) {
	e := c.e
	if c.PendingPlan != nil {
		plan = *c.PendingPlan
		c.PendingPlan = nil
		// A failed worker session leaves a fresh session with no context of
		// the reads it already spent. Give the retried plan a clean read
		// budget instead of stranding it with no way to re-read the source.
		e.resetWorkerBudget(roleEditor)
		return plan, false, nil, nil
	}
	plan, err = c.Plan(ctx)
	if err == nil {
		c.InfraFailures = 0
		c.BuildRetries = 0
		c.EditorNote = ""
		// A fresh plan starts new logical worker steps with fresh budgets.
		e.resetWorkerBudget(rolePlanner)
		e.resetWorkerBudget(roleEditor)
		return plan, false, nil, nil
	}
	if ctx.Err() != nil {
		return plannerPlan{}, false, nil, ctx.Err()
	}
	if !isInfrastructureFailure(err) {
		return plannerPlan{}, false, nil, err
	}
	c.InfraFailures++
	e.logClass(logging.ClassWarning, "planner infrastructure failure: %v", err)
	if c.InfraFailures >= maxInfraFailures {
		return plannerPlan{}, false, c.FailureFinal("the planner worker could not produce a plan", err), nil
	}
	c.PlannerNote = "The previous planner session ended without a plan: " + analysis.Clip(err.Error(), 400)
	if !e.backoff(ctx, c.InfraFailures, "planner infrastructure failure") {
		return plannerPlan{}, false, nil, ctx.Err()
	}
	return plannerPlan{}, true, nil, nil
}

func (c *coordinator) DispatchPlan(ctx context.Context, plan plannerPlan) (map[string]any, error) {
	e := c.e
	if plan.syntheticFinal {
		return plan.Final, nil
	}
	if plan.Action == "test" && e.roundObjectiveMet(ctx) {
		return c.ObjectiveMetFinal(ctx), nil
	}
	if err := c.ValidatePlannerPlan(ctx, plan); err != nil {
		c.RejectedPlans++
		c.PlannerNote = err.Error() + ". Return one corrected planner JSON plan now."
		e.logClass(logging.ClassWarning, "planner plan rejected: %v", err)
		if c.RejectedPlans >= maxRejectedPlans {
			return c.CoordinatorStopFinal("the planner repeated a rejected plan: " + analysis.Clip(err.Error(), 500)), nil
		}
		return nil, nil
	}
	switch plan.Action {
	case "stop":
		return c.StopPlanFinal(ctx, plan)
	case "test":
		return c.TestPlan(ctx, plan)
	default:
		return nil, nil
	}
}

func (c *coordinator) ObjectiveMetFinal(ctx context.Context) map[string]any {
	e := c.e
	summary := "the retained champion executed and its agent checked in, no detection high is recorded, and no reducible finding remains"
	if state := e.loadRoundState(ctx); state.HasChampion && strings.TrimSpace(state.Champion.CommitSHA) != "" {
		summary = fmt.Sprintf("champion %s %s", model.ShortSHA(state.Champion.CommitSHA), summary)
	}
	final := map[string]any{
		"summary":  summary,
		"edits":    []any{},
		"residual": []string{},
	}
	e.lastAnswer = final
	e.logClass(logging.ClassWarning, "planner requested another test after the retained champion reached a clean verified result; stopping")
	return final
}

func (c *coordinator) StopPlanFinal(ctx context.Context, plan plannerPlan) (map[string]any, error) {
	e := c.e
	final := plan.Final
	if final == nil {
		final = map[string]any{}
	}
	if _, ok := final["summary"]; !ok {
		final["summary"] = "the planner stopped the loop"
	}
	e.lastAnswer = final
	if e.usedRounds() < e.cfg.Iterations && e.needsMoreWork(ctx) {
		if c.AcceptStopOnDeepPlateau(ctx) {
			e.logClass(logging.ClassWarning, "planner stopped after deep plateau; accepting stop")
			return final, nil
		}
		if c.StopResumes >= maxForcedResumes {
			e.logClass(logging.ClassWarning, "planner stopped again with work remaining; accepting the stop")
			return final, nil
		}
		c.StopResumes++
		e.logClass(logging.ClassWarning, "planner stopped with work remaining; resuming")
		c.PlannerNote = "an unmeasured round, an undecided round, or a reducible finding remains against the champion; continue with RoundEvaluate and RoundDecision."
		if e.usedRounds() == 0 {
			c.PlannerNote = "stop is invalid before the first measured round: this is a fresh loop with an untouched baseline. Plan action=test and let the editor apply a supported technique or replay a verified winning commit and call RoundEvaluate."
		}
		c.EditorFailures = 0
		if !e.backoff(ctx, c.EditorFailures, "the plan stopped while work remains") {
			return nil, ctx.Err()
		}
		return nil, nil
	}
	return final, nil
}

func (c *coordinator) TestPlan(ctx context.Context, plan plannerPlan) (map[string]any, error) {
	e := c.e
	if e.usedRounds() >= e.cfg.Iterations {
		c.PlannerNote = "the round budget is exhausted; return action=stop with the final JSON"
		return nil, nil
	}
	if reason := c.ProducerMechanismUnavailable(plan.Mechanism); reason != "" {
		c.RejectedPlans++
		c.PlannerNote = reason + " Choose an available mechanism; do not ask the editor to use a producer the loop does not have."
		e.logClass(logging.ClassWarning, "planner chose an unavailable producer mechanism: %s", reason)
		if c.RejectedPlans >= maxRejectedPlans {
			return c.CoordinatorStopFinal("the planner chose an unavailable producer mechanism"), nil
		}
		return nil, nil
	}
	before := e.iteration()
	if err := c.Edit(ctx, plan); err != nil {
		return c.TestPlanEditError(ctx, plan, err)
	}
	return c.FinishTestPlan(ctx, before)
}

func (c *coordinator) TestPlanEditError(ctx context.Context, plan plannerPlan, err error) (map[string]any, error) {
	e := c.e
	c.LastEditorError = err.Error()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if errors.Is(err, model.ErrBuildFailed) && c.BuildRetries < maxBuildRetries {
		c.BuildRetries++
		c.EditorFailures = 0
		c.EditorNote = "The previous edit failed to build. The host restored the live source from the champion. Reapply a change that compiles, or choose a different fix; never resubmit the same change against a broken tree."
		e.logClass(logging.ClassWarning,
			"editor build failed (%d/%d); restored source, retrying the same plan",
			c.BuildRetries, maxBuildRetries)
		c.PendingPlan = &plan
		return nil, nil
	}
	if isInfrastructureFailure(err) {
		c.InfraFailures++
		e.logClass(logging.ClassWarning, "editor infrastructure failure: %v", err)
		if c.InfraFailures >= maxInfraFailures {
			return c.EditorFailureFinal(err), nil
		}
		if !e.backoff(ctx, c.InfraFailures, "editor infrastructure failure") {
			return nil, ctx.Err()
		}
		// The hypothesis is still valid; retry the same plan after
		// the host recovers instead of spending a planner session.
		c.PendingPlan = &plan
		return nil, nil
	}
	c.EditorFailures++
	e.logClass(logging.ClassWarning, "editor worker: %v", err)
	if c.EditorFailures >= maxEditorFailures {
		return c.EditorFailureFinal(err), nil
	}
	return nil, nil
}

func (c *coordinator) FinishTestPlan(ctx context.Context, before int) (map[string]any, error) {
	e := c.e
	if e.iteration() == before {
		c.LastEditorError = "the editor returned without a completed " + model.ToolRoundEvaluate
		c.EditorFailures++
		e.logClass(logging.ClassWarning, "editor worker: %s", c.LastEditorError)
		if c.EditorFailures >= maxEditorFailures {
			return c.EditorFailureFinal(fmt.Errorf("%s", c.LastEditorError)), nil
		}
		return nil, nil
	}
	c.LastEditorError = ""
	c.EditorFailures = 0
	c.BuildRetries = 0
	c.EditorNote = ""
	c.InfraFailures = 0
	c.RejectedPlans = 0
	c.StopResumes = 0
	if err := c.AfterRound(ctx); err != nil {
		return nil, err
	}
	return nil, nil
}

func (c *coordinator) SyncChampionRequires(ctx context.Context) {
	e := c.e
	if e.db == nil {
		return
	}
	champion, ok, err := e.db.Champion(ctx, e.roundLoopID())
	if err != nil || !ok {
		return
	}
	if _, err := e.backfillChampionRequires(ctx, champion); err != nil {
		e.logClass(logging.ClassWarning, "backfill champion requirements: %v", err)
	}
}

func (c *coordinator) Plan(ctx context.Context) (plannerPlan, error) {
	e := c.e
	e.refreshActiveRules(ctx)
	c.SyncChampionRequires(ctx)
	c.RefreshKnowledge(ctx, "")
	ws := c.NewWorkerSession(rolePlanner)
	defer ws.close()
	prompt := c.PlannerBrief(ctx)
	for attempt := 0; ; attempt++ {
		result, err := ws.run(ctx, prompt, c.PlannerResume)
		c.RecordWorkerResult(ctx, rolePlanner, prompt, result, err)
		if err != nil {
			return plannerPlan{}, err
		}
		plan, parseErr := parsePlannerPlan(result.text)
		if parseErr == nil {
			parseErr = e.validateNarrativeRuleClaims(ctx, plan.narrative())
		}
		if parseErr == nil {
			parseErr = c.ValidatePlannerPlan(ctx, plan)
		}
		if parseErr == nil {
			e.logClass(logging.ClassCycle, "planner: action=%s mechanism=%s technique=%s", plan.Action, model.HeaderOrNone(plan.Mechanism), model.HeaderOrNone(plan.Technique))
			return plan, nil
		}
		e.logClass(logging.ClassWarning, "planner answer was rejected: %v", parseErr)
		_, undecided, _ := e.hasUndecidedRound(ctx)
		if attempt >= maxPlanRetries || (!undecided && e.cfg.Iterations > 0 && e.usedRounds() >= e.cfg.Iterations) {
			return plannerPlan{Action: "stop", Final: c.PlanFailureFinal(result.text, parseErr), syntheticFinal: true}, nil
		}
		if !e.backoff(ctx, attempt, "invalid planner answer") {
			return plannerPlan{}, ctx.Err()
		}
		prompt = "Your previous answer was rejected: " + parseErr.Error() + ". If a decision tool is required, call it in this session first, then return exactly one valid planner JSON object now; cite only rules observed in findings telemetry."
	}
}

func (c *coordinator) PlanFailureFinal(text string, err error) map[string]any {
	e := c.e
	summary := strings.TrimSpace(text)
	if summary == "" {
		summary = "the planner did not return a plan"
	}
	residual := []string{"the planner did not return the required JSON object: " + analysis.Clip(err.Error(), 1000)}
	final := map[string]any{
		"summary":     analysis.Clip(summary, 4000),
		"edits":       []any{},
		"residual":    residual,
		"parse_error": "the planner did not return the required JSON object",
	}
	e.lastAnswer = final
	return final
}

func (c *coordinator) AcceptStopOnDeepPlateau(ctx context.Context) bool {
	e := c.e
	state := e.loadRoundState(ctx)
	if state.Undecided > 0 {
		return false
	}
	return e.roundPlateauState(ctx).RoundsSincePromotion >= model.PlateauDeepRounds
}

func (c *coordinator) ValidatePlannerPlan(ctx context.Context, plan plannerPlan) error {
	e := c.e
	round, ok, err := e.hasUndecidedRound(ctx)
	if err != nil {
		return fmt.Errorf("check undecided round: %w", err)
	}
	if ok {
		when := "before planning another round"
		if plan.Action == "stop" {
			when = "before stopping"
		}
		return fmt.Errorf("round %d was measured and is undecided; call %s with champion, keep/drop traits, and rationale %s",
			round, model.ToolRoundDecision, when)
	}
	if plan.Action != "test" {
		return nil
	}
	if err := c.ValidateOptionPlan(ctx, plan); err != nil {
		return err
	}
	if err := c.ValidateRedundantPlan(ctx, plan); err != nil {
		return err
	}
	return c.ValidatePlateauPlan(ctx, plan)
}

// ValidateOptionPlan rejects a plan whose declared build/producer option set
// was already measured as a rejected or neutral build-option-only candidate
// for the active module and score model. This runs before the editor spends a
// session instead of waiting for RoundEvaluate to catch the duplicate.
func (c *coordinator) ValidateOptionPlan(ctx context.Context, plan plannerPlan) error {
	e := c.e
	if e == nil || e.db == nil || (len(plan.BuildOptions) == 0 && len(plan.ProducerOptions) == 0) {
		return nil
	}
	for name := range plan.BuildOptions {
		key := strings.ToLower(strings.TrimSpace(name))
		if key == "" {
			continue
		}
		if e.hostOwnedBuildOption(e.cfg.Module, nil, key) {
			return fmt.Errorf("build option %q is filled in by the host; set only model-changeable build options in the plan", key)
		}
	}
	buildOpts, producerOpts, champion, measuredChampion, err := e.plannedOptionTargets(ctx, plan)
	if err != nil {
		return err
	}
	if err := e.knownBadOptionSetError(ctx, buildOpts, producerOpts, "planned "); err != nil {
		return err
	}
	if measuredChampion && champion.Execution == executionBlocked && model.IsEndpointMLScoreModel(champion.ScoreModel) && runtimeOnlyBuildOptionChange(champion.BuildOptions, buildOpts) {
		return fmt.Errorf("champion is blocked pre-execution by a static ML verdict; runtime-only build options (%s) cannot change the file verdict — change the file shape with source traits or a container format option set",
			model.FormatBuildOptions(buildOpts))
	}
	return nil
}

// plannedOptionTargets validates optional planner overrides and layers them on
// the champion option set. The returned champion flag reports whether the
// champion was measured.
func (e *evolver) plannedOptionTargets(ctx context.Context, plan plannerPlan) (buildOpts, producerOpts map[string]string, champion model.ChampionState, measured bool, err error) {
	baseBuild, baseProducer := e.buildOptionsSnapshot(), e.activeProducerOptions()
	if e.db != nil {
		stored, ok, championErr := e.db.Champion(ctx, e.roundLoopID())
		if championErr != nil {
			return nil, nil, champion, false, fmt.Errorf("read champion for plan validation: %w", championErr)
		}
		if ok {
			champion = stored
		}
		if ok && stored.Measured {
			measured = true
			baseBuild, baseProducer = stored.BuildOptions, stored.ProducerOptions
		}
	}
	if len(plan.BuildOptions) > 0 && e.roots != nil {
		moduleName, declared, _, targetErr := e.resolveBuildOptionsTarget("")
		if targetErr != nil {
			return nil, nil, champion, measured, targetErr
		}
		if _, err = e.validateBuildOptionSets(moduleName, declared, plan.BuildOptions); err != nil {
			return nil, nil, champion, measured, err
		}
	}
	if len(plan.ProducerOptions) > 0 {
		if strings.TrimSpace(e.activeProducer) == "" {
			return nil, nil, champion, measured, fmt.Errorf("producer_options requires an active producer")
		}
		if e.roots != nil {
			moduleName, declared, _, targetErr := e.resolveBuildOptionsTarget(e.activeProducer)
			if targetErr != nil {
				return nil, nil, champion, measured, targetErr
			}
			if _, err = e.validateBuildOptionSets(moduleName, declared, plan.ProducerOptions); err != nil {
				return nil, nil, champion, measured, err
			}
		}
	}
	return mergePlanOptions(baseBuild, plan.BuildOptions), mergePlanOptions(baseProducer, plan.ProducerOptions), champion, measured, nil
}

// mergePlanOptions layers explicit plan overrides on the champion's options.
// An empty value clears the inherited option so the module default applies.
func mergePlanOptions(base, override map[string]string) map[string]string {
	out := make(map[string]string, len(base)+len(override))
	for name, value := range base {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" {
			continue
		}
		out[name] = value
	}
	for name, value := range override {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" {
			continue
		}
		value = strings.TrimSpace(value)
		if value == "" {
			delete(out, name)
			continue
		}
		out[name] = value
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// validateRedundantPlan rejects plans that re-propose a trait already carried
// by the champion, already measured neutral/rejected on the current champion
// commit, or already present verbatim in the live module source.
func (c *coordinator) ValidateRedundantPlan(ctx context.Context, plan plannerPlan) error {
	e := c.e
	if e == nil || e.db == nil {
		return nil
	}
	mech := strings.ToLower(strings.TrimSpace(plan.Mechanism))
	if mech == "baseline" || mech == "build-flags" {
		return nil
	}
	slug := knowledge.MemoryTraitSlug(plan.Technique)
	if slug == "" {
		return nil
	}
	champion, ok, err := e.db.Champion(ctx, e.roundLoopID())
	if err != nil || !ok || strings.TrimSpace(champion.CommitSHA) == "" {
		return nil
	}
	for _, carried := range champion.Traits {
		if knowledge.MemoryTraitSlug(carried) == slug {
			return fmt.Errorf("technique %q is already carried by champion %s; propose a genuinely new technique", plan.Technique, model.ShortSHA(champion.CommitSHA))
		}
	}
	if tested := e.memory().TestedSingleTraitsOnChampion(ctx, champion); len(tested) > 0 {
		if rec, exists := tested[slug]; exists &&
			(rec.Verdict == string(model.CandidateVerdictNeutral) || rec.Verdict == string(model.CandidateVerdictRejected)) {
			return fmt.Errorf("technique %q was already measured on current champion %s in round %d (%s); do not repeat a no-op or rejected trait on the same champion",
				plan.Technique, model.ShortSHA(champion.CommitSHA), rec.Round, rec.Verdict)
		}
	}
	if bad, found := e.memory().KnownBadPlanMatch(ctx, plan.Technique, plan.Prediction, plan.EditorBrief); found {
		return fmt.Errorf("plan %q mentions known-bad trait or component %q already measured as a regression in %s round %d (score %.3f); remove that component or choose a different lever",
			plan.Technique, knowledge.MemoryTraitSlug(bad.Name), bad.LastLoop, bad.LastIteration, bad.LastMLScore)
	}
	if files, present := e.isTechniqueInLiveSource(ctx, slug); present {
		return fmt.Errorf("technique %q is already present in the live champion source (%s); do not re-propose a trait already bundled in the champion",
			plan.Technique, model.HeaderOrNone(files))
	}
	return nil
}

// validatePlateauPlan stops the planner from cycling runtime-only build-flags
// against a static ML block or repeating the same stalled mechanism during a
// deep plateau.
func (c *coordinator) ValidatePlateauPlan(ctx context.Context, plan plannerPlan) error {
	e := c.e
	if e == nil || e.db == nil {
		return nil
	}
	plateau := e.roundPlateauState(ctx)
	if !plateau.HasChampion {
		return nil
	}
	mech := strings.ToLower(strings.TrimSpace(plan.Mechanism))
	if plateau.StaticMLBlocked && (len(plan.BuildOptions) > 0 || len(plan.ProducerOptions) > 0) {
		targetBuild := mergePlanOptions(plateau.Champion.BuildOptions, plan.BuildOptions)
		if runtimeOnlyBuildOptionChange(plateau.Champion.BuildOptions, targetBuild) {
			return fmt.Errorf("champion %s is blocked pre-execution by a static ML verdict; runtime-only build options (%s) cannot change the file verdict — change the file shape with source traits or a container format option set",
				model.ShortSHA(plateau.Champion.CommitSHA), model.FormatBuildOptions(targetBuild))
		}
	}
	if plateau.StaticMLBlocked && mech == "build-flags" && plateau.OptionRoundsOnChampion >= model.PlateauStaticOptionLimit {
		narrative := strings.ToLower(plan.Technique + " " + plan.EditorBrief + " " + plan.Prediction)
		if !strings.Contains(narrative, "format") && !strings.Contains(narrative, "dll") &&
			!strings.Contains(narrative, "exe") && !strings.Contains(narrative, "service") {
			return fmt.Errorf("champion %s is blocked statically by %s (score %.3f) and %d build-options rounds already failed to promote it; runtime-only build-flags (inject, smw, process) cannot clear a static PE block — pivot to a structural source or container-format change, or action=stop",
				model.ShortSHA(plateau.Champion.CommitSHA), model.HeaderOrNone(plateau.Champion.ScoreModel), plateau.Champion.Score, plateau.OptionRoundsOnChampion)
		}
	}
	if plateau.RoundsSincePromotion >= model.PlateauDeepRounds &&
		plateau.ConsecutiveSameMechanism >= model.PlateauMechanismRepeatLimit &&
		mech != "" && mech == plateau.LastMechanism {
		return fmt.Errorf("plateau guard: mechanism %q failed to promote champion %s in %d consecutive rounds (%d rounds since last promotion); switch to a different mechanism or return action=stop",
			plan.Mechanism, model.ShortSHA(plateau.Champion.CommitSHA), plateau.ConsecutiveSameMechanism, plateau.RoundsSincePromotion)
	}
	return nil
}

func (c *coordinator) Edit(ctx context.Context, plan plannerPlan) error {
	e := c.e
	prevMechanism := e.currentRoundMechanism()
	c.CurrentPlan = plan
	e.setRoundMechanism(plan.Mechanism)
	c.RefreshKnowledge(ctx, plan.Mechanism)
	e.sessionCycles.Store(0)
	e.clearEvaluateRejection()
	e.sessionPayloadUpdated.Store(false)
	defer func() {
		if e.sessionCycles.Load() == 0 {
			e.setRoundMechanism(prevMechanism)
		}
	}()
	c.SyncChampionRequires(ctx)
	var payloadBackup []foreignRoot
	if e.roots != nil {
		if root, ok := e.roots.Roots[e.cfg.Module]; ok && root.Writable {
			if backup, snapped := e.snapshotSourceDir(root.Name, root.Dir); snapped {
				payloadBackup = append(payloadBackup, backup)
			}
		}
	}
	defer func() {
		if e.sessionCycles.Load() == 0 {
			e.restoreForeignRoots(payloadBackup)
			return
		}
		discardForeignRoots(payloadBackup)
	}()
	if len(plan.BuildOptions) > 0 || len(plan.ProducerOptions) > 0 {
		buildOpts, producerOpts, _, _, err := e.plannedOptionTargets(ctx, plan)
		if err != nil {
			return err
		}
		prevBuild, prevProducerOptions := e.buildOptionsSnapshot(), e.activeProducerOptions()
		if len(plan.BuildOptions) > 0 {
			e.replaceBuildOptions(buildOpts)
		}
		if len(plan.ProducerOptions) > 0 && strings.TrimSpace(e.activeProducer) != "" {
			e.replaceProducerOptions(e.activeProducer, producerOpts)
		}
		defer func() {
			if e.sessionCycles.Load() != 0 {
				return
			}
			if len(plan.BuildOptions) > 0 {
				e.replaceBuildOptions(prevBuild)
			}
			if len(plan.ProducerOptions) > 0 && strings.TrimSpace(e.activeProducer) != "" {
				e.replaceProducerOptions(e.activeProducer, prevProducerOptions)
			}
		}()
	}
	if e.roots != nil {
		if root, err := e.roots.Pick(e.cfg.Module); err == nil {
			foreign := e.snapshotForeignRoots(root)
			defer e.restoreForeignRoots(foreign)
		}
	}
	prompt := c.EditorBrief(plan)
	ws := c.NewWorkerSession(roleEditor)
	defer ws.close()
	result, err := ws.run(ctx, prompt, c.EditorResume)
	c.RecordWorkerResult(ctx, roleEditor, prompt, result, err)
	if err != nil {
		if e.sessionCycles.Load() == 0 {
			e.restoreEditorSource(ctx)
		}
		return err
	}
	e.logClass(logging.ClassAnswer, "%s", analysis.Clip(result.text, 6000))
	if e.sessionCycles.Load() == 0 {
		e.restoreEditorSource(ctx)
		return fmt.Errorf("the editor returned without running %s", model.ToolRoundEvaluate)
	}
	return nil
}

// errDebuggerFixUnverified marks a structurally valid diagnosis that still
// leaves the expected beacon offline. The debugger session must continue.
var errDebuggerFixUnverified = errors.New("debugger fix is not verified")

// debugRequest describes one debugger pass. Targets names the round
// candidates that produced no verified check-in; the final verification pass
// carries none.
type debugRequest struct {
	Trigger string
	Targets []model.DebugTarget
}

func (c *coordinator) Debug(ctx context.Context, req debugRequest) (*debugDiagnosis, error) {
	e := c.e
	if e.guest == nil {
		return nil, fmt.Errorf("guest SSH is not configured")
	}
	e.resetWorkerBudget(roleDebugger)
	e.resetWorkerBudget(roleDebugEditor)
	e.resetDebuggerEvidence()
	for _, target := range req.Targets {
		if strings.TrimSpace(target.Artifact) != "" {
			e.setDebugTargetArtifact(target.Artifact)
			break
		}
	}
	beforeHashes := workspace.HashWritableRoots(e.roots)
	beforeResolver := e.agentResolver
	beforeCfgResolver := e.cfg.AgentResolver
	backupDir, backupErr := os.MkdirTemp("", "detect-debug-backup-*")
	var savedRoots []model.SourceRoot
	if backupErr == nil {
		defer func() { _ = os.RemoveAll(backupDir) }()
		if saved, snapErr := e.snapshotWritableRootsForDebug(backupDir); snapErr == nil {
			savedRoots = saved
		} else {
			e.logClass(logging.ClassWarning, "debugger pre-snapshot failed: %v", snapErr)
		}
	}
	keepLive := false
	keepResolver := false
	defer func() {
		if len(req.Targets) > 0 || !keepLive {
			e.cleanGuestDebugStage(context.WithoutCancel(ctx), false)
		}
		if !keepResolver {
			e.agentResolver = beforeResolver
			e.cfg.AgentResolver = beforeCfgResolver
		}
		if keepLive {
			return
		}
		if e.debuggerSourceEdits.Load() == 0 && workspace.WritableRootHashesEqual(beforeHashes, workspace.HashWritableRoots(e.roots)) {
			return
		}
		if restoreErr := e.restoreLiveAfterFailedDebug(ctx, backupDir, savedRoots); restoreErr != nil {
			e.logClass(logging.ClassError, "restore live source after failed debugger pass: %v", restoreErr)
		} else {
			e.logClass(logging.ClassWarning, "debugger pass did not verify a fix; restored live source")
		}
	}()
	if len(req.Targets) > 0 {
		if err := e.materializeDebugTarget(ctx, req.Targets[0]); err != nil {
			return nil, fmt.Errorf("prepare debugger candidate source: %w", err)
		}
	}
	// Terminate any leftover sample processes and remove stale staged binaries
	// before forgetting the agent so an older process cannot re-pin the UUID
	// and a later debugger pass cannot launch a prior round's binary.
	e.cleanGuestDebugStage(ctx, true)
	// Mark the current agent identity used and forget any prior C2/TOFU record
	// unconditionally before the debugger starts so the first rebuild rotates to
	// a fresh UUID and stale TOFU entries cannot reject or mask a new session.
	e.markActiveAgentUsed()
	if e.verifyEnabled() {
		if uuid := strings.TrimSpace(e.expectedAgentUUID); uuid != "" {
			e.runtimeResults.Delete(uuid)
			e.payloadSeenOnline.Store(false)
			if forgetErr := e.forgetAgent(ctx, uuid); forgetErr != nil && !strings.Contains(strings.ToLower(forgetErr.Error()), "agent not found") {
				e.logClass(logging.ClassWarning, "clear pre-existing agent %s before debugger pass: %v", uuid, forgetErr)
			}
		}
	}
	var exclusion string
	status, exclusionErr := e.guest.EnsureExclusion(ctx)
	if exclusionErr != nil {
		exclusion = "staging preparation failed: " + analysis.Clip(exclusionErr.Error(), 400)
	} else {
		exclusion = fmt.Sprintf("%s present (added=%v)", status.Path, status.Added)
		e.audit("guest_exclusion", e.guestAddr(), fmt.Sprintf("path=%s added=%v", status.Path, status.Added))
	}
	e.logClass(logging.ClassLine, "guest debug staging: %s", exclusion)
	prompt := c.DebuggerBrief(ctx, req) + "\nGuest staging: " + exclusion
	ws := c.NewWorkerSession(roleDebugger)
	defer ws.close()
	validationAttempts := 0
	continuations := 0
	for {
		result, err := ws.run(ctx, prompt, c.DebuggerResume)
		if err != nil {
			c.RecordWorkerResult(ctx, roleDebugger, prompt, result, err)
			return nil, err
		}
		diag, jsonErr := parseDebugDiagnosis(result.text)
		validationErr := jsonErr
		if jsonErr == nil {
			validationErr = c.ValidateDebugDiagnosis(ctx, req, diag)
		}
		if validationErr == nil {
			validationErr = c.confirmDebuggerFix(ctx, &diag)
		}
		c.RecordWorkerResult(ctx, roleDebugger, prompt, result, validationErr)
		if validationErr == nil {
			keepResolver = true
			if len(req.Targets) > 0 {
				c.SanitizeCandidateDiagnosis(ctx, &diag)
			}
			if e.debuggerSourceEdits.Load() > 0 {
				changedRoots := workspace.ChangedWritableRoots(beforeHashes, workspace.HashWritableRoots(e.roots))
				if len(changedRoots) > 0 {
					var traits []string
					if len(req.Targets) > 0 {
						traits = req.Targets[0].Traits
					}
					if fixErr := e.adoptDebugFix(ctx, diag.Cause, traits...); fixErr != nil {
						return nil, fixErr
					}
					keepLive = true
				}
			}
			c.LastDiagnosis = &diag
			e.logClass(logging.ClassCycle, "debugger: cause=%s source_fix=%v online=%v",
				analysis.Clip(diag.Cause, 200), diag.SourceFixRequired, diag.AgentOnlineAfter)
			return &diag, nil
		}
		e.logClass(logging.ClassWarning, "debugger answer was rejected: %v", validationErr)
		budgetLimited := result.reason == harness.ReasonMaxTurns || result.reason == harness.ReasonTimeout
		pureBudgetCheckpoint := budgetLimited && jsonErr != nil
		unverifiedFix := errors.Is(validationErr, errDebuggerFixUnverified)
		if unverifiedFix || pureBudgetCheckpoint {
			if continuations >= maxDebugContinuations {
				return nil, validationErr
			}
			c.logDebuggerContinuation(validationErr, budgetLimited, continuations+1)
			prompt = c.debuggerContinuationPrompt(validationErr, budgetLimited, pureBudgetCheckpoint)
			if !e.backoff(ctx, continuations, "debugger fix not verified") {
				return nil, ctx.Err()
			}
			continuations++
			continue
		}
		if validationAttempts >= maxDebugRetries {
			return nil, validationErr
		}
		if !e.backoff(ctx, validationAttempts, "invalid debugger answer") {
			return nil, ctx.Err()
		}
		validationAttempts++
		if jsonErr != nil {
			prompt = "Your previous answer was not the required debugger JSON object: " + jsonErr.Error() + ". Return exactly one JSON object now."
		} else {
			prompt = "Your previous diagnosis was rejected: " + validationErr.Error() +
				". Re-read the observed trace evidence and fix or verify the crash as required, then return exactly one corrected JSON object."
		}
	}
}

// confirmDebuggerFix requires a verified fix before a debugger pass may end.
// Observed EDR prevention (already matched against real prevention findings)
// ends the pass because the debugger cannot attempt evasion. When C2
// verification is configured with a pinned agent UUID, the expected agent must
// be online on a fresh host poll.
func (c *coordinator) confirmDebuggerFix(ctx context.Context, diag *debugDiagnosis) error {
	e := c.e
	if diag == nil {
		return fmt.Errorf("%w: debugger answer is missing", errDebuggerFixUnverified)
	}
	if !diag.SourceFixRequired && diag.DebuggerEvidence != nil && diag.DebuggerEvidence.Kind == debuggerEvidenceEDR {
		return nil
	}
	if !e.verifyEnabled() {
		return nil
	}
	uuid := strings.TrimSpace(e.expectedAgentUUID)
	if uuid == "" {
		return nil
	}
	if !diag.SourceFixRequired && !diag.AgentOnlineAfter {
		return fmt.Errorf("%w: no source fix was applied and the expected beacon is still offline; diagnose why the expected agent UUID never checks in, apply a real fix through the editor, verify with DebugRun, and confirm AgentStatus reports online", errDebuggerFixUnverified)
	}
	status, err := e.cfg.Verify.AgentStatus(ctx, uuid)
	if err != nil {
		diag.AgentOnlineAfter = false
		return fmt.Errorf("%w: poll AgentStatus for %s: %v", errDebuggerFixUnverified, uuid, err)
	}
	if status == nil || !status.Online {
		diag.AgentOnlineAfter = false
		return fmt.Errorf("%w: expected agent UUID %s is still offline; keep debugging until AgentStatus reports online", errDebuggerFixUnverified, uuid)
	}
	if e.platform() == platformWindows {
		probeCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		if _, modErr := e.cfg.Verify.RunVerifyCommand(probeCtx, uuid, VerifyCommand{Kind: model.VerifyKindModule, Name: DefaultVerifyModule}); modErr != nil {
			diag.AgentOnlineAfter = false
			return fmt.Errorf("%w: expected agent UUID %s is online but verification module %s failed (%v); fix the runtime/module execution failure and verify RunModule(%s) succeeds",
				errDebuggerFixUnverified, uuid, DefaultVerifyModule, modErr, DefaultVerifyModule)
		}
	}
	diag.AgentOnlineAfter = true
	return nil
}

func (c *coordinator) logDebuggerContinuation(validationErr error, budgetLimited bool, attempt int) {
	reason := "fix is not verified"
	if budgetLimited {
		reason = "budget checkpoint reached before a verified fix"
	}
	c.e.logClass(logging.ClassWarning, "debugger must continue (%d/%d): %s (%v)", attempt, maxDebugContinuations, reason, validationErr)
}

func (c *coordinator) debuggerContinuationPrompt(validationErr error, budgetLimited, pureBudgetCheckpoint bool) string {
	var b strings.Builder
	b.WriteString("Your work is not finished. ")
	if budgetLimited {
		b.WriteString("The previous turn/time checkpoint elapsed before the fix was verified. The session continues with a fresh window; do not wrap up. ")
	}
	if !pureBudgetCheckpoint && validationErr != nil {
		b.WriteString("Diagnosis rejected: ")
		b.WriteString(validationErr.Error())
		b.WriteString(".\n")
	} else {
		b.WriteByte('\n')
	}
	b.WriteString("Continue working inside this session until the expected agent UUID checks in (AgentStatus online) after a verified fix. If the payload process survives or exits without checking in, verify guest DNS resolution and TCP/TLS reachability to the C2 port before changing more loader source.\n")
	b.WriteString("Do not return cause-only or offline-only JSON. Return the debugger JSON object only after the beacon checks in.")
	return b.String()
}

// sanitizeCandidateDiagnosis strips any debug-assisted check-in from a
// candidate debugger pass and forgets the pinned agent UUID if the debugger
// relaunched a payload under it, preventing a debug-only check-in from
// contaminating later execution verification.
func (c *coordinator) SanitizeCandidateDiagnosis(ctx context.Context, diag *debugDiagnosis) {
	e := c.e
	uuid := strings.TrimSpace(e.expectedAgentUUID)
	contaminated := diag.AgentOnlineAfter
	if !contaminated && e.cfg.Verify != nil && uuid != "" {
		if status, err := e.cfg.Verify.AgentStatus(ctx, uuid); err == nil && status != nil && status.Online {
			contaminated = true
		}
	}
	diag.AgentOnlineAfter = false
	if !contaminated {
		return
	}
	e.markActiveAgentUsed()
	if uuid != "" {
		e.logClass(logging.ClassWarning, "candidate debugger checked in pinned agent %s; forgetting contaminated identity", uuid)
		if err := e.forgetAgent(ctx, uuid); err != nil {
			e.logClass(logging.ClassWarning, "candidate debugger cleanup: forget %s: %v", uuid, err)
			e.audit("cleanup_agent_denied", uuid, err.Error())
		} else {
			e.audit("cleanup_agent", uuid, "candidate debugger contamination")
		}
	}
}

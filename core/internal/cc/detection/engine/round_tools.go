package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/rounds"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
)

// toolFailure turns an internal error into a bounded tool failure.
func toolFailure(err error) tool.Result {
	return tool.Errorf(model.ClipUTF8(sanitize.SanitizeOneLine(err.Error()), 2000))
}

// roundView is the bounded table a planner decides from.
type roundView struct {
	Round            int             `json:"round"`
	Band             float64         `json:"band"`
	Sigma            float64         `json:"sigma"`
	ChampionCommit   string          `json:"champion_commit"`
	ChampionScore    float64         `json:"champion_score"`
	ChampionMeasured bool            `json:"champion_measured"`
	Candidates       []candidateView `json:"candidates"`
}

type candidateView struct {
	ID          int64    `json:"id"`
	Name        string   `json:"name"`
	Traits      []string `json:"traits"`
	ScoreModel  string   `json:"score_model,omitempty"`
	Score       float64  `json:"score"`
	MemoryScore float64  `json:"memory_score,omitempty"`
	NoScore     int      `json:"no_score,omitempty"`
	Low         float64  `json:"low"`
	High        float64  `json:"high"`
	Scans       int      `json:"scans"`
	Verdict     string   `json:"verdict"`
	Execution   string   `json:"execution,omitempty"`
	Runtime     string   `json:"runtime,omitempty"`
	State       string   `json:"state,omitempty"`
	Reason      string   `json:"reason,omitempty"`
	Findings    []string `json:"findings,omitempty"`
	Verified    bool     `json:"verified,omitempty"`
	Conflict    []string `json:"conflict,omitempty"`
}

// candidateScoreLabel names the comparable classifier result and separates
// the runs that blocked or executed without one.
func candidateScoreLabel(candidate candidateView) string {
	if candidate.Scans == 0 {
		if candidate.NoScore > 0 {
			return fmt.Sprintf("unmeasured (%d no verdict)", candidate.NoScore)
		}
		return "unmeasured"
	}
	if candidate.NoScore > 0 {
		return fmt.Sprintf("%.3f (%d no verdict)", candidate.Score, candidate.NoScore)
	}
	return fmt.Sprintf("%.3f", candidate.Score)
}

func roundViewOf(result model.RoundResult) roundView {
	view := roundView{
		Round:            result.Round,
		Band:             result.Band,
		Sigma:            result.Sigma,
		ChampionCommit:   result.Champion.CommitSHA,
		ChampionScore:    result.Champion.Score,
		ChampionMeasured: result.Champion.Measured,
	}
	for _, candidate := range result.Candidates {
		item := candidateView{
			ID:          candidate.Candidate.ID,
			Name:        candidate.Candidate.Name,
			Traits:      candidate.Candidate.TraitNames,
			ScoreModel:  candidate.ScoreModel,
			Score:       candidate.Summary.Median,
			MemoryScore: candidate.MemoryScore,
			NoScore:     candidate.Summary.NoScore,
			Low:         candidate.Summary.Min,
			High:        candidate.Summary.Max,
			Scans:       candidate.Summary.N,
			Verdict:     string(candidate.Verdict),
			Execution:   candidate.Execution,
			Runtime:     candidate.RuntimeSummary,
			State:       candidate.Candidate.State,
			Reason:      candidate.Candidate.Reason,
			Findings:    append([]string(nil), candidate.Findings...),
			Verified:    candidate.Verified,
		}
		for _, conflict := range candidate.Conflicts {
			item.Conflict = append(item.Conflict, conflict.String())
		}
		view.Candidates = append(view.Candidates, item)
	}
	return view
}

// roundEvaluateTool records the editor's declared traits, measures every
// planned candidate, and returns the table for the planner's decision.
func (e *evolver) roundEvaluateTool() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: model.ToolRoundEvaluate,
		Description: "Measure one round of detection candidates. Edit any configured writable source root (the payload module, agent source root, or producer root) once, then declare each " +
			"technique as a trait with the exact files it owns (one writable source root per trait; link cross-root dependencies with requires). Every changed file must belong to exactly one trait. " +
			"The host validates the declared traits, preflights the edited live source build (a build failure reverts the live source to the champion and ends this editor session without consuming the round), " +
			"then commits each trait separately in its owning source root, composes the single traits and their pairs, builds and detonates " +
			"each candidate, and returns the score table. For a build-option-only or single unsplit external-source round, call " +
			"RoundEvaluate with no traits and no candidates; the host measures one build-options or external-source candidate against the champion. " +
			"Then return your result; the planner decides which candidate becomes the champion with RoundDecision.",
		Prompt: "Evaluate the round you prepared.",
		Schema: roundEvaluateSchema(),
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: e.roundEvaluateRun,
	})
}

func roundEvaluateSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"traits": map[string]any{
				"type": "array",
				"items": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"name":         map[string]any{"type": "string", "description": "Short lowercase slug naming one technique."},
						"kind":         map[string]any{"type": "string", "enum": []string{model.TraitKindSourcePatch}, "description": "Trait kind; only source-patch traits are implemented."},
						"files":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Files this trait changes (exact absolute paths inside a writable source root, root-prefixed <root>/<rel>, or root-relative paths). All files in one trait must belong to the same writable source root."},
						"effect_class": map[string]any{"type": "string", "enum": []string{model.TraitEffectDetection, model.TraitEffectHygiene}, "description": "detection when it targets a detection finding, hygiene when it only removes static noise."},
						"requires":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Other traits that must be in the same candidate for this trait to take effect, such as the trait that adds its call site. Generated candidates that omit a prerequisite are skipped."},
						"note":         map[string]any{"type": "string", "description": "The actionable recipe: the rule or finding it targets and the implementation detail."},
					},
					"required": []string{"name", "files"},
				},
				"description": "One entry per technique across any writable source root (payload module, agent source root, or producer). Files must be disjoint across traits; an unassigned change is rejected. Omit when measuring a build-option-only or single unsplit external-source round.",
			},
			"candidates": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"description": "Optional trait sets to measure. Omit for every single trait and every pair. Omit or pass empty sets for a build-option-only or traitless external-source round.",
			},
			"note":       map[string]any{"type": "string", "description": "One falsifiable prediction for this round."},
			"prediction": map[string]any{"type": "string", "description": "The observable that would prove or disprove the round."},
		},
	}
}

type roundEvaluateArgs struct {
	Traits     []rounds.TraitSpec `json:"traits"`
	Candidates [][]string         `json:"candidates"`
	Note       string             `json:"note"`
	Prediction string             `json:"prediction"`
}

func (e *evolver) roundEvaluateRun(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
	if e.sessionCycles.Load() >= 1 {
		return tool.Errorf("one RoundEvaluate per plan; return your result and let the planner decide"), nil
	}
	var args roundEvaluateArgs
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &args); err != nil {
			msg := fmt.Sprintf("invalid %s arguments: %v", model.ToolRoundEvaluate, err)
			e.setEvaluateRejection(msg, false)
			return tool.Errorf(msg), nil
		}
	}
	args.Traits = e.normalizeTraitFiles(args.Traits)
	if failure, ok := e.validateRoundEvaluate(ctx, args); !ok {
		return failure, nil
	}
	res, err := e.executeRoundEvaluate(ctx, args)
	if err == nil && res.IsError {
		_, undecided, _ := e.hasUndecidedRound(ctx)
		blocked := undecided ||
			(e.cfg.Iterations > 0 && e.usedRounds() >= e.cfg.Iterations) ||
			strings.Contains(res.Flatten(), ErrRoundBudgetExhausted.Error())
		e.setEvaluateRejection(res.Flatten(), blocked)
	}
	return res, err
}

// normalizeTraitFiles maps exact absolute file paths inside any configured
// writable source root to canonical root-relative paths (bare rel for the
// primary payload module, and "<root>/<rel>" for other writable roots such as
// c_agent or a producer) so editors using absolute paths in edit tools can
// pass those same paths when declaring traits.
func (e *evolver) normalizeTraitFiles(specs []rounds.TraitSpec) []rounds.TraitSpec {
	if len(specs) == 0 || e.roots == nil {
		return specs
	}
	primary, err := e.roots.Pick(e.cfg.Module)
	if err != nil {
		return specs
	}
	out := append([]rounds.TraitSpec(nil), specs...)
	for i := range out {
		files := append([]string(nil), out[i].Files...)
		for j, raw := range files {
			trimmed := strings.TrimSpace(raw)
			if !filepath.IsAbs(trimmed) {
				continue
			}
			root, rel, resErr := e.roots.ResolveWritableAbs(trimmed)
			if resErr != nil {
				continue
			}
			if root.Name == primary.Name {
				files[j] = rel
			} else {
				files[j] = root.Name + "/" + rel
			}
		}
		out[i].Files = files
	}
	return out
}

func (e *evolver) validateTraitFilePaths(specs []rounds.TraitSpec) error {
	if len(specs) == 0 || e.roots == nil {
		return nil
	}
	for _, spec := range specs {
		name := strings.TrimSpace(spec.Name)
		for _, raw := range spec.Files {
			trimmed := strings.TrimSpace(raw)
			if !filepath.IsAbs(trimmed) {
				continue
			}
			if _, _, err := e.roots.ResolveWritableAbs(trimmed); err != nil {
				return fmt.Errorf("trait %q file %q: %w", name, trimmed, err)
			}
		}
	}
	return nil
}

// validateRoundEvaluate rejects an unmeasurable request before the round starts.
func (e *evolver) validateRoundEvaluate(ctx context.Context, args roundEvaluateArgs) (tool.Result, bool) {
	var narrative strings.Builder
	narrative.WriteString(args.Note)
	narrative.WriteByte('\n')
	narrative.WriteString(args.Prediction)
	for _, trait := range args.Traits {
		narrative.WriteByte('\n')
		narrative.WriteString(trait.Note)
	}
	if err := e.validateNarrativeRuleClaims(ctx, narrative.String()); err != nil {
		e.setEvaluateRejection(err.Error(), false)
		return toolFailure(err), false
	}
	if len(args.Candidates) > model.MaxPlannedCandidates {
		msg := fmt.Sprintf("candidate list has %d entries; the maximum is %d", len(args.Candidates), model.MaxPlannedCandidates)
		e.setEvaluateRejection(msg, false)
		return tool.Errorf(msg), false
	}

	if len(args.Traits) == 0 {
		for _, set := range args.Candidates {
			if len(set) > 0 {
				msg := "no source traits were declared; omit candidates or pass empty candidate sets when measuring a build-option or external-source change"
				e.setEvaluateRejection(msg, false)
				return tool.Errorf(msg), false
			}
		}
		if err := e.validateOptionOnlyRound(ctx); err != nil {
			e.setEvaluateRejection(err.Error(), false)
			return toolFailure(err), false
		}
	} else {
		if err := e.validateTraitFilePaths(args.Traits); err != nil {
			e.setEvaluateRejection(err.Error(), false)
			return toolFailure(err), false
		}
		if err := rounds.ValidateTraitSpecs(args.Traits); err != nil {
			e.setEvaluateRejection(err.Error(), false)
			return toolFailure(err), false
		}
		for _, set := range args.Candidates {
			if err := model.ValidateTraitSet(set); err != nil {
				e.setEvaluateRejection(err.Error(), false)
				return toolFailure(err), false
			}
		}
	}
	if e.cfg.Iterations > 0 && e.usedRounds() >= e.cfg.Iterations {
		e.setEvaluateRejection(ErrRoundBudgetExhausted.Error(), true)
		return toolFailure(ErrRoundBudgetExhausted), false
	}
	pending, ok, err := e.hasUndecidedRound(ctx)
	if err != nil {
		e.setEvaluateRejection(err.Error(), false)
		return toolFailure(err), false
	}
	if ok {
		msg := fmt.Sprintf("round %d was measured but never decided; return your result so the planner can call %s first", pending, model.ToolRoundDecision)
		e.setEvaluateRejection(msg, true)
		return tool.Errorf(msg), false
	}
	return tool.Result{}, true
}

// hasExternalCrashFixChange reports whether this round fixes a crash outside
// the payload module tree (for example c_agent edits, a rebuilt beacon or
// producer shellcode, or toggling smw for a PICO rebuild).
func (e *evolver) hasExternalCrashFixChange() bool {
	switch strings.ToLower(strings.TrimSpace(e.currentRoundMechanism())) {
	case "agent", "producer":
		return true
	}
	return e.agentSourceDirty.Load() || e.sessionPayloadUpdated.Load() || e.agentSpoofStale()
}

func (e *evolver) writableTraitRoots(primary model.SourceRoot) ([]model.SourceRoot, map[string]string, error) {
	roots := []model.SourceRoot{primary}
	bases := map[string]string{}
	if e == nil || e.roots == nil {
		return roots, bases, nil
	}
	for _, name := range e.roots.Names {
		other := e.roots.Roots[name]
		if !other.Writable || other.Name == primary.Name {
			continue
		}
		roots = append(roots, other)
		if e.git != nil {
			sha, ok, err := e.ensureForeignChampionRef(other)
			if err != nil {
				return nil, nil, err
			}
			if ok {
				bases[other.Name] = sha
			}
		}
	}
	return roots, bases, nil
}

// validateLiveTraitsBeforeBuild rejects invalid, read-only, or unassigned
// trait declarations before executeRoundEvaluate spends a payload build.
func (e *evolver) validateLiveTraitsBeforeBuild(ctx context.Context, args roundEvaluateArgs) (tool.Result, bool) {
	if len(args.Traits) == 0 || e.git == nil || e.roots == nil {
		return tool.Result{}, true
	}
	primary, err := e.roots.Pick(e.cfg.Module)
	if err != nil {
		return tool.Result{}, true
	}
	var champion model.ChampionState
	if e.db != nil {
		if stored, ok, dbErr := e.db.Champion(ctx, e.roundLoopID()); dbErr == nil && ok {
			champion = stored
		}
	}
	baseSHA := strings.TrimSpace(champion.CommitSHA)
	if baseSHA == "" {
		head, headErr := e.git.ResolveCommit(primary, "HEAD")
		if headErr != nil {
			return tool.Result{}, true
		}
		baseSHA = head.String()
	}
	writableRoots, bases, err := e.writableTraitRoots(primary)
	if err != nil {
		return toolFailure(err), false
	}
	bases[primary.Name] = baseSHA
	specs := applyChampionRequires(champion, args.Traits)
	extraction := rounds.TraitExtraction{
		Rec:          e.git,
		Root:         primary,
		Roots:        writableRoots,
		BaseSHAs:     bases,
		Store:        e.db,
		LoopID:       e.roundLoopID(),
		BaseSHA:      baseSHA,
		LiveDir:      e.cfg.ModuleDir,
		StoreRoot:    e.cfg.StoreRoot,
		BuildOptions: e.buildOptionsSnapshot(),
		RootHint:     func(rel string) string { return e.foreignRootFor(primary, rel) },
	}
	if err := extraction.ValidateLive(ctx, specs); err != nil {
		return toolFailure(err), false
	}
	return tool.Result{}, true
}

func (e *evolver) executeRoundEvaluate(ctx context.Context, args roundEvaluateArgs) (tool.Result, error) {
	if failure, ok := e.validateLiveTraitsBeforeBuild(ctx, args); !ok {
		return failure, nil
	}
	// Preflight the edited live source before allocating a round. A build
	// failure reverts the live source and ends the editor session so a fresh
	// attempt starts from the champion instead of grinding on a broken tree.
	if _, err := e.buildPayload(ctx); err != nil {
		buildErr := fmt.Errorf("%w: preflight build failed before the round was allocated; fix the source and call %s again (this call did not consume the round): %v",
			model.ErrBuildFailed, model.ToolRoundEvaluate, err)
		if ctx.Err() == nil && e.abortEditorBuild(ctx, buildErr) {
			buildErr = fmt.Errorf("%w; the host restored the live source from the champion and ended this editor session", buildErr)
		}
		return toolFailure(buildErr), nil
	}
	round, err := e.db.NextRound(ctx, e.roundLoopID())
	if err != nil {
		return toolFailure(err), nil
	}
	engine, err := e.roundEngine(round)
	if err != nil {
		return toolFailure(err), nil
	}
	engine.Note = analysis.Clip(args.Note+" "+args.Prediction, 600)
	champion, err := e.ensureChampion(ctx, engine)
	if err != nil {
		return toolFailure(err), nil
	}
	champion, err = e.backfillChampionRequires(ctx, champion)
	if err != nil {
		return toolFailure(err), nil
	}
	planned, failure, ok := e.prepareRoundCandidates(ctx, round, engine.Root, champion, args)
	if !ok {
		return failure, nil
	}
	planned, err = e.memory().FilterKnownBadCandidates(ctx, planned, len(args.Candidates) == 0)
	if err != nil {
		return toolFailure(err), nil
	}
	if e.dynamicEnabled() {
		if _, err := e.waitSandbox(ctx); err != nil {
			return toolFailure(err), nil
		}
	}
	guard := e.snapshotRoundState(engine.Root, champion)
	roundCompleted := false
	defer func() {
		if roundCompleted {
			e.restoreRoundOptions(guard)
			discardForeignRoots(guard.foreign)
			return
		}
		e.restoreRoundState(guard)
	}()
	e.pinRoundBuildIdentity(planned)
	result, err := engine.Run(ctx, champion, planned)
	if err != nil {
		return toolFailure(err), nil
	}
	if len(args.Traits) == 0 {
		if _, err := e.recordRoundForeignCommits(ctx, round, engine.Root); err != nil {
			return toolFailure(err), nil
		}
	} else {
		e.clearRoundForeignCommits(round, engine.Root)
	}
	roundCompleted = true
	return e.roundEvaluateResult(ctx, result)
}

func (e *evolver) prepareRoundCandidates(ctx context.Context, round int, root model.SourceRoot, champion model.ChampionState, args roundEvaluateArgs) ([]model.PlannedCandidate, tool.Result, bool) {
	if len(args.Traits) == 0 {
		if requires := model.PruneRequires(champion.Requires, champion.Traits); len(requires) > 0 {
			return nil, tool.Errorf("traitless round cannot omit the champion's execution prerequisite traits (" + strings.Join(requires, ", ") + "); include them as source traits in this round"), false
		}
		extraction := rounds.TraitExtraction{
			Rec: e.git, Root: root, Store: e.db, LoopID: e.roundLoopID(),
			Round: round, BaseSHA: champion.CommitSHA, LiveDir: e.cfg.ModuleDir,
			StoreRoot: e.cfg.StoreRoot,
		}
		if _, err := extraction.DeclaredChangedFiles(ctx, nil); err != nil {
			return nil, toolFailure(err), false
		}
		name := model.BuildOptionsCandidateName
		buildChanged := !model.OptionsEqual(champion.BuildOptions, e.buildOptionsSnapshot())
		producerChanged := !model.OptionsEqual(champion.ProducerOptions, e.activeProducerOptions())
		if e.hasSessionForeignChange(ctx, root) || (e.sessionPayloadUpdated.Load() && !buildChanged && !producerChanged) {
			name = model.ExternalSourceCandidateName
		}
		return []model.PlannedCandidate{{Name: name}}, tool.Result{}, true
	}
	args.Traits = applyChampionRequires(champion, args.Traits)
	traits, err := e.extractRoundTraits(ctx, round, root, champion, args.Traits)
	if err != nil {
		return nil, toolFailure(err), false
	}
	return planRoundEvaluateCandidates(traits, args.Traits, args.Candidates)
}

// applyChampionRequires makes each declared trait require the champion's
// execution prerequisites. The editor must then include those traits; a
// runtime fix alone fails validation instead of being measured while blocked.
func applyChampionRequires(champion model.ChampionState, specs []rounds.TraitSpec) []rounds.TraitSpec {
	required := model.PruneRequires(champion.Requires, champion.Traits)
	if len(required) == 0 {
		return specs
	}
	out := append([]rounds.TraitSpec(nil), specs...)
	for i := range out {
		out[i].Requires = append([]string(nil), out[i].Requires...)
		name := strings.TrimSpace(out[i].Name)
		for _, req := range required {
			if req != name {
				out[i].Requires = analysis.AppendUnique(out[i].Requires, req)
			}
		}
	}
	return out
}

func (e *evolver) extractRoundTraits(ctx context.Context, round int, root model.SourceRoot, champion model.ChampionState, specs []rounds.TraitSpec) ([]model.Trait, error) {
	writableRoots, bases, err := e.writableTraitRoots(root)
	if err != nil {
		return nil, err
	}
	bases[root.Name] = champion.CommitSHA
	return (rounds.TraitExtraction{
		Rec: e.git, Root: root, Roots: writableRoots, BaseSHAs: bases,
		Store: e.db, LoopID: e.roundLoopID(),
		Round: round, BaseSHA: champion.CommitSHA, LiveDir: e.cfg.ModuleDir,
		StoreRoot:    e.cfg.StoreRoot,
		BuildOptions: e.buildOptionsSnapshot(),
		RootHint:     func(rel string) string { return e.foreignRootFor(root, rel) },
	}).Extract(ctx, specs)
}

func planRoundEvaluateCandidates(traits []model.Trait, specs []rounds.TraitSpec, requested [][]string) ([]model.PlannedCandidate, tool.Result, bool) {
	requires := traitRequirements(specs)
	generated := len(requested) == 0
	planned := roundCandidatePlans(traits, requested)
	if generated {
		planned = appendRequiredTuplePlans(traits, planned, requires)
	}
	valid := make([]model.PlannedCandidate, 0, len(planned))
	for _, plan := range planned {
		for _, name := range plan.Traits {
			if _, ok := rounds.TraitByName(traits, name); !ok {
				return nil, tool.Errorf(fmt.Sprintf("candidate names trait %q, which this round did not declare", name)), false
			}
		}
		trait, required, missing := missingTraitRequirement(plan.Traits, requires)
		if !missing {
			valid = append(valid, plan)
			continue
		}
		if generated {
			continue
		}
		return nil, tool.Errorf(fmt.Sprintf("candidate %q: trait %q requires %q; add it to the candidate", plan.Name, trait, required)), false
	}
	if len(valid) == 0 {
		return nil, tool.Errorf("no generated candidate satisfies the declared trait prerequisites; name candidates explicitly with their prerequisites"), false
	}
	return valid, tool.Result{}, true
}

// appendRequiredTuplePlans adds prerequisite-closed tuples when generated
// singles and pairs are too small to satisfy multi-trait prerequisites.
func appendRequiredTuplePlans(traits []model.Trait, planned []model.PlannedCandidate, requires map[string][]string) []model.PlannedCandidate {
	if len(requires) == 0 {
		return planned
	}
	seen := make(map[string]struct{}, len(planned))
	for _, plan := range planned {
		seen[model.TraitSetKey(plan.Traits)] = struct{}{}
	}
	baseCount := len(planned)
	for i := 0; i < baseCount; i++ {
		closed := closeTraitRequirements(traits, planned[i].Traits, requires)
		if len(closed) <= len(planned[i].Traits) || len(closed) > model.MaxTraitsPerCandidate {
			continue
		}
		key := model.TraitSetKey(closed)
		if _, dup := seen[key]; dup {
			continue
		}
		if len(planned) >= model.MaxPlannedCandidates {
			break
		}
		seen[key] = struct{}{}
		planned = append(planned, model.PlannedCandidate{Name: strings.Join(closed, "+"), Traits: closed})
	}
	return planned
}

func closeTraitRequirements(traits []model.Trait, seed []string, requires map[string][]string) []string {
	needed := make(map[string]struct{}, len(seed))
	queue := make([]string, 0, len(seed))
	for _, name := range seed {
		if _, ok := needed[name]; !ok {
			needed[name] = struct{}{}
			queue = append(queue, name)
		}
	}
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		for _, req := range requires[name] {
			if _, ok := needed[req]; !ok {
				needed[req] = struct{}{}
				queue = append(queue, req)
			}
		}
	}
	ordered := make([]string, 0, len(needed))
	for _, trait := range traits {
		if _, ok := needed[trait.Name]; ok {
			ordered = append(ordered, trait.Name)
		}
	}
	return ordered
}

func roundCandidatePlans(traits []model.Trait, requested [][]string) []model.PlannedCandidate {
	if len(requested) == 0 {
		return rounds.PlanRoundCandidates(traits)
	}
	seen := make(map[string]struct{}, len(requested))
	planned := make([]model.PlannedCandidate, 0, len(requested))
	for _, set := range requested {
		key := model.TraitSetKey(set)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		planned = append(planned, model.PlannedCandidate{Name: strings.Join(set, "+"), Traits: set})
	}
	return planned
}

func traitRequirements(specs []rounds.TraitSpec) map[string][]string {
	out := make(map[string][]string, len(specs))
	for _, spec := range specs {
		name := strings.TrimSpace(spec.Name)
		for _, required := range spec.Requires {
			if required = strings.TrimSpace(required); required != "" {
				out[name] = analysis.AppendUnique(out[name], required)
			}
		}
	}
	return out
}

func missingTraitRequirement(names []string, requires map[string][]string) (string, string, bool) {
	present := make(map[string]struct{}, len(names))
	for _, name := range names {
		present[name] = struct{}{}
	}
	for _, name := range names {
		for _, required := range requires[name] {
			if _, ok := present[required]; !ok {
				return name, required, true
			}
		}
	}
	return "", "", false
}

// pinRoundBuildIdentity pins the build identity every candidate in this round
// shares, so the design key names the artifact and not just the tree.
func (e *evolver) pinRoundBuildIdentity(planned []model.PlannedCandidate) {
	identity := model.PlannedCandidate{
		BuildOptions: e.buildOptionsSnapshot(), ProducerOptions: e.activeProducerOptions(),
		AgentType: e.cfg.AgentType,
	}
	for i := range planned {
		planned[i].BuildOptions = identity.BuildOptions
		planned[i].ProducerOptions = identity.ProducerOptions
		planned[i].AgentType = identity.AgentType
	}
}

func (e *evolver) roundEvaluateResult(ctx context.Context, result model.RoundResult) (tool.Result, error) {
	if err := e.restoreLiveChampion(ctx); err != nil {
		e.logClass(logging.ClassError, "restore champion after round: %v", err)
	}
	if strings.EqualFold(e.cfg.DebuggerPolicy, debuggerPolicyCandidate) {
		e.setDebugTargets(rounds.OfflineDebugTargets(result))
	} else {
		e.setDebugTargets(nil)
	}
	e.iter.Add(1)
	e.sessionCycles.Add(1)
	e.clearEvaluateRejection()
	view := roundViewOf(result)
	data, err := json.Marshal(view)
	if err != nil {
		return toolFailure(err), nil
	}
	return tool.Text(string(data)), nil
}

// roundDecisionTool applies the planner's keep/drop decision to the champion.
func (e *evolver) roundDecisionTool() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: model.ToolRoundDecision,
		Description: "Apply the decision for the last measured round. Pass the candidate id that becomes the champion " +
			"(0 keeps the current one), and list which traits survive and which do not. The host moves the champion " +
			"commit on every writable source root the chosen candidate modifies and makes the live source match it. " +
			"A build-options or external-source candidate keeps the payload commit and updates the champion's options or non-payload source roots.",
		Prompt: "Decide the round.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"champion":  map[string]any{"type": "integer", "description": "Candidate id from the round table; 0 keeps the current champion."},
				"keep":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Traits in the chosen candidate that survive."},
				"drop":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Traits that did not help and must not be carried."},
				"rationale": map[string]any{"type": "string", "description": "Why this candidate, citing the measured numbers."},
			},
			"required": []string{"champion"},
		},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var args struct {
				Champion  int64    `json:"champion"`
				Keep      []string `json:"keep"`
				Drop      []string `json:"drop"`
				Rationale string   `json:"rationale"`
			}
			_ = json.Unmarshal(raw, &args)
			if len(args.Keep) > model.MaxDecisionTraits || len(args.Drop) > model.MaxDecisionTraits {
				return tool.Errorf(fmt.Sprintf("keep/drop lists are limited to %d traits", model.MaxDecisionTraits)), nil
			}
			round, ok, err := e.db.UndecidedRound(ctx, e.roundLoopID())
			if err != nil {
				return toolFailure(err), nil
			}
			if !ok {
				rounds, listErr := e.db.Rounds(ctx, e.roundLoopID())
				if listErr != nil {
					return toolFailure(listErr), nil
				}
				if len(rounds) == 0 {
					return tool.Errorf("no measured round is awaiting a decision"), nil
				}
				champion, found, champErr := e.db.Champion(ctx, e.roundLoopID())
				if champErr != nil {
					return toolFailure(champErr), nil
				}
				if !found {
					return tool.Errorf("no measured round is awaiting a decision"), nil
				}
				note := "the last measured round was already decided; do not call RoundDecision again, plan the next round"
				if e.roundObjectiveMet(ctx) {
					note = "the retained champion is verified with no detection high and no reducible finding; return action=stop with the final JSON now; do not plan another round"
				}
				return e.roundDecisionResult(ctx, champion, false, note), nil
			}
			result, err := e.db.LoadRound(ctx, e.roundLoopID(), round)
			if err != nil {
				return toolFailure(err), nil
			}
			engine, err := e.roundEngine(round)
			if err != nil {
				return toolFailure(err), nil
			}
			state, err := engine.ApplyDecision(ctx, result, model.RoundDecision{
				Champion: args.Champion, Keep: args.Keep, Drop: args.Drop,
				Rationale: analysis.Clip(args.Rationale, 400),
			})
			if err != nil {
				return toolFailure(err), nil
			}
			if strings.TrimSpace(result.Mechanism) == "" {
				result.Mechanism = e.currentRoundMechanism()
			}
			e.memory().RecordTraitOutcomes(ctx, result)
			if args.Champion > 0 && roundCandidateNeedsForeignPromote(result, args.Champion) {
				if _, err := e.promoteRoundForeignRoots(ctx, round, engine.Root); err != nil {
					return tool.Errorf(fmt.Sprintf("decision applied, but promoting foreign source roots failed: %v", err)), nil
				}
			}
			if err := e.restoreLiveChampion(ctx); err != nil {
				return tool.Errorf(fmt.Sprintf("decision applied, but restoring the live source failed: %v", err)), nil
			}
			note := "round decided; do not call RoundDecision again for this round; plan the next round"
			if e.roundObjectiveMet(ctx) {
				note = "round decided; the retained champion is verified with no detection high and no reducible finding; return action=stop with the final JSON now; do not plan another round"
			}
			return e.roundDecisionResult(ctx, state, true, note), nil
		},
	})
}

func (e *evolver) roundDecisionResult(ctx context.Context, state any, applied bool, note string) tool.Result {
	data, err := json.Marshal(state)
	if err != nil {
		return toolFailure(err)
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		return toolFailure(err)
	}
	out["decision_applied"] = applied
	out["already_decided"] = !applied
	out["objective_met"] = e.roundObjectiveMet(ctx)
	out["next_objective"] = e.roundObjective()
	out["note"] = note
	encoded, err := json.Marshal(out)
	if err != nil {
		return toolFailure(err)
	}
	return tool.Text(string(encoded))
}

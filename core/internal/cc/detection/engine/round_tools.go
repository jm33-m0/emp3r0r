package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/knowledge"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/report"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/rounds"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/workspace"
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

// foreignRootFor names another writable source root that holds rel. A round
// composes patches of the payload module only, so an edit in another root
// cannot become a trait and the error says where the file actually lives.
func (e *evolver) foreignRootFor(payload model.SourceRoot, rel string) string {
	if e == nil || e.roots == nil {
		return ""
	}
	if rel == "" || strings.HasPrefix(rel, "../") || filepath.IsAbs(rel) {
		return ""
	}
	for _, name := range e.roots.Names {
		root := e.roots.Roots[name]
		if !root.Writable || root.Name == payload.Name {
			continue
		}
		candidate := rel
		if prefix, rest, ok := strings.Cut(rel, "/"); ok && strings.EqualFold(prefix, name) {
			candidate = rest
		}
		if _, err := os.Stat(filepath.Join(root.Dir, filepath.FromSlash(candidate))); err == nil {
			return name
		}
	}
	return ""
}

// foreignRoot is one writable root a round cannot compose, snapshotted so an
// edit made while preparing the round cannot leak into the next one.
type foreignRoot struct {
	name string
	dir  string
}

// roundStateGuard is the live state a round cannot score: build options,
// producer options, and the source of every writable root other than the
// payload module. A round composes payload-module patches only, so anything
// outside that root is restored when the round ends, measured or not.
type roundStateGuard struct {
	options         map[string]string
	producer        string
	producerOptions map[string]string
	foreign         []foreignRoot
}

// snapshotRoundState captures the unscored state before a round runs.
func (e *evolver) snapshotRoundState(payload model.SourceRoot, champion model.ChampionState) roundStateGuard {
	opts := e.buildOptionsSnapshot()
	prodOpts := e.activeProducerOptions()
	if champion.Measured || champion.Candidate > 0 {
		// Restore to the champion's option set, not the editor's pre-round
		// mutations; otherwise a rejected or unpromoted option change leaks
		// into every later round.
		opts = maps.Clone(champion.BuildOptions)
		prodOpts = maps.Clone(champion.ProducerOptions)
	}
	guard := roundStateGuard{
		options:         opts,
		producer:        e.activeProducer,
		producerOptions: prodOpts,
		foreign:         e.snapshotForeignRoots(payload),
	}
	return guard
}

// snapshotForeignRoots copies every writable root other than the payload
// module before the editor can touch it. RoundEvaluate snapshots late, after
// the editor session has already edited the tree, so the editor wrapper needs
// its own pristine copy to discard unscored edits outside the module.
func (e *evolver) snapshotForeignRoots(payload model.SourceRoot) []foreignRoot {
	if e == nil || e.roots == nil || strings.TrimSpace(e.cfg.StoreRoot) == "" {
		return nil
	}
	var foreign []foreignRoot
	for _, name := range e.roots.Names {
		root := e.roots.Roots[name]
		if !root.Writable || root.Name == payload.Name {
			continue
		}
		if backup, ok := e.snapshotSourceDir(root.Name, root.Dir); ok {
			foreign = append(foreign, backup)
		}
	}
	return foreign
}

func (e *evolver) snapshotSourceDir(name, dir string) (foreignRoot, bool) {
	if e == nil || strings.TrimSpace(e.cfg.StoreRoot) == "" {
		return foreignRoot{}, false
	}
	base := rounds.LoopWorkDir(e.cfg.StoreRoot, e.roundLoopID(), "round-backup")
	if err := os.MkdirAll(base, 0o700); err != nil {
		e.logClass(logging.ClassWarning, "create round backup directory: %v", err)
		return foreignRoot{}, false
	}
	backupDir, err := os.MkdirTemp(base, model.SanitizeName(name)+"-*")
	if err != nil {
		e.logClass(logging.ClassWarning, "create snapshot %s before round: %v", name, err)
		return foreignRoot{}, false
	}
	if err := snapshotSourceFiles(dir, backupDir); err != nil {
		_ = os.RemoveAll(backupDir)
		e.logClass(logging.ClassWarning, "snapshot %s source before round: %v", name, err)
		return foreignRoot{}, false
	}
	return foreignRoot{name: name, dir: backupDir}, true
}

func discardForeignRoots(backups []foreignRoot) {
	for _, backup := range backups {
		_ = os.RemoveAll(backup.dir)
	}
}

func (e *evolver) restoreForeignRoots(foreign []foreignRoot) {
	if e == nil || e.roots == nil {
		return
	}
	for _, backup := range foreign {
		root, err := e.roots.Pick(backup.name)
		if err != nil {
			continue
		}
		beforeHash, _ := workspace.HashSourceDir(root.Dir)
		if err := replaceSourceFiles(backup.dir, root.Dir); err != nil {
			e.logClass(logging.ClassWarning, "restore %s source after round: %v", backup.name, err)
			continue
		}
		afterHash, _ := workspace.HashSourceDir(root.Dir)
		if beforeHash != afterHash {
			e.markForeignRootChanged(root)
		}
		_ = os.RemoveAll(backup.dir)
	}
}

func (e *evolver) restoreRoundOptions(guard roundStateGuard) {
	e.replaceBuildOptions(guard.options)
	if guard.producer != "" {
		e.replaceProducerOptions(guard.producer, guard.producerOptions)
	}
}

// restoreRoundState puts the unscored state back after the round, so the next
// round starts from the champion's build options and producer source.
func (e *evolver) restoreRoundState(guard roundStateGuard) {
	e.restoreRoundOptions(guard)
	e.restoreForeignRoots(guard.foreign)
}

func roundForeignBranch(round int) string {
	return fmt.Sprintf("rounds-foreign/%d", round)
}

func roundCandidateNeedsForeignPromote(result model.RoundResult, candidateID int64) bool {
	for _, candidate := range result.Candidates {
		if candidate.Candidate.ID == candidateID {
			return len(candidate.Candidate.TraitNames) == 0 && !model.IsBaselineCandidate(candidate.Candidate)
		}
	}
	return false
}

// ensureForeignChampionRef pins refs/heads/champion on a non-payload writable
// root before committing round candidates so CommitOnBase moving HEAD cannot
// advance the retained champion reference.
func (e *evolver) ensureForeignChampionRef(root model.SourceRoot) (string, bool, error) {
	if e == nil || e.git == nil {
		return "", false, nil
	}
	if commit, err := e.git.ResolveCommit(root, workspace.ChampionBranch); err == nil {
		return commit.String(), true, nil
	}
	head, err := e.git.ResolveCommit(root, "HEAD")
	if err != nil {
		return "", false, nil
	}
	if err := e.git.MoveRef(root, workspace.ChampionBranch, head.String()); err != nil {
		return "", false, fmt.Errorf("init champion ref (%s): %w", root.Name, err)
	}
	return head.String(), true, nil
}

// hasSessionForeignChange reports whether the current session modified any
// writable root outside the payload module relative to its retained champion.
// When git history is unavailable, it falls back to agentSourceDirty.
func (e *evolver) hasSessionForeignChange(ctx context.Context, primary model.SourceRoot) bool {
	if e == nil {
		return false
	}
	if e.git != nil && e.roots != nil && strings.TrimSpace(e.cfg.StoreRoot) != "" {
		return e.hasForeignRootChanges(ctx, primary)
	}
	return e.agentSourceDirty.Load()
}

// hasForeignRootChanges reports whether any writable root outside the payload
// module differs from its retained champion commit.
func (e *evolver) hasForeignRootChanges(ctx context.Context, primary model.SourceRoot) bool {
	if e == nil || e.git == nil || e.roots == nil || strings.TrimSpace(e.cfg.StoreRoot) == "" {
		return false
	}
	for _, name := range e.roots.Names {
		other := e.roots.Roots[name]
		if !other.Writable || other.Name == primary.Name {
			continue
		}
		ref := workspace.ChampionBranch
		if _, err := e.git.ResolveCommit(other, ref); err != nil {
			if _, headErr := e.git.ResolveCommit(other, "HEAD"); headErr != nil {
				continue
			}
			ref = "HEAD"
		}
		baselineDir := rounds.LoopWorkDir(e.cfg.StoreRoot, e.roundLoopID(), "foreign-baseline", other.Name)
		err := e.git.MaterializeCommit(ctx, other, ref, baselineDir)
		if err != nil {
			_ = os.RemoveAll(baselineDir)
			continue
		}
		baseHash, err1 := workspace.HashSourceDir(baselineDir)
		_ = os.RemoveAll(baselineDir)
		liveHash, err2 := workspace.HashSourceDir(other.Dir)
		if err1 == nil && err2 == nil && baseHash != liveHash {
			return true
		}
	}
	return false
}

// clearRoundForeignCommits deletes any pre-existing per-round foreign branch
// refs for round so a retried or trait-composed round cannot promote stale refs.
func (e *evolver) clearRoundForeignCommits(round int, primary model.SourceRoot) {
	if e == nil || e.git == nil || e.roots == nil {
		return
	}
	branch := roundForeignBranch(round)
	for _, name := range e.roots.Names {
		other := e.roots.Roots[name]
		if !other.Writable || other.Name == primary.Name {
			continue
		}
		_ = e.git.DeleteRef(other, branch)
	}
}

// recordRoundForeignCommits snapshots every modified writable root outside the
// payload module onto a per-round branch so RoundDecision can promote or
// discard those edits atomically with a traitless round's chosen candidate.
func (e *evolver) recordRoundForeignCommits(ctx context.Context, round int, primary model.SourceRoot) ([]string, error) {
	if e == nil || e.git == nil || e.roots == nil {
		return nil, nil
	}
	branch := roundForeignBranch(round)
	var (
		recorded      []string
		recordedRoots []model.SourceRoot
	)
	rollback := func() {
		for _, rt := range recordedRoots {
			_ = e.git.DeleteRef(rt, branch)
		}
	}
	for _, name := range e.roots.Names {
		other := e.roots.Roots[name]
		if !other.Writable || other.Name == primary.Name {
			continue
		}
		otherBase, ok, err := e.ensureForeignChampionRef(other)
		if err != nil {
			rollback()
			return nil, err
		}
		if !ok {
			continue
		}
		msg := fmt.Sprintf("round %d: %s", round, other.Name)
		commit, changed, err := e.git.CommitOnBase(ctx, other, other.Dir, otherBase, msg, false)
		if err != nil {
			rollback()
			return nil, fmt.Errorf("commit round %d (%s): %w", round, other.Name, err)
		}
		if !changed {
			if err := e.git.DeleteRef(other, branch); err != nil {
				rollback()
				return nil, fmt.Errorf("clear stale round %d ref (%s): %w", round, other.Name, err)
			}
			continue
		}
		if err := e.git.MoveRef(other, branch, commit); err != nil {
			rollback()
			return nil, fmt.Errorf("record round %d ref (%s): %w", round, other.Name, err)
		}
		recorded = append(recorded, other.Name)
		recordedRoots = append(recordedRoots, other)
	}
	return recorded, nil
}

// promoteRoundForeignRoots advances refs/heads/champion on every non-payload
// writable root that was modified and measured in a traitless round.
func (e *evolver) promoteRoundForeignRoots(ctx context.Context, round int, primary model.SourceRoot) ([]string, error) {
	if e == nil || e.git == nil || e.roots == nil {
		return nil, nil
	}
	var promoted []string
	branch := roundForeignBranch(round)
	for _, name := range e.roots.Names {
		other := e.roots.Roots[name]
		if !other.Writable || other.Name == primary.Name {
			continue
		}
		commit, err := e.git.ResolveCommit(other, branch)
		if err != nil {
			continue
		}
		if err := e.git.MoveRef(other, workspace.ChampionBranch, commit.String()); err != nil {
			return promoted, fmt.Errorf("promote champion ref (%s): %w", other.Name, err)
		}
		if err := e.git.TagRound(other, round, commit.String()); err != nil {
			return promoted, fmt.Errorf("tag round %d (%s): %w", round, other.Name, err)
		}
		promoted = append(promoted, other.Name)
		e.logClass(logging.ClassEdit, "promoted %s source to champion %s (round %d)", other.Name, model.ShortSHA(commit.String()), round)
	}
	return promoted, nil
}

type roundPlateauState = model.RoundPlateauState

func (e *evolver) roundPlateauState(ctx context.Context) roundPlateauState {
	var st roundPlateauState
	if e == nil || e.db == nil {
		return st
	}
	loopID := e.roundLoopID()
	champion, ok, err := e.db.Champion(ctx, loopID)
	if err == nil && ok {
		st.Champion = champion
		st.HasChampion = true
		st.StaticMLBlocked = champion.Execution == executionBlocked && model.IsEndpointMLScoreModel(champion.ScoreModel)
		st.ChampionThreshold = e.championEvaluationThreshold(ctx, champion)
	}
	rounds, err := e.db.Rounds(ctx, loopID)
	if err != nil {
		return st
	}
	st.MechanismsOnChampion = map[string]int{}
	for i := len(rounds) - 1; i >= 0; i-- {
		rec := rounds[i]
		if rec.Verdict == model.RoundVerdictEvaluated {
			continue
		}
		if rec.Verdict == string(model.CandidateVerdictAccepted) {
			break
		}
		st.RoundsSincePromotion++
		mech := strings.ToLower(strings.TrimSpace(rec.Mechanism))
		if mech != "" {
			st.MechanismsOnChampion[mech]++
			if st.LastMechanism == "" {
				st.LastMechanism = mech
				st.ConsecutiveSameMechanism = 1
			} else if st.LastMechanism == mech && st.ConsecutiveSameMechanism == st.RoundsSincePromotion-1 {
				st.ConsecutiveSameMechanism++
			}
		}
	}
	if e.db.SQL() != nil {
		if st.HasChampion && strings.TrimSpace(champion.CommitSHA) != "" {
			_ = e.db.SQL().QueryRowContext(ctx, `
				SELECT COUNT(*) FROM loop_candidates
				WHERE loop_id = ? AND base_commit = ? AND name = ? AND state = 'evaluated'`,
				loopID, champion.CommitSHA, model.BuildOptionsCandidateName).Scan(&st.OptionRoundsOnChampion)
		}
		_ = e.db.SQL().QueryRowContext(ctx, `
			SELECT COUNT(*) FROM loop_evaluations ev
			JOIN loop_candidates c ON c.id = ev.candidate_id
			WHERE c.loop_id = ? AND ev.verified = 1`, loopID).Scan(&st.VerifiedCount)
	}
	return st
}

// recentRoundsBrief shows only the last few round outcomes, not a trait ledger.
func (e *evolver) recentRoundsBrief(ctx context.Context) string {
	if e == nil || e.db == nil || e.db.SQL() == nil {
		return ""
	}
	rows, err := e.db.SQL().QueryContext(ctx, `
		SELECT r.round, COALESCE(r.mechanism, ''), COALESCE(r.verdict, ''), COALESCE(MIN(ev.ml_score), 0)
		FROM loop_rounds r
		LEFT JOIN loop_candidates c ON c.loop_id = r.loop_id AND c.round = r.round
		LEFT JOIN loop_evaluations ev ON ev.candidate_id = c.id
		WHERE r.loop_id = ?
		GROUP BY r.id
		ORDER BY r.round DESC LIMIT 4`, e.roundLoopID())
	if err != nil {
		return ""
	}
	defer func() { _ = rows.Close() }()
	var lines []string
	for rows.Next() {
		var round int
		var mechanism, verdict string
		var score float64
		if rows.Scan(&round, &mechanism, &verdict, &score) != nil {
			return ""
		}
		line := fmt.Sprintf("- round %d %s: %s", round, model.HeaderOrNone(mechanism), model.HeaderOrNone(verdict))
		if score > 0 {
			line += fmt.Sprintf(" (score %.3f)", score)
		}
		lines = append(lines, line)
	}
	if len(lines) == 0 {
		return ""
	}
	slices.Reverse(lines)
	return "Recent rounds (oldest to newest):\n" + strings.Join(lines, "\n")
}

// plateauBrief summarizes prolonged stalls on the current champion so the
// planner stops cycling incremental tweaks and pivots structurally.
func (e *evolver) plateauBrief(ctx context.Context) string {
	st := e.roundPlateauState(ctx)
	if st.RoundsSincePromotion < model.PlateauWarningRounds || !st.HasChampion {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Plateau status: %d consecutive round(s) since the last champion promotion (%d verified execution(s) in this loop).",
		st.RoundsSincePromotion, st.VerifiedCount)
	if st.Champion.Measured {
		fmt.Fprintf(&b, "\n- Champion %s: score %.3f", model.ShortSHA(st.Champion.CommitSHA), st.Champion.Score)
		if st.ChampionThreshold > 0 {
			fmt.Fprintf(&b, " vs threshold %.3f (gap %+.3f)", st.ChampionThreshold, st.Champion.Score-st.ChampionThreshold)
		}
		fmt.Fprintf(&b, ", execution %s", model.HeaderOrNone(st.Champion.Execution))
		if strings.TrimSpace(st.Champion.ScoreModel) != "" {
			fmt.Fprintf(&b, ", model %s", st.Champion.ScoreModel)
		}
		b.WriteByte('.')
	}
	if len(st.MechanismsOnChampion) > 0 {
		parts := make([]string, 0, len(st.MechanismsOnChampion))
		for _, mech := range slices.Sorted(maps.Keys(st.MechanismsOnChampion)) {
			parts = append(parts, fmt.Sprintf("%s (%d)", mech, st.MechanismsOnChampion[mech]))
		}
		fmt.Fprintf(&b, "\n- Mechanisms tried since last promotion: %s.", strings.Join(parts, ", "))
	}
	if st.StaticMLBlocked {
		b.WriteString("\n- No promotion: change the file shape or structural loading path from observed evidence; runtime-only build changes and cosmetic metadata edits cannot clear a pre-execution verdict. If no new evidence-backed structural lever remains, return action=stop with the residual.")
	} else {
		b.WriteString("\n- No promotion: change the mechanism or structural lever. If no evidence-backed lever remains, return action=stop with the residual.")
	}
	return b.String()
}

// isTechniqueInLiveSource reports whether LoopMemory holds a technique matching
// slug whose recorded winning edit is already present verbatim in the live tree.
func (e *evolver) isTechniqueInLiveSource(ctx context.Context, slug string) (string, bool) {
	if e == nil || e.db == nil || e.db.SQL() == nil || strings.TrimSpace(e.cfg.ModuleDir) == "" {
		return "", false
	}
	slug = knowledge.MemoryTraitSlug(slug)
	if slug == "" {
		return "", false
	}
	rows, err := e.db.SQL().QueryContext(ctx, `
		SELECT id, name FROM loop_memory_techniques
		WHERE lower(name) = ? OR lower(name) = ?
		ORDER BY updated_at DESC LIMIT 8`, "trait|"+slug, slug)
	if err != nil {
		return "", false
	}
	type ref struct {
		id   int64
		name string
	}
	var refs []ref
	for rows.Next() {
		var r ref
		if err := rows.Scan(&r.id, &r.name); err == nil {
			refs = append(refs, r)
		}
	}
	_ = rows.Close()
	for _, r := range refs {
		examples := e.memory().MemoryExamples(ctx, r.id)
		if len(examples) == 0 {
			continue
		}
		if e.memory().MemoryTechniqueAlreadyInLiveSource(model.MemoryTechnique{ID: r.id, Name: r.name, Examples: examples}) {
			files := make([]string, 0, len(examples))
			for _, ex := range examples {
				if ex.File != "" {
					files = analysis.AppendUnique(files, ex.File)
				}
			}
			return strings.Join(files, ", "), true
		}
	}
	return "", false
}

// championBrief names the retained commit, its measured state, and what each
// retained champion trait already implements in the live source.
func (e *evolver) championBrief(ctx context.Context) string {
	champion, ok, err := e.db.Champion(ctx, e.roundLoopID())
	if err != nil || !ok || champion.CommitSHA == "" {
		return ""
	}
	storedByName := map[string]model.Trait{}
	if stored, err := e.db.TraitsInLoop(ctx, e.roundLoopID()); err == nil {
		for _, trait := range stored {
			storedByName[trait.Name] = trait
		}
	}
	traits := champion.Traits
	if len(traits) == 0 {
		// The champion row's own list can lag the trait table: a decision that
		// reloaded the round without the retained row wrote an empty set. The
		// accepted traits are what the commit actually contains.
		for _, trait := range storedByName {
			if trait.Status == model.TraitStatusAccepted {
				traits = append(traits, trait.Name)
			}
		}
		slices.Sort(traits)
	}
	carry := ""
	if len(champion.Carry) > 0 {
		carry = "; carry: " + strings.Join(champion.Carry, ", ")
	}
	if len(champion.Requires) > 0 {
		carry += "; requires: " + strings.Join(champion.Requires, ", ")
	}
	score := fmt.Sprintf("score %.3f", champion.Score)
	if champion.Measured {
		if threshold := e.championEvaluationThreshold(ctx, champion); threshold > 0 {
			score += fmt.Sprintf(" vs threshold %.3f (gap %+.3f)", threshold, champion.Score-threshold)
		}
	}
	if !champion.Measured {
		switch champion.Execution {
		case executionVerified:
			// The payload ran and checked in; no detection verdict means there
			// is no comparable score, not that it never detonated.
			score = "no score (execution verified; no detection verdict)"
		default:
			score = "unmeasured (the retained source has not detonated successfully)"
		}
	}
	meta := ""
	if strings.TrimSpace(champion.ScoreModel) != "" || strings.TrimSpace(champion.Execution) != "" {
		var parts []string
		if strings.TrimSpace(champion.ScoreModel) != "" {
			parts = append(parts, "model "+champion.ScoreModel)
		}
		if strings.TrimSpace(champion.Execution) != "" {
			parts = append(parts, "execution "+champion.Execution)
		}
		meta = " (" + strings.Join(parts, ", ") + ")"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Champion %s %s%s; traits: %s%s\n",
		model.ShortSHA(champion.CommitSHA), score, meta, model.HeaderOrNone(strings.Join(traits, ", ")), carry)
	if len(traits) > 0 {
		var details []string
		for _, name := range traits {
			trait, found := storedByName[name]
			if !found {
				continue
			}
			line := fmt.Sprintf("- `%s`", name)
			if len(trait.Files) > 0 {
				line += " (files: " + strings.Join(trait.Files, ", ") + ")"
			}
			if note := analysis.Clip(sanitize.SanitizeOneLine(trait.Note), 220); note != "" {
				line += ": " + note
			}
			details = append(details, line)
		}
		if len(details) > 0 {
			b.WriteString("Retained champion traits already applied in live source (do not re-propose or re-bundle):\n")
			for _, line := range details {
				b.WriteString(line + "\n")
			}
		}
	}
	return b.String()
}

// roundTableBrief renders the measured round a planner has not decided yet.
func (e *evolver) roundTableBrief(ctx context.Context) string {
	var b strings.Builder
	if e.db == nil {
		return ""
	}
	if round, ok, err := e.db.UndecidedRound(ctx, e.roundLoopID()); err == nil && ok {
		if result, err := e.db.LoadRound(ctx, e.roundLoopID(), round); err == nil {
			view := roundViewOf(result)
			fmt.Fprintf(&b, "Round %d is measured and undecided (band %.3f):\n", view.Round, view.Band)
			for _, candidate := range view.Candidates {
				fmt.Fprintf(&b, "- id=%d %s traits=%s score=%s range=%.3f-%.3f scans=%d verdict=%s execution=%s state=%s\n",
					candidate.ID, model.HeaderOrNone(candidate.Name),
					model.HeaderOrNone(strings.Join(candidate.Traits, "+")),
					candidateScoreLabel(candidate), candidate.Low, candidate.High,
					candidate.Scans, model.HeaderOrNone(candidate.Verdict), model.HeaderOrNone(candidate.Execution),
					model.HeaderOrNone(candidate.State))
				if candidate.Reason != "" {
					fmt.Fprintf(&b, "  reason: %s\n", analysis.Clip(sanitize.SanitizeOneLine(candidate.Reason), 300))
				}
				for _, conflict := range candidate.Conflict {
					fmt.Fprintf(&b, "  conflict: %s\n", conflict)
				}
			}
			b.WriteString("Call model.RoundDecision first: champion=<candidate id, 0 keeps the current one>, keep/drop the traits, then plan the next round.\n")
		}
	}
	b.WriteString(e.championBrief(ctx))
	return b.String()
}

// loopReport renders the final report. A loop that measured rounds gets a round
// report: cycle comparison counts do not exist for it, and scanner coverage
// must be read next to every finding count.
func (e *evolver) loopReport(ctx context.Context, answer map[string]any, edits []model.EditRecord) string {
	if e.db != nil {
		if rounds, err := e.db.Rounds(ctx, e.roundLoopID()); err == nil && len(rounds) > 0 {
			return e.roundsReportBody(ctx, answer, edits)
		}
	}
	return report.RenderLoopReport(answer, edits)
}

// loopSummary renders the executive summary for the same two cases.
func (e *evolver) loopSummary(ctx context.Context, answer map[string]any, edits []model.EditRecord) string {
	if e.db != nil {
		if rounds, err := e.db.Rounds(ctx, e.roundLoopID()); err == nil && len(rounds) > 0 {
			return e.roundsSummaryBody(ctx, answer)
		}
	}
	return report.RenderLoopSummary(answer, edits)
}

// roundsReportBody renders a loop that measured rounds. Unlike the cycle
// report it has no per-cycle finding comparison, so every finding count is
// shown with the scanner coverage it came from; a missing analyzer is reported
// as a gap rather than as a clean result.
func (e *evolver) roundsReportBody(ctx context.Context, answer map[string]any, edits []model.EditRecord) string {
	rounds, err := e.db.Rounds(ctx, e.roundLoopID())
	if err != nil || len(rounds) == 0 {
		return ""
	}
	var b strings.Builder
	writeRoundReportOutcome(&b, answer, roundReportLoopID(answer, e.roundLoopID()))
	report.RenderRuntimeValidation(&b, answer)

	champion, hasChampion, err := e.db.Champion(ctx, e.roundLoopID())
	writeRoundReportChampion(&b, champion, err == nil && hasChampion && champion.CommitSHA != "")

	loadedRounds := e.loadRoundResults(ctx, rounds)
	e.renderRoundDetection(&b, ctx, loadedRounds, champion)
	e.renderWinningEdits(&b, ctx, edits)
	e.renderRoundCoverage(&b, ctx, champion.Candidate)

	writeRoundReportRoundsTable(&b, rounds)
	total, verified, findingLines := e.writeRoundReportCandidatesTable(ctx, &b, loadedRounds)
	writeRoundReportFindingLines(&b, findingLines, total, verified)

	traits, err := e.db.TraitsInLoop(ctx, e.roundLoopID())
	if err == nil {
		writeRoundReportTraits(&b, traits)
	}
	writeRoundReportResiduals(&b, answer)

	report.RenderGitHistory(&b, answer)
	report.RenderModelUsage(&b, answer)
	return b.String()
}

// roundsSummaryBody is the compact round-mode summary. It names scanner
// coverage because the finding counts mean nothing without it.
func (e *evolver) roundsSummaryBody(ctx context.Context, answer map[string]any) string {
	rounds, err := e.db.Rounds(ctx, e.roundLoopID())
	if err != nil || len(rounds) == 0 {
		return ""
	}
	var b strings.Builder
	loopID := report.AnswerString(answer, "loop_id")
	if loopID == "" {
		loopID = e.roundLoopID()
	}
	fmt.Fprintf(&b, "# Detection loop `%s`\n\n", loopID)

	summary := report.AnswerString(answer, "summary")
	if summary == "" {
		summary = "The agent did not return a final summary."
	}
	fmt.Fprintf(&b, "**Outcome (model-reported):** %s\n\n", report.ClipProse(summary, 700))

	total, verified := 0, 0
	for _, round := range rounds {
		result, err := e.db.LoadRound(ctx, e.roundLoopID(), round.Round)
		if err != nil {
			continue
		}
		for _, candidate := range result.Candidates {
			total++
			if candidate.Verified {
				verified++
			}
		}
	}
	champion, hasChampion, err := e.db.Champion(ctx, e.roundLoopID())
	var championEval model.CandidateEvaluation
	if err == nil && hasChampion && champion.Candidate > 0 {
		championEval = e.lastEvaluation(ctx, champion.Candidate)
	}
	coverage := championEval.Coverage
	label := coverageLabel(coverage)

	fmt.Fprintf(&b, "| Run | Value |\n| --- | --- |\n")
	fmt.Fprintf(&b, "| Rounds | %d |\n", len(rounds))
	fmt.Fprintf(&b, "| Candidates | %d |\n", total)
	fmt.Fprintf(&b, "| Verified executions | %d/%d |\n", verified, total)
	if err == nil && hasChampion && champion.CommitSHA != "" {
		fmt.Fprintf(&b, "| Champion | `%s`, %s, execution %s, detection high %s |\n",
			model.ShortSHA(champion.CommitSHA), championScoreLabel(champion),
			model.HeaderOrNone(champion.Execution), yesNoLabel(champion.High))
	}
	if traits := acceptedTraitNames(ctx, e); len(traits) > 0 {
		fmt.Fprintf(&b, "| Winning edits | %s |\n", report.InlineCodeList(traits))
	}
	if analyzer := analyzerFindings(championEval.Findings); len(analyzer) > 0 {
		fmt.Fprintf(&b, "| LitterBox findings | %d recorded |\n", len(analyzer))
	} else {
		fmt.Fprintf(&b, "| LitterBox findings | none recorded (coverage %s) |\n", label)
	}
	if championEval.Model != "" {
		fmt.Fprintf(&b, "| Endpoint verdict | %s |\n", endpointVerdictLabel(championEval))
	} else if err == nil && hasChampion && champion.Execution == executionVerified {
		b.WriteString("| Endpoint verdict | no score recorded (execution verified; no detection verdict) |\n")
	}
	fmt.Fprintf(&b, "| Scanner coverage | %s |\n", label)
	if usage, ok := report.TokenUsageFromAnswer(answer); ok {
		fmt.Fprintf(&b, "| Tokens | %s in / %s out |\n", model.FormatTokenCount(usage.Input), model.FormatTokenCount(usage.Output))
		fmt.Fprintf(&b, "| Estimated cost | %s |\n", model.CostLabel(usage))
	}
	if label == "none recorded" || strings.Contains(label, "incomplete") {
		fmt.Fprintf(&b, "\n> Finding counts are not a clean result: scanner coverage is %s.\n", label)
	}
	report.RenderRuntimeValidation(&b, answer)
	if coverage != nil && e.platform() == platformWindows && !coverageHasMemoryScanner(coverage) {
		fmt.Fprintf(&b, "\n> No memory scanner (%s) covered the final payload; a zero injected-memory finding count is not evidence of a clean process.\n",
			strings.Join(memoryScannerLabels(), ", "))
	}
	return b.String()
}

// renderRoundCoverage lists which analyzers produced evidence for the final
// payload and calls out the gap when one did not run.
func (e *evolver) renderRoundCoverage(b *strings.Builder, ctx context.Context, candidateID int64) {
	if candidateID <= 0 {
		return
	}
	evaluations, err := e.db.Evaluations(ctx, candidateID)
	if err != nil || len(evaluations) == 0 {
		return
	}
	coverage := evaluations[len(evaluations)-1].Coverage
	b.WriteString("## Scanner coverage\n\n")
	if coverageLabel(coverage) == "none recorded" {
		b.WriteString("No scanner coverage was recorded for the final payload. A zero finding count is a coverage gap, not a clean result.\n\n")
		return
	}
	if len(coverage.Analyzers) > 0 {
		b.WriteString("| Analyzer | Status |\n| --- | --- |\n")
		for _, name := range slices.Sorted(maps.Keys(coverage.Analyzers)) {
			fmt.Fprintf(b, "| `%s` | %s |\n", sanitize.SanitizeOneLine(name), model.HeaderOrNone(sanitize.SanitizeOneLine(coverage.Analyzers[name])))
		}
		b.WriteString("\n")
	}
	if len(coverage.Delivered) > 0 {
		fmt.Fprintf(b, "- Delivered: %s\n", analysis.Clip(sanitize.SanitizeOneLine(strings.Join(coverage.Delivered, ", ")), 600))
	}
	if len(coverage.Expected) > 0 {
		fmt.Fprintf(b, "- Expected: %s\n", analysis.Clip(sanitize.SanitizeOneLine(strings.Join(coverage.Expected, ", ")), 600))
	}
	if len(coverage.Missing) > 0 {
		fmt.Fprintf(b, "- **Missing:** %s\n", analysis.Clip(sanitize.SanitizeOneLine(strings.Join(coverage.Missing, ", ")), 600))
		b.WriteString("\n> Coverage is incomplete: these finding counts are a gap, not a clean result.\n\n")
	} else {
		b.WriteString("\n")
	}
	if e.platform() == platformWindows && !coverageHasMemoryScanner(coverage) {
		fmt.Fprintf(b, "> No memory scanner (%s) covered the final payload; a zero injected-memory finding count is not evidence of a clean process.\n\n",
			strings.Join(memoryScannerLabels(), ", "))
	}
}

func championScoreLabel(champion model.ChampionState) string {
	if champion.Measured {
		return fmt.Sprintf("score %.3f", champion.Score)
	}
	if champion.Execution == executionVerified {
		return "no score (execution verified; no detection verdict)"
	}
	return "no score"
}

func yesNoLabel(value bool) string {
	if value {
		return "yes"
	}
	return "no"
}

func coverageLabel(coverage *model.TelemetryCoverage) string {
	if coverage == nil {
		return "none recorded"
	}
	if len(coverage.Missing) > 0 {
		return fmt.Sprintf("incomplete (%d missing)", len(coverage.Missing))
	}
	if len(coverage.Delivered) == 0 && len(coverage.Analyzers) == 0 {
		return "none recorded"
	}
	return fmt.Sprintf("delivered (%d source(s), %d analyzer(s))", len(coverage.Delivered), len(coverage.Analyzers))
}

func memoryScannerLabels() []string {
	return []string{"Moneta", "pe-sieve", "HollowsHunter", "HSB", "Patriot", "Blender"}
}

func coverageHasMemoryScanner(coverage *model.TelemetryCoverage) bool {
	markers := []string{"moneta", "pe_sieve", "pe-sieve", "hollows_hunter", "hollowshunter", "hsb", "patriot", "blender"}
	matches := func(value string) bool {
		value = strings.ToLower(value)
		for _, marker := range markers {
			if strings.Contains(value, marker) {
				return true
			}
		}
		return false
	}
	for name, status := range coverage.Analyzers {
		if matches(name) && analysis.AnalyzerStatusDelivered(status) {
			return true
		}
	}
	for _, name := range coverage.Delivered {
		if matches(name) {
			return true
		}
	}
	return false
}

// lastEvaluation returns the most recent detonation recorded for a candidate.
func (e *evolver) lastEvaluation(ctx context.Context, candidateID int64) model.CandidateEvaluation {
	if candidateID <= 0 || e.db == nil {
		return model.CandidateEvaluation{}
	}
	evaluations, err := e.db.Evaluations(ctx, candidateID)
	if err != nil || len(evaluations) == 0 {
		return model.CandidateEvaluation{}
	}
	return evaluations[len(evaluations)-1]
}

// championEvaluationThreshold returns the classifier threshold that produced
// the champion's score. A traitless baseline champion has Candidate 0, so it
// resolves the baseline candidate row instead of leaving the threshold blank
// (which let the model mistake the score_model version suffix for threshold).
func (e *evolver) championEvaluationThreshold(ctx context.Context, champion model.ChampionState) float64 {
	if e == nil || e.db == nil || !champion.Measured {
		return 0
	}
	candidateID := champion.Candidate
	if candidateID <= 0 && strings.TrimSpace(champion.CommitSHA) != "" && e.db.SQL() != nil {
		_ = e.db.SQL().QueryRowContext(ctx, `
			SELECT id FROM loop_candidates
			WHERE loop_id = ? AND lower(name) = lower(?) AND lower(base_commit) = lower(?)
			ORDER BY id DESC LIMIT 1`,
			e.roundLoopID(), model.BaselineCandidateName, champion.CommitSHA).Scan(&candidateID)
	}
	if candidateID <= 0 {
		return 0
	}
	return e.lastEvaluation(ctx, candidateID).Threshold
}

// renderRoundDetection states what stopped the baseline and what the final
// payload does instead. It lists LitterBox analyzer findings when the scanners
// produced any; when they did not, it reports the EDR detection and the changes
// that bypassed it, because an unscanned process is not a clean one.
func (e *evolver) renderRoundDetection(b *strings.Builder, ctx context.Context, rounds []model.RoundResult, champion model.ChampionState) {
	var baseline, final *model.CandidateResult
	for i := range rounds {
		for j := range rounds[i].Candidates {
			candidate := &rounds[i].Candidates[j]
			if baseline == nil && model.IsBaselineCandidate(candidate.Candidate) {
				baseline = candidate
			}
			if champion.Candidate > 0 && candidate.Candidate.ID == champion.Candidate {
				final = candidate
			}
		}
	}
	if final == nil {
		return
	}
	var baselineEval model.CandidateEvaluation
	if baseline != nil {
		baselineEval = e.lastEvaluation(ctx, baseline.Candidate.ID)
	}
	finalEval := e.lastEvaluation(ctx, final.Candidate.ID)
	traits := acceptedTraitNames(ctx, e)

	b.WriteString("## Detection and bypass\n\n")
	b.WriteString("| | Baseline | Final |\n| --- | --- | --- |\n")
	fmt.Fprintf(b, "| Endpoint verdict | %s | %s |\n", endpointVerdictLabel(baselineEval), endpointVerdictLabel(finalEval))
	baselineExecution := ""
	baselineHigh := false
	if baseline != nil {
		baselineExecution = baseline.Execution
		baselineHigh = baseline.DetectionHigh
	}
	fmt.Fprintf(b, "| Execution | %s | %s |\n", model.HeaderOrNone(baselineExecution), model.HeaderOrNone(final.Execution))
	fmt.Fprintf(b, "| Detection high | %s | %s |\n", yesNoLabel(baselineHigh), yesNoLabel(final.DetectionHigh))
	if len(traits) > 0 {
		if final.DetectionHigh {
			fmt.Fprintf(b, "\n**Accepted score-reducing traits:** %s. The endpoint still records a detection high.\n\n", report.InlineCodeList(traits))
		} else {
			fmt.Fprintf(b, "\n**Bypassed by:** %s.\n\n", report.InlineCodeList(traits))
		}
	}

	analyzer := analyzerFindings(finalEval.Findings)
	if len(analyzer) > 0 {
		b.WriteString("### LitterBox analyzer findings (final payload)\n\n")
		for _, line := range model.LimitStrings(analyzer, 8) {
			fmt.Fprintf(b, "- %s\n", analysis.Clip(sanitize.SanitizeOneLine(line), 240))
		}
		b.WriteString("\n")
		return
	}

	b.WriteString("### LitterBox analyzer findings\n\nNone were recorded for the final payload.\n\n")
	if label := coverageLabel(finalEval.Coverage); label == "none recorded" || strings.Contains(label, "incomplete") {
		fmt.Fprintf(b, "Scanner coverage is %s, so a zero count is a coverage gap, not a clean process.\n\n", label)
	}
	b.WriteString("### EDR detection\n\n")
	if baseline != nil {
		fmt.Fprintf(b, "- Baseline: %s; execution %s, detection high %s.\n",
			highFindingSummary(baseline.Findings), model.HeaderOrNone(baseline.Execution), yesNoLabel(baselineHigh))
	}
	fmt.Fprintf(b, "- Final: execution %s, detection high %s", model.HeaderOrNone(final.Execution), yesNoLabel(final.DetectionHigh))
	if finalEval.Model == "" {
		b.WriteString("; the endpoint raised no malware-prevention verdict")
	} else {
		fmt.Fprintf(b, " (%s)", endpointVerdictLabel(finalEval))
	}
	b.WriteString(".\n")
	if len(traits) > 0 {
		if final.DetectionHigh {
			fmt.Fprintf(b, "- Accepted score-reducing traits: %s; each accepted trait is a source edit listed below.\n", report.InlineCodeList(traits))
		} else {
			fmt.Fprintf(b, "- Bypass: %s; each accepted trait is a source edit listed below.\n", report.InlineCodeList(traits))
		}
	}
	b.WriteString("\n")
}

// renderWinningEdits lists only the source changes that carried the champion:
// the accepted traits and the model edits that own their files.
func (e *evolver) renderWinningEdits(b *strings.Builder, ctx context.Context, edits []model.EditRecord) {
	traits, err := e.db.TraitsInLoop(ctx, e.roundLoopID())
	if err != nil {
		return
	}
	modEdits := report.ModelEdits(edits)
	b.WriteString("## Winning edits\n\n")
	accepted := 0
	for _, trait := range traits {
		if trait.Status != model.TraitStatusAccepted {
			continue
		}
		accepted++
		fmt.Fprintf(b, "### `%s` (round %d)\n\n", trait.Name, trait.Round)
		if trait.CommitSHA != "" {
			fmt.Fprintf(b, "- Commit: `%s`\n", model.ShortSHA(trait.CommitSHA))
		}
		if len(trait.Files) > 0 {
			fmt.Fprintf(b, "- Files: %s\n", report.InlineCodeList(trait.Files))
		}
		if note := strings.TrimSpace(trait.Note); note != "" {
			fmt.Fprintf(b, "- Trait: %s\n", report.ClipProse(sanitize.SanitizeOneLine(note), 400))
		}
		listed := 0
		for _, edit := range modEdits {
			// Edits are recorded against the round that applied them, so a
			// shared file does not make one trait own another trait's changes.
			if trait.Round > 0 && edit.Iteration != trait.Round {
				continue
			}
			if !traitOwnsFile(trait, edit.File) {
				continue
			}
			fmt.Fprintf(b, "- `%s`: %s\n", sanitize.SanitizeOneLine(report.EditPath(edit)), report.ClipProse(sanitize.SanitizeOneLine(edit.Reason), 200))
			listed++
			if listed >= 10 {
				break
			}
		}
		b.WriteString("\n")
	}
	if accepted == 0 {
		b.WriteString("No trait was accepted.\n\n")
	}
}

// acceptedTraitNames returns the traits that carried the champion in round
// order. The champion commit chain keeps them even when a later decision names
// only the newest trait.
func acceptedTraitNames(ctx context.Context, e *evolver) []string {
	if e == nil || e.db == nil {
		return nil
	}
	traits, err := e.db.TraitsInLoop(ctx, e.roundLoopID())
	if err != nil {
		return nil
	}
	var out []string
	for _, trait := range traits {
		if trait.Status == model.TraitStatusAccepted {
			out = append(out, trait.Name)
		}
	}
	return out
}

func traitOwnsFile(trait model.Trait, file string) bool {
	norm := func(p string) string {
		p = strings.TrimSpace(p)
		if p == "" {
			return ""
		}
		return filepath.ToSlash(filepath.Clean(p))
	}
	want := norm(file)
	if want == "" {
		return false
	}
	wantHasDir := strings.Contains(want, "/")
	for _, own := range trait.Files {
		cand := norm(own)
		if cand == "" {
			continue
		}
		if cand == want {
			return true
		}
		if !wantHasDir || !strings.Contains(cand, "/") {
			if filepath.Base(cand) == filepath.Base(want) {
				return true
			}
		}
	}
	return false
}

func endpointVerdictLabel(evaluation model.CandidateEvaluation) string {
	if evaluation.Model == "" {
		return "no endpoint verdict"
	}
	return fmt.Sprintf("%s score %.3f (threshold %.2f)", evaluation.Model, evaluation.Score, evaluation.Threshold)
}

func highFindingSummary(findings []string) string {
	for _, finding := range findings {
		if strings.Contains(finding, "malware-prevention-alert") {
			return analysis.Clip(sanitize.SanitizeOneLine(finding), 220)
		}
	}
	for _, finding := range findings {
		lower := strings.ToLower(strings.TrimSpace(finding))
		if strings.HasPrefix(lower, "high ") || strings.HasPrefix(lower, "critical ") {
			return analysis.Clip(sanitize.SanitizeOneLine(finding), 220)
		}
	}
	return "no high finding recorded"
}

// analyzerFindings keeps the non-EDR, non-telemetry rows: the static and
// memory analyzer output, which is what a LitterBox run can report.
func analyzerFindings(findings []string) []string {
	var out []string
	for _, finding := range findings {
		rule := findingRule(finding)
		if strings.HasPrefix(rule, "elastic/") || strings.HasPrefix(rule, "telemetry/") {
			continue
		}
		out = analysis.AppendUnique(out, finding)
	}
	return out
}

func findingRule(finding string) string {
	fields := strings.Fields(finding)
	if len(fields) < 2 {
		return ""
	}
	return fields[1]
}

// roundReportLoopID names the loop the report belongs to.
func roundReportLoopID(answer map[string]any, fallback string) string {
	loopID := report.AnswerString(answer, "loop_id")
	if loopID == "" {
		loopID = fallback
	}
	return loopID
}

// writeRoundReportOutcome writes the report title and the model-reported
// outcome, including the parse error when the answer was not JSON.
func writeRoundReportOutcome(b *strings.Builder, answer map[string]any, loopID string) {
	fmt.Fprintf(b, "# Detection loop `%s`\n\n", loopID)

	summary := report.AnswerString(answer, "summary")
	if summary == "" {
		summary = "The agent did not return a final summary."
	}
	fmt.Fprintf(b, "## Outcome (model-reported)\n\n%s\n\n", summary)
	if parseErr := report.AnswerString(answer, "parse_error"); parseErr != "" {
		fmt.Fprintf(b, "> The agent's final text was not the requested JSON object: %s\n\n", parseErr)
	}
}

// writeRoundReportChampion names the retained commit and its measured state.
func writeRoundReportChampion(b *strings.Builder, champion model.ChampionState, valid bool) {
	if !valid {
		return
	}
	fmt.Fprintf(b, "**Champion:** `%s`, %s, execution %s, detection high %s, traits: %s.\n\n",
		model.ShortSHA(champion.CommitSHA), championScoreLabel(champion),
		model.HeaderOrNone(champion.Execution), yesNoLabel(champion.High),
		model.HeaderOrNone(strings.Join(champion.Traits, ", ")))
	if len(champion.Findings) > 0 {
		b.WriteString("Champion findings:\n\n")
		for _, finding := range model.LimitStrings(champion.Findings, 6) {
			fmt.Fprintf(b, "- %s\n", analysis.Clip(sanitize.SanitizeOneLine(finding), 240))
		}
		b.WriteString("\n")
	}
}

// loadRoundResults decodes every persisted round that can still be read.
func (e *evolver) loadRoundResults(ctx context.Context, rounds []model.RoundRecord) []model.RoundResult {
	loaded := make([]model.RoundResult, 0, len(rounds))
	for _, round := range rounds {
		result, err := e.db.LoadRound(ctx, e.roundLoopID(), round.Round)
		if err != nil {
			continue
		}
		loaded = append(loaded, result)
	}
	return loaded
}

func writeRoundReportRoundsTable(b *strings.Builder, rounds []model.RoundRecord) {
	b.WriteString("## Rounds\n\n")
	b.WriteString("| Round | Verdict | Champion candidate | Decision |\n| ---: | --- | ---: | --- |\n")
	for _, round := range rounds {
		champ := "—"
		if round.ChampionCandidate > 0 {
			champ = fmt.Sprintf("%d", round.ChampionCandidate)
		}
		fmt.Fprintf(b, "| %d | %s | %s | %s |\n", round.Round, model.HeaderOrNone(round.Verdict), champ,
			analysis.Clip(sanitize.SanitizeOneLine(round.Decision), 200))
	}
	b.WriteString("\n")
}

// writeRoundReportCandidatesTable renders every measured candidate and collects
// the per-candidate finding lines shown below the table.
func (e *evolver) writeRoundReportCandidatesTable(ctx context.Context, b *strings.Builder, loadedRounds []model.RoundResult) (total, verified int, findingLines []string) {
	b.WriteString("## Candidates\n\n")
	b.WriteString("| Round | Candidate | Traits | Score | Mem | Verdict | Execution | Runtime | Verified | High | Findings | Coverage |\n")
	b.WriteString("| ---: | --- | --- | --- | --- | --- | --- | --- | --- | --- | ---: | --- |\n")
	for _, result := range loadedRounds {
		for _, candidate := range result.Candidates {
			total++
			if candidate.Verified {
				verified++
			}
			score := "unmeasured"
			if candidate.Summary.N > 0 {
				score = fmt.Sprintf("%.3f", candidate.Summary.Median)
			}
			mem := "—"
			if candidate.MemoryScore > 0 {
				mem = fmt.Sprintf("%.3f", candidate.MemoryScore)
			}
			runtimeLabel := model.HeaderOrNone(candidate.RuntimeSummary)
			evaluations, _ := e.db.Evaluations(ctx, candidate.Candidate.ID)
			var coverage *model.TelemetryCoverage
			if len(evaluations) > 0 {
				coverage = evaluations[len(evaluations)-1].Coverage
			}
			fmt.Fprintf(b, "| %d | %s | %s | %s | %s | %s | %s | %s | %s | %s | %d | %s |\n",
				result.Round, model.HeaderOrNone(candidate.Candidate.Name),
				model.HeaderOrNone(strings.Join(candidate.Candidate.TraitNames, "+")),
				score, mem, model.HeaderOrNone(string(candidate.Verdict)), model.HeaderOrNone(candidate.Execution),
				runtimeLabel, yesNoLabel(candidate.Verified), yesNoLabel(candidate.DetectionHigh),
				len(candidate.Findings), coverageLabel(coverage))
			if len(candidate.Findings) > 0 {
				findingLines = append(findingLines, fmt.Sprintf("- `%s` (round %d): %s",
					model.HeaderOrNone(candidate.Candidate.Name), result.Round,
					analysis.Clip(strings.Join(model.LimitStrings(candidate.Findings, 4), "; "), 600)))
			}
		}
	}
	b.WriteString("\n")
	return total, verified, findingLines
}

func writeRoundReportFindingLines(b *strings.Builder, findingLines []string, total, verified int) {
	b.WriteString("Finding columns list only the analyzers that ran. When coverage is incomplete or no memory scanner is delivered, a zero count is a coverage gap, not a clean result.\n\n")
	if len(findingLines) > 0 {
		b.WriteString("Findings per candidate:\n\n")
		for _, line := range findingLines {
			b.WriteString(line + "\n")
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(b, "Measured candidates: %d; verified executions: %d.\n\n", total, verified)
}

func writeRoundReportTraits(b *strings.Builder, traits []model.Trait) {
	if len(traits) == 0 {
		return
	}
	b.WriteString("## Traits\n\n")
	for _, trait := range traits {
		note := ""
		if strings.TrimSpace(trait.Note) != "" {
			note = " — " + analysis.Clip(sanitize.SanitizeOneLine(trait.Note), 200)
		}
		fmt.Fprintf(b, "- `%s` (%s, %s): %s, commit `%s`%s\n",
			trait.Name, model.HeaderOrNone(trait.Kind), model.HeaderOrNone(trait.EffectClass),
			model.HeaderOrNone(trait.Status), model.ShortSHA(trait.CommitSHA), note)
	}
	b.WriteString("\n")
}

func writeRoundReportResiduals(b *strings.Builder, answer map[string]any) {
	residual := report.AnswerStrings(answer, "residual")
	if len(residual) == 0 {
		return
	}
	b.WriteString("## Residuals\n\n")
	for _, item := range model.LimitStrings(residual, 6) {
		fmt.Fprintf(b, "- %s\n", report.ClipProse(item, 220))
	}
	b.WriteString("\n")
}

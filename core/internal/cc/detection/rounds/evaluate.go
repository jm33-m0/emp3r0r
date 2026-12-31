package rounds

import (
	"context"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/sandbox"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/workspace"
)

// roundRetainedReference carries the champion's pre-round measurement so a
// candidate is never classified as progress over a better retained score.
type roundRetainedReference struct {
	measured bool
	score    float64
	model    string
}

func (r *Engine) validateRun() error {
	if r == nil || r.Rec == nil || r.Store == nil {
		return fmt.Errorf("round engine is not configured")
	}
	if r.Round <= 0 {
		return fmt.Errorf("round must be positive")
	}
	if r.Build == nil || r.Detonate == nil {
		return fmt.Errorf("round engine needs a build and a detonate function")
	}
	return nil
}

// roundFirstPlanOptions returns the option set the round's planned candidates
// share. An empty plan leaves the champion's own options untouched.
func roundFirstPlanOptions(planned []model.PlannedCandidate) (buildOpts, producerOpts map[string]string, agentType string) {
	if len(planned) > 0 {
		buildOpts = planned[0].BuildOptions
		producerOpts = planned[0].ProducerOptions
		agentType = planned[0].AgentType
	}
	return buildOpts, producerOpts, agentType
}

// measureBaseline measures the champion's own source when the round has no
// usable score reference, or when the planned option set drifted away from the
// one the retained score was measured under.
func (r *Engine) measureBaseline(ctx context.Context, base model.ChampionState, planned []model.PlannedCandidate, foreignRoots []model.SourceRoot, result *model.RoundResult) (model.ChampionState, bool, *model.TelemetryCoverage, error) {
	baselineHigh := base.High
	if len(planned) == 1 && isOptionPlan(planned[0]) {
		// The option candidate is measured against the retained champion
		// score. Measuring the champion source under the new options first
		// would make the option change its own reference and hide a
		// regression.
		return base, baselineHigh, nil, nil
	}
	buildOpts, producerOpts, agentType := roundFirstPlanOptions(planned)
	optionsDrifted := base.Measured && len(planned) > 0 &&
		(!model.OptionsEqual(base.BuildOptions, buildOpts) || !model.OptionsEqual(base.ProducerOptions, producerOpts))
	if base.Measured && !optionsDrifted {
		return base, baselineHigh, nil, nil
	}
	if optionsDrifted {
		// Build or producer options changed since the champion's score was
		// measured; drop the stale reference so candidates cannot be judged
		// against a score from a different option set.
		base.Measured = false
		base.Score = 0
		base.ScoreModel = ""
		result.Champion = base
	}
	baselinePlan := model.PlannedCandidate{
		Name:            model.BaselineCandidateName,
		BuildOptions:    buildOpts,
		ProducerOptions: producerOpts,
		AgentType:       agentType,
	}
	baseline, err := r.evaluate(ctx, base, baselinePlan, CandidateDirName(r.Round, -1), true, foreignRoots)
	if err != nil {
		return base, baselineHigh, nil, err
	}
	result.Candidates = append(result.Candidates, baseline)
	if !referenceMeasured(baseline, r.RequireUsableExecution) {
		return base, baselineHigh, nil, nil
	}
	// The retained source produced a real measurement; it is now the
	// score reference for this round.
	applyChampionMeasurement(&base, baseline)
	baselineHigh = baseline.DetectionHigh
	result.Champion = base
	return base, baselineHigh, baseline.Coverage, nil
}

func (r *Engine) evaluatePlanned(ctx context.Context, base model.ChampionState, planned []model.PlannedCandidate, foreignRoots []model.SourceRoot, result *model.RoundResult) error {
	for i, plan := range planned {
		if len(plan.Traits) == 0 {
			if !isOptionPlan(plan) {
				return fmt.Errorf("candidate %d: candidate has no traits", i)
			}
		} else if err := model.ValidateTraitSet(plan.Traits); err != nil {
			return fmt.Errorf("candidate %d: %w", i, err)
		}
		candidate, err := r.evaluate(ctx, base, plan, CandidateDirName(r.Round, i), false, foreignRoots)
		if err != nil {
			return err
		}
		result.Candidates = append(result.Candidates, candidate)
	}
	return nil
}

func (r *Engine) saveEvaluatedRound(ctx context.Context, base model.ChampionState, result model.RoundResult) error {
	if err := r.Store.SaveRound(ctx, model.RoundRecord{
		LoopID: r.LoopID, Round: r.Round, Plan: r.Note, Mechanism: r.Mechanism, Verdict: model.RoundVerdictEvaluated,
		Sigma: result.Sigma, Band: result.Band,
	}); err != nil {
		return err
	}
	if err := r.Rec.TagRound(r.Root, r.Round, base.CommitSHA); err != nil {
		return fmt.Errorf("tag round %d: %w", r.Round, err)
	}
	return nil
}

// applyChampionMeasurement records a measured baseline value on the retained
// champion state, including the option set the measurement was built under.
func applyChampionMeasurement(state *model.ChampionState, measurement model.CandidateResult) {
	state.Measured = true
	state.Score = measurement.Summary.Median
	state.ScoreModel = measurement.ScoreModel
	state.Execution = measurement.Execution
	state.Findings = measurement.Findings
	state.High = measurement.DetectionHigh
	state.BuildOptions = maps.Clone(measurement.Candidate.BuildOptions)
	state.ProducerOptions = maps.Clone(measurement.Candidate.ProducerOptions)
}

// roundCandidateFromPlan builds the candidate row from one planned trait set.
func roundCandidateFromPlan(loopID string, round int, baseCommit string, plan model.PlannedCandidate) model.Candidate {
	return model.Candidate{
		LoopID:          loopID,
		Name:            plan.Name,
		Round:           round,
		BaseCommit:      baseCommit,
		TraitNames:      append([]string(nil), plan.Traits...),
		BuildOptions:    plan.BuildOptions,
		ProducerOptions: plan.ProducerOptions,
		AgentType:       plan.AgentType,
		AgentUUID:       plan.AgentUUID,
		ShellcodeSHA:    plan.ShellcodeSHA,
		PackKey:         plan.PackKey,
		State:           model.CandidateStateBuilt,
	}
}

type resolvedPlanTrait struct {
	root   string
	trait  workspace.ComposedTrait
	stored model.Trait
}

func (r *Engine) participatingForeignRoots(ctx context.Context, planned []model.PlannedCandidate) ([]model.SourceRoot, error) {
	seen := map[string]model.SourceRoot{}
	for _, plan := range planned {
		for _, name := range plan.Traits {
			trait, ok, err := r.Store.TraitByName(ctx, r.LoopID, name)
			if err != nil {
				return nil, err
			}
			if !ok {
				continue
			}
			mod := strings.TrimSpace(trait.Module)
			if mod == "" || mod == r.Root.Name {
				continue
			}
			root, exists := r.rootByName(mod)
			if !exists {
				return nil, fmt.Errorf("trait %q references unconfigured source root %q", trait.Name, mod)
			}
			seen[root.Name] = root
		}
	}
	if len(seen) == 0 {
		return nil, nil
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	slices.Sort(names)
	out := make([]model.SourceRoot, 0, len(names))
	for _, name := range names {
		out = append(out, seen[name])
	}
	return out, nil
}

func (r *Engine) resolvePlanTraits(ctx context.Context, plan model.PlannedCandidate, candidate *model.Candidate) ([]resolvedPlanTrait, error) {
	traits := make([]resolvedPlanTrait, 0, len(plan.Traits))
	for _, name := range plan.Traits {
		trait, ok, err := r.Store.TraitByName(ctx, r.LoopID, name)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("trait %q is not committed; commit it before evaluating it", name)
		}
		if strings.TrimSpace(trait.CommitSHA) == "" {
			return nil, fmt.Errorf("trait %q has no commit", name)
		}
		rootName := strings.TrimSpace(trait.Module)
		if rootName == "" {
			rootName = r.Root.Name
		}
		traits = append(traits, resolvedPlanTrait{
			root:   rootName,
			trait:  workspace.ComposedTrait{Name: trait.Name, Commit: trait.CommitSHA},
			stored: trait,
		})
		candidate.TraitIDs = append(candidate.TraitIDs, trait.ID)
		candidate.CompositionCommits = append(candidate.CompositionCommits, trait.CommitSHA)
	}
	return traits, nil
}

// composeEvaluateCandidate resolves the planned traits, composes the candidate
// tree across every participating writable source root, and hashes it. A
// conflict returns the invalid candidate result instead of an error.
func (r *Engine) composeEvaluateCandidate(ctx context.Context, base model.ChampionState, plan model.PlannedCandidate, dirName string, foreignRoots []model.SourceRoot, candidate *model.Candidate) (string, map[string]string, model.CandidateResult, bool, error) {
	resolved, err := r.resolvePlanTraits(ctx, plan, candidate)
	if err != nil {
		return "", nil, model.CandidateResult{}, false, err
	}
	byRoot := make(map[string][]workspace.ComposedTrait, len(foreignRoots)+1)
	for _, item := range resolved {
		byRoot[item.root] = append(byRoot[item.root], item.trait)
	}
	dir := r.candidateDir(dirName)
	conflicts, err := r.Rec.ComposeCandidate(ctx, r.Root, base.CommitSHA, byRoot[r.Root.Name], dir)
	if err != nil {
		return "", nil, model.CandidateResult{}, false, err
	}
	var rootDirs map[string]string
	if len(foreignRoots) > 0 {
		rootDirs = make(map[string]string, len(foreignRoots))
		for _, other := range foreignRoots {
			otherBase, err := r.rootBaseSHA(other)
			if err != nil {
				return "", nil, model.CandidateResult{}, false, err
			}
			otherDir := r.candidateRootDir(dirName, other.Name)
			otherConflicts, err := r.Rec.ComposeCandidate(ctx, other, otherBase, byRoot[other.Name], otherDir)
			if err != nil {
				return "", nil, model.CandidateResult{}, false, err
			}
			conflicts = append(conflicts, otherConflicts...)
			rootDirs[other.Name] = otherDir
		}
	}
	if len(conflicts) > 0 {
		reasons := make([]string, 0, len(conflicts))
		for _, conflict := range conflicts {
			reasons = append(reasons, conflict.String())
		}
		invalid, err := r.invalidCandidate(ctx, model.CandidateResult{}, *candidate, conflicts, strings.Join(reasons, "; "))
		return "", nil, invalid, true, err
	}
	var treeSHA string
	if len(rootDirs) == 0 {
		treeSHA, err = hashSourceDir(dir)
	} else {
		treeSHA, err = hashMultiRootDirs(r.Root.Name, dir, rootDirs)
	}
	if err != nil {
		return "", nil, model.CandidateResult{}, false, fmt.Errorf("hash candidate %s: %w", plan.Name, err)
	}
	candidate.TreeSHA = treeSHA
	return dir, rootDirs, model.CandidateResult{}, false, nil
}

func hashMultiRootDirs(primaryName, primaryDir string, rootDirs map[string]string) (string, error) {
	names := make([]string, 0, len(rootDirs)+1)
	names = append(names, primaryName)
	for name := range rootDirs {
		if name != primaryName {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	var b strings.Builder
	for _, name := range names {
		dir := primaryDir
		if name != primaryName {
			dir = rootDirs[name]
		}
		digest, err := hashSourceDir(dir)
		if err != nil {
			return "", err
		}
		b.WriteString(name)
		b.WriteByte('=')
		b.WriteString(digest)
		b.WriteByte('\n')
	}
	return hashStringSHA256(b.String()), nil
}

// roundReplicateStats accumulates replicate measurements for one candidate.
type roundReplicateStats struct {
	scoresByModel    map[string][]float64
	coveragesByModel map[string][]*model.TelemetryCoverage
	allCoverages     []*model.TelemetryCoverage
	modelOrder       []string
	memoryScores     []float64
	runtimeSummary   string
	scored           int
	noScore          int
	findings         []string
	evaluations      int
	verifiedCount    int
	newHigh          bool
	execution        string
	lastArtifact     string
	lastArtifactSHA  string
	lastTrace        int64
	lastPayloadKey   string
	persisted        bool
	replicates       []model.CandidateReplicate
}

func newRoundReplicateStats() *roundReplicateStats {
	return &roundReplicateStats{
		scoresByModel:    make(map[string][]float64, 2),
		coveragesByModel: make(map[string][]*model.TelemetryCoverage, 2),
	}
}

func (s *roundReplicateStats) record(evaluation model.CandidateEvaluation, artifact string) {
	s.replicates = append(s.replicates, model.CandidateReplicate{
		Execution:     evaluation.Execution,
		Artifact:      artifact,
		ArtifactSHA:   evaluation.ArtifactSHA,
		TracePK:       evaluation.TracePK,
		PayloadKey:    evaluation.PayloadKey,
		Model:         evaluation.Model,
		Score:         evaluation.Score,
		DetectionHigh: evaluation.DetectionHigh,
	})
	if evaluation.Model != "" {
		s.scored++
		if _, seen := s.scoresByModel[evaluation.Model]; !seen {
			s.modelOrder = append(s.modelOrder, evaluation.Model)
		}
		s.scoresByModel[evaluation.Model] = append(s.scoresByModel[evaluation.Model], evaluation.Score)
		s.coveragesByModel[evaluation.Model] = append(s.coveragesByModel[evaluation.Model], evaluation.Coverage)
	} else {
		s.noScore++
	}
	if evaluation.MemoryScore > 0 {
		s.memoryScores = append(s.memoryScores, evaluation.MemoryScore)
	}
	if summary := strings.TrimSpace(evaluation.RuntimeSummary); summary != "" {
		s.runtimeSummary = summary
	}
	s.allCoverages = append(s.allCoverages, evaluation.Coverage)
	if model.ReplicateExecutionPreferred(evaluation.Execution, s.execution) {
		s.execution = evaluation.Execution
		s.lastArtifact = artifact
		s.lastArtifactSHA = evaluation.ArtifactSHA
		s.lastTrace = evaluation.TracePK
		s.lastPayloadKey = evaluation.PayloadKey
	}
	for _, finding := range evaluation.Findings {
		s.findings = analysis.AppendUnique(s.findings, finding)
	}
	s.evaluations++
	if evaluation.Verified {
		s.verifiedCount++
	}
	s.newHigh = s.newHigh || evaluation.DetectionHigh
}

// candidateResult compares the accumulated replicates into the measured
// candidate the round classifies.
func (s *roundReplicateStats) candidateResult(candidate model.Candidate) model.CandidateResult {
	scoreModel, scores, mismatched := model.SelectScoreModel(s.scoresByModel, s.modelOrder)
	summary := model.SummarizeReplicates(scores)
	summary.NoScore = s.noScore + mismatched
	memScore := model.SummarizeReplicates(s.memoryScores).Median
	result := model.CandidateResult{
		Candidate:        candidate,
		Summary:          summary,
		ScoreModel:       scoreModel,
		MemoryScore:      memScore,
		RuntimeSummary:   s.runtimeSummary,
		Coverage:         nil,
		Execution:        s.execution,
		Findings:         s.findings,
		Verified:         s.evaluations > 0 && s.verifiedCount == s.evaluations,
		DetectionHigh:    s.newHigh,
		NewDetectionHigh: s.newHigh,
		Artifact:         s.lastArtifact,
		ArtifactSHA:      s.lastArtifactSHA,
		TracePK:          s.lastTrace,
		PayloadKey:       s.lastPayloadKey,
		Replicates:       append([]model.CandidateReplicate(nil), s.replicates...),
	}
	if scoreModel != "" {
		result.Coverage = analysis.IntersectCoverage(s.coveragesByModel[scoreModel])
	} else {
		result.Coverage = analysis.IntersectCoverage(s.allCoverages)
	}
	return result
}

// prepareReplicate rotates the agent identity, computes the design key, and
// builds one replicate artifact.
func (r *Engine) prepareReplicate(ctx context.Context, candidate *model.Candidate, dir string, rootDirs map[string]string) (string, error) {
	if r.SwapRoots != nil && len(rootDirs) > 0 {
		restore, err := r.SwapRoots(ctx, rootDirs)
		if err != nil {
			return "", err
		}
		if restore != nil {
			defer restore()
		}
	}
	if r.Prepare != nil {
		identity, err := r.Prepare(ctx)
		if err != nil {
			return "", err
		}
		candidate.AgentUUID = identity.AgentUUID
		candidate.ShellcodeSHA = identity.ShellcodeSHA
	}
	candidate.DesignKey = model.CandidateDesignKey(candidate.TreeSHA, candidate.BuildOptions,
		candidate.ProducerOptions, candidate.AgentType, candidate.ShellcodeSHA, candidate.PackKey)
	return r.Build(ctx, *candidate, dir)
}

type extendedExecTimeoutKey struct{}

// WithExtendedExecTimeout marks ctx to request the extended sandbox execution
// window and full runtime verification (true) or the sandbox's default window
// with deferred runtime verification (false).
func WithExtendedExecTimeout(ctx context.Context, extended bool) context.Context {
	return context.WithValue(ctx, extendedExecTimeoutKey{}, extended)
}

// ExtendedExecTimeout reports whether ctx requests the extended sandbox
// execution window.
func ExtendedExecTimeout(ctx context.Context) bool {
	extended, _ := ctx.Value(extendedExecTimeoutKey{}).(bool)
	return extended
}

// executeReplicates runs and records every replicate build/detonation. invalid
// reports a candidate failure with reason explaining why; a non-nil error
// aborts the round.
func (r *Engine) executeReplicates(ctx context.Context, candidate *model.Candidate, dir string, rootDirs map[string]string, stats *roundReplicateStats, baseVerified bool) (string, bool, error) {
	useExtended := baseVerified
	for replicate := range r.Replicates {
		if err := ctx.Err(); err != nil {
			return "", false, err
		}
		runAttempt := func(extended bool) (string, model.CandidateEvaluation, error, error) {
			var (
				builtArtifact string
				ev            model.CandidateEvaluation
				bErr          error
			)
			attempt := func() error {
				bErr = nil
				built, err := r.prepareReplicate(ctx, candidate, dir, rootDirs)
				if err != nil {
					bErr = err
					return nil
				}
				builtArtifact = built
				detEv, err := r.Detonate(WithExtendedExecTimeout(ctx, extended), *candidate, builtArtifact)
				if err != nil {
					return err
				}
				ev = detEv
				return nil
			}
			var runErr error
			if r.Retry != nil {
				runErr = r.Retry(ctx, "measure candidate "+candidate.Name, attempt)
			} else {
				runErr = attempt()
			}
			return builtArtifact, ev, bErr, runErr
		}

		artifact, evaluation, buildErr, err := runAttempt(useExtended)
		if buildErr == nil && err == nil && !useExtended &&
			evaluation.Execution == model.ExecutionVerified && (evaluation.RuntimeDeferred || !evaluation.Verified) {
			// The candidate checked in under the sandbox's default window while
			// runtime verification was held off. Promote it to the extended
			// window with a fresh identity and full informational runtime probes.
			useExtended = true
			if err := ctx.Err(); err != nil {
				return "", false, err
			}
			artifact, evaluation, buildErr, err = runAttempt(true)
		}
		if buildErr != nil {
			if stats.scored > 0 {
				break
			}
			return buildErr.Error(), true, nil
		}
		if err != nil {
			if ctx.Err() != nil {
				return "", false, err
			}
			if sandbox.IsSandboxInfrastructureError(err) {
				// A busy or unreachable sandbox is not a candidate failure. Abort the
				// round so the trait stays committed and can be measured again;
				// rejecting it here would teach the planner a false loss.
				return "", false, fmt.Errorf("candidate %s: %w", candidate.Name, err)
			}
			if stats.scored > 0 {
				// A later replicate failed in the sandbox or its analyzer
				// fetch. Keep the scans that produced a classifier verdict;
				// discarding them would lose the candidate and the round.
				break
			}
			return err.Error(), true, nil
		}
		if !stats.persisted {
			// Each replicate rotates the agent, so the candidate row records
			// the first replicate's identity. Every artifact is recorded on
			// its own evaluation row.
			candidate.State = model.CandidateStateEvaluated
			if err := r.persist(ctx, candidate); err != nil {
				return "", false, err
			}
			stats.persisted = true
		}
		evaluation.CandidateID = candidate.ID
		evaluation.Replicate = replicate
		if evaluation.ArtifactSHA == "" {
			evaluation.ArtifactSHA = FileSHA256(artifact)
		}
		if err := r.Store.SaveEvaluation(ctx, evaluation); err != nil {
			return "", false, err
		}
		recordedArtifact := artifact
		if isDebugTargetExecution(evaluation.Execution) {
			if preserved, err := preserveReplicateArtifact(artifact, replicate); err == nil {
				recordedArtifact = preserved
			}
		}
		stats.record(evaluation, recordedArtifact)
		if evaluation.Verified || evaluation.Execution == model.ExecutionVerified {
			useExtended = true
		}
	}
	if !stats.persisted {
		return "candidate produced no build", true, nil
	}
	return "", false, nil
}

// preserveReplicateArtifact keeps an offline or unverified replicate's binary
// after the next replicate rebuild overwrites the shared build output path.
func preserveReplicateArtifact(src string, replicate int) (string, error) {
	if strings.TrimSpace(src) == "" {
		return "", fmt.Errorf("empty artifact path")
	}
	ext := filepath.Ext(src)
	dst := strings.TrimSuffix(src, ext) + fmt.Sprintf(".rep%d", replicate) + ext
	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return "", err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(dst)
		return "", err
	}
	return dst, nil
}

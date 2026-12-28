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
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/gitstore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/sandbox"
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
func roundFirstPlanOptions(planned []evolvecore.PlannedCandidate) (buildOpts, producerOpts map[string]string, agentType string) {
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
func (r *Engine) measureBaseline(ctx context.Context, base model.ChampionState, planned []evolvecore.PlannedCandidate, result *model.RoundResult) (model.ChampionState, bool, *model.TelemetryCoverage, error) {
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
	baselinePlan := evolvecore.PlannedCandidate{
		Name:            model.BaselineCandidateName,
		BuildOptions:    buildOpts,
		ProducerOptions: producerOpts,
		AgentType:       agentType,
	}
	baseline, err := r.evaluate(ctx, base, baselinePlan, CandidateDirName(r.Round, -1), true)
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

func (r *Engine) evaluatePlanned(ctx context.Context, base model.ChampionState, planned []evolvecore.PlannedCandidate, result *model.RoundResult) error {
	for i, plan := range planned {
		if len(plan.Traits) == 0 {
			if !isOptionPlan(plan) {
				return fmt.Errorf("candidate %d: candidate has no traits", i)
			}
		} else if err := model.ValidateTraitSet(plan.Traits); err != nil {
			return fmt.Errorf("candidate %d: %w", i, err)
		}
		candidate, err := r.evaluate(ctx, base, plan, CandidateDirName(r.Round, i), false)
		if err != nil {
			return err
		}
		result.Candidates = append(result.Candidates, candidate)
	}
	return nil
}

func roundScoreModel(candidates []model.CandidateResult, championModel string) string {
	if championModel != "" {
		return championModel
	}
	for _, candidate := range candidates {
		if candidate.ScoreModel != "" {
			return candidate.ScoreModel
		}
	}
	return ""
}

type roundClassification struct {
	base         model.ChampionState
	band         float64
	baseCoverage *model.TelemetryCoverage
	baselineHigh bool
	retained     roundRetainedReference
}

// estimateSigmaForModel computes replicate spread only over candidates measured
// under scoreModel so a candidate that transitioned to another score model
// (for example findings/detection inside an endpoint ML round) cannot inflate
// the round's acceptance band.
func estimateSigmaForModel(candidates []model.CandidateResult, scoreModel string) float64 {
	scoreModel = strings.TrimSpace(scoreModel)
	if scoreModel == "" {
		return model.EstimateSigma(candidates)
	}
	matched := make([]model.CandidateResult, 0, len(candidates))
	for _, candidate := range candidates {
		if strings.TrimSpace(candidate.ScoreModel) == scoreModel {
			matched = append(matched, candidate)
		}
	}
	return model.EstimateSigma(matched)
}

func roundReferenceScore(class roundClassification, baseModel string) float64 {
	refScore := class.base.Score
	if !class.base.Measured {
		if class.retained.measured {
			return class.retained.score
		}
		return 0
	}
	sameRetainedModel := class.retained.model == "" || baseModel == "" || class.retained.model == baseModel
	if class.retained.measured && sameRetainedModel && class.retained.score >= 0 && class.retained.score < refScore {
		refScore = class.retained.score
	}
	return refScore
}

func (r *Engine) classifyRound(ctx context.Context, result *model.RoundResult, class roundClassification) error {
	baseModel := class.base.ScoreModel
	if baseModel == "" && class.retained.measured {
		baseModel = class.retained.model
	}
	roundModel := roundScoreModel(result.Candidates, baseModel)
	refScore := roundReferenceScore(class, baseModel)
	result.Sigma = estimateSigmaForModel(result.Candidates, roundModel)
	result.Band = AcceptanceBandForScore(result.Sigma, r.Replicates, roundModel, refScore)
	class.band = result.Band
	for i := range result.Candidates {
		if err := r.classifyRoundCandidate(ctx, &result.Candidates[i], class); err != nil {
			return err
		}
	}
	return nil
}

func (r *Engine) classifyRoundCandidate(ctx context.Context, candidate *model.CandidateResult, class roundClassification) error {
	if model.IsBaselineCandidate(candidate.Candidate) {
		if candidate.Candidate.State == model.CandidateStateInvalid {
			candidate.Verdict = model.CandidateVerdictInvalid
		} else {
			candidate.Verdict = model.CandidateVerdictBaseline
		}
		candidate.Candidate.Verdict = string(candidate.Verdict)
		_, err := r.Store.SaveCandidate(ctx, candidate.Candidate)
		return err
	}
	if class.baselineHigh {
		candidate.NewDetectionHigh = false
	}
	candidate.Verdict = r.roundCandidateVerdict(candidate, class)
	candidate.Candidate.Verdict = string(candidate.Verdict)
	_, err := r.Store.SaveCandidate(ctx, candidate.Candidate)
	return err
}

func (r *Engine) roundCandidateVerdict(candidate *model.CandidateResult, class roundClassification) model.CandidateVerdict {
	base := class.base
	if !base.Measured && class.retained.measured {
		// A resumed or drifted-option round can lose its fresh baseline while
		// the retained champion still has a measured score. Fall back to the
		// retained reference so a failed baseline never erases it.
		base.Measured = true
		base.Score = class.retained.score
		base.ScoreModel = class.retained.model
	}
	switch {
	case candidate.Candidate.State == model.CandidateStateInvalid:
		return model.CandidateVerdictRejected
	case !base.Measured:
		// There is no score reference: the first candidate that yields a
		// real score establishes it.
		return classifyUnreferenced(*candidate)
	case r.RequireUsableExecution && !candidate.Verified && !candidate.Blocked() && candidate.Execution != evolvecore.ExecutionStatic:
		// An offline run with a better EDR verdict is inconclusive, not a
		// rejection: the candidate debugger gets it and repairs execution so
		// the clean result can be re-measured. Only an offline run whose
		// detection outcome is worse than the champion is rejected outright.
		if _, ok := promisingOfflineReplicate(*candidate, base, class.band); ok {
			return model.CandidateVerdictNeutral
		}
		return model.CandidateVerdictRejected
	case candidate.Summary.N == 0:
		// The run produced no score. A clean verified or static run that
		// keeps baseline scanner coverage eliminates all detections and
		// findings (tier 0); an unscored blocked or coverage-degraded run
		// stays neutral unless a fresh detection decides otherwise.
		clean := !candidate.DetectionHigh &&
			(candidate.Verified || candidate.Execution == evolvecore.ExecutionStatic) &&
			(model.ScoreTier(base.ScoreModel) > 0 || base.Score > 0) &&
			coverageSufficientForComparison(class.baseCoverage, candidate.Coverage)
		return classifyUnscored(candidate.NewDetectionHigh, clean)
	case base.ScoreModel != "" && candidate.ScoreModel != "" && base.ScoreModel != candidate.ScoreModel:
		// Never compare numeric values across different score models; judge
		// by tier transition (e.g. ML alert -> hygiene-only is a win).
		baseTier := model.ScoreTier(base.ScoreModel)
		candTier := model.ScoreTier(candidate.ScoreModel)
		switch {
		case candidate.NewDetectionHigh || candTier > baseTier:
			return model.CandidateVerdictRejected
		case candTier < baseTier:
			if IsFindingsScoreModel(candidate.ScoreModel) && !coverageSufficientForComparison(class.baseCoverage, candidate.Coverage) {
				return model.CandidateVerdictNeutral
			}
			return model.CandidateVerdictAccepted
		default:
			return model.CandidateVerdictNeutral
		}
	default:
		// Never classify a candidate as progress if it is worse than the
		// retained champion's score under the same score model, even when
		// drifted options raised this round's baseline above the champion.
		refScore := base.Score
		sameRetainedModel := class.retained.model == "" || base.ScoreModel == "" || class.retained.model == base.ScoreModel
		if class.retained.measured && sameRetainedModel && class.retained.score >= 0 && class.retained.score < refScore {
			refScore = class.retained.score
		}
		verdict := model.ClassifyCandidate(refScore, candidate.Summary.Median, class.band,
			candidate.NewDetectionHigh)
		if verdict == model.CandidateVerdictAccepted &&
			IsFindingsScoreModel(candidate.ScoreModel) &&
			!coverageSufficientForComparison(class.baseCoverage, candidate.Coverage) {
			verdict = model.CandidateVerdictNeutral
		}
		return verdict
	}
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
func roundCandidateFromPlan(loopID string, round int, baseCommit string, plan evolvecore.PlannedCandidate) model.Candidate {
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

func (r *Engine) resolvePlanTraits(ctx context.Context, plan evolvecore.PlannedCandidate, candidate *model.Candidate) ([]gitstore.ComposedTrait, error) {
	traits := make([]gitstore.ComposedTrait, 0, len(plan.Traits))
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
		traits = append(traits, gitstore.ComposedTrait{Name: trait.Name, Commit: trait.CommitSHA})
		candidate.TraitIDs = append(candidate.TraitIDs, trait.ID)
		candidate.CompositionCommits = append(candidate.CompositionCommits, trait.CommitSHA)
	}
	return traits, nil
}

// composeEvaluateCandidate resolves the planned traits, composes the candidate
// tree, and hashes it. A conflict returns the invalid candidate result instead
// of an error.
func (r *Engine) composeEvaluateCandidate(ctx context.Context, base model.ChampionState, plan evolvecore.PlannedCandidate, dirName string, candidate *model.Candidate) (string, model.CandidateResult, bool, error) {
	traits, err := r.resolvePlanTraits(ctx, plan, candidate)
	if err != nil {
		return "", model.CandidateResult{}, false, err
	}
	dir := r.candidateDir(dirName)
	conflicts, err := r.Rec.ComposeCandidate(ctx, r.Root, base.CommitSHA, traits, dir)
	if err != nil {
		return "", model.CandidateResult{}, false, err
	}
	if len(conflicts) > 0 {
		reasons := make([]string, 0, len(conflicts))
		for _, conflict := range conflicts {
			reasons = append(reasons, conflict.String())
		}
		invalid, err := r.invalidCandidate(ctx, model.CandidateResult{}, *candidate, conflicts, strings.Join(reasons, "; "))
		return "", invalid, true, err
	}
	treeSHA, err := hashSourceDir(dir)
	if err != nil {
		return "", model.CandidateResult{}, false, fmt.Errorf("hash candidate %s: %w", plan.Name, err)
	}
	candidate.TreeSHA = treeSHA
	return dir, model.CandidateResult{}, false, nil
}

// roundReplicateStats accumulates replicate measurements for one candidate.
type roundReplicateStats struct {
	scoresByModel    map[string][]float64
	coveragesByModel map[string][]*model.TelemetryCoverage
	allCoverages     []*model.TelemetryCoverage
	modelOrder       []string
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
	result := model.CandidateResult{
		Candidate:        candidate,
		Summary:          summary,
		ScoreModel:       scoreModel,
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
		result.Coverage = intersectCoverage(s.coveragesByModel[scoreModel])
	} else {
		result.Coverage = intersectCoverage(s.allCoverages)
	}
	return result
}

// prepareReplicate rotates the agent identity, computes the design key, and
// builds one replicate artifact.
func (r *Engine) prepareReplicate(ctx context.Context, candidate *model.Candidate, dir string) (string, error) {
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
func (r *Engine) executeReplicates(ctx context.Context, candidate *model.Candidate, dir string, stats *roundReplicateStats, baseVerified bool) (string, bool, error) {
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
				built, err := r.prepareReplicate(ctx, candidate, dir)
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
			evaluation.Execution == evolvecore.ExecutionVerified && !evaluation.Verified {
			// The candidate checked in under the sandbox's default window while
			// runtime verification was held off. Promote it to the extended
			// window with a fresh identity and full runtime verification.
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
		if evaluation.Verified || evaluation.Execution == evolvecore.ExecutionVerified {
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

// applyKeepDecision retains the current champion, refusing to keep a worse
// champion while the round measured an accepted improvement.
func (r *Engine) applyKeepDecision(ctx context.Context, base model.ChampionState, result model.RoundResult, decision model.RoundDecision, record model.RoundRecord) (model.ChampionState, error) {
	if base.Measured {
		if accepted := acceptedImprovement(result); accepted != nil {
			baseSHA := strings.TrimSpace(base.CommitSHA)
			candBase := strings.TrimSpace(accepted.Candidate.BaseCommit)
			if baseSHA == "" || candBase == "" || baseSHA == candBase {
				candLabel := "no score"
				if accepted.Summary.N > 0 {
					candLabel = fmt.Sprintf("measured %.3f", accepted.Summary.Median)
				}
				return base, fmt.Errorf(
					"candidate %d (%s) %s against the champion's %.3f and was classified %s; pass champion=%d to move the champion",
					accepted.Candidate.ID, evolvecore.HeaderOrNone(accepted.Candidate.Name),
					candLabel, base.Score, accepted.Verdict, accepted.Candidate.ID)
			}
		}
	}
	state, err := r.keepChampion(ctx, base, result, decision)
	if err != nil {
		return base, err
	}
	record.Verdict = model.RoundVerdictUnchanged
	record.ChampionAfter = state.CommitSHA
	if err := r.Store.SaveRound(ctx, record); err != nil {
		return base, err
	}
	return state, nil
}

func validateChosenCandidate(chosen model.CandidateResult, id int64) error {
	if chosen.Candidate.State == model.CandidateStateInvalid {
		return fmt.Errorf("candidate %d is invalid and cannot become the champion", id)
	}
	if chosen.Verdict == model.CandidateVerdictRejected {
		return fmt.Errorf("candidate %d was rejected; it cannot become the champion", id)
	}
	return nil
}

// applyBaselineDecision records a chosen baseline measurement while keeping
// the champion commit.
func (r *Engine) applyBaselineDecision(ctx context.Context, base model.ChampionState, result model.RoundResult, decision model.RoundDecision, chosen model.CandidateResult, record model.RoundRecord) (model.ChampionState, error) {
	// The round only measured the champion source; record its score and keep
	// the commit, so the next round has a reference point. Only a baseline
	// built with the champion's own options is comparable: a global build or
	// producer option change rebuilds the same source differently, and
	// adopting that score would pin the drifted artifact as the reference
	// while the stored options silently move with it.
	dropped, err := r.validateKeepDecisionTraits(ctx, base, result, decision)
	if err != nil {
		return base, err
	}
	state := base
	state.Requires = ExecutionRequires(base, result)
	if chosen.Summary.N > 0 && model.BaselineComparable(state, chosen.Candidate) {
		applyChampionMeasurement(&state, chosen)
		if state.Execution == evolvecore.ExecutionVerified {
			state.Requires = nil
		}
	}
	// The baseline path keeps the champion, so the round's traits never move
	// it; their lifecycle still has to follow the decision, or a dropped
	// trait stays "committed" and later rounds and the report treat it as
	// live.
	return r.CommitDecision(ctx, base, state, result, record, dropped, model.RoundVerdictBaseline, 0)
}

// applyOptionDecision promotes a measured build-option candidate. The source
// commit and retained traits stay unchanged; the champion records the new
// build and producer options under which the candidate was measured.
func (r *Engine) applyOptionDecision(ctx context.Context, base model.ChampionState, result model.RoundResult, decision model.RoundDecision, chosen model.CandidateResult, record model.RoundRecord) (model.ChampionState, error) {
	if err := checkDecisionTraits(result, chosen, decision, r.decisionTraitNames(ctx)); err != nil {
		return base, err
	}
	state := base
	state.Candidate = chosen.Candidate.ID
	state.Measured = chosen.Summary.N > 0
	state.Score = chosen.Summary.Median
	state.ScoreModel = chosen.ScoreModel
	state.Execution = chosen.Execution
	state.Findings = chosen.Findings
	state.High = chosen.DetectionHigh
	state.BuildOptions = maps.Clone(chosen.Candidate.BuildOptions)
	state.ProducerOptions = maps.Clone(chosen.Candidate.ProducerOptions)
	if chosen.Execution == evolvecore.ExecutionVerified {
		state.Requires = nil
	}
	return r.CommitDecision(ctx, base, state, result, record, traitNameSet(decision.Drop), string(chosen.Verdict), chosen.Candidate.ID)
}

func (r *Engine) CommitDecision(ctx context.Context, base, state model.ChampionState, result model.RoundResult, record model.RoundRecord, dropped map[string]struct{}, verdict string, candidateID int64) (model.ChampionState, error) {
	if err := r.applyTraitVerdicts(ctx, &state, result, dropped); err != nil {
		return base, err
	}
	if err := r.Store.SetChampion(ctx, state); err != nil {
		return base, err
	}
	record.Verdict = verdict
	record.ChampionAfter = state.CommitSHA
	record.ChampionCandidate = candidateID
	if err := r.Store.SaveRound(ctx, record); err != nil {
		return state, err
	}
	return state, nil
}

// applyPromotionDecision composes the chosen candidate on the retained commit
// and moves the champion branch to it.
func (r *Engine) applyPromotionDecision(ctx context.Context, base model.ChampionState, result model.RoundResult, decision model.RoundDecision, chosen model.CandidateResult, record model.RoundRecord) (model.ChampionState, error) {
	if err := checkDecisionTraits(result, chosen, decision, r.decisionTraitNames(ctx)); err != nil {
		return base, err
	}
	if chosen.Execution != evolvecore.ExecutionVerified {
		if missing := model.PruneRequires(base.Requires, chosen.Candidate.TraitNames); len(missing) > 0 {
			return base, fmt.Errorf("candidate %d omits execution prerequisite(s) %s; compose them with the runtime trait", chosen.Candidate.ID, strings.Join(missing, ", "))
		}
	}
	commit, err := r.composeChampionMove(ctx, base, result, chosen)
	if err != nil {
		return base, err
	}
	// The chosen candidate is composed on the champion commit, so the new
	// champion carries the retained traits as well as the chosen one. Traits
	// held in carry (neutral prerequisites) survive unless the decision drops
	// them; a promotion must not silently forget them.
	carried := roundCarriedTraits(base, chosen)
	droppedNames := traitNameSet(decision.Drop)
	carry := roundCarryTraits(base, result, carried, droppedNames)
	var requires []string
	if chosen.Execution == evolvecore.ExecutionBlocked {
		nextBase := base
		nextBase.Traits = carried
		nextBase.Execution = chosen.Execution
		requires = model.PruneRequires(ExecutionRequires(nextBase, result), carried)
	}
	state := model.ChampionState{
		LoopID:          r.LoopID,
		Module:          r.Root.Name,
		CommitSHA:       commit,
		Candidate:       chosen.Candidate.ID,
		Traits:          carried,
		Carry:           carry,
		Requires:        requires,
		Measured:        chosen.Summary.N > 0,
		Score:           chosen.Summary.Median,
		ScoreModel:      chosen.ScoreModel,
		Findings:        chosen.Findings,
		Execution:       chosen.Execution,
		High:            chosen.DetectionHigh,
		BuildOptions:    maps.Clone(chosen.Candidate.BuildOptions),
		ProducerOptions: maps.Clone(chosen.Candidate.ProducerOptions),
	}
	if err := r.Rec.TagRound(r.Root, result.Round, commit); err != nil {
		return base, err
	}
	return r.CommitDecision(ctx, base, state, result, record, droppedNames, string(chosen.Verdict), chosen.Candidate.ID)
}

func (r *Engine) composeChampionMove(ctx context.Context, base model.ChampionState, result model.RoundResult, chosen model.CandidateResult) (string, error) {
	dir := r.candidateDir(fmt.Sprintf("r%d-decision", result.Round))
	traits := make([]gitstore.ComposedTrait, 0, len(chosen.Candidate.TraitNames))
	for i, name := range chosen.Candidate.TraitNames {
		commit := ""
		if i < len(chosen.Candidate.CompositionCommits) {
			commit = chosen.Candidate.CompositionCommits[i]
		}
		traits = append(traits, gitstore.ComposedTrait{Name: name, Commit: commit})
	}
	conflicts, err := r.Rec.ComposeCandidate(ctx, r.Root, base.CommitSHA, traits, dir)
	if err != nil {
		return "", err
	}
	if len(conflicts) > 0 {
		return "", fmt.Errorf("chosen candidate does not compose cleanly: %v", conflicts)
	}
	parents := append([]string{base.CommitSHA}, chosen.Candidate.CompositionCommits...)
	message := fmt.Sprintf("round %d: %s", result.Round, strings.Join(chosen.Candidate.TraitNames, "+"))
	commit, err := r.Rec.CommitComposition(ctx, r.Root, dir, message, parents)
	if err != nil {
		return "", err
	}
	if err := r.Rec.MoveRef(r.Root, gitstore.ChampionBranch, commit); err != nil {
		return "", err
	}
	return commit, nil
}

func roundCarriedTraits(base model.ChampionState, chosen model.CandidateResult) []string {
	carried := append([]string(nil), base.Traits...)
	for _, name := range chosen.Candidate.TraitNames {
		carried = analysis.AppendUnique(carried, name)
	}
	return carried
}

func traitNameSet(names []string) map[string]struct{} {
	out := make(map[string]struct{}, len(names))
	for _, name := range names {
		out[name] = struct{}{}
	}
	return out
}

func roundCarryTraits(base model.ChampionState, result model.RoundResult, carried []string, dropped map[string]struct{}) []string {
	carry := make([]string, 0, len(base.Carry))
	for _, name := range base.Carry {
		if slices.Contains(carried, name) {
			continue
		}
		if _, drop := dropped[name]; drop {
			continue
		}
		carry = analysis.AppendUnique(carry, name)
	}
	for _, candidate := range result.Candidates {
		if candidate.Verdict != model.CandidateVerdictNeutral {
			continue
		}
		for _, name := range candidate.Candidate.TraitNames {
			if slices.Contains(carried, name) {
				continue
			}
			if _, drop := dropped[name]; drop {
				continue
			}
			carry = analysis.AppendUnique(carry, name)
		}
	}
	return carry
}

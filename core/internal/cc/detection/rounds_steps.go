package detection

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// roundRetainedReference carries the champion's pre-round measurement so a
// candidate is never classified as progress over a better retained score.
type roundRetainedReference struct {
	measured bool
	score    float64
	model    string
}

func (r *roundEngine) validateRun() error {
	if r == nil || r.rec == nil || r.store == nil {
		return fmt.Errorf("round engine is not configured")
	}
	if r.round <= 0 {
		return fmt.Errorf("round must be positive")
	}
	if r.build == nil || r.detonate == nil {
		return fmt.Errorf("round engine needs a build and a detonate function")
	}
	return nil
}

// roundFirstPlanOptions returns the option set the round's planned candidates
// share. An empty plan leaves the champion's own options untouched.
func roundFirstPlanOptions(planned []plannedCandidate) (buildOpts, producerOpts map[string]string, agentType string) {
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
func (r *roundEngine) measureBaseline(ctx context.Context, base ChampionState, planned []plannedCandidate, result *RoundResult) (ChampionState, bool, *TelemetryCoverage, error) {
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
		(!optionsEqual(base.BuildOptions, buildOpts) || !optionsEqual(base.ProducerOptions, producerOpts))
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
	baselinePlan := plannedCandidate{
		Name:            baselineCandidateName,
		BuildOptions:    buildOpts,
		ProducerOptions: producerOpts,
		AgentType:       agentType,
	}
	baseline, err := r.evaluate(ctx, base, baselinePlan, candidateDirName(r.round, -1), true)
	if err != nil {
		return base, baselineHigh, nil, err
	}
	result.Candidates = append(result.Candidates, baseline)
	if !referenceMeasured(baseline, r.requireUsableExecution) {
		return base, baselineHigh, nil, nil
	}
	// The retained source produced a real measurement; it is now the
	// score reference for this round.
	applyChampionMeasurement(&base, baseline)
	baselineHigh = baseline.DetectionHigh
	result.Champion = base
	return base, baselineHigh, baseline.Coverage, nil
}

func (r *roundEngine) evaluatePlanned(ctx context.Context, base ChampionState, planned []plannedCandidate, result *RoundResult) error {
	for i, plan := range planned {
		if len(plan.Traits) == 0 {
			if !isOptionPlan(plan) {
				return fmt.Errorf("candidate %d: candidate has no traits", i)
			}
		} else if err := validateTraitSet(plan.Traits); err != nil {
			return fmt.Errorf("candidate %d: %w", i, err)
		}
		candidate, err := r.evaluate(ctx, base, plan, candidateDirName(r.round, i), false)
		if err != nil {
			return err
		}
		result.Candidates = append(result.Candidates, candidate)
	}
	return nil
}

func roundScoreModel(candidates []CandidateResult, championModel string) string {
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
	base         ChampionState
	band         float64
	baseCoverage *TelemetryCoverage
	baselineHigh bool
	retained     roundRetainedReference
}

func (r *roundEngine) classifyRound(ctx context.Context, result *RoundResult, class roundClassification) error {
	baseModel := class.base.ScoreModel
	if baseModel == "" && class.retained.measured {
		baseModel = class.retained.model
	}
	roundModel := roundScoreModel(result.Candidates, baseModel)
	result.Sigma = estimateSigma(result.Candidates)
	result.Band = acceptanceBandForModel(result.Sigma, r.replicates, roundModel)
	class.band = result.Band
	for i := range result.Candidates {
		if err := r.classifyRoundCandidate(ctx, &result.Candidates[i], class); err != nil {
			return err
		}
	}
	return nil
}

func (r *roundEngine) classifyRoundCandidate(ctx context.Context, candidate *CandidateResult, class roundClassification) error {
	if isBaselineCandidate(candidate.Candidate) {
		if candidate.Candidate.State == CandidateStateInvalid {
			candidate.Verdict = CandidateVerdictInvalid
		} else {
			candidate.Verdict = CandidateVerdictBaseline
		}
		candidate.Candidate.Verdict = string(candidate.Verdict)
		_, err := r.store.SaveCandidate(ctx, candidate.Candidate)
		return err
	}
	if class.baselineHigh {
		candidate.NewDetectionHigh = false
	}
	candidate.Verdict = r.roundCandidateVerdict(candidate, class)
	candidate.Candidate.Verdict = string(candidate.Verdict)
	_, err := r.store.SaveCandidate(ctx, candidate.Candidate)
	return err
}

func (r *roundEngine) roundCandidateVerdict(candidate *CandidateResult, class roundClassification) CandidateVerdict {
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
	case candidate.Candidate.State == CandidateStateInvalid:
		return CandidateVerdictRejected
	case !base.Measured:
		// There is no score reference: the first candidate that yields a
		// real score establishes it.
		return classifyUnreferenced(*candidate)
	case r.requireUsableExecution && !candidate.Verified && !candidate.Blocked() && candidate.Execution != executionStatic:
		// An offline or unverified run is not a detection measurement; a
		// lower score from a payload that never ran is not progress.
		return CandidateVerdictRejected
	case candidate.Summary.N == 0:
		// The run produced no score. A clean verified or static run that
		// keeps baseline scanner coverage eliminates all detections and
		// findings (tier 0); an unscored blocked or coverage-degraded run
		// stays neutral unless a fresh detection decides otherwise.
		clean := !candidate.DetectionHigh &&
			(candidate.Verified || candidate.Execution == executionStatic) &&
			(scoreTier(base.ScoreModel) > 0 || base.Score > 0) &&
			coverageSufficientForComparison(class.baseCoverage, candidate.Coverage)
		return classifyUnscored(candidate.NewDetectionHigh, clean)
	case base.ScoreModel != "" && candidate.ScoreModel != "" && base.ScoreModel != candidate.ScoreModel:
		// Never compare numeric values across different score models; judge
		// by tier transition (e.g. ML alert -> hygiene-only is a win).
		baseTier := scoreTier(base.ScoreModel)
		candTier := scoreTier(candidate.ScoreModel)
		switch {
		case candidate.NewDetectionHigh || candTier > baseTier:
			return CandidateVerdictRejected
		case candTier < baseTier:
			if isFindingsScoreModel(candidate.ScoreModel) && !coverageSufficientForComparison(class.baseCoverage, candidate.Coverage) {
				return CandidateVerdictNeutral
			}
			return CandidateVerdictAccepted
		default:
			return CandidateVerdictNeutral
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
		verdict := classifyCandidate(refScore, candidate.Summary.Median, class.band,
			candidate.NewDetectionHigh)
		if verdict == CandidateVerdictAccepted &&
			isFindingsScoreModel(candidate.ScoreModel) &&
			!coverageSufficientForComparison(class.baseCoverage, candidate.Coverage) {
			verdict = CandidateVerdictNeutral
		}
		return verdict
	}
}

func (r *roundEngine) saveEvaluatedRound(ctx context.Context, base ChampionState, result RoundResult) error {
	if err := r.store.SaveRound(ctx, RoundRecord{
		LoopID: r.loopID, Round: r.round, Plan: r.note, Mechanism: r.mechanism, Verdict: RoundVerdictEvaluated,
		Sigma: result.Sigma, Band: result.Band,
	}); err != nil {
		return err
	}
	if err := r.rec.TagRound(r.root, r.round, base.CommitSHA); err != nil {
		return fmt.Errorf("tag round %d: %w", r.round, err)
	}
	return nil
}

// applyChampionMeasurement records a measured baseline value on the retained
// champion state, including the option set the measurement was built under.
func applyChampionMeasurement(state *ChampionState, measurement CandidateResult) {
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
func roundCandidateFromPlan(loopID string, round int, baseCommit string, plan plannedCandidate) Candidate {
	return Candidate{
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
		State:           CandidateStateBuilt,
	}
}

func (r *roundEngine) resolvePlanTraits(ctx context.Context, plan plannedCandidate, candidate *Candidate) ([]composedTrait, error) {
	traits := make([]composedTrait, 0, len(plan.Traits))
	for _, name := range plan.Traits {
		trait, ok, err := r.store.TraitByName(ctx, r.loopID, name)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("trait %q is not committed; commit it before evaluating it", name)
		}
		if strings.TrimSpace(trait.CommitSHA) == "" {
			return nil, fmt.Errorf("trait %q has no commit", name)
		}
		traits = append(traits, composedTrait{Name: trait.Name, Commit: trait.CommitSHA})
		candidate.TraitIDs = append(candidate.TraitIDs, trait.ID)
		candidate.CompositionCommits = append(candidate.CompositionCommits, trait.CommitSHA)
	}
	return traits, nil
}

// composeEvaluateCandidate resolves the planned traits, composes the candidate
// tree, and hashes it. A conflict returns the invalid candidate result instead
// of an error.
func (r *roundEngine) composeEvaluateCandidate(ctx context.Context, base ChampionState, plan plannedCandidate, dirName string, candidate *Candidate) (string, CandidateResult, bool, error) {
	traits, err := r.resolvePlanTraits(ctx, plan, candidate)
	if err != nil {
		return "", CandidateResult{}, false, err
	}
	dir := r.candidateDir(dirName)
	conflicts, err := r.rec.ComposeCandidate(ctx, r.root, base.CommitSHA, traits, dir)
	if err != nil {
		return "", CandidateResult{}, false, err
	}
	if len(conflicts) > 0 {
		reasons := make([]string, 0, len(conflicts))
		for _, conflict := range conflicts {
			reasons = append(reasons, conflict.String())
		}
		invalid, err := r.invalidCandidate(ctx, CandidateResult{}, *candidate, conflicts, strings.Join(reasons, "; "))
		return "", invalid, true, err
	}
	treeSHA, err := hashSourceDir(dir)
	if err != nil {
		return "", CandidateResult{}, false, fmt.Errorf("hash candidate %s: %w", plan.Name, err)
	}
	candidate.TreeSHA = treeSHA
	return dir, CandidateResult{}, false, nil
}

// roundReplicateStats accumulates replicate measurements for one candidate.
type roundReplicateStats struct {
	scoresByModel    map[string][]float64
	coveragesByModel map[string][]*TelemetryCoverage
	allCoverages     []*TelemetryCoverage
	modelOrder       []string
	scored           int
	noScore          int
	findings         []string
	verified         bool
	newHigh          bool
	execution        string
	lastArtifact     string
	lastArtifactSHA  string
	lastTrace        int64
	lastPayloadKey   string
	persisted        bool
}

func newRoundReplicateStats() *roundReplicateStats {
	return &roundReplicateStats{
		scoresByModel:    make(map[string][]float64, 2),
		coveragesByModel: make(map[string][]*TelemetryCoverage, 2),
	}
}

func (s *roundReplicateStats) record(evaluation CandidateEvaluation, artifact string) {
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
	if executionRank(evaluation.Execution) >= executionRank(s.execution) {
		s.execution = evaluation.Execution
		s.lastArtifact = artifact
		s.lastArtifactSHA = evaluation.ArtifactSHA
		s.lastTrace = evaluation.TracePK
		s.lastPayloadKey = evaluation.PayloadKey
	}
	for _, finding := range evaluation.Findings {
		s.findings = appendUnique(s.findings, finding)
	}
	s.verified = s.verified || evaluation.Verified
	s.newHigh = s.newHigh || evaluation.DetectionHigh
}

// candidateResult compares the accumulated replicates into the measured
// candidate the round classifies.
func (s *roundReplicateStats) candidateResult(candidate Candidate) CandidateResult {
	scoreModel, scores, mismatched := selectScoreModel(s.scoresByModel, s.modelOrder)
	summary := summarizeReplicates(scores)
	summary.NoScore = s.noScore + mismatched
	result := CandidateResult{
		Candidate:        candidate,
		Summary:          summary,
		ScoreModel:       scoreModel,
		Execution:        s.execution,
		Findings:         s.findings,
		Verified:         s.verified,
		DetectionHigh:    s.newHigh,
		NewDetectionHigh: s.newHigh,
		Artifact:         s.lastArtifact,
		ArtifactSHA:      s.lastArtifactSHA,
		TracePK:          s.lastTrace,
		PayloadKey:       s.lastPayloadKey,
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
func (r *roundEngine) prepareReplicate(ctx context.Context, candidate *Candidate, dir string) (string, error) {
	if r.prepare != nil {
		identity, err := r.prepare(ctx)
		if err != nil {
			return "", err
		}
		candidate.AgentUUID = identity.AgentUUID
		candidate.ShellcodeSHA = identity.ShellcodeSHA
	}
	candidate.DesignKey = candidateDesignKey(candidate.TreeSHA, candidate.BuildOptions,
		candidate.ProducerOptions, candidate.AgentType, candidate.ShellcodeSHA, candidate.PackKey)
	return r.build(ctx, *candidate, dir)
}

// executeReplicates runs and records every replicate build/detonation. invalid
// reports a candidate failure with reason explaining why; a non-nil error
// aborts the round.
func (r *roundEngine) executeReplicates(ctx context.Context, candidate *Candidate, dir string, stats *roundReplicateStats) (string, bool, error) {
	for replicate := range r.replicates {
		if err := ctx.Err(); err != nil {
			return "", false, err
		}
		var (
			artifact   string
			evaluation CandidateEvaluation
			buildErr   error
		)
		attempt := func() error {
			buildErr = nil
			built, err := r.prepareReplicate(ctx, candidate, dir)
			if err != nil {
				buildErr = err
				return nil
			}
			artifact = built
			ev, err := r.detonate(ctx, *candidate, artifact)
			if err != nil {
				return err
			}
			evaluation = ev
			return nil
		}
		var err error
		if r.retry != nil {
			err = r.retry(ctx, "measure candidate "+candidate.Name, attempt)
		} else {
			err = attempt()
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
			if isSandboxInfrastructureError(err) {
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
			candidate.State = CandidateStateEvaluated
			if err := r.persist(ctx, candidate); err != nil {
				return "", false, err
			}
			stats.persisted = true
		}
		evaluation.CandidateID = candidate.ID
		evaluation.Replicate = replicate
		if evaluation.ArtifactSHA == "" {
			evaluation.ArtifactSHA = fileSHA256(artifact)
		}
		if err := r.store.SaveEvaluation(ctx, evaluation); err != nil {
			return "", false, err
		}
		stats.record(evaluation, artifact)
	}
	if !stats.persisted {
		return "candidate produced no build", true, nil
	}
	return "", false, nil
}

// applyKeepDecision retains the current champion, refusing to keep a worse
// champion while the round measured an accepted improvement.
func (r *roundEngine) applyKeepDecision(ctx context.Context, base ChampionState, result RoundResult, decision RoundDecision, record RoundRecord) (ChampionState, error) {
	if base.Measured {
		if accepted := acceptedImprovement(result); accepted != nil {
			candLabel := "no score"
			if accepted.Summary.N > 0 {
				candLabel = fmt.Sprintf("measured %.3f", accepted.Summary.Median)
			}
			return base, fmt.Errorf(
				"candidate %d (%s) %s against the champion's %.3f and was classified %s; pass champion=%d to move the champion",
				accepted.Candidate.ID, headerOrNone(accepted.Candidate.Name),
				candLabel, base.Score, accepted.Verdict, accepted.Candidate.ID)
		}
	}
	state, err := r.keepChampion(ctx, base, result, decision)
	if err != nil {
		return base, err
	}
	record.Verdict = RoundVerdictUnchanged
	record.ChampionAfter = state.CommitSHA
	if err := r.store.SaveRound(ctx, record); err != nil {
		return base, err
	}
	return state, nil
}

func validateChosenCandidate(chosen CandidateResult, id int64) error {
	if chosen.Candidate.State == CandidateStateInvalid {
		return fmt.Errorf("candidate %d is invalid and cannot become the champion", id)
	}
	if chosen.Verdict == CandidateVerdictRejected {
		return fmt.Errorf("candidate %d was rejected; it cannot become the champion", id)
	}
	return nil
}

// applyBaselineDecision records a chosen baseline measurement while keeping
// the champion commit.
func (r *roundEngine) applyBaselineDecision(ctx context.Context, base ChampionState, result RoundResult, decision RoundDecision, chosen CandidateResult, record RoundRecord) (ChampionState, error) {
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
	state.Requires = executionRequires(base, result)
	if chosen.Summary.N > 0 && baselineComparable(state, chosen.Candidate) {
		applyChampionMeasurement(&state, chosen)
		if state.Execution == executionVerified {
			state.Requires = nil
		}
	}
	// The baseline path keeps the champion, so the round's traits never move
	// it; their lifecycle still has to follow the decision, or a dropped
	// trait stays "committed" and later rounds and the report treat it as
	// live.
	return r.commitDecision(ctx, base, state, result, record, dropped, RoundVerdictBaseline, 0)
}

// applyOptionDecision promotes a measured build-option candidate. The source
// commit and retained traits stay unchanged; the champion records the new
// build and producer options under which the candidate was measured.
func (r *roundEngine) applyOptionDecision(ctx context.Context, base ChampionState, result RoundResult, decision RoundDecision, chosen CandidateResult, record RoundRecord) (ChampionState, error) {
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
	if chosen.Execution == executionVerified {
		state.Requires = nil
	}
	return r.commitDecision(ctx, base, state, result, record, traitNameSet(decision.Drop), string(chosen.Verdict), chosen.Candidate.ID)
}

func (r *roundEngine) commitDecision(ctx context.Context, base, state ChampionState, result RoundResult, record RoundRecord, dropped map[string]struct{}, verdict string, candidateID int64) (ChampionState, error) {
	if err := r.applyTraitVerdicts(ctx, &state, result, dropped); err != nil {
		return base, err
	}
	if err := r.store.SetChampion(ctx, state); err != nil {
		return base, err
	}
	record.Verdict = verdict
	record.ChampionAfter = state.CommitSHA
	record.ChampionCandidate = candidateID
	if err := r.store.SaveRound(ctx, record); err != nil {
		return state, err
	}
	return state, nil
}

// applyPromotionDecision composes the chosen candidate on the retained commit
// and moves the champion branch to it.
func (r *roundEngine) applyPromotionDecision(ctx context.Context, base ChampionState, result RoundResult, decision RoundDecision, chosen CandidateResult, record RoundRecord) (ChampionState, error) {
	if err := checkDecisionTraits(result, chosen, decision, r.decisionTraitNames(ctx)); err != nil {
		return base, err
	}
	if chosen.Execution != executionVerified {
		if missing := pruneRequires(base.Requires, chosen.Candidate.TraitNames); len(missing) > 0 {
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
	if chosen.Execution == executionBlocked {
		nextBase := base
		nextBase.Traits = carried
		nextBase.Execution = chosen.Execution
		requires = pruneRequires(executionRequires(nextBase, result), carried)
	}
	state := ChampionState{
		LoopID:          r.loopID,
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
	if err := r.rec.TagRound(r.root, result.Round, commit); err != nil {
		return base, err
	}
	return r.commitDecision(ctx, base, state, result, record, droppedNames, string(chosen.Verdict), chosen.Candidate.ID)
}

func (r *roundEngine) composeChampionMove(ctx context.Context, base ChampionState, result RoundResult, chosen CandidateResult) (string, error) {
	dir := r.candidateDir(fmt.Sprintf("r%d-decision", result.Round))
	traits := make([]composedTrait, 0, len(chosen.Candidate.TraitNames))
	for i, name := range chosen.Candidate.TraitNames {
		commit := ""
		if i < len(chosen.Candidate.CompositionCommits) {
			commit = chosen.Candidate.CompositionCommits[i]
		}
		traits = append(traits, composedTrait{Name: name, Commit: commit})
	}
	conflicts, err := r.rec.ComposeCandidate(ctx, r.root, base.CommitSHA, traits, dir)
	if err != nil {
		return "", err
	}
	if len(conflicts) > 0 {
		return "", fmt.Errorf("chosen candidate does not compose cleanly: %v", conflicts)
	}
	parents := append([]string{base.CommitSHA}, chosen.Candidate.CompositionCommits...)
	message := fmt.Sprintf("round %d: %s", result.Round, strings.Join(chosen.Candidate.TraitNames, "+"))
	commit, err := r.rec.CommitComposition(ctx, r.root, dir, message, parents)
	if err != nil {
		return "", err
	}
	if err := r.rec.MoveRef(r.root, championBranch, commit); err != nil {
		return "", err
	}
	return commit, nil
}

func roundCarriedTraits(base ChampionState, chosen CandidateResult) []string {
	carried := append([]string(nil), base.Traits...)
	for _, name := range chosen.Candidate.TraitNames {
		carried = appendUnique(carried, name)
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

func roundCarryTraits(base ChampionState, result RoundResult, carried []string, dropped map[string]struct{}) []string {
	carry := make([]string, 0, len(base.Carry))
	for _, name := range base.Carry {
		if slices.Contains(carried, name) {
			continue
		}
		if _, drop := dropped[name]; drop {
			continue
		}
		carry = appendUnique(carry, name)
	}
	for _, candidate := range result.Candidates {
		if candidate.Verdict != CandidateVerdictNeutral {
			continue
		}
		for _, name := range candidate.Candidate.TraitNames {
			if slices.Contains(carried, name) {
				continue
			}
			if _, drop := dropped[name]; drop {
				continue
			}
			carry = appendUnique(carry, name)
		}
	}
	return carry
}

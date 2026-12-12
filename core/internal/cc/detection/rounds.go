package detection

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Round engine: compose planned trait sets into candidate trees, build and
// detonate each one, classify the results against the champion with a measured
// band, and apply the planner's keep/drop decision as a champion move.

// roundStore is the persistence a round needs. *TelemetryDB implements it.
type roundStore interface {
	SaveCandidate(context.Context, Candidate) (int64, error)
	SaveEvaluation(context.Context, CandidateEvaluation) error
	SaveRound(context.Context, RoundRecord) error
	Champion(context.Context, string) (ChampionState, bool, error)
	SetChampion(context.Context, ChampionState) error
	TraitByName(context.Context, string, string) (Trait, bool, error)
	TraitsInLoop(context.Context, string) ([]Trait, error)
	SetTraitStatus(context.Context, string, string, string) error
}

// candidateDirName is the worktree name of one candidate: the champion's own
// measurement, or the planned candidate at an index.
func candidateDirName(round, index int) string {
	if index < 0 {
		return baselineCandidateName
	}
	return fmt.Sprintf("r%d-c%d", round, index)
}

// plannedCandidate is one candidate a planner proposes for a round.
type plannedCandidate struct {
	Name            string
	Traits          []string
	BuildOptions    map[string]string
	ProducerOptions map[string]string
	AgentType       string
	AgentUUID       string
	ShellcodeSHA    string
	PackKey         string
}

// CandidateResult is one measured candidate in a round.
type CandidateResult struct {
	Candidate        Candidate
	Summary          replicateSummary
	ScoreModel       string
	Coverage         *TelemetryCoverage
	Verdict          CandidateVerdict
	Verified         bool
	DetectionHigh    bool
	NewDetectionHigh bool
	Execution        string
	Findings         []string
	Conflicts        []traitConflict
	// Artifact, ArtifactSHA, TracePK, and PayloadKey identify the last
	// detonation of a candidate that produced no verified check-in, so the
	// candidate debugger inspects the failure instead of guessing.
	Artifact    string
	ArtifactSHA string
	TracePK     int64
	PayloadKey  string
}

// debugTarget names one round candidate that never checked in. The debugger
// brief carries these fields so the model reads the sandbox trace and the
// guest staging instead of re-deriving the artifact from the source.
type debugTarget struct {
	CandidateID int64
	Name        string
	Traits      []string
	Execution   string
	Verdict     string
	TracePK     int64
	Artifact    string
	ArtifactSHA string
	PayloadKey  string
}

// maxDebugTargets bounds one debugger pass to the first few offline
// candidates; a round with more failures needs a fix, not more sessions.
const maxDebugTargets = 4

// setDebugTargets publishes the offline candidates of the newest round for
// the coordinator's candidate debugger. The editor tool runs on its own
// goroutine, so the hand-off is an atomic pointer.
func (e *evolver) setDebugTargets(targets []debugTarget) {
	if len(targets) == 0 {
		e.debugTargets.Store(nil)
		return
	}
	e.debugTargets.Store(&targets)
}

// takeDebugTargets clears and returns the pending offline candidates, so one
// round triggers at most one debugger pass.
func (e *evolver) takeDebugTargets() []debugTarget {
	pending := e.debugTargets.Swap(nil)
	if pending == nil {
		return nil
	}
	return *pending
}

// offlineDebugTargets selects the candidates the candidate debugger can
// inspect: they built an artifact and the detonation did not produce a
// verified check-in. Blocked and static candidates already carry a detection
// result, and invalid ones never ran.
func offlineDebugTargets(result RoundResult) []debugTarget {
	targets := make([]debugTarget, 0, maxDebugTargets)
	for _, candidate := range result.Candidates {
		if len(targets) >= maxDebugTargets {
			break
		}
		switch candidate.Execution {
		case executionOffline, executionUnverified:
		default:
			continue
		}
		if strings.TrimSpace(candidate.Artifact) == "" {
			continue
		}
		targets = append(targets, debugTarget{
			CandidateID: candidate.Candidate.ID,
			Name:        candidate.Candidate.Name,
			Traits:      append([]string(nil), candidate.Candidate.TraitNames...),
			Execution:   candidate.Execution,
			Verdict:     string(candidate.Verdict),
			TracePK:     candidate.TracePK,
			Artifact:    candidate.Artifact,
			ArtifactSHA: candidate.ArtifactSHA,
			PayloadKey:  candidate.PayloadKey,
		})
	}
	return targets
}

// mergeReplicateExecution keeps the strongest execution outcome observed across
// replicates so a later transient fetch failure cannot downgrade a completed
// EDR block or verified check-in into offline.
func mergeReplicateExecution(current, next string) string {
	if executionRank(next) >= executionRank(current) {
		return next
	}
	return current
}

func executionRank(execution string) int {
	switch execution {
	case executionVerified:
		return 5
	case executionBlocked:
		return 4
	case executionStatic:
		return 3
	case executionOffline:
		return 2
	case executionUnverified:
		return 1
	default:
		return 0
	}
}

func optionsEqual(a, b map[string]string) bool {
	return maps.Equal(canonicalStringMap(a), canonicalStringMap(b))
}

// baselineComparable reports whether a traitless baseline candidate can update
// the champion's stored measurement. An unmeasured champion always adopts its
// first baseline; an already-measured champion only adopts a baseline built
// under the same build and producer option set.
func baselineComparable(champion ChampionState, baseline Candidate) bool {
	return !champion.Measured ||
		(optionsEqual(champion.BuildOptions, baseline.BuildOptions) &&
			optionsEqual(champion.ProducerOptions, baseline.ProducerOptions))
}

// RoundResult is the table the planner decides from.
type RoundResult struct {
	Round      int
	Sigma      float64
	Band       float64
	Champion   ChampionState
	Candidates []CandidateResult
}

// CandidateIdentity is the agent identity one detonation runs under. A fresh
// identity is required for every run because the C2 pins the first key per
// UUID.
type CandidateIdentity struct {
	AgentUUID    string
	ShellcodeSHA string
}

type (
	candidateBuildFunc    func(ctx context.Context, candidate Candidate, dir string) (string, error)
	candidateDetonateFunc func(ctx context.Context, candidate Candidate, artifact string) (CandidateEvaluation, error)
	candidatePrepareFunc  func(ctx context.Context) (CandidateIdentity, error)
)

type roundEngine struct {
	loopID     string
	round      int
	rec        *gitRecorder
	root       sourceRoot
	store      roundStore
	storeRoot  string
	replicates int
	// note is the round's prediction, stored with the round record.
	note string
	// requireUsableExecution rejects a baseline with no usable execution signal
	// when the loop runs dynamic or EDR stages, so an offline build is not
	// recorded as the champion's score reference.
	requireUsableExecution bool
	build                  candidateBuildFunc
	detonate               candidateDetonateFunc
	// prepare rotates the agent before each build so a run never reuses an
	// identity the C2 has already pinned.
	prepare candidatePrepareFunc
}

// Blocked reports whether the endpoint stopped the candidate before it ran.
func (c CandidateResult) Blocked() bool {
	return c.Execution == executionBlocked
}

// referenceMeasured reports whether a baseline candidate is a score reference:
// it built, it was measured, and (in a dynamic loop) it produced a real
// detection result rather than an execution failure.
func referenceMeasured(candidate CandidateResult, requireUsableExecution bool) bool {
	if candidate.Candidate.State == CandidateStateInvalid || candidate.Summary.N == 0 {
		return false
	}
	if !requireUsableExecution {
		return true
	}
	switch candidate.Execution {
	case executionVerified, executionBlocked, executionStatic:
		return true
	}
	return false
}

// classifyUnreferenced handles the first round of a loop whose champion has no
// measured score. The first candidate that yields a real score from a usable
// execution establishes the reference; a static score from a payload that never
// ran is not a detection measurement.
func classifyUnreferenced(candidate CandidateResult) CandidateVerdict {
	if candidate.Summary.N == 0 {
		return CandidateVerdictNeutral
	}
	switch candidate.Execution {
	case executionVerified, executionBlocked, executionStatic:
		return CandidateVerdictAccepted
	}
	return CandidateVerdictRejected
}

// classifyUnscored handles a candidate whose run produced no score. A fresh
// detection high rejects, a clean verified or static run with preserved
// scanner coverage drops to tier 0 and is accepted, and an unscored blocked or
// coverage-degraded run stays neutral.
func classifyUnscored(newDetectionHigh, clean bool) CandidateVerdict {
	switch {
	case newDetectionHigh:
		return CandidateVerdictRejected
	case clean:
		return CandidateVerdictAccepted
	default:
		return CandidateVerdictNeutral
	}
}

// Run composes and evaluates every planned candidate against the champion.
// When the champion has no measured score yet, a baseline candidate (no
// traits) is measured first so the round has a reference point.
func (r *roundEngine) Run(ctx context.Context, base ChampionState, planned []plannedCandidate) (RoundResult, error) {
	var result RoundResult
	if r == nil || r.rec == nil || r.store == nil {
		return result, fmt.Errorf("round engine is not configured")
	}
	if r.round <= 0 {
		return result, fmt.Errorf("round must be positive")
	}
	if r.build == nil || r.detonate == nil {
		return result, fmt.Errorf("round engine needs a build and a detonate function")
	}
	if r.replicates <= 0 {
		r.replicates = DefaultReplicates
	}
	base, err := r.ensureChampion(ctx, base)
	if err != nil {
		return result, err
	}
	result = RoundResult{Round: r.round, Champion: base}
	baselineHigh := base.High
	retainedMeasured := base.Measured
	retainedScore := base.Score
	retainedModel := base.ScoreModel
	var baseCoverage *TelemetryCoverage
	var roundBuildOpts, roundProducerOpts map[string]string
	var roundAgentType string
	if len(planned) > 0 {
		roundBuildOpts = planned[0].BuildOptions
		roundProducerOpts = planned[0].ProducerOptions
		roundAgentType = planned[0].AgentType
	}
	optionsDrifted := base.Measured && len(planned) > 0 &&
		(!optionsEqual(base.BuildOptions, roundBuildOpts) || !optionsEqual(base.ProducerOptions, roundProducerOpts))
	if !base.Measured || optionsDrifted {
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
			BuildOptions:    roundBuildOpts,
			ProducerOptions: roundProducerOpts,
			AgentType:       roundAgentType,
		}
		baseline, err := r.evaluate(ctx, base, baselinePlan, candidateDirName(r.round, -1), true)
		if err != nil {
			return result, err
		}
		result.Candidates = append(result.Candidates, baseline)
		if referenceMeasured(baseline, r.requireUsableExecution) {
			// The retained source produced a real measurement; it is now the
			// score reference for this round.
			base.Measured = true
			base.Score = baseline.Summary.Median
			base.ScoreModel = baseline.ScoreModel
			base.Execution = baseline.Execution
			base.Findings = baseline.Findings
			base.High = baseline.DetectionHigh
			base.BuildOptions = maps.Clone(baseline.Candidate.BuildOptions)
			base.ProducerOptions = maps.Clone(baseline.Candidate.ProducerOptions)
			baseCoverage = baseline.Coverage
			result.Champion = base
			baselineHigh = baseline.DetectionHigh
		}
	}
	for i, plan := range planned {
		if err := validateTraitSet(plan.Traits); err != nil {
			return result, fmt.Errorf("candidate %d: %w", i, err)
		}
		candidate, err := r.evaluate(ctx, base, plan, candidateDirName(r.round, i), false)
		if err != nil {
			return result, err
		}
		result.Candidates = append(result.Candidates, candidate)
	}
	roundModel := base.ScoreModel
	if roundModel == "" {
		for _, c := range result.Candidates {
			if c.ScoreModel != "" {
				roundModel = c.ScoreModel
				break
			}
		}
	}
	result.Sigma = estimateSigma(result.Candidates)
	result.Band = acceptanceBandForModel(result.Sigma, r.replicates, roundModel)
	for i := range result.Candidates {
		candidate := &result.Candidates[i]
		if len(candidate.Candidate.TraitNames) == 0 {
			if candidate.Candidate.State == CandidateStateInvalid {
				candidate.Verdict = CandidateVerdictInvalid
			} else {
				candidate.Verdict = CandidateVerdictBaseline
			}
			candidate.Candidate.Verdict = string(candidate.Verdict)
			if _, err := r.store.SaveCandidate(ctx, candidate.Candidate); err != nil {
				return result, err
			}
			continue
		}
		if baselineHigh {
			candidate.NewDetectionHigh = false
		}
		switch {
		case candidate.Candidate.State == CandidateStateInvalid:
			candidate.Verdict = CandidateVerdictRejected
		case !base.Measured:
			// There is no score reference: the first candidate that yields a
			// real score establishes it.
			candidate.Verdict = classifyUnreferenced(*candidate)
		case r.requireUsableExecution && !candidate.Verified && !candidate.Blocked() && candidate.Execution != executionStatic:
			// An offline or unverified run is not a detection measurement; a
			// lower score from a payload that never ran is not progress.
			candidate.Verdict = CandidateVerdictRejected
		case candidate.Summary.N == 0:
			// The run produced no score. A clean verified or static run that
			// keeps baseline scanner coverage eliminates all detections and
			// findings (tier 0); an unscored blocked or coverage-degraded run
			// stays neutral unless a fresh detection decides otherwise.
			clean := !candidate.DetectionHigh &&
				(candidate.Verified || candidate.Execution == executionStatic) &&
				(scoreTier(base.ScoreModel) > 0 || base.Score > 0) &&
				coverageSufficientForComparison(baseCoverage, candidate.Coverage)
			candidate.Verdict = classifyUnscored(candidate.NewDetectionHigh, clean)
		case base.ScoreModel != "" && candidate.ScoreModel != "" && base.ScoreModel != candidate.ScoreModel:
			// Never compare numeric values across different score models; judge
			// by tier transition (e.g. ML alert -> hygiene-only is a win).
			baseTier := scoreTier(base.ScoreModel)
			candTier := scoreTier(candidate.ScoreModel)
			switch {
			case candidate.NewDetectionHigh || candTier > baseTier:
				candidate.Verdict = CandidateVerdictRejected
			case candTier < baseTier:
				if isFindingsScoreModel(candidate.ScoreModel) && !coverageSufficientForComparison(baseCoverage, candidate.Coverage) {
					candidate.Verdict = CandidateVerdictNeutral
				} else {
					candidate.Verdict = CandidateVerdictAccepted
				}
			default:
				candidate.Verdict = CandidateVerdictNeutral
			}
		default:
			// Never classify a candidate as progress if it is worse than the
			// retained champion's score under the same score model, even when
			// drifted options raised this round's baseline above the champion.
			refScore := base.Score
			sameRetainedModel := retainedModel == "" || base.ScoreModel == "" || retainedModel == base.ScoreModel
			if retainedMeasured && sameRetainedModel && retainedScore > 0 && retainedScore < refScore {
				refScore = retainedScore
			}
			candidate.Verdict = classifyCandidate(refScore, candidate.Summary.Median, result.Band,
				candidate.NewDetectionHigh)
			if candidate.Verdict == CandidateVerdictAccepted &&
				isFindingsScoreModel(candidate.ScoreModel) &&
				!coverageSufficientForComparison(baseCoverage, candidate.Coverage) {
				candidate.Verdict = CandidateVerdictNeutral
			}
		}
		candidate.Candidate.Verdict = string(candidate.Verdict)
		if _, err := r.store.SaveCandidate(ctx, candidate.Candidate); err != nil {
			return result, err
		}
	}
	if err := r.store.SaveRound(ctx, RoundRecord{
		LoopID: r.loopID, Round: r.round, Plan: r.note, Verdict: RoundVerdictEvaluated,
		Sigma: result.Sigma, Band: result.Band,
	}); err != nil {
		return result, err
	}
	if err := r.rec.TagRound(r.root, r.round, base.CommitSHA); err != nil {
		return result, fmt.Errorf("tag round %d: %w", r.round, err)
	}
	return result, nil
}

// evaluate composes, builds, and detonates one candidate.
func (r *roundEngine) evaluate(ctx context.Context, base ChampionState, plan plannedCandidate, dirName string, baseline bool) (CandidateResult, error) {
	result := CandidateResult{}
	candidate := Candidate{
		LoopID:          r.loopID,
		Name:            plan.Name,
		Round:           r.round,
		BaseCommit:      base.CommitSHA,
		TraitNames:      append([]string(nil), plan.Traits...),
		BuildOptions:    plan.BuildOptions,
		ProducerOptions: plan.ProducerOptions,
		AgentType:       plan.AgentType,
		AgentUUID:       plan.AgentUUID,
		ShellcodeSHA:    plan.ShellcodeSHA,
		PackKey:         plan.PackKey,
		State:           CandidateStateBuilt,
	}
	traits := make([]composedTrait, 0, len(plan.Traits))
	for _, name := range plan.Traits {
		trait, ok, err := r.store.TraitByName(ctx, r.loopID, name)
		if err != nil {
			return result, err
		}
		if !ok {
			return result, fmt.Errorf("trait %q is not committed; commit it before evaluating it", name)
		}
		if strings.TrimSpace(trait.CommitSHA) == "" {
			return result, fmt.Errorf("trait %q has no commit", name)
		}
		traits = append(traits, composedTrait{Name: trait.Name, Commit: trait.CommitSHA})
		candidate.TraitIDs = append(candidate.TraitIDs, trait.ID)
		candidate.CompositionCommits = append(candidate.CompositionCommits, trait.CommitSHA)
	}
	dir := r.candidateDir(dirName)
	conflicts, err := r.rec.ComposeCandidate(ctx, r.root, base.CommitSHA, traits, dir)
	if err != nil {
		return result, err
	}
	if len(conflicts) > 0 {
		reasons := make([]string, 0, len(conflicts))
		for _, conflict := range conflicts {
			reasons = append(reasons, conflict.String())
		}
		return r.invalidCandidate(ctx, result, candidate, conflicts, strings.Join(reasons, "; "))
	}
	treeSHA, err := hashSourceDir(dir)
	if err != nil {
		return result, fmt.Errorf("hash candidate %s: %w", plan.Name, err)
	}
	candidate.TreeSHA = treeSHA
	scoresByModel := make(map[string][]float64, 2)
	coveragesByModel := make(map[string][]*TelemetryCoverage, 2)
	var allCoverages []*TelemetryCoverage
	var modelOrder []string
	scored := 0
	noScore := 0
	var findings []string
	verified := false
	newHigh := false
	execution := ""
	var lastArtifact, lastArtifactSHA, lastPayloadKey string
	var lastTrace int64
	persisted := false
	for replicate := range r.replicates {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		if r.prepare != nil {
			identity, err := r.prepare(ctx)
			if err != nil {
				if scored > 0 {
					break
				}
				return r.invalidCandidate(ctx, result, candidate, nil, err.Error())
			}
			candidate.AgentUUID = identity.AgentUUID
			candidate.ShellcodeSHA = identity.ShellcodeSHA
		}
		candidate.DesignKey = candidateDesignKey(candidate.TreeSHA, candidate.BuildOptions,
			candidate.ProducerOptions, candidate.AgentType, candidate.ShellcodeSHA, candidate.PackKey)
		artifact, err := r.build(ctx, candidate, dir)
		if err != nil {
			if scored > 0 {
				break
			}
			return r.invalidCandidate(ctx, result, candidate, nil, err.Error())
		}
		if !persisted {
			// Each replicate rotates the agent, so the candidate row records
			// the first replicate's identity. Every artifact is recorded on
			// its own evaluation row.
			candidate.State = CandidateStateEvaluated
			if err := r.persist(ctx, &candidate); err != nil {
				return result, err
			}
			persisted = true
		}
		evaluation, err := r.detonate(ctx, candidate, artifact)
		if err != nil {
			if ctx.Err() != nil {
				return result, err
			}
			if scored > 0 {
				// A later replicate failed in the sandbox or its analyzer
				// fetch. Keep the scans that produced a classifier verdict;
				// discarding them would lose the candidate and the round.
				break
			}
			if errors.Is(err, ErrSandboxUnreachable) {
				// An unreachable sandbox is not a candidate failure. Abort the
				// round so the trait stays committed and can be measured again;
				// rejecting it here would teach the planner a false loss.
				return result, fmt.Errorf("candidate %s: %w", plan.Name, err)
			}
			return r.invalidCandidate(ctx, result, candidate, nil, err.Error())
		}
		evaluation.CandidateID = candidate.ID
		evaluation.Replicate = replicate
		if evaluation.ArtifactSHA == "" {
			evaluation.ArtifactSHA = fileSHA256(artifact)
		}
		if err := r.store.SaveEvaluation(ctx, evaluation); err != nil {
			return result, err
		}
		if evaluation.Model != "" {
			scored++
			if _, seen := scoresByModel[evaluation.Model]; !seen {
				modelOrder = append(modelOrder, evaluation.Model)
			}
			scoresByModel[evaluation.Model] = append(scoresByModel[evaluation.Model], evaluation.Score)
			coveragesByModel[evaluation.Model] = append(coveragesByModel[evaluation.Model], evaluation.Coverage)
		} else {
			noScore++
		}
		allCoverages = append(allCoverages, evaluation.Coverage)
		if executionRank(evaluation.Execution) >= executionRank(execution) {
			execution = evaluation.Execution
			lastArtifact, lastArtifactSHA = artifact, evaluation.ArtifactSHA
			lastTrace, lastPayloadKey = evaluation.TracePK, evaluation.PayloadKey
		}
		for _, finding := range evaluation.Findings {
			findings = appendUnique(findings, finding)
		}
		verified = verified || evaluation.Verified
		newHigh = newHigh || evaluation.DetectionHigh
	}
	if !persisted {
		return r.invalidCandidate(ctx, result, candidate, nil, "candidate produced no build")
	}
	scoreModel, scores, mismatched := selectScoreModel(scoresByModel, modelOrder)
	noScore += mismatched
	result.Candidate = candidate
	result.Summary = summarizeReplicates(scores)
	result.Summary.NoScore = noScore
	result.ScoreModel = scoreModel
	if scoreModel != "" {
		result.Coverage = intersectCoverage(coveragesByModel[scoreModel])
	} else {
		result.Coverage = intersectCoverage(allCoverages)
	}
	result.Execution = execution
	result.Findings = findings
	result.Verified = verified
	result.DetectionHigh = newHigh
	result.NewDetectionHigh = newHigh
	result.Artifact = lastArtifact
	result.ArtifactSHA = lastArtifactSHA
	result.TracePK = lastTrace
	result.PayloadKey = lastPayloadKey
	return result, nil
}

// invalidCandidate records a candidate that cannot be measured and returns it
// as rejected without spending a detonation.
func (r *roundEngine) invalidCandidate(ctx context.Context, result CandidateResult, candidate Candidate, conflicts []traitConflict, reason string) (CandidateResult, error) {
	candidate.State = CandidateStateInvalid
	candidate.Verdict = string(CandidateVerdictRejected)
	candidate.Reason = clipUTF8(sanitizeLine(reason), 800)
	if err := r.persist(ctx, &candidate); err != nil {
		return result, err
	}
	result.Candidate = candidate
	result.Conflicts = conflicts
	return result, nil
}

// keepChampion applies a decision that retains the current champion. It still
// records a valid baseline measurement and the fate of every round trait, so a
// "keep" cannot silently discard the round's evidence.
func (r *roundEngine) keepChampion(ctx context.Context, base ChampionState, result RoundResult, decision RoundDecision) (ChampionState, error) {
	dropped, err := r.validateKeepDecisionTraits(ctx, base, result, decision)
	if err != nil {
		return base, err
	}
	state := base
	if baseline, ok := roundBaseline(result); ok &&
		referenceMeasured(baseline, r.requireUsableExecution) &&
		baselineComparable(state, baseline.Candidate) {
		state.Measured = true
		state.Score = baseline.Summary.Median
		state.ScoreModel = baseline.ScoreModel
		state.Execution = baseline.Execution
		state.Findings = baseline.Findings
		state.High = baseline.DetectionHigh
		state.BuildOptions = maps.Clone(baseline.Candidate.BuildOptions)
		state.ProducerOptions = maps.Clone(baseline.Candidate.ProducerOptions)
	}
	if err := r.applyTraitVerdicts(ctx, &state, result, dropped); err != nil {
		return base, err
	}
	if err := r.store.SetChampion(ctx, state); err != nil {
		return base, err
	}
	return state, nil
}

// decisionTraitNames returns every trait the loop has ever recorded, so a
// decision may name a trait resolved in an earlier round instead of being
// rejected as unknown.
func (r *roundEngine) decisionTraitNames(ctx context.Context) map[string]struct{} {
	out := map[string]struct{}{}
	traits, err := r.store.TraitsInLoop(ctx, r.loopID)
	if err != nil {
		return out
	}
	for _, trait := range traits {
		out[trait.Name] = struct{}{}
	}
	return out
}

// validateKeepDecisionTraits checks keep/drop lists for decisions that keep the
// current champion commit (either champion=0 or a baseline candidate id). The
// retained set includes the traits the champion carries but has not committed,
// and a drop may name a trait an earlier round already resolved.
func (r *roundEngine) validateKeepDecisionTraits(ctx context.Context, base ChampionState, result RoundResult, decision RoundDecision) (map[string]struct{}, error) {
	known := make(map[string]struct{})
	for _, candidate := range result.Candidates {
		for _, name := range candidate.Candidate.TraitNames {
			known[name] = struct{}{}
		}
	}
	// The retained champion's own traits are valid keep names: the planner
	// sees them in the brief and lists them even when this round re-measured
	// none of them. Carried traits are retained but not committed.
	retained := make(map[string]struct{}, len(base.Traits)+len(base.Carry))
	for _, name := range base.Traits {
		retained[name] = struct{}{}
		known[name] = struct{}{}
	}
	for _, name := range base.Carry {
		retained[name] = struct{}{}
		known[name] = struct{}{}
	}
	historic := r.decisionTraitNames(ctx)
	for _, name := range decision.Keep {
		if _, ok := retained[name]; ok {
			// Keeping a trait the champion already carries is a no-op.
			continue
		}
		if _, ok := known[name]; !ok {
			return nil, fmt.Errorf("keep names unknown trait %q", name)
		}
		return nil, fmt.Errorf("keep names %q, but no candidate was chosen; pass that candidate's id instead", name)
	}
	dropped := make(map[string]struct{}, len(decision.Drop))
	for _, name := range decision.Drop {
		if slices.Contains(base.Traits, name) {
			return nil, fmt.Errorf("drop names %q, which the retained commit carries", name)
		}
		if _, ok := known[name]; ok {
			dropped[name] = struct{}{}
			continue
		}
		if _, ok := historic[name]; ok {
			// Already resolved by the round that produced it; a repeated drop
			// is a no-op, not a planner error.
			continue
		}
		return nil, fmt.Errorf("drop names unknown trait %q", name)
	}
	return dropped, nil
}

// applyTraitVerdicts records the round's trait lifecycle against the retained
// state: a trait the champion now carries is accepted, a carried or neutral one
// stays neutral, and everything else is dropped, including a trait the decision
// explicitly drops. A dropped carried trait is removed from the carry set.
func (r *roundEngine) applyTraitVerdicts(ctx context.Context, state *ChampionState, result RoundResult, dropped map[string]struct{}) error {
	known := make(map[string]struct{})
	verdicts := make(map[string]CandidateVerdict)
	for _, candidate := range result.Candidates {
		for _, name := range candidate.Candidate.TraitNames {
			known[name] = struct{}{}
			verdicts[name] = candidate.Verdict
		}
	}
	for _, name := range state.Traits {
		known[name] = struct{}{}
	}
	for _, name := range state.Carry {
		known[name] = struct{}{}
	}
	for name := range dropped {
		known[name] = struct{}{}
	}
	for name := range known {
		status := TraitStatusDropped
		switch {
		case slices.Contains(state.Traits, name):
			status = TraitStatusAccepted
			state.Carry = removeTraitName(state.Carry, name)
		case slices.Contains(state.Carry, name):
			status = TraitStatusNeutral
		case verdicts[name] == CandidateVerdictNeutral:
			status = TraitStatusNeutral
		}
		if _, drop := dropped[name]; drop && status != TraitStatusAccepted {
			status = TraitStatusDropped
			state.Carry = removeTraitName(state.Carry, name)
		}
		if err := r.store.SetTraitStatus(ctx, r.loopID, name, status); err != nil {
			return err
		}
	}
	return nil
}

// removeTraitName returns a copy of names without remove, preserving order
// without mutating the caller's backing array.
func removeTraitName(names []string, remove string) []string {
	if !slices.Contains(names, remove) {
		return names
	}
	kept := make([]string, 0, len(names)-1)
	for _, name := range names {
		if name != remove {
			kept = append(kept, name)
		}
	}
	return kept
}

// roundBaseline returns the champion's own measurement candidate. It is the
// only candidate with no traits.
func roundBaseline(result RoundResult) (CandidateResult, bool) {
	for _, candidate := range result.Candidates {
		if len(candidate.Candidate.TraitNames) == 0 {
			return candidate, true
		}
	}
	return CandidateResult{}, false
}

// acceptedImprovement returns the round's first candidate the host classified
// as progress, so a decision cannot keep a worse champion while a measured
// improvement sits in the same round.
func acceptedImprovement(result RoundResult) *CandidateResult {
	for i := range result.Candidates {
		if result.Candidates[i].Verdict == CandidateVerdictAccepted {
			return &result.Candidates[i]
		}
	}
	return nil
}

// ApplyDecision moves the champion to the chosen measured candidate. It never
// merges a candidate that the round did not measure, and it never moves the
// champion to a candidate that was rejected.
func (r *roundEngine) ApplyDecision(ctx context.Context, result RoundResult, decision RoundDecision) (ChampionState, error) {
	base := result.Champion
	record := RoundRecord{
		LoopID:         r.loopID,
		Round:          result.Round,
		Decision:       decision.Rationale,
		ChampionBefore: base.CommitSHA,
	}
	if decision.Champion == 0 {
		// A measured improvement is the host's own verdict. Keeping the
		// champion over it would discard the only evidence the round produced
		// and leave a worse artifact retained, so the planner must name it.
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
	chosen, ok := findCandidate(result, decision.Champion)
	if !ok {
		return base, fmt.Errorf("candidate %d is not part of round %d", decision.Champion, result.Round)
	}
	if chosen.Candidate.State == CandidateStateInvalid {
		return base, fmt.Errorf("candidate %d is invalid and cannot become the champion", decision.Champion)
	}
	if chosen.Verdict == CandidateVerdictRejected {
		return base, fmt.Errorf("candidate %d was rejected; it cannot become the champion", decision.Champion)
	}
	if len(chosen.Candidate.TraitNames) == 0 {
		// The round only measured the champion source; record its score and
		// keep the commit, so the next round has a reference point. Only a
		// baseline built with the champion's own options is comparable: a
		// global build or producer option change rebuilds the same source
		// differently, and adopting that score would pin the drifted artifact
		// as the reference while the stored options silently move with it.
		dropped, err := r.validateKeepDecisionTraits(ctx, base, result, decision)
		if err != nil {
			return base, err
		}
		state := base
		if chosen.Summary.N > 0 && baselineComparable(state, chosen.Candidate) {
			state.Measured = true
			state.Score = chosen.Summary.Median
			state.ScoreModel = chosen.ScoreModel
			state.Findings = chosen.Findings
			state.Execution = chosen.Execution
			state.High = chosen.DetectionHigh
			state.BuildOptions = maps.Clone(chosen.Candidate.BuildOptions)
			state.ProducerOptions = maps.Clone(chosen.Candidate.ProducerOptions)
		}
		// The baseline path keeps the champion, so the round's traits never
		// move it; their lifecycle still has to follow the decision, or a
		// dropped trait stays "committed" and later rounds and the report
		// treat it as live.
		if err := r.applyTraitVerdicts(ctx, &state, result, dropped); err != nil {
			return base, err
		}
		if err := r.store.SetChampion(ctx, state); err != nil {
			return base, err
		}
		record.Verdict = RoundVerdictBaseline
		record.ChampionAfter = state.CommitSHA
		return state, r.store.SaveRound(ctx, record)
	}
	if err := checkDecisionTraits(result, chosen, decision, r.decisionTraitNames(ctx)); err != nil {
		return base, err
	}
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
		return base, err
	}
	if len(conflicts) > 0 {
		return base, fmt.Errorf("chosen candidate does not compose cleanly: %v", conflicts)
	}
	parents := append([]string{base.CommitSHA}, chosen.Candidate.CompositionCommits...)
	message := fmt.Sprintf("round %d: %s", result.Round, strings.Join(chosen.Candidate.TraitNames, "+"))
	commit, err := r.rec.CommitComposition(ctx, r.root, dir, message, parents)
	if err != nil {
		return base, err
	}
	if err := r.rec.MoveRef(r.root, championBranch, commit); err != nil {
		return base, err
	}
	// The chosen candidate is composed on the champion commit, so the new
	// champion carries the retained traits as well as the chosen one. Traits
	// held in carry (neutral prerequisites) survive unless the decision drops
	// them; a promotion must not silently forget them.
	carried := append([]string(nil), base.Traits...)
	for _, name := range chosen.Candidate.TraitNames {
		carried = appendUnique(carried, name)
	}
	droppedNames := make(map[string]struct{}, len(decision.Drop))
	for _, name := range decision.Drop {
		droppedNames[name] = struct{}{}
	}
	carry := make([]string, 0, len(base.Carry))
	for _, name := range base.Carry {
		if slices.Contains(carried, name) {
			continue
		}
		if _, drop := droppedNames[name]; drop {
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
			if _, drop := droppedNames[name]; drop {
				continue
			}
			carry = appendUnique(carry, name)
		}
	}
	state := ChampionState{
		LoopID:          r.loopID,
		CommitSHA:       commit,
		Candidate:       chosen.Candidate.ID,
		Traits:          carried,
		Carry:           carry,
		Measured:        chosen.Summary.N > 0,
		Score:           chosen.Summary.Median,
		ScoreModel:      chosen.ScoreModel,
		Findings:        chosen.Findings,
		Execution:       chosen.Execution,
		High:            chosen.DetectionHigh,
		BuildOptions:    maps.Clone(chosen.Candidate.BuildOptions),
		ProducerOptions: maps.Clone(chosen.Candidate.ProducerOptions),
	}
	if err := r.applyTraitVerdicts(ctx, &state, result, droppedNames); err != nil {
		return base, err
	}
	if err := r.store.SetChampion(ctx, state); err != nil {
		return base, err
	}
	if err := r.rec.TagRound(r.root, result.Round, commit); err != nil {
		return base, err
	}
	record.Verdict = string(chosen.Verdict)
	record.ChampionAfter = commit
	record.ChampionCandidate = chosen.Candidate.ID
	if err := r.store.SaveRound(ctx, record); err != nil {
		return base, err
	}
	return state, nil
}

// checkDecisionTraits enforces that keep/drop name traits that exist in this
// round and that keep names only traits of the chosen candidate. Keeping a
// trait the champion already carries is a no-op: that trait already lives in
// the retained commit the candidate is composed on.
func checkDecisionTraits(result RoundResult, chosen CandidateResult, decision RoundDecision, historic map[string]struct{}) error {
	known := map[string]struct{}{}
	for _, candidate := range result.Candidates {
		for _, name := range candidate.Candidate.TraitNames {
			known[name] = struct{}{}
		}
	}
	retained := make(map[string]struct{}, len(result.Champion.Traits)+len(result.Champion.Carry))
	for _, name := range result.Champion.Traits {
		retained[name] = struct{}{}
	}
	for _, name := range result.Champion.Carry {
		retained[name] = struct{}{}
	}
	for _, name := range decision.Keep {
		if _, ok := retained[name]; ok {
			continue
		}
		if _, ok := known[name]; !ok {
			return fmt.Errorf("keep names unknown trait %q", name)
		}
		if !slices.Contains(chosen.Candidate.TraitNames, name) {
			return fmt.Errorf("keep names %q, which is not part of the chosen candidate", name)
		}
	}
	for _, name := range decision.Drop {
		if slices.Contains(chosen.Candidate.TraitNames, name) {
			return fmt.Errorf("drop names %q, which is part of the chosen candidate", name)
		}
		if slices.Contains(result.Champion.Traits, name) {
			return fmt.Errorf("drop names %q, which the retained commit carries", name)
		}
		if _, ok := known[name]; ok {
			continue
		}
		if _, ok := retained[name]; ok {
			continue
		}
		if _, ok := historic[name]; ok {
			continue
		}
		return fmt.Errorf("drop names unknown trait %q", name)
	}
	return nil
}

func (r *roundEngine) persist(ctx context.Context, candidate *Candidate) error {
	id, err := r.store.SaveCandidate(ctx, *candidate)
	if err != nil {
		return err
	}
	candidate.ID = id
	return nil
}

func (r *roundEngine) candidateDir(name string) string {
	return filepath.Join(r.storeRoot, "worktrees", sanitizeName(r.loopID), "candidates", sanitizeName(name), r.root.Name)
}

// ensureChampion resolves the retained commit, recording the baseline as the
// champion on a fresh loop.
func (r *roundEngine) ensureChampion(ctx context.Context, base ChampionState) (ChampionState, error) {
	if strings.TrimSpace(base.CommitSHA) != "" {
		return base, nil
	}
	if stored, ok, err := r.store.Champion(ctx, r.loopID); err != nil {
		return base, err
	} else if ok && strings.TrimSpace(stored.CommitSHA) != "" {
		return stored, nil
	}
	head, err := r.rec.resolveCommit(r.root, "HEAD")
	if err != nil {
		return base, err
	}
	if err := r.rec.MoveRef(r.root, championBranch, head.String()); err != nil {
		return base, err
	}
	state := ChampionState{LoopID: r.loopID, CommitSHA: head.String()}
	if err := r.store.SetChampion(ctx, state); err != nil {
		return base, err
	}
	return state, nil
}

func findCandidate(result RoundResult, id int64) (CandidateResult, bool) {
	for _, candidate := range result.Candidates {
		if candidate.Candidate.ID == id {
			return candidate, true
		}
	}
	return CandidateResult{}, false
}

// estimateSigma is half the observed range of the widest candidate, the
// simplest robust estimate of the endpoint's own spread for one round.
func estimateSigma(candidates []CandidateResult) float64 {
	var sigma float64
	for _, candidate := range candidates {
		if candidate.Summary.N < 2 {
			continue
		}
		spread := (candidate.Summary.Max - candidate.Summary.Min) / 2
		if spread > sigma {
			sigma = spread
		}
	}
	return sigma
}

// hashSourceDir hashes a composed candidate tree so the design key names the
// exact source the build read.
func hashSourceDir(dir string) (string, error) {
	hash := sha256.New()
	files := 0
	err := walkSourceFiles(dir, func(rel, path string) error {
		body, err := os.Open(path)
		if err != nil {
			return err
		}
		defer body.Close()
		fmt.Fprintf(hash, "%s\x00", rel)
		if _, err := io.Copy(hash, body); err != nil {
			return err
		}
		_, err = hash.Write([]byte{0})
		files++
		return err
	})
	if err != nil {
		return "", err
	}
	if files == 0 {
		return "", nil
	}
	return "sha256:" + hex.EncodeToString(hash.Sum(nil)), nil
}

// fileSHA256 streams a file into a sha256 digest, returning an empty string
// when it cannot be read.
func fileSHA256(path string) string {
	digest, err := fileDigest(path)
	if err != nil {
		return ""
	}
	return "sha256:" + digest
}

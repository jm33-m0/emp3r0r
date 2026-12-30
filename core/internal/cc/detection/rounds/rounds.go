package rounds

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/gitstore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/pathutil"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
)

// Round engine: compose planned trait sets into candidate trees, build and
// detonate each one, classify the results against the champion with a measured
// band, and apply the planner's keep/drop decision as a champion move.

// Store is the persistence a round needs. *TelemetryDB implements it.
type Store interface {
	SaveCandidate(context.Context, model.Candidate) (int64, error)
	SaveEvaluation(context.Context, model.CandidateEvaluation) error
	SaveRound(context.Context, model.RoundRecord) error
	Champion(context.Context, string) (model.ChampionState, bool, error)
	SetChampion(context.Context, model.ChampionState) error
	TraitByName(context.Context, string, string) (model.Trait, bool, error)
	TraitsInLoop(context.Context, string) ([]model.Trait, error)
	SetTraitStatus(context.Context, string, string, string) error
}

// CandidateDirName is the worktree name of one candidate: the champion's own
// measurement, or the planned candidate at an index.
func CandidateDirName(round, index int) string {
	if index < 0 {
		return model.BaselineCandidateName
	}
	return fmt.Sprintf("r%d-c%d", round, index)
}

func isOptionPlan(plan evolvecore.PlannedCandidate) bool {
	return model.IsOptionTraitSet(plan.Name, plan.Traits) || model.IsExternalSourceTraitSet(plan.Name, plan.Traits)
}

// maxDebugTargets bounds one debugger pass to the first few offline
// candidates; a round with more failures needs a fix, not more sessions.
const maxDebugTargets = 4

func isDebugTargetExecution(execution string) bool {
	switch execution {
	case evolvecore.ExecutionOffline, evolvecore.ExecutionUnverified:
		return true
	default:
		return false
	}
}

// OfflineDebugTargets selects candidates the candidate debugger can inspect:
// a replicate built an artifact and produced no verified check-in. A blocked
// sibling replicate must not hide an offline replicate in the same candidate.
// Promising clean runs are preferred. When a round has no promising clean
// offline target and no verified or accepted candidate, eligible high-detected
// offline runs (prioritizing the baseline) still get a debugger pass so dynamic
// telemetry findings recorded before check-in do not starve crash diagnosis.
func OfflineDebugTargets(result model.RoundResult) []evolvecore.DebugTarget {
	if targets := collectPromisingDebugTargets(result); len(targets) > 0 {
		return targets
	}
	return collectFallbackDebugTargets(result)
}

func roundHasVerifiedOrAccepted(result model.RoundResult) bool {
	for _, candidate := range result.Candidates {
		if candidate.Candidate.State == model.CandidateStateInvalid {
			continue
		}
		if candidate.Verified || candidate.Execution == evolvecore.ExecutionVerified || candidate.Verdict == model.CandidateVerdictAccepted {
			return true
		}
	}
	return false
}

func makeDebugTarget(candidate model.CandidateResult, run model.CandidateReplicate) evolvecore.DebugTarget {
	return evolvecore.DebugTarget{
		CandidateID:        candidate.Candidate.ID,
		Name:               candidate.Candidate.Name,
		Traits:             append([]string(nil), candidate.Candidate.TraitNames...),
		BaseCommit:         candidate.Candidate.BaseCommit,
		CompositionCommits: append([]string(nil), candidate.Candidate.CompositionCommits...),
		Execution:          run.Execution,
		Verdict:            string(candidate.Verdict),
		TracePK:            run.TracePK,
		Artifact:           run.Artifact,
		ArtifactSHA:        run.ArtifactSHA,
		PayloadKey:         run.PayloadKey,
	}
}

func collectPromisingDebugTargets(result model.RoundResult) []evolvecore.DebugTarget {
	targets := make([]evolvecore.DebugTarget, 0, maxDebugTargets)
	for _, candidate := range result.Candidates {
		if len(targets) >= maxDebugTargets {
			break
		}
		if candidate.Candidate.State == model.CandidateStateInvalid {
			continue
		}
		run, ok := promisingOfflineReplicate(candidate, result.Champion, result.Band)
		if !ok {
			continue
		}
		targets = append(targets, makeDebugTarget(candidate, run))
	}
	return targets
}

type fallbackDebugCandidate struct {
	candidate model.CandidateResult
	run       model.CandidateReplicate
	baseline  bool
}

func collectFallbackDebugTargets(result model.RoundResult) []evolvecore.DebugTarget {
	if roundHasVerifiedOrAccepted(result) {
		return nil
	}
	allowNonBaseline := result.Champion.Execution != evolvecore.ExecutionVerified &&
		(!result.Champion.Measured || result.Champion.High)
	var picked []fallbackDebugCandidate
	for _, candidate := range result.Candidates {
		if candidate.Candidate.State == model.CandidateStateInvalid {
			continue
		}
		baseline := model.IsBaselineCandidate(candidate.Candidate)
		if !baseline && !allowNonBaseline {
			continue
		}
		run, ok := fallbackOfflineReplicate(candidate, result.Champion, result.Band, baseline)
		if !ok {
			continue
		}
		picked = append(picked, fallbackDebugCandidate{
			candidate: candidate,
			run:       run,
			baseline:  baseline,
		})
	}
	if len(picked) == 0 {
		return nil
	}
	slices.SortStableFunc(picked, func(a, b fallbackDebugCandidate) int {
		if a.baseline != b.baseline {
			if a.baseline {
				return -1
			}
			return 1
		}
		return compareDebugReplicate(a.run, b.run)
	})
	if len(picked) > maxDebugTargets {
		picked = picked[:maxDebugTargets]
	}
	targets := make([]evolvecore.DebugTarget, 0, len(picked))
	for _, item := range picked {
		targets = append(targets, makeDebugTarget(item.candidate, item.run))
	}
	return targets
}

// debugReplicateWorthRepair reports whether an offline/unverified run is clean
// enough to repair. A high detection verdict is rejected outright; otherwise a
// clean run is worth repairing when the champion is high-detected, unmeasured,
// or worse after applying the noise band.
func debugReplicateWorthRepair(run model.CandidateReplicate, champion model.ChampionState, band float64) bool {
	if run.DetectionHigh {
		return false
	}
	if champion.High || !champion.Measured {
		return true
	}
	if run.Model != "" && champion.ScoreModel != "" && run.Model != champion.ScoreModel {
		return model.ScoreTier(run.Model) < model.ScoreTier(champion.ScoreModel)
	}
	if run.Model == "" && run.Score == 0 {
		return true
	}
	return run.Score+band < champion.Score
}

func debugReplicateScoreTier(run model.CandidateReplicate) int {
	if run.DetectionHigh && strings.TrimSpace(run.Model) == "" {
		return model.ScoreTierEndpointML + 1
	}
	return model.ScoreTier(run.Model)
}

func compareDebugReplicate(a, b model.CandidateReplicate) int {
	if a.DetectionHigh != b.DetectionHigh {
		if !a.DetectionHigh {
			return -1
		}
		return 1
	}
	if c := cmp.Compare(debugReplicateScoreTier(a), debugReplicateScoreTier(b)); c != 0 {
		return c
	}
	if aNaN, bNaN := math.IsNaN(a.Score), math.IsNaN(b.Score); aNaN != bNaN {
		if bNaN {
			return -1
		}
		return 1
	}
	if c := cmp.Compare(a.Score, b.Score); c != 0 {
		return c
	}
	return cmp.Compare(b.TracePK, a.TracePK)
}

func betterDebugReplicate(a, b model.CandidateReplicate) bool {
	return compareDebugReplicate(a, b) < 0
}

func fallbackReplicateWorthRepair(run model.CandidateReplicate, champion model.ChampionState, band float64) bool {
	if !champion.Measured {
		return true
	}
	if !champion.High {
		return false
	}
	if run.Model != "" && champion.ScoreModel != "" && run.Model != champion.ScoreModel {
		return model.ScoreTier(run.Model) <= model.ScoreTier(champion.ScoreModel)
	}
	if (run.Model == "" && run.Score == 0) || (champion.ScoreModel == "" && champion.Score == 0) {
		return true
	}
	return run.Score <= champion.Score+band
}

func bestOfflineReplicate(candidate model.CandidateResult, accept func(model.CandidateReplicate) bool) (model.CandidateReplicate, bool) {
	if len(candidate.Replicates) > 0 {
		var best model.CandidateReplicate
		found := false
		for _, run := range candidate.Replicates {
			if !isDebugTargetExecution(run.Execution) || strings.TrimSpace(run.Artifact) == "" {
				continue
			}
			if accept != nil && !accept(run) {
				continue
			}
			if !found || betterDebugReplicate(run, best) {
				best = run
				found = true
			}
		}
		return best, found
	}
	if !isDebugTargetExecution(candidate.Execution) || strings.TrimSpace(candidate.Artifact) == "" {
		return model.CandidateReplicate{}, false
	}
	run := model.CandidateReplicate{
		Execution: candidate.Execution, Artifact: candidate.Artifact,
		ArtifactSHA: candidate.ArtifactSHA, TracePK: candidate.TracePK, PayloadKey: candidate.PayloadKey,
		Model: candidate.ScoreModel, Score: candidate.Summary.Median, DetectionHigh: candidate.DetectionHigh,
	}
	if accept != nil && !accept(run) {
		return model.CandidateReplicate{}, false
	}
	return run, true
}

func promisingOfflineReplicate(candidate model.CandidateResult, champion model.ChampionState, band float64) (model.CandidateReplicate, bool) {
	return bestOfflineReplicate(candidate, func(run model.CandidateReplicate) bool {
		return debugReplicateWorthRepair(run, champion, band)
	})
}

func fallbackOfflineReplicate(candidate model.CandidateResult, champion model.ChampionState, band float64, baseline bool) (model.CandidateReplicate, bool) {
	if baseline {
		return bestOfflineReplicate(candidate, nil)
	}
	return bestOfflineReplicate(candidate, func(run model.CandidateReplicate) bool {
		return fallbackReplicateWorthRepair(run, champion, band)
	})
}

type CandidateIdentity = evolvecore.CandidateIdentity

type (
	CandidateBuildFunc    func(ctx context.Context, candidate model.Candidate, dir string) (string, error)
	CandidateDetonateFunc func(ctx context.Context, candidate model.Candidate, artifact string) (model.CandidateEvaluation, error)
	candidatePrepareFunc  func(ctx context.Context) (CandidateIdentity, error)
)

type Engine struct {
	LoopID string
	Round  int
	Rec    *gitstore.Recorder
	Root   model.SourceRoot
	// Roots maps every writable source root (including Root) by name. When
	// empty, the engine composes and promotes on Root alone.
	Roots map[string]model.SourceRoot
	// RootBases maps each writable source root name to its retained champion commit.
	RootBases  map[string]string
	Store      Store
	StoreRoot  string
	Replicates int
	// note is the round's prediction, stored with the round record.
	Note string
	// mechanism is the planner mechanism under test for this round.
	Mechanism string
	// requireUsableExecution rejects a baseline with no usable execution signal
	// when the loop runs dynamic or EDR stages, so an offline build is not
	// recorded as the champion's score reference.
	RequireUsableExecution bool
	Build                  CandidateBuildFunc
	Detonate               CandidateDetonateFunc
	// SwapRoots temporarily swaps composed non-primary roots (such as c_agent
	// or a producer) into their live directories for one candidate replicate
	// build and returns a restore function.
	SwapRoots func(ctx context.Context, rootDirs map[string]string) (func(), error)
	// prepare rotates the agent before each build so a run never reuses an
	// identity the C2 has already pinned.
	Prepare candidatePrepareFunc
	// retry wraps one replicate's prepare+build+detonate cycle on transient
	// sandbox infrastructure failures so each retry rotates any spent UUID.
	Retry func(ctx context.Context, what string, operation func() error) error
}

// referenceMeasured reports whether a baseline candidate is a score reference:
// it built, it was measured, and (in a dynamic loop) it produced a real
// detection result rather than an execution failure.
func referenceMeasured(candidate model.CandidateResult, requireUsableExecution bool) bool {
	if candidate.Candidate.State == model.CandidateStateInvalid || candidate.Summary.N == 0 {
		return false
	}
	if !requireUsableExecution {
		return true
	}
	switch candidate.Execution {
	case evolvecore.ExecutionVerified, evolvecore.ExecutionBlocked, evolvecore.ExecutionStatic:
		return true
	}
	return false
}

// classifyUnreferenced handles the first round of a loop whose champion has no
// measured score. The first candidate that yields a real score from a usable
// execution establishes the reference; a static score from a payload that never
// ran is not a detection measurement.
func classifyUnreferenced(candidate model.CandidateResult) model.CandidateVerdict {
	if candidate.Summary.N == 0 {
		return model.CandidateVerdictNeutral
	}
	switch candidate.Execution {
	case evolvecore.ExecutionVerified, evolvecore.ExecutionBlocked, evolvecore.ExecutionStatic:
		return model.CandidateVerdictAccepted
	}
	if !candidate.DetectionHigh {
		return model.CandidateVerdictNeutral
	}
	return model.CandidateVerdictRejected
}

// classifyUnscored handles a candidate whose run produced no score. A fresh
// detection high rejects, a clean verified or static run with preserved
// scanner coverage drops to tier 0 and is accepted, and an unscored blocked or
// coverage-degraded run stays neutral.
func classifyUnscored(newDetectionHigh, clean bool) model.CandidateVerdict {
	switch {
	case newDetectionHigh:
		return model.CandidateVerdictRejected
	case clean:
		return model.CandidateVerdictAccepted
	default:
		return model.CandidateVerdictNeutral
	}
}

// Run composes and evaluates every planned candidate against the champion.
// When the champion has no measured score yet, a baseline candidate (no
// traits) is measured first so the round has a reference point.
func (r *Engine) Run(ctx context.Context, base model.ChampionState, planned []evolvecore.PlannedCandidate) (model.RoundResult, error) {
	var result model.RoundResult
	if err := r.validateRun(); err != nil {
		return result, err
	}
	if r.Replicates <= 0 {
		r.Replicates = model.DefaultReplicates
	}
	base, err := r.EnsureChampion(ctx, base)
	if err != nil {
		return result, err
	}
	result = model.RoundResult{Round: r.Round, Champion: base, Mechanism: r.Mechanism}
	retained := roundRetainedReference{measured: base.Measured, score: base.Score, model: base.ScoreModel}
	foreignRoots, err := r.participatingForeignRoots(ctx, planned)
	if err != nil {
		return result, err
	}
	base, baselineHigh, baseCoverage, err := r.measureBaseline(ctx, base, planned, foreignRoots, &result)
	if err != nil {
		return result, err
	}
	if err := r.evaluatePlanned(ctx, base, planned, foreignRoots, &result); err != nil {
		return result, err
	}
	if err := r.classifyRound(ctx, &result, roundClassification{
		base:         base,
		baseCoverage: baseCoverage,
		baselineHigh: baselineHigh,
		retained:     retained,
	}); err != nil {
		return result, err
	}
	if err := r.saveEvaluatedRound(ctx, base, result); err != nil {
		return result, err
	}
	return result, nil
}

// evaluate composes, builds, and detonates one candidate.
func (r *Engine) evaluate(ctx context.Context, base model.ChampionState, plan evolvecore.PlannedCandidate, dirName string, baseline bool, foreignRoots []model.SourceRoot) (model.CandidateResult, error) {
	candidate := roundCandidateFromPlan(r.LoopID, r.Round, base.CommitSHA, plan)
	dir, rootDirs, invalid, isInvalid, err := r.composeEvaluateCandidate(ctx, base, plan, dirName, foreignRoots, &candidate)
	if err != nil {
		return invalid, err
	}
	if isInvalid {
		return invalid, nil
	}
	stats := newRoundReplicateStats()
	reason, invalidCandidate, err := r.executeReplicates(ctx, &candidate, dir, rootDirs, stats, baseline && base.Execution == evolvecore.ExecutionVerified)
	if err != nil {
		return model.CandidateResult{}, err
	}
	if invalidCandidate {
		return r.invalidCandidate(ctx, model.CandidateResult{}, candidate, nil, reason)
	}
	return stats.candidateResult(candidate), nil
}

// invalidCandidate records a candidate that cannot be measured and returns it
// as rejected without spending a detonation.
func (r *Engine) invalidCandidate(ctx context.Context, result model.CandidateResult, candidate model.Candidate, conflicts []model.TraitConflict, reason string) (model.CandidateResult, error) {
	candidate.State = model.CandidateStateInvalid
	candidate.Verdict = string(model.CandidateVerdictRejected)
	candidate.Reason = model.ClipUTF8(sanitize.SanitizeOneLine(reason), 800)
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
func (r *Engine) keepChampion(ctx context.Context, base model.ChampionState, result model.RoundResult, decision model.RoundDecision) (model.ChampionState, error) {
	dropped, err := r.validateKeepDecisionTraits(ctx, base, result, decision)
	if err != nil {
		return base, err
	}
	state := base
	state.Requires = ExecutionRequires(base, result)
	if baseline, ok := RoundBaseline(result); ok &&
		referenceMeasured(baseline, r.RequireUsableExecution) &&
		model.BaselineComparable(state, baseline.Candidate) {
		applyChampionMeasurement(&state, baseline)
		if state.Execution == evolvecore.ExecutionVerified {
			state.Requires = nil
		}
	}
	if err := r.applyTraitVerdicts(ctx, &state, result, dropped); err != nil {
		return base, err
	}
	if err := r.Store.SetChampion(ctx, state); err != nil {
		return base, err
	}
	return state, nil
}

// decisionTraitNames returns every trait the loop has ever recorded, so a
// decision may name a trait resolved in an earlier round instead of being
// rejected as unknown.
func (r *Engine) decisionTraitNames(ctx context.Context) map[string]struct{} {
	out := map[string]struct{}{}
	traits, err := r.Store.TraitsInLoop(ctx, r.LoopID)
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
func (r *Engine) validateKeepDecisionTraits(ctx context.Context, base model.ChampionState, result model.RoundResult, decision model.RoundDecision) (map[string]struct{}, error) {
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
	for _, name := range base.Requires {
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
func (r *Engine) applyTraitVerdicts(ctx context.Context, state *model.ChampionState, result model.RoundResult, dropped map[string]struct{}) error {
	known := make(map[string]struct{})
	verdicts := make(map[string]model.CandidateVerdict)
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
		status := model.TraitStatusDropped
		switch {
		case slices.Contains(state.Traits, name):
			status = model.TraitStatusAccepted
			state.Carry = removeTraitName(state.Carry, name)
		case slices.Contains(state.Carry, name):
			status = model.TraitStatusNeutral
		case verdicts[name] == model.CandidateVerdictNeutral:
			status = model.TraitStatusNeutral
		}
		if _, drop := dropped[name]; drop && status != model.TraitStatusAccepted {
			status = model.TraitStatusDropped
			state.Carry = removeTraitName(state.Carry, name)
		}
		if slices.Contains(state.Requires, name) && status != model.TraitStatusAccepted {
			status = model.TraitStatusNeutral
		}
		if err := r.Store.SetTraitStatus(ctx, r.LoopID, name, status); err != nil {
			return err
		}
	}
	return nil
}

// ExecutionRequires keeps the traits that let a candidate run past the static
// spawn gate. The champion is still blocked, so a later runtime fix alone
// would be stopped before it executes; these traits must be composed into the
// next candidate until a verified candidate carries them.
func ExecutionRequires(base model.ChampionState, result model.RoundResult) []string {
	if base.Execution != evolvecore.ExecutionBlocked {
		if base.Execution == evolvecore.ExecutionVerified {
			return nil
		}
		return model.PruneRequires(base.Requires, base.Traits)
	}
	var best []string
	bestRank := -1
	for _, candidate := range result.Candidates {
		if candidate.Candidate.State == model.CandidateStateInvalid || candidate.DetectionHigh || len(candidate.Candidate.TraitNames) == 0 {
			continue
		}
		switch candidate.Execution {
		case evolvecore.ExecutionOffline, evolvecore.ExecutionUnverified, evolvecore.ExecutionVerified:
		default:
			continue
		}
		// Offline/unverified candidates only prove the static gate opened
		// when they carry a real endpoint-model measurement. A findings-only
		// fallback score (for example an unloadable image) is not evidence.
		if candidate.Execution != evolvecore.ExecutionVerified && !model.IsEndpointMLScoreModel(candidate.ScoreModel) {
			continue
		}
		traits := model.PruneRequires(candidate.Candidate.TraitNames, base.Traits)
		if len(traits) == 0 {
			continue
		}
		rank := model.ExecutionRank(candidate.Execution)
		if len(best) == 0 || len(traits) < len(best) || (len(traits) == len(best) && rank >= bestRank) {
			best = traits
			bestRank = rank
		}
	}
	if len(best) > 0 {
		return best
	}
	return model.PruneRequires(base.Requires, base.Traits)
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

// RoundBaseline returns the champion's own measurement candidate. It is the
// only candidate with no traits.
func RoundBaseline(result model.RoundResult) (model.CandidateResult, bool) {
	for _, candidate := range result.Candidates {
		if model.IsBaselineCandidate(candidate.Candidate) {
			return candidate, true
		}
	}
	return model.CandidateResult{}, false
}

// acceptedImprovement returns the round's first candidate the host classified
// as progress, so a decision cannot keep a worse champion while a measured
// improvement sits in the same round.
func acceptedImprovement(result model.RoundResult) *model.CandidateResult {
	for i := range result.Candidates {
		if result.Candidates[i].Verdict == model.CandidateVerdictAccepted {
			return &result.Candidates[i]
		}
	}
	return nil
}

// ApplyDecision moves the champion to the chosen measured candidate. It never
// merges a candidate that the round did not measure, and it never moves the
// champion to a candidate that was rejected.
func (r *Engine) ApplyDecision(ctx context.Context, result model.RoundResult, decision model.RoundDecision) (model.ChampionState, error) {
	base := result.Champion
	record := model.RoundRecord{
		LoopID:         r.LoopID,
		Round:          result.Round,
		Mechanism:      result.Mechanism,
		Decision:       decision.Rationale,
		ChampionBefore: base.CommitSHA,
	}
	if decision.Champion == 0 {
		return r.applyKeepDecision(ctx, base, result, decision, record)
	}
	chosen, ok := findCandidate(result, decision.Champion)
	if !ok {
		return base, fmt.Errorf("candidate %d is not part of round %d", decision.Champion, result.Round)
	}
	if err := validateChosenCandidate(chosen, decision.Champion); err != nil {
		return base, err
	}
	if baseSHA := strings.TrimSpace(base.CommitSHA); baseSHA != "" {
		if candBase := strings.TrimSpace(chosen.Candidate.BaseCommit); candBase != "" && candBase != baseSHA {
			return base, fmt.Errorf("candidate %d was measured against commit %s, but the champion is now %s; pass champion=0 to keep the updated champion and re-measure it in the next round",
				chosen.Candidate.ID, pathutil.ShortSHA(candBase), pathutil.ShortSHA(baseSHA))
		}
	}
	if model.IsOptionCandidate(chosen.Candidate) || model.IsExternalSourceCandidate(chosen.Candidate) {
		return r.applyOptionDecision(ctx, base, result, decision, chosen, record)
	}
	if model.IsBaselineCandidate(chosen.Candidate) {
		return r.applyBaselineDecision(ctx, base, result, decision, chosen, record)
	}
	return r.applyPromotionDecision(ctx, base, result, decision, chosen, record)
}

// checkDecisionTraits enforces that keep/drop name traits that exist in this
// round and that keep names only traits of the chosen candidate. Keeping a
// trait the champion already carries is a no-op: that trait already lives in
// the retained commit the candidate is composed on.
func checkDecisionTraits(result model.RoundResult, chosen model.CandidateResult, decision model.RoundDecision, historic map[string]struct{}) error {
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

func (r *Engine) persist(ctx context.Context, candidate *model.Candidate) error {
	id, err := r.Store.SaveCandidate(ctx, *candidate)
	if err != nil {
		return err
	}
	candidate.ID = id
	return nil
}

func (r *Engine) candidateDir(name string) string {
	return r.candidateRootDir(name, r.Root.Name)
}

func (r *Engine) candidateRootDir(name, rootName string) string {
	return filepath.Join(r.StoreRoot, "worktrees", pathutil.SanitizeName(r.LoopID), "candidates", pathutil.SanitizeName(name), pathutil.SanitizeName(rootName))
}

func (r *Engine) rootByName(name string) (model.SourceRoot, bool) {
	name = strings.TrimSpace(name)
	if name == "" || name == r.Root.Name {
		return r.Root, true
	}
	if r.Roots != nil {
		if root, ok := r.Roots[name]; ok {
			return root, true
		}
	}
	return model.SourceRoot{}, false
}

func (r *Engine) rootBaseSHA(root model.SourceRoot) (string, error) {
	if r.RootBases != nil {
		if sha := strings.TrimSpace(r.RootBases[root.Name]); sha != "" {
			return sha, nil
		}
	}
	if hash, err := r.Rec.ResolveCommit(root, gitstore.ChampionBranch); err == nil {
		return hash.String(), nil
	}
	hash, err := r.Rec.ResolveCommit(root, "HEAD")
	if err != nil {
		return "", fmt.Errorf("resolve base commit for %s: %w", root.Name, err)
	}
	if err := r.Rec.MoveRef(root, gitstore.ChampionBranch, hash.String()); err != nil {
		return "", fmt.Errorf("init champion ref (%s): %w", root.Name, err)
	}
	return hash.String(), nil
}

// EnsureChampion resolves the retained commit, recording the baseline as the
// champion on a fresh loop.
func (r *Engine) EnsureChampion(ctx context.Context, base model.ChampionState) (model.ChampionState, error) {
	if strings.TrimSpace(base.CommitSHA) != "" {
		return base, nil
	}
	stored, ok, err := r.Store.Champion(ctx, r.LoopID)
	if err != nil {
		return base, err
	}
	if ok && strings.TrimSpace(stored.CommitSHA) != "" {
		return stored, nil
	}
	head, err := r.Rec.ResolveCommit(r.Root, "HEAD")
	if err != nil {
		return base, err
	}
	if err := r.Rec.MoveRef(r.Root, gitstore.ChampionBranch, head.String()); err != nil {
		return base, err
	}
	state := model.ChampionState{LoopID: r.LoopID, Module: r.Root.Name, CommitSHA: head.String()}
	if err := r.Store.SetChampion(ctx, state); err != nil {
		return base, err
	}
	return state, nil
}

func findCandidate(result model.RoundResult, id int64) (model.CandidateResult, bool) {
	for _, candidate := range result.Candidates {
		if candidate.Candidate.ID == id {
			return candidate, true
		}
	}
	return model.CandidateResult{}, false
}

// hashSourceDir hashes a composed candidate tree so the design key names the
// exact source the build read.
func hashSourceDir(dir string) (string, error) {
	hash := sha256.New()
	files := 0
	err := pathutil.WalkSourceFiles(dir, func(rel, path string) error {
		body, err := os.Open(path)
		if err != nil {
			return err
		}
		defer func() { _ = body.Close() }()
		_, _ = fmt.Fprintf(hash, "%s\x00", rel)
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

func hashStringSHA256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// FileSHA256 streams a file into a sha256 digest, returning an empty string
// when it cannot be read.
func FileSHA256(path string) string {
	digest, err := model.FileDigest(path)
	if err != nil {
		return ""
	}
	return "sha256:" + digest
}

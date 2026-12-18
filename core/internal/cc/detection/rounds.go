package detection

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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

func isOptionPlan(plan plannedCandidate) bool {
	return isOptionTraitSet(plan.Name, plan.Traits)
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

// debuggerFixRequirement is a source fix the candidate debugger has briefed.
// It stays active across planner plans and editor rounds until a measured
// round resolves the failure without another source-fix diagnosis.
type debuggerFixRequirement struct {
	Cause          string `json:"cause"`
	EditorBrief    string `json:"editor_brief,omitempty"`
	ExceptionCode  string `json:"exception_code,omitempty"`
	FaultingModule string `json:"faulting_module,omitempty"`
}

func (r *debuggerFixRequirement) summary() string {
	if r == nil {
		return ""
	}
	parts := make([]string, 0, 4)
	if r.Cause != "" {
		parts = append(parts, "cause="+clip(sanitizeLine(r.Cause), 400))
	}
	if r.ExceptionCode != "" {
		parts = append(parts, "exception="+clip(sanitizeLine(r.ExceptionCode), 80))
	}
	if r.FaultingModule != "" {
		parts = append(parts, "faulting_module="+clip(sanitizeLine(r.FaultingModule), 200))
	}
	if r.EditorBrief != "" {
		parts = append(parts, "editor_brief="+clip(sanitizeLine(r.EditorBrief), 700))
	}
	return strings.Join(parts, "; ")
}

// debuggerFixFromDiagnosis returns the source fix the debugger briefed, or nil
// when the diagnosis does not require a source fix.
func debuggerFixFromDiagnosis(diag *debugDiagnosis) *debuggerFixRequirement {
	if diag == nil || !diag.SourceFixRequired {
		return nil
	}
	req := &debuggerFixRequirement{
		Cause:       clip(sanitizeLine(diag.Cause), 500),
		EditorBrief: clip(sanitizeLine(diag.EditorBrief), 800),
	}
	if diag.DebuggerEvidence != nil {
		req.ExceptionCode = clip(sanitizeLine(diag.DebuggerEvidence.ExceptionCode), 80)
		req.FaultingModule = clip(sanitizeLine(diag.DebuggerEvidence.FaultingModule), 200)
	}
	if req.Cause == "" {
		req.Cause = "debugger reported a required source fix"
	}
	return req
}

func (e *evolver) setRequiredDebugFix(req *debuggerFixRequirement) {
	e.debugFix.Store(req)
}

func (e *evolver) clearRequiredDebugFix() {
	e.debugFix.Store(nil)
}

func (e *evolver) requiredDebugFix() *debuggerFixRequirement {
	return e.debugFix.Load()
}

// executionResolvesCrashFix reports whether promoting a candidate proved that
// the payload executed and checked in cleanly.
func executionResolvesCrashFix(execution string) bool {
	return execution == executionVerified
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
	Mechanism  string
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
	// mechanism is the planner mechanism under test for this round.
	mechanism string
	// requireUsableExecution rejects a baseline with no usable execution signal
	// when the loop runs dynamic or EDR stages, so an offline build is not
	// recorded as the champion's score reference.
	requireUsableExecution bool
	build                  candidateBuildFunc
	detonate               candidateDetonateFunc
	// prepare rotates the agent before each build so a run never reuses an
	// identity the C2 has already pinned.
	prepare candidatePrepareFunc
	// retry wraps one replicate's prepare+build+detonate cycle on transient
	// sandbox infrastructure failures so each retry rotates any spent UUID.
	retry func(ctx context.Context, what string, operation func() error) error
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
	if err := r.validateRun(); err != nil {
		return result, err
	}
	if r.replicates <= 0 {
		r.replicates = DefaultReplicates
	}
	base, err := r.ensureChampion(ctx, base)
	if err != nil {
		return result, err
	}
	result = RoundResult{Round: r.round, Champion: base, Mechanism: r.mechanism}
	retained := roundRetainedReference{measured: base.Measured, score: base.Score, model: base.ScoreModel}
	base, baselineHigh, baseCoverage, err := r.measureBaseline(ctx, base, planned, &result)
	if err != nil {
		return result, err
	}
	if err := r.evaluatePlanned(ctx, base, planned, &result); err != nil {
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
func (r *roundEngine) evaluate(ctx context.Context, base ChampionState, plan plannedCandidate, dirName string, baseline bool) (CandidateResult, error) {
	candidate := roundCandidateFromPlan(r.loopID, r.round, base.CommitSHA, plan)
	dir, invalid, isInvalid, err := r.composeEvaluateCandidate(ctx, base, plan, dirName, &candidate)
	if err != nil {
		return invalid, err
	}
	if isInvalid {
		return invalid, nil
	}
	stats := newRoundReplicateStats()
	reason, invalidCandidate, err := r.executeReplicates(ctx, &candidate, dir, stats)
	if err != nil {
		return CandidateResult{}, err
	}
	if invalidCandidate {
		return r.invalidCandidate(ctx, CandidateResult{}, candidate, nil, reason)
	}
	return stats.candidateResult(candidate), nil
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
	state.Requires = executionRequires(base, result)
	if baseline, ok := roundBaseline(result); ok &&
		referenceMeasured(baseline, r.requireUsableExecution) &&
		baselineComparable(state, baseline.Candidate) {
		applyChampionMeasurement(&state, baseline)
		if state.Execution == executionVerified {
			state.Requires = nil
		}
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
		if slices.Contains(state.Requires, name) && status != TraitStatusAccepted {
			status = TraitStatusNeutral
		}
		if err := r.store.SetTraitStatus(ctx, r.loopID, name, status); err != nil {
			return err
		}
	}
	return nil
}

// executionRequires keeps the traits that let a candidate run past the static
// spawn gate. The champion is still blocked, so a later runtime fix alone
// would be stopped before it executes; these traits must be composed into the
// next candidate until a verified candidate carries them.
func executionRequires(base ChampionState, result RoundResult) []string {
	if base.Execution != executionBlocked {
		if base.Execution == executionVerified {
			return nil
		}
		return pruneRequires(base.Requires, base.Traits)
	}
	var best []string
	bestRank := -1
	for _, candidate := range result.Candidates {
		if candidate.Candidate.State == CandidateStateInvalid || candidate.DetectionHigh || len(candidate.Candidate.TraitNames) == 0 {
			continue
		}
		switch candidate.Execution {
		case executionOffline, executionUnverified, executionVerified:
		default:
			continue
		}
		if candidate.Execution != executionVerified && candidate.Summary.N == 0 && candidate.ScoreModel == "" {
			continue
		}
		traits := pruneRequires(candidate.Candidate.TraitNames, base.Traits)
		if len(traits) == 0 {
			continue
		}
		rank := executionRank(candidate.Execution)
		if len(best) == 0 || len(traits) < len(best) || (len(traits) == len(best) && rank >= bestRank) {
			best = traits
			bestRank = rank
		}
	}
	if len(best) > 0 {
		return best
	}
	return pruneRequires(base.Requires, base.Traits)
}

func pruneRequires(requires, traits []string) []string {
	out := make([]string, 0, len(requires))
	for _, name := range requires {
		if !slices.Contains(traits, name) {
			out = append(out, name)
		}
	}
	return out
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
		if isBaselineCandidate(candidate.Candidate) {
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
	if isOptionCandidate(chosen.Candidate) {
		return r.applyOptionDecision(ctx, base, result, decision, chosen, record)
	}
	if isBaselineCandidate(chosen.Candidate) {
		return r.applyBaselineDecision(ctx, base, result, decision, chosen, record)
	}
	return r.applyPromotionDecision(ctx, base, result, decision, chosen, record)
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
	stored, ok, err := r.store.Champion(ctx, r.loopID)
	if err != nil {
		return base, err
	}
	if ok && strings.TrimSpace(stored.CommitSHA) != "" {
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

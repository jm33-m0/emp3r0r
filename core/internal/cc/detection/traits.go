package detection

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
)

const (
	// DefaultReplicates is how many independent runs one candidate gets. Each
	// run builds under a fresh agent identity, so replicates measure the score
	// spread without reusing a pinned UUID. Every replicate runs: a check-in
	// is not a verdict, and one early run must not decide the median.
	DefaultReplicates = 2
	// MaxTraitsPerCandidate bounds a composed candidate. Beyond four traits a
	// build either fails or the score delta stops being attributable.
	MaxTraitsPerCandidate = 4
	// TraitNoiseFloor is the minimum delta that counts as a change. It is the
	// stored spread of identical artifacts across scan phases, rounded up.
	TraitNoiseFloor = 0.02
	// maxTraitFiles bounds the files one trait may declare.
	maxTraitFiles = 64
	// maxTraitNote bounds the model-authored trait recipe stored in the DB.
	maxTraitNote = 4000
	// maxSourcePath bounds one module-relative source path.
	maxSourcePath = 512
	// maxPlannedCandidates bounds an explicit candidate list in one round.
	maxPlannedCandidates = 64
	// maxDecisionTraits bounds the keep/drop lists in one decision.
	maxDecisionTraits = 64
	// maxPlannerFinalBytes bounds the planner's free-form final object.
	maxPlannerFinalBytes = 64 << 10
)

// TraitKindSourcePatch is a trait represented by source edits. A trait is
// committed as one source-patch commit; other trait kinds are not implemented,
// so the host does not accept their labels.
const TraitKindSourcePatch = "source-patch"

// Trait lifecycle. A trait is committed before it can be evaluated, and it is
// only promoted through an accepted candidate.
const (
	TraitStatusProposed  = "proposed"
	TraitStatusCommitted = "committed"
	TraitStatusAccepted  = "accepted"
	TraitStatusNeutral   = "neutral"
	TraitStatusDropped   = "dropped"
)

// Candidate lifecycle.
const (
	CandidateStateInvalid   = "invalid"
	CandidateStateBuilt     = "built"
	CandidateStateEvaluated = "evaluated"
)

// Round protocol markers. A baseline candidate measures the retained champion
// before the planned candidates do, and its round number is zero so it never
// counts as a decision target.
const (
	baselineCandidateName                      = "champion"
	buildOptionsCandidateName                  = "build-options"
	CandidateVerdictBaseline  CandidateVerdict = "baseline"
	CandidateVerdictInvalid   CandidateVerdict = "invalid"

	RoundVerdictEvaluated = "evaluated"
	RoundVerdictUnchanged = "unchanged"
	RoundVerdictBaseline  = "baseline"
)

// traitEffectClass separates detection-relevant changes from hygiene-only
// ones; hygiene can never outrank a detection trade-off.
const (
	TraitEffectDetection = "detection"
	TraitEffectHygiene   = "hygiene"
)

// Trait is one atomic change, represented by exactly one commit on its own
// branch. A trait that spans several files still has one commit.
type Trait struct {
	ID          int64    `json:"id"`
	LoopID      string   `json:"loop_id"`
	Name        string   `json:"name"`
	Kind        string   `json:"kind"`
	Module      string   `json:"module,omitempty"`
	Files       []string `json:"files,omitempty"`
	EffectClass string   `json:"effect_class,omitempty"`
	Status      string   `json:"status"`
	Note        string   `json:"note,omitempty"`
	Round       int      `json:"round,omitempty"`
	BaseCommit  string   `json:"base_commit,omitempty"`
	CommitSHA   string   `json:"commit_sha,omitempty"`
	Branch      string   `json:"branch,omitempty"`
}

// Candidate is a composed tree plus a pinned build identity. It is the unit
// that is built and detonated; its design key names exactly one artifact.
type Candidate struct {
	ID                 int64             `json:"id"`
	LoopID             string            `json:"loop_id"`
	Name               string            `json:"name,omitempty"`
	Round              int               `json:"round"`
	BaseCommit         string            `json:"base_commit"`
	TraitNames         []string          `json:"trait_names"`
	TraitIDs           []int64           `json:"trait_ids,omitempty"`
	CompositionCommits []string          `json:"composition_commits"`
	TreeSHA            string            `json:"tree_sha"`
	BuildOptions       map[string]string `json:"build_options,omitempty"`
	ProducerOptions    map[string]string `json:"producer_options,omitempty"`
	AgentUUID          string            `json:"agent_uuid,omitempty"`
	AgentType          string            `json:"agent_type,omitempty"`
	ShellcodeSHA       string            `json:"shellcode_sha,omitempty"`
	PackKey            string            `json:"pack_key,omitempty"`
	DesignKey          string            `json:"design_key"`
	State              string            `json:"state"`
	Verdict            string            `json:"verdict,omitempty"`
	// Reason explains an invalid candidate: the build or PE preflight error
	// that prevented a measurement.
	Reason string `json:"reason,omitempty"`
}

// CandidateEvaluation is one detonation of one candidate artifact.
type CandidateEvaluation struct {
	CandidateID   int64    `json:"candidate_id"`
	Replicate     int      `json:"replicate"`
	ArtifactSHA   string   `json:"artifact_sha,omitempty"`
	Artifact      string   `json:"artifact,omitempty"`
	TracePK       int64    `json:"trace_pk,omitempty"`
	PayloadKey    string   `json:"payload_key,omitempty"`
	Model         string   `json:"model,omitempty"`
	Score         float64  `json:"score"`
	Threshold     float64  `json:"threshold"`
	Blocked       bool     `json:"blocked"`
	Execution     string   `json:"execution,omitempty"`
	DetectionHigh bool     `json:"detection_high,omitempty"`
	Verified      bool     `json:"verified,omitempty"`
	Findings      []string `json:"findings,omitempty"`
	// Coverage records which analyzers and telemetry sources produced evidence
	// for this run. A finding count without coverage is a gap, not a clean
	// result, so it is stored next to the findings.
	Coverage  *TelemetryCoverage `json:"coverage,omitempty"`
	CreatedAt int64              `json:"created_at,omitempty"`
}

func isOptionTraitSet(name string, traits []string) bool {
	return len(traits) == 0 && strings.EqualFold(strings.TrimSpace(name), buildOptionsCandidateName)
}

// isOptionCandidate identifies a build-option candidate. Its tree matches the
// champion commit; only the pinned build and producer options differ.
func isOptionCandidate(candidate Candidate) bool {
	return isOptionTraitSet(candidate.Name, candidate.TraitNames)
}

// isBaselineCandidate identifies the champion's own measurement candidate.
// Build-option candidates also carry no traits, so they must not be mistaken
// for the baseline.
func isBaselineCandidate(candidate Candidate) bool {
	return len(candidate.TraitNames) == 0 && !isOptionCandidate(candidate)
}

// RoundDecision is what the planner returns after a round's evaluation: which
// measured candidate becomes the champion, and what happens to each trait.
type RoundDecision struct {
	Champion  int64    `json:"champion"`
	Keep      []string `json:"keep,omitempty"`
	Drop      []string `json:"drop,omitempty"`
	Rationale string   `json:"rationale,omitempty"`
}

// ChampionState is the loop's retained commit and trait set. The champion row
// is written only when a decision is applied, so a resume reprocesses the last
// round instead of half-applying it.
type ChampionState struct {
	LoopID    string   `json:"loop_id"`
	CommitSHA string   `json:"commit_sha"`
	Candidate int64    `json:"candidate,omitempty"`
	Traits    []string `json:"traits,omitempty"`
	Carry     []string `json:"carry,omitempty"`
	// Requires names traits that are not in the champion commit but are
	// required for a candidate to execute. A trait that clears the static
	// spawn gate without checking in stays here until a verified candidate
	// carries it, so the next round composes it with the runtime fix.
	Requires []string `json:"requires,omitempty"`
	// Measured records that Score and Execution came from a real detonation.
	// A champion whose build failed has Measured=false and Score=0 is not a
	// reference: comparing a candidate against it would call every score a
	// regression.
	Measured bool    `json:"measured,omitempty"`
	Score    float64 `json:"score,omitempty"`
	// ScoreModel identifies which metric produced Score (for example an EDR ML
	// classifier name, findings/detection, or findings/hygiene) so candidates
	// are never compared across incompatible score scales.
	ScoreModel string `json:"score_model,omitempty"`
	// Findings are the champion candidate's prioritized findings; the round
	// objective reads them instead of a stale cycle summary.
	Findings  []string `json:"findings,omitempty"`
	Execution string   `json:"execution,omitempty"`
	// High records that the champion already carries a detection high, so a
	// candidate that does not add one is not rejected for the champion's own
	// finding.
	High bool `json:"detection_high,omitempty"`
	// BuildOptions and ProducerOptions record the option set under which Score
	// was measured. When a later round changes either map, the host re-measures
	// the champion under the new options instead of comparing across option sets.
	BuildOptions    map[string]string `json:"build_options,omitempty"`
	ProducerOptions map[string]string `json:"producer_options,omitempty"`
}

// candidateDesignKey names one artifact: the composed tree plus every pinned
// byte input. Two builds of the same key must produce the same artifact.
func candidateDesignKey(treeSHA string, buildOpts, producerOpts map[string]string, agentType, shellcodeSHA, packKey string) string {
	payload, err := json.Marshal(struct {
		TreeSHA         string            `json:"tree_sha"`
		BuildOptions    map[string]string `json:"build_options"`
		ProducerOptions map[string]string `json:"producer_options"`
		AgentType       string            `json:"agent_type"`
		ShellcodeSHA    string            `json:"shellcode_sha"`
		PackKey         string            `json:"pack_key"`
	}{
		TreeSHA:         strings.ToLower(strings.TrimSpace(treeSHA)),
		BuildOptions:    canonicalStringMap(buildOpts),
		ProducerOptions: canonicalStringMap(producerOpts),
		AgentType:       strings.ToLower(strings.TrimSpace(agentType)),
		ShellcodeSHA:    strings.ToLower(strings.TrimSpace(shellcodeSHA)),
		PackKey:         strings.ToLower(strings.TrimSpace(packKey)),
	})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(payload)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// validateTraitSet rejects a candidate that cannot be attributed: no traits,
// duplicates, or more than the maximum.
func validateTraitSet(names []string) error {
	if len(names) == 0 {
		return fmt.Errorf("candidate has no traits")
	}
	if len(names) > MaxTraitsPerCandidate {
		return fmt.Errorf("candidate has %d traits; the maximum is %d", len(names), MaxTraitsPerCandidate)
	}
	seen := make(map[string]struct{}, len(names))
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			return fmt.Errorf("trait name is empty")
		}
		if len(name) > 80 {
			return fmt.Errorf("trait name is %d bytes; the maximum is 80", len(name))
		}
		key := strings.ToLower(name)
		if _, ok := seen[key]; ok {
			return fmt.Errorf("trait %q is listed twice", name)
		}
		seen[key] = struct{}{}
	}
	return nil
}

// traitSetKey identifies a hypothesis. Order does not matter: a stack is the
// set of traits, not the edit order.
func traitSetKey(names []string) string {
	lowered := make([]string, 0, len(names))
	for _, name := range names {
		if name = strings.ToLower(strings.TrimSpace(name)); name != "" {
			lowered = append(lowered, name)
		}
	}
	slices.Sort(lowered)
	return strings.Join(lowered, "\x00")
}

// replicateSummary is the robust view of one candidate's repeated detonations.
// N counts the scans that produced a score in the selected model, either an
// endpoint classifier verdict or the severity-weighted finding score the
// dynamic stage reports; NoScore counts the runs without one, including runs
// whose score came from a different model. The two are separate because a
// refusal risk score is not a comparable classifier probability.
type replicateSummary struct {
	N       int     `json:"n"`
	NoScore int     `json:"no_score,omitempty"`
	Median  float64 `json:"median"`
	Mean    float64 `json:"mean"`
	Min     float64 `json:"min"`
	Max     float64 `json:"max"`
}

// selectScoreModel returns the one model the gate may compare. Replicate
// scores from different models are not comparable: one run can lose the
// endpoint verdict while another keeps it, and averaging a classifier
// probability with a severity-weighted finding score fabricates a value no
// detonation produced. The most conservative model wins (highest tier, then
// most samples, then first seen); samples from other models are counted as
// no-score because they cannot be compared with the selected model.
func selectScoreModel(scoresByModel map[string][]float64, order []string) (string, []float64, int) {
	best := ""
	bestTier := -1
	bestCount := 0
	for _, model := range order {
		scores := scoresByModel[model]
		if len(scores) == 0 {
			continue
		}
		tier := scoreTier(model)
		if tier > bestTier || (tier == bestTier && len(scores) > bestCount) {
			best, bestTier, bestCount = model, tier, len(scores)
		}
	}
	if best == "" {
		return "", nil, 0
	}
	dropped := 0
	for model, scores := range scoresByModel {
		if model != best {
			dropped += len(scores)
		}
	}
	return best, scoresByModel[best], dropped
}

// summarizeReplicates returns the median-first summary the gate uses. Callers
// pass only comparable scores; a run without one is counted in NoScore instead
// of being treated as a zero or risk-score value.
func summarizeReplicates(scores []float64) replicateSummary {
	if len(scores) == 0 {
		return replicateSummary{}
	}
	sorted := append([]float64(nil), scores...)
	slices.Sort(sorted)
	summary := replicateSummary{
		N:   len(sorted),
		Min: sorted[0],
		Max: sorted[len(sorted)-1],
	}
	var total float64
	for _, score := range sorted {
		total += score
	}
	summary.Mean = total / float64(len(sorted))
	mid := len(sorted) / 2
	if len(sorted)%2 == 0 {
		summary.Median = (sorted[mid-1] + sorted[mid]) / 2
	} else {
		summary.Median = sorted[mid]
	}
	return summary
}

// acceptanceBand is the delta a candidate must beat to count as progress. It
// is never smaller than the stored noise floor and shrinks with the number of
// replicates.
func acceptanceBand(sigma float64, k int) float64 {
	if math.IsNaN(sigma) || sigma < 0 {
		sigma = 0
	}
	if k < 1 {
		k = 1
	}
	band := 2 * sigma / math.Sqrt(float64(k))
	if band < TraitNoiseFloor {
		band = TraitNoiseFloor
	}
	return band
}

// CandidateVerdict is the outcome of comparing one measured candidate with the
// champion.
type CandidateVerdict string

const (
	CandidateVerdictAccepted CandidateVerdict = "accepted"
	CandidateVerdictNeutral  CandidateVerdict = "neutral"
	CandidateVerdictRejected CandidateVerdict = "rejected"
)

// classifyCandidate applies the gate. The measured score decides: a delta
// below the band is progress, above it is a regression, and inside it is
// neutral. A fresh detection high rejects regardless of score. Execution state
// is evidence for the report but never a verdict: a beacon that checks in can
// still be stopped or flagged later, so a check-in does not prove evasion.
func classifyCandidate(championScore, candidateScore, band float64, newDetectionHigh bool) CandidateVerdict {
	switch {
	case newDetectionHigh:
		return CandidateVerdictRejected
	case candidateScore < championScore-band:
		return CandidateVerdictAccepted
	case candidateScore > championScore+band:
		return CandidateVerdictRejected
	default:
		return CandidateVerdictNeutral
	}
}

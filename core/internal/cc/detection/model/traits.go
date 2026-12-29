package model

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
	// MaxTraitFiles bounds the files one trait may declare.
	MaxTraitFiles = 64
	// MaxTraitNote bounds the model-authored trait recipe stored in the DB.
	MaxTraitNote = 4000
	// MaxSourcePath bounds one module-relative source path.
	MaxSourcePath = 512
	// MaxPlannedCandidates bounds an explicit candidate list in one round.
	MaxPlannedCandidates = 64
	// MaxDecisionTraits bounds the keep/drop lists in one decision.
	MaxDecisionTraits = 64
	// MaxPlannerFinalBytes bounds the planner's free-form final object.
	MaxPlannerFinalBytes = 64 << 10
)

const (
	CandidateVerdictBaseline CandidateVerdict = "baseline"
	CandidateVerdictInvalid  CandidateVerdict = "invalid"
)

func IsOptionTraitSet(name string, traits []string) bool {
	return len(traits) == 0 && strings.EqualFold(strings.TrimSpace(name), BuildOptionsCandidateName)
}

func IsExternalSourceTraitSet(name string, traits []string) bool {
	return len(traits) == 0 && strings.EqualFold(strings.TrimSpace(name), ExternalSourceCandidateName)
}

// IsOptionCandidate identifies a build-option candidate. Its tree matches the
// champion commit; only the pinned build and producer options differ.
func IsOptionCandidate(candidate Candidate) bool {
	return IsOptionTraitSet(candidate.Name, candidate.TraitNames)
}

// IsExternalSourceCandidate identifies a traitless candidate whose edits live
// in a non-payload writable root (such as the agent or producer tree) rather
// than pure build-option toggles.
func IsExternalSourceCandidate(candidate Candidate) bool {
	return IsExternalSourceTraitSet(candidate.Name, candidate.TraitNames)
}

// IsBaselineCandidate identifies the champion's own measurement candidate.
// Build-option and external-source candidates also carry no payload traits, so
// they must not be mistaken for the baseline.
func IsBaselineCandidate(candidate Candidate) bool {
	return len(candidate.TraitNames) == 0 && !IsOptionCandidate(candidate) && !IsExternalSourceCandidate(candidate)
}

// RoundDecision is what the planner returns after a round's evaluation: which
// measured candidate becomes the champion, and what happens to each trait.
type RoundDecision struct {
	Champion  int64    `json:"champion"`
	Keep      []string `json:"keep,omitempty"`
	Drop      []string `json:"drop,omitempty"`
	Rationale string   `json:"rationale,omitempty"`
}

// CandidateDesignKey names one artifact: the composed tree plus every pinned
// byte input. Two builds of the same key must produce the same artifact.
func CandidateDesignKey(treeSHA string, buildOpts, producerOpts map[string]string, agentType, shellcodeSHA, packKey string) string {
	payload, err := json.Marshal(struct {
		TreeSHA         string            `json:"tree_sha"`
		BuildOptions    map[string]string `json:"build_options"`
		ProducerOptions map[string]string `json:"producer_options"`
		AgentType       string            `json:"agent_type"`
		ShellcodeSHA    string            `json:"shellcode_sha"`
		PackKey         string            `json:"pack_key"`
	}{
		TreeSHA:         strings.ToLower(strings.TrimSpace(treeSHA)),
		BuildOptions:    CanonicalStringMap(buildOpts),
		ProducerOptions: CanonicalStringMap(producerOpts),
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

// ValidateTraitSet rejects a candidate that cannot be attributed: no traits,
// duplicates, or more than the maximum.
func ValidateTraitSet(names []string) error {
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

// TraitSetKey identifies a hypothesis. Order does not matter: a stack is the
// set of traits, not the edit order.
func TraitSetKey(names []string) string {
	lowered := make([]string, 0, len(names))
	for _, name := range names {
		if name = strings.ToLower(strings.TrimSpace(name)); name != "" {
			lowered = append(lowered, name)
		}
	}
	slices.Sort(lowered)
	return strings.Join(lowered, "\x00")
}

func SelectScoreModel(scoresByModel map[string][]float64, order []string) (string, []float64, int) {
	best := ""
	bestTier := -1
	bestCount := 0
	for _, model := range order {
		scores := scoresByModel[model]
		if len(scores) == 0 {
			continue
		}
		tier := ScoreTier(model)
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

// SummarizeReplicates returns the median-first summary the gate uses. Callers
// pass only comparable scores; a run without one is counted in NoScore instead
// of being treated as a zero or risk-score value.
func SummarizeReplicates(scores []float64) ReplicateSummary {
	if len(scores) == 0 {
		return ReplicateSummary{}
	}
	sorted := append([]float64(nil), scores...)
	slices.Sort(sorted)
	summary := ReplicateSummary{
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

func PruneRequires(requires, traits []string) []string {
	out := make([]string, 0, len(requires))
	for _, name := range requires {
		if !slices.Contains(traits, name) {
			out = append(out, name)
		}
	}
	return out
}

func EstimateSigma(candidates []CandidateResult) float64 {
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

func AcceptanceBand(sigma float64, k int) float64 {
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

// ClassifyCandidate applies the gate. The measured score decides: a delta
// below the band is progress, above it is a regression, and inside it is
// neutral. A fresh detection high rejects regardless of score. Execution state
// is evidence for the report but never a verdict: a beacon that checks in can
// still be stopped or flagged later, so a check-in does not prove evasion.
func ClassifyCandidate(championScore, candidateScore, band float64, newDetectionHigh bool) CandidateVerdict {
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

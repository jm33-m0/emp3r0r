package rounds

import (
	"context"
	"math"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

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
	base          model.ChampionState
	band          float64
	baseSpread    float64
	hasBaseSpread bool
	baseModel     string
	refScore      float64
	baseCoverage  *model.TelemetryCoverage
	baselineHigh  bool
	retained      roundRetainedReference
}

// candidateSpread returns one candidate's half-range replicate spread when it
// has at least two measured replicates, or 0 otherwise.
func candidateSpread(candidate model.CandidateResult) float64 {
	if candidate.Summary.N < 2 {
		return 0
	}
	spread := (candidate.Summary.Max - candidate.Summary.Min) / 2
	if math.IsNaN(spread) || spread < 0 {
		return 0
	}
	return spread
}

// roundSummarySigma reports the round-level sigma for display and storage:
// the baseline candidate's own spread when measured under scoreModel, or the
// tightest non-baseline candidate spread under scoreModel when the baseline
// was carried over from an earlier round. A single noisy sibling must not
// inflate the round's reported band.
func roundSummarySigma(candidates []model.CandidateResult, scoreModel string) (sigma float64, baseSpread float64, hasBase bool) {
	scoreModel = strings.TrimSpace(scoreModel)
	var minCandSpread float64
	hasCand := false
	for _, candidate := range candidates {
		if scoreModel != "" && strings.TrimSpace(candidate.ScoreModel) != scoreModel {
			continue
		}
		spread := candidateSpread(candidate)
		if model.IsBaselineCandidate(candidate.Candidate) {
			if candidate.Summary.N >= 2 {
				baseSpread = spread
				hasBase = true
			}
			continue
		}
		if candidate.Summary.N < 2 {
			continue
		}
		if !hasCand || spread < minCandSpread {
			minCandSpread = spread
			hasCand = true
		}
	}
	if hasBase {
		return baseSpread, baseSpread, true
	}
	if hasCand {
		return minCandSpread, 0, false
	}
	return 0, 0, false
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

func (r *Engine) candidateAcceptanceBand(candidate model.CandidateResult, class roundClassification) float64 {
	candModel := strings.TrimSpace(candidate.ScoreModel)
	if candModel == "" {
		candModel = class.baseModel
	}
	candSpread := candidateSpread(candidate)
	// Prevent a noisy candidate (e.g., intermittent HSB timer hit swinging
	// 0.610->0.965) from inflating its own acceptance band and turning a real
	// regression into neutral.
	if analysis.IsFindingsScoreModel(candModel) {
		maxCandidateSpread := model.ActiveRuleSet().Scoring.MaxCandidateSpread
		if maxCandidateSpread <= 0 {
			maxCandidateSpread = 0.06
		}
		if candSpread > maxCandidateSpread {
			candSpread = maxCandidateSpread
		}
	}
	pairSigma := candSpread
	sameModel := class.baseModel == "" || candModel == class.baseModel
	if class.hasBaseSpread && sameModel {
		pairSigma = max(pairSigma, class.baseSpread)
	}
	refScore := 0.0
	if sameModel {
		refScore = class.refScore
	}
	return analysis.AcceptanceBandForScore(pairSigma, r.Replicates, candModel, refScore)
}

func (r *Engine) classifyRound(ctx context.Context, result *model.RoundResult, class roundClassification) error {
	baseModel := class.base.ScoreModel
	if baseModel == "" && class.retained.measured {
		baseModel = class.retained.model
	}
	roundModel := roundScoreModel(result.Candidates, baseModel)
	refScore := roundReferenceScore(class, baseModel)
	sigma, baseSpread, hasBase := roundSummarySigma(result.Candidates, roundModel)
	result.Sigma = sigma
	result.Band = analysis.AcceptanceBandForScore(result.Sigma, r.Replicates, roundModel, refScore)
	class.band = result.Band
	class.baseSpread = baseSpread
	class.hasBaseSpread = hasBase
	class.baseModel = roundModel
	class.refScore = refScore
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
	candClass := class
	candClass.band = r.candidateAcceptanceBand(*candidate, class)
	candidate.Verdict = r.roundCandidateVerdict(candidate, candClass)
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
	case r.RequireUsableExecution && !candidate.Verified && !candidate.Blocked() && candidate.Execution != model.ExecutionStatic:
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
			(candidate.Verified || candidate.Execution == model.ExecutionStatic) &&
			(model.ScoreTier(base.ScoreModel) > 0 || base.Score > 0) &&
			analysis.CoverageSufficientForComparison(class.baseCoverage, candidate.Coverage)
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
			if analysis.IsFindingsScoreModel(candidate.ScoreModel) && !analysis.CoverageSufficientForComparison(class.baseCoverage, candidate.Coverage) {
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
			analysis.IsFindingsScoreModel(candidate.ScoreModel) &&
			!analysis.CoverageSufficientForComparison(class.baseCoverage, candidate.Coverage) {
			verdict = model.CandidateVerdictNeutral
		}
		return verdict
	}
}

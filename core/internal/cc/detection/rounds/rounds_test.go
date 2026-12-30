package rounds

import (
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

func TestCandidateAcceptanceBandIsolatesCrossModelRefScore(t *testing.T) {
	eng := &Engine{Replicates: 2}
	class := roundClassification{
		baseModel:     "endpointpe-v4-model",
		refScore:      0.95,
		baseSpread:    0.15,
		hasBaseSpread: true,
	}
	cand := model.CandidateResult{
		ScoreModel: "findings/detection",
		Summary:    model.ReplicateSummary{N: 2, Min: 0.50, Max: 0.50, Median: 0.50},
	}
	if got := eng.candidateAcceptanceBand(cand, class); got != analysis.FindingsBandFloor {
		t.Fatalf("cross-model candidateAcceptanceBand = %.4f, want FindingsBandFloor %.4f", got, analysis.FindingsBandFloor)
	}
}

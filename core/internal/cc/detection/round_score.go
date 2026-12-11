package detection

import (
	"math"
	"strings"
)

const (
	// scoreModelFindingsDetection is the severity-weighted sum of active
	// detection findings (EDR rules, Defender/CheckPlz, dynamic memory
	// scanners, Tracee/Falco, YARA) when no endpoint ML probability fired.
	scoreModelFindingsDetection = "findings/detection"
	// scoreModelFindingsHygiene is the severity-weighted sum of static hygiene
	// findings (PE/ELF structural notes) once active detections are zero or in
	// static-only mode.
	scoreModelFindingsHygiene = "findings/hygiene"
	// findingsBandFloor is the minimum delta a weighted finding score must beat
	// to count as progress (equivalent to removing at least a low/medium hit).
	findingsBandFloor = 1.0
)

// isFindingsScoreModel reports whether model is a finding-derived score whose
// comparability depends on scanner coverage parity.
func isFindingsScoreModel(model string) bool {
	return model == scoreModelFindingsDetection || model == scoreModelFindingsHygiene
}

// scoreMetricFloor returns the minimum acceptance band floor for model.
func scoreMetricFloor(model string) float64 {
	if isFindingsScoreModel(model) {
		return findingsBandFloor
	}
	return TraitNoiseFloor
}

// acceptanceBandForModel scales the replicate spread band using the metric's
// minimum floor so [0, 1] ML probabilities and weighted finding scores each
// use an appropriate noise floor.
func acceptanceBandForModel(sigma float64, k int, model string) float64 {
	if math.IsNaN(sigma) || sigma < 0 {
		sigma = 0
	}
	if k < 1 {
		k = 1
	}
	band := 2 * sigma / math.Sqrt(float64(k))
	return max(band, scoreMetricFloor(model))
}

// scoreTier orders score sources from cleanest (0) to highest detection risk (3).
// Dropping to a lower tier with usable execution is progress even when the
// numeric scales differ.
func scoreTier(model string) int {
	switch strings.TrimSpace(model) {
	case "":
		return 0
	case scoreModelFindingsHygiene:
		return 1
	case scoreModelFindingsDetection:
		return 2
	default:
		// Endpoint ML prevention classifiers (e.g. endpointpe-v4-model).
		return 3
	}
}

// extractRoundScore picks the primary numeric measurement for one detonation:
//  1. Endpoint ML classifier probability (e.g. Elastic endpointpe-v4-model).
//  2. Severity-weighted active detection findings (EDR/dynamic/AV/YARA/Tracee/Falco).
//  3. Severity-weighted static hygiene findings (PE/ELF notes).
//
// Returns ("", 0, 0) when the run produced neither an ML verdict nor any
// actionable finding.
func extractRoundScore(stages []StageResult, findings []Finding) (string, float64, float64) {
	if model, score, threshold := edrMalwareVerdict(stages); score > 0 {
		return model, score, threshold
	}
	detWeight, hygWeight := weightedFindingScores(findings)
	if detWeight > 0 {
		return scoreModelFindingsDetection, detWeight, 0
	}
	if hygWeight > 0 {
		return scoreModelFindingsHygiene, hygWeight, 0
	}
	return "", 0, 0
}

func weightedFindingScores(findings []Finding) (detection, hygiene float64) {
	for _, f := range findings {
		if strings.EqualFold(strings.TrimSpace(f.Rule), elasticHarnessCleanupFinding) {
			continue
		}
		weight := findingSeverityWeight(f.Severity)
		if weight == 0 {
			continue
		}
		switch classifyFinding(f) {
		case findingDetection:
			detection += weight
		case findingHygiene:
			hygiene += weight
		}
	}
	return detection, hygiene
}

func findingSeverityWeight(severity string) float64 {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return 10.0
	case "high":
		return 4.0
	case "medium":
		return 1.5
	case "low":
		return 0.5
	default:
		return 0
	}
}

// coverageSufficientForComparison reports whether cand kept at least the
// delivered telemetry sources and analyzers that base had. For finding-derived
// scores, a missing scanner can lower the finding count without improving
// evasion, so coverage shrinkage must not be credited as progress.
func coverageSufficientForComparison(base, cand *TelemetryCoverage) bool {
	if base == nil {
		return true
	}
	if cand == nil {
		return false
	}
	delivered := make(map[string]struct{}, len(cand.Delivered))
	for _, src := range cand.Delivered {
		if s := strings.ToLower(strings.TrimSpace(src)); s != "" {
			delivered[s] = struct{}{}
		}
	}
	for _, src := range base.Delivered {
		if s := strings.ToLower(strings.TrimSpace(src)); s != "" {
			if _, ok := delivered[s]; !ok {
				return false
			}
		}
	}
	for name, status := range base.Analyzers {
		if !analyzerStatusDelivered(status) {
			continue
		}
		candStatus, ok := cand.Analyzers[name]
		if !ok || !analyzerStatusDelivered(candStatus) {
			return false
		}
	}
	return true
}

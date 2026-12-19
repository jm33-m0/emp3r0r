package rounds

import (
	"math"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

// A findings score is a severity-weighted sum, not a probability: medium 1.5,
// high 4.0, critical 10.0, so values above 1 are normal and have no upper
// bound. It is never compared with a [0,1] endpoint classifier value; the gate
// selects one model and compares only that model's samples.
const (
	// scoreModelFindingsDetection is the severity-weighted sum of active
	// detection findings (EDR rules, Defender/CheckPlz, dynamic memory
	// scanners, Tracee/Falco, YARA) when no endpoint ML probability fired.
	scoreModelFindingsDetection = "findings/detection"
	// scoreModelFindingsHygiene is the severity-weighted sum of static hygiene
	// findings (PE/ELF structural notes) once active detections are zero or in
	// static-only mode.
	scoreModelFindingsHygiene = "findings/hygiene"
	// FindingsBandFloor is the minimum delta a weighted finding score must beat
	// to count as progress (equivalent to removing at least a low/medium hit).
	FindingsBandFloor = 1.0
)

// IsFindingsScoreModel reports whether model is a finding-derived score whose
// comparability depends on scanner coverage parity.
func IsFindingsScoreModel(model string) bool {
	return model == scoreModelFindingsDetection || model == scoreModelFindingsHygiene
}

// scoreMetricFloor returns the minimum acceptance band floor for model.
func scoreMetricFloor(scoreModel string) float64 {
	if IsFindingsScoreModel(scoreModel) {
		return FindingsBandFloor
	}
	return model.TraitNoiseFloor
}

// AcceptanceBandForModel scales the replicate spread band using the metric's
// minimum floor so [0, 1] ML probabilities and weighted finding scores each
// use an appropriate noise floor.
func AcceptanceBandForModel(sigma float64, k int, scoreModel string) float64 {
	if math.IsNaN(sigma) || sigma < 0 {
		sigma = 0
	}
	if k < 1 {
		k = 1
	}
	band := 2 * sigma / math.Sqrt(float64(k))
	return max(band, scoreMetricFloor(scoreModel))
}

// ExtractRoundScore picks the primary numeric measurement for one detonation:
//  1. Endpoint ML classifier probability (e.g. Elastic endpointpe-v4-model).
//  2. Severity-weighted active detection findings (EDR/dynamic/AV/YARA/Tracee/Falco).
//  3. Severity-weighted static hygiene findings (PE/ELF notes).
//
// Returns ("", 0, 0) when the run produced neither an ML verdict nor any
// actionable finding.
func ExtractRoundScore(stages []model.StageResult, findings []model.Finding) (string, float64, float64) {
	if model, score, threshold := analysis.EDRMalwareVerdict(stages); score > 0 {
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

func weightedFindingScores(findings []model.Finding) (detection, hygiene float64) {
	for _, f := range findings {
		if strings.EqualFold(strings.TrimSpace(f.Rule), analysis.ElasticHarnessCleanupFinding) {
			continue
		}
		weight := findingSeverityWeight(f.Severity)
		if weight == 0 {
			continue
		}
		switch analysis.ClassifyFinding(f) {
		case analysis.FindingDetection:
			detection += weight
		case analysis.FindingHygiene:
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
func coverageSufficientForComparison(base, cand *model.TelemetryCoverage) bool {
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
		if !AnalyzerStatusDelivered(status) {
			continue
		}
		candStatus, ok := cand.Analyzers[name]
		if !ok || !AnalyzerStatusDelivered(candStatus) {
			return false
		}
	}
	return true
}

// intersectCoverage combines replicate coverages conservatively: a telemetry
// source or analyzer counts as delivered only when every replicate in list
// delivered it. If any replicate lacked coverage metadata, nil is returned so
// a missing-scanner replicate cannot hide behind a complete sibling.
func intersectCoverage(list []*model.TelemetryCoverage) *model.TelemetryCoverage {
	if len(list) == 0 {
		return nil
	}
	for _, cov := range list {
		if cov == nil {
			return nil
		}
	}
	if len(list) == 1 {
		return list[0]
	}
	delivered := intersectDeliveredSources(list)
	analyzers := intersectAnalyzers(list)
	expected, missing := unionCoverageSources(list)
	return &model.TelemetryCoverage{
		Delivered: delivered,
		Expected:  expected,
		Missing:   missing,
		Analyzers: analyzers,
	}
}

func normalizeCoverageSource(src string) string {
	return strings.ToLower(strings.TrimSpace(src))
}

func coverageSourceSet(sources []string) map[string]struct{} {
	set := make(map[string]struct{}, len(sources))
	for _, src := range sources {
		if s := normalizeCoverageSource(src); s != "" {
			set[s] = struct{}{}
		}
	}
	return set
}

func intersectDeliveredSources(list []*model.TelemetryCoverage) []string {
	common := coverageSourceSet(list[0].Delivered)
	for _, cov := range list[1:] {
		present := coverageSourceSet(cov.Delivered)
		for s := range common {
			if _, ok := present[s]; !ok {
				delete(common, s)
			}
		}
	}
	delivered := make([]string, 0, len(common))
	seen := make(map[string]struct{}, len(common))
	for _, src := range list[0].Delivered {
		s := normalizeCoverageSource(src)
		if _, ok := common[s]; !ok {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		delivered = append(delivered, src)
	}
	return delivered
}

func intersectAnalyzers(list []*model.TelemetryCoverage) map[string]string {
	names := make(map[string]struct{})
	for _, cov := range list {
		for name := range cov.Analyzers {
			names[name] = struct{}{}
		}
	}
	if len(names) == 0 {
		return nil
	}
	analyzers := make(map[string]string, len(names))
	for name := range names {
		analyzers[name] = intersectAnalyzerStatus(name, list)
	}
	return analyzers
}

func intersectAnalyzerStatus(name string, list []*model.TelemetryCoverage) string {
	status := list[0].Analyzers[name]
	if !AnalyzerStatusDelivered(status) {
		return missingAnalyzerStatus(status)
	}
	for _, cov := range list[1:] {
		next, ok := cov.Analyzers[name]
		if !ok || !AnalyzerStatusDelivered(next) {
			return missingAnalyzerStatus(next)
		}
	}
	return status
}

func missingAnalyzerStatus(status string) string {
	if strings.TrimSpace(status) == "" {
		return "missing"
	}
	return status
}

func unionCoverageSources(list []*model.TelemetryCoverage) (expected, missing []string) {
	for _, cov := range list {
		for _, src := range cov.Expected {
			expected = analysis.AppendUnique(expected, src)
		}
		for _, src := range cov.Missing {
			missing = analysis.AppendUnique(missing, src)
		}
	}
	return expected, missing
}

// AnalyzerStatusDelivered reports whether a scanner status indicates usable delivery.
func AnalyzerStatusDelivered(status string) bool {
	s := strings.ToLower(strings.TrimSpace(status))
	if s == "" {
		return false
	}
	for _, bad := range []string{"fail", "err", "disabled", "skip", "missing", "timeout", "unavailable", "not_run"} {
		if strings.Contains(s, bad) {
			return false
		}
	}
	return true
}

package rounds

import (
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

// A findings score is a normalized [0, 1) EDR-style detection confidence
// derived from severity-anchored per-analyzer buckets combined across
// independent sensors via Noisy-OR. It remains a separate score model from
// endpoint ML classifiers; the gate selects one model and compares only that
// model's samples.
const (
	// scoreModelFindingsDetection is the normalized [0, 1) confidence derived
	// from active detection findings (EDR rules, Defender/CheckPlz, dynamic
	// memory scanners, Tracee/Falco, YARA) when no endpoint ML verdict fired.
	scoreModelFindingsDetection = "findings/detection"
	// scoreModelFindingsHygiene is the normalized [0, 1) confidence derived
	// from static hygiene findings (PE/ELF structural notes) once active
	// detections are zero or in static-only mode.
	scoreModelFindingsHygiene = "findings/hygiene"
	// FindingsBandFloor is the base minimum delta on [0, 1) a finding-derived
	// confidence score must beat to count as progress. It sits strictly above a
	// single medium finding's maximum impact (0.051), so one noisy medium alert
	// cannot move the verdict on its own while removing two mediums or one high
	// clears the floor. Near 1.0, FindingsBandFloorAt tapers smoothly down to
	// model.TraitNoiseFloor (0.02) to match Noisy-OR ceiling compression and
	// stay consistent with endpoint ML bands.
	FindingsBandFloor = 0.06
	// FindingsExtraWeightScale controls diminishing returns for additional
	// finding weight inside one analyzer bucket beyond its single highest-
	// severity anchor finding.
	FindingsExtraWeightScale = 8.0
	// findingsCeilingBandScale tapers the findings acceptance floor in the
	// Noisy-OR ceiling-compression zone (above 0.76) while remaining >2.5x
	// above a single medium alert's impact at every baseline score.
	findingsCeilingBandScale = 0.25

	severityAnchorLow       = 0.02
	severityCeilingLow      = 0.05
	severityAnchorMedium    = 0.05
	severityCeilingMedium   = 0.35
	severityAnchorHigh      = 0.45
	severityCeilingHigh     = 0.72
	severityAnchorCritical  = 0.80
	severityCeilingCritical = 0.92
)

// IsFindingsScoreModel reports whether model is a finding-derived score whose
// comparability depends on scanner coverage parity.
func IsFindingsScoreModel(model string) bool {
	return model == scoreModelFindingsDetection || model == scoreModelFindingsHygiene
}

// FindingsBandFloorAt returns the minimum findings acceptance band at refScore.
// Below 0.76 it stays at FindingsBandFloor (0.06); above 0.76 it tapers
// smoothly down to model.TraitNoiseFloor (0.02) so high-confidence reductions
// compressed by Noisy-OR are not discarded while single-medium noise stays
// below the band everywhere on [0, 1).
func FindingsBandFloorAt(refScore float64) float64 {
	if math.IsNaN(refScore) || refScore <= 0 || refScore >= 1 {
		return FindingsBandFloor
	}
	scaled := findingsCeilingBandScale * (1 - refScore)
	return min(FindingsBandFloor, max(model.TraitNoiseFloor, scaled))
}

// scoreMetricFloor returns the minimum acceptance band floor for model at refScore.
func scoreMetricFloor(scoreModel string, refScore float64) float64 {
	if IsFindingsScoreModel(scoreModel) {
		return FindingsBandFloorAt(refScore)
	}
	return model.TraitNoiseFloor
}

// AcceptanceBandForModel scales the replicate spread band using the metric's
// base minimum floor.
func AcceptanceBandForModel(sigma float64, k int, scoreModel string) float64 {
	return AcceptanceBandForScore(sigma, k, scoreModel, 0)
}

// AcceptanceBandForScore scales the replicate spread band using the metric's
// minimum floor at refScore. Endpoint ML models always use TraitNoiseFloor
// (0.02); finding-derived models use FindingsBandFloorAt(refScore).
func AcceptanceBandForScore(sigma float64, k int, scoreModel string, refScore float64) float64 {
	if math.IsNaN(sigma) || sigma < 0 {
		sigma = 0
	}
	if k < 1 {
		k = 1
	}
	band := 2 * sigma / math.Sqrt(float64(k))
	return max(band, scoreMetricFloor(scoreModel, refScore))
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

type scoredFindingEntry struct {
	bucket string
	weight float64
}

type scoreBucketAccum struct {
	raw       float64
	maxWeight float64
}

func weightedFindingScores(findings []model.Finding) (detection, hygiene float64) {
	detDedup := map[string]scoredFindingEntry{}
	hygDedup := map[string]scoredFindingEntry{}
	for idx, f := range findings {
		if strings.EqualFold(strings.TrimSpace(f.Rule), analysis.ElasticHarnessCleanupFinding) {
			continue
		}
		weight := findingSeverityWeight(f.Severity)
		if weight == 0 {
			continue
		}
		bucket := scoreToolBucket(f)
		switch analysis.ClassifyFinding(f) {
		case analysis.FindingDetection:
			key, resolvedBucket := scoreFindingKey(f, bucket, true, idx)
			addScoredFinding(detDedup, key, resolvedBucket, weight)
		case analysis.FindingHygiene:
			key, resolvedBucket := scoreFindingKey(f, bucket, false, idx)
			addScoredFinding(hygDedup, key, resolvedBucket, weight)
		}
	}
	return scoreBucketedConfidence(detDedup), scoreBucketedConfidence(hygDedup)
}

func addScoredFinding(dedup map[string]scoredFindingEntry, key, bucket string, weight float64) {
	if existing, ok := dedup[key]; ok {
		if weight > existing.weight {
			existing.weight = weight
			dedup[key] = existing
		}
		return
	}
	dedup[key] = scoredFindingEntry{bucket: bucket, weight: weight}
}

func normalizeAnalyzerBucketName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	switch name {
	case "pe-sieve", "pe_sieve":
		return "pe_sieve"
	case "pe-info", "pe_info", "pe":
		return "pe-info"
	default:
		return name
	}
}

func scoreToolBucket(f model.Finding) string {
	tool := normalizeAnalyzerBucketName(f.Tool)
	if tool != "" && tool != "telemetry" {
		return tool
	}
	if prefix, _, ok := strings.Cut(strings.ToLower(strings.TrimSpace(f.Rule)), "/"); ok {
		prefix = normalizeAnalyzerBucketName(prefix)
		if prefix != "" && prefix != "telemetry" {
			return prefix
		}
	}
	return "telemetry"
}

func scoreFindingKey(f model.Finding, bucket string, isDetection bool, idx int) (key, resolvedBucket string) {
	if isDetection {
		if region := analysis.NormalizeHexKey(f.RegionBase); region != "" {
			return "region:" + region, "memory"
		}
	}
	rule := strings.ToLower(strings.TrimSpace(f.Rule))
	rule = strings.TrimPrefix(rule, "falco/")
	indicator := strings.ToLower(strings.TrimSpace(f.Indicator))
	if rule == "" && indicator == "" {
		return fmt.Sprintf("anon:%d", idx), bucket
	}
	return bucket + "|" + rule + "|" + indicator, bucket
}

func scoreBucketedConfidence(dedup map[string]scoredFindingEntry) float64 {
	if len(dedup) == 0 {
		return 0
	}
	buckets := make(map[string]scoreBucketAccum)
	for _, entry := range dedup {
		acc := buckets[entry.bucket]
		acc.raw += entry.weight
		if entry.weight > acc.maxWeight {
			acc.maxWeight = entry.weight
		}
		buckets[entry.bucket] = acc
	}
	keys := make([]string, 0, len(buckets))
	for key := range buckets {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	survive := 1.0
	for _, key := range keys {
		acc := buckets[key]
		survive *= 1 - bucketConfidence(acc.raw, acc.maxWeight)
	}
	return 1 - survive
}

func severityConfidenceBand(maxWeight float64) (anchor, ceiling float64) {
	switch {
	case maxWeight >= 10.0:
		return severityAnchorCritical, severityCeilingCritical
	case maxWeight >= 4.0:
		return severityAnchorHigh, severityCeilingHigh
	case maxWeight >= 1.5:
		return severityAnchorMedium, severityCeilingMedium
	case maxWeight > 0:
		return severityAnchorLow, severityCeilingLow
	default:
		return 0, 0
	}
}

func bucketConfidence(rawWeight, maxWeight float64) float64 {
	anchor, ceiling := severityConfidenceBand(maxWeight)
	if anchor <= 0 {
		return 0
	}
	extra := rawWeight - maxWeight
	if extra <= 0 {
		return anchor
	}
	return anchor + (ceiling-anchor)*(1-math.Exp(-extra/FindingsExtraWeightScale))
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

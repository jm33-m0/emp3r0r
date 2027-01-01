package analysis

import (
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

// A findings score is a normalized [0, 1) EDR-style detection confidence
// derived from severity-anchored per-analyzer buckets combined across
// independent sensors via Noisy-OR. It remains a separate score model from
// endpoint ML classifiers; the gate selects one model and compares only that
// model's samples.
const (
	scoreModelFindingsDetection = model.ScoreModelFindingsDetection
	scoreModelFindingsHygiene   = model.ScoreModelFindingsHygiene
	scoreModelFindingsMemory    = model.ScoreModelFindingsMemory
	scoreModelFindingsLow       = model.ScoreModelFindingsLow
	// FindingsBandFloor is the base minimum delta on [0, 1) a finding-derived
	// confidence score must beat to count as progress. It sits strictly below
	// removing 1 high from 3 highs in one bucket (0.055) while blocking single
	// low noise (+0.012) and single medium noise inside a high (+0.039) or
	// critical (+0.014) bucket. Near 1.0, FindingsBandFloorAt tapers smoothly
	// down to model.TraitNoiseFloor (0.02) to match Noisy-OR ceiling
	// compression and stay consistent with endpoint ML bands.
	FindingsBandFloor = 0.05
	// FindingsExtraWeightScale controls diminishing returns for additional
	// finding weight inside one analyzer bucket beyond its single highest-
	// severity anchor finding.
	FindingsExtraWeightScale = 8.0
	// findingsCeilingBandScale tapers the findings acceptance floor in the
	// Noisy-OR ceiling-compression zone (above 0.80).
	findingsCeilingBandScale = 0.25

	// Default severity anchors and ceilings (used as fallback / test references;
	// live scoring reads from model.ActiveRuleSet().Scoring).
	severityAnchorLow       = 0.05
	severityCeilingLow      = 0.25
	severityAnchorMedium    = 0.20
	severityCeilingMedium   = 0.50
	severityAnchorHigh     = 0.55
	severityCeilingHigh    = 0.78
	severityAnchorCritical = 0.90
)

// IsFindingsScoreModel reports whether model is a finding-derived score whose
// comparability depends on scanner coverage parity.
func IsFindingsScoreModel(scoreModel string) bool {
	switch scoreModel {
	case scoreModelFindingsDetection,
		scoreModelFindingsHygiene,
		scoreModelFindingsMemory,
		scoreModelFindingsLow:
		return true
	default:
		return false
	}
}

// FindingsBandFloorAt returns the minimum findings acceptance band at refScore.
// Below 0.76 it stays at FindingsBandFloor (0.06); above 0.76 it tapers
// smoothly down to model.TraitNoiseFloor (0.02) so high-confidence reductions
// compressed by Noisy-OR are not discarded while single-medium noise stays
// below the band everywhere on [0, 1).
func FindingsBandFloorAt(refScore float64) float64 {
	sc := model.ActiveRuleSet().Scoring
	floor := sc.BandFloor
	if floor <= 0 {
		floor = FindingsBandFloor
	}
	scale := sc.CeilingBandScale
	if scale <= 0 {
		scale = findingsCeilingBandScale
	}
	noiseFloor := sc.TraitNoiseFloor
	if noiseFloor <= 0 {
		noiseFloor = model.TraitNoiseFloor
	}
	if math.IsNaN(refScore) || refScore <= 0 || refScore >= 1 {
		return floor
	}
	scaled := scale * (1 - refScore)
	return min(floor, max(noiseFloor, scaled))
}

// scoreMetricFloor returns the minimum acceptance band floor for model at refScore.
func scoreMetricFloor(scoreModel string, refScore float64) float64 {
	if IsFindingsScoreModel(scoreModel) {
		return FindingsBandFloorAt(refScore)
	}
	if nf := model.ActiveRuleSet().Scoring.TraitNoiseFloor; nf > 0 {
		return nf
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

// RoundScoreBreakdown carries both the active tier's primary score and the
// independent real-world detection, static hygiene, memory forensics, and
// residual low scores for one detonation.
type RoundScoreBreakdown struct {
	Model          string
	Score          float64
	Threshold      float64
	DetectionScore float64
	HygieneScore   float64
	MemoryScore    float64
	LowScore       float64
}

// ExtractRoundScores computes the separated detection, memory forensics,
// static hygiene, and residual low scores and picks the primary tier using the
// shared priority order synchronized with LitterBox:
//  5. Endpoint ML classifier probability (when score > 0 and meets threshold).
//  4. findings/detection (actionable real-world EDR/AV/Defender/CheckPlz/YARA/telemetry).
//  3. findings/memory (actionable deep memory scanners: Moneta/PE-Sieve/Patriot/HSB).
//  2. findings/hygiene (actionable static YARA + PE/ELF hygiene).
//  1. findings/low (residual low-only findings when nothing actionable remains).
//  0. "" / 0 (clean).
func ExtractRoundScores(stages []model.StageResult, findings []model.Finding) RoundScoreBreakdown {
	mlModel, mlScore, mlThreshold := EDRMalwareVerdict(stages)
	mlMeetsThreshold := mlScore > 0 && (mlThreshold <= 0 || mlScore >= mlThreshold)

	detDedup, hygDedup, memDedup := partitionScoredFindings(findings)
	detScore := scoreBucketedConfidence(detDedup)
	hygScore := scoreBucketedConfidence(hygDedup)
	memScore := scoreBucketedConfidence(memDedup)

	detActionable := dedupHasActionable(detDedup)
	hygActionable := dedupHasActionable(hygDedup)
	memActionable := dedupHasActionable(memDedup)

	out := RoundScoreBreakdown{
		DetectionScore: detScore,
		HygieneScore:   hygScore,
		MemoryScore:    memScore,
	}

	switch {
	case mlMeetsThreshold:
		out.Model = mlModel
		out.Score = mlScore
		out.Threshold = mlThreshold
	case detActionable:
		out.Model = scoreModelFindingsDetection
		out.Score = detScore
	case memActionable:
		out.Model = scoreModelFindingsMemory
		out.Score = memScore
	case hygActionable:
		out.Model = scoreModelFindingsHygiene
		out.Score = hygScore
	case detScore > 0 || hygScore > 0 || memScore > 0:
		lowDedup := mergeDedupMaps(detDedup, hygDedup, memDedup)
		out.LowScore = scoreBucketedConfidence(lowDedup)
		out.Model = scoreModelFindingsLow
		out.Score = out.LowScore
	}
	return out
}

// ExtractRoundScore picks the primary numeric measurement for one detonation.
func ExtractRoundScore(stages []model.StageResult, findings []model.Finding) (string, float64, float64) {
	b := ExtractRoundScores(stages, findings)
	return b.Model, b.Score, b.Threshold
}

type scoredFindingEntry struct {
	bucket string
	weight float64
}

type scoreBucketAccum struct {
	raw       float64
	maxWeight float64
}

func dedupHasActionable(dedup map[string]scoredFindingEntry) bool {
	scoring := model.ActiveRuleSet().Scoring
	for _, entry := range dedup {
		if scoring.IsActionableWeight(entry.weight) {
			return true
		}
	}
	return false
}

func mergeDedupMaps(maps ...map[string]scoredFindingEntry) map[string]scoredFindingEntry {
	merged := map[string]scoredFindingEntry{}
	for _, m := range maps {
		for k, entry := range m {
			addScoredFinding(merged, k, entry.bucket, entry.weight)
		}
	}
	return merged
}

func partitionScoredFindings(findings []model.Finding) (detDedup, hygDedup, memDedup map[string]scoredFindingEntry) {
	detDedup = map[string]scoredFindingEntry{}
	hygDedup = map[string]scoredFindingEntry{}
	memDedup = map[string]scoredFindingEntry{}
	type memRegionItem struct {
		addr   uint64
		size   uint64
		weight float64
	}
	var memRegions []memRegionItem
	rs := model.ActiveRuleSet()
	for idx, f := range findings {
		if rs.IsSuppressedEDRRule(f.Rule) {
			continue
		}
		weight := findingSeverityWeight(f.Severity)
		if weight == 0 {
			continue
		}
		bucket := scoreToolBucket(f)
		switch ClassifyFinding(f) {
		case FindingDetection:
			key, resolvedBucket := scoreFindingKey(f, bucket, false, idx)
			addScoredFinding(detDedup, key, resolvedBucket, weight)
		case FindingHygiene:
			key, resolvedBucket := scoreFindingKey(f, bucket, false, idx)
			addScoredFinding(hygDedup, key, resolvedBucket, weight)
		case FindingMemory:
			if addr, ok := parseRegionAddr(f.RegionBase); ok {
				sz := uint64(0)
				if f.RegionSize > 0 {
					sz = uint64(f.RegionSize)
				}
				memRegions = append(memRegions, memRegionItem{addr: addr, size: sz, weight: weight})
			} else {
				key, resolvedBucket := scoreFindingKey(f, bucket, true, idx)
				addScoredFinding(memDedup, key, resolvedBucket, weight)
			}
		}
	}
	// Merge overlapping memory regions (e.g., PE-Sieve reporting module base
	// 0x...80000 while Moneta/Patriot report .text at 0x...81000) in a
	// deterministic, order-independent pass.
	slices.SortFunc(memRegions, func(a, b memRegionItem) int {
		if a.addr != b.addr {
			if a.addr < b.addr {
				return -1
			}
			return 1
		}
		if a.size != b.size {
			if a.size > b.size {
				return -1
			}
			return 1
		}
		return 0
	})
	minModuleHeaderSpan := rs.Scoring.MinModuleHeaderSpan
	if minModuleHeaderSpan == 0 {
		minModuleHeaderSpan = 0x2000
	}
	type mergedRegion struct {
		base   uint64
		end    uint64
		weight float64
	}
	var merged []mergedRegion
	for _, item := range memRegions {
		span := item.size
		if span < minModuleHeaderSpan {
			span = minModuleHeaderSpan
		}
		end := item.addr + span
		if end < item.addr {
			end = ^uint64(0)
		}
		if n := len(merged); n > 0 && item.addr < merged[n-1].end {
			if item.weight > merged[n-1].weight {
				merged[n-1].weight = item.weight
			}
			if end > merged[n-1].end {
				merged[n-1].end = end
			}
			continue
		}
		merged = append(merged, mergedRegion{base: item.addr, end: end, weight: item.weight})
	}
	for _, reg := range merged {
		addScoredFinding(memDedup, fmt.Sprintf("region:%x", reg.base), "memory", reg.weight)
	}
	return detDedup, hygDedup, memDedup
}

func parseRegionAddr(raw string) (uint64, bool) {
	norm := NormalizeHexKey(raw)
	if norm == "" {
		return 0, false
	}
	var addr uint64
	if _, err := fmt.Sscanf(norm, "%x", &addr); err != nil || addr == 0 {
		return 0, false
	}
	return addr, true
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
	case "hollows-hunter", "hollowshunter", "hollows_hunter":
		return "hollows_hunter"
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
		if region := NormalizeHexKey(f.RegionBase); region != "" {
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

func bucketConfidence(rawWeight, maxWeight float64) float64 {
	scoring := model.ActiveRuleSet().Scoring
	anchor, ceiling := scoring.BandForMaxWeight(maxWeight)
	if anchor <= 0 {
		return 0
	}
	extra := rawWeight - maxWeight
	if extra <= 0 {
		return anchor
	}
	scale := scoring.ExtraWeightScale
	if scale <= 0 {
		scale = FindingsExtraWeightScale
	}
	return anchor + (ceiling-anchor)*(1-math.Exp(-extra/scale))
}

func findingSeverityWeight(severity string) float64 {
	return model.ActiveRuleSet().Scoring.SeverityWeight(severity)
}

// coverageSufficientForComparison reports whether cand kept at least the
// delivered telemetry sources and analyzers that base had. For finding-derived
// scores, a missing scanner can lower the finding count without improving
// evasion, so coverage shrinkage must not be credited as progress.
func CoverageSufficientForComparison(base, cand *model.TelemetryCoverage) bool {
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
func IntersectCoverage(list []*model.TelemetryCoverage) *model.TelemetryCoverage {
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
			expected = AppendUnique(expected, src)
		}
		for _, src := range cov.Missing {
			missing = AppendUnique(missing, src)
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

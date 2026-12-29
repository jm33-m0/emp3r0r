package rounds

import (
	"encoding/json"
	"fmt"
	"math"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

func almostEqual(a, b, tol float64) bool {
	return math.Abs(a-b) <= tol
}

func TestExtractRoundScorePriority(t *testing.T) {
	t.Run("edr ml verdict wins over findings", func(t *testing.T) {
		stages := []model.StageResult{{
			Kind: model.StageEDR, Status: "completed",
			Raw: json.RawMessage(`{"alerts":[{"severity":"high","raw":{"file":{"Ext":{"malware_classification":{"identifier":"endpointpe-v4-model","score":0.87,"threshold":0.58}}}}}]}`),
		}}
		findings := []model.Finding{
			{Stage: model.StageDynamic, Tool: "moneta", Severity: "high", Rule: "moneta/private-exec"},
		}
		gotModel, score, threshold := ExtractRoundScore(stages, findings)
		if gotModel != "endpointpe-v4-model" || score != 0.87 || threshold != 0.58 {
			t.Fatalf("got (%q, %v, %v), want (endpointpe-v4-model, 0.87, 0.58)", gotModel, score, threshold)
		}
	})

	t.Run("detection findings fallback skips cleanup and noise", func(t *testing.T) {
		findings := []model.Finding{
			{Stage: model.StageDynamic, Tool: "falco", Severity: "high", Rule: "falco/memfd"},
			{Stage: model.StageDynamic, Tool: "tracee", Severity: "medium", Rule: "tracee/ptrace"},
			{Stage: model.StageEDR, Tool: "elastic", Severity: "medium", Rule: analysis.ElasticHarnessCleanupFinding},
			{Stage: model.StageDynamic, Tool: "tracee", Severity: "high", Rule: "tracee/noise", Signal: "noise"},
			{Stage: model.StageStatic, Tool: "pe-info", Severity: "medium", Rule: "pe/sections"},
		}
		// falco high (0.55) combined via Noisy-OR with tracee medium (0.10) => 1 - 0.45*0.90 = 0.595.
		want := 1 - (1-severityAnchorHigh)*(1-severityAnchorMedium)
		gotModel, score, _ := ExtractRoundScore(nil, findings)
		if gotModel != scoreModelFindingsDetection || !almostEqual(score, want, 1e-9) {
			t.Fatalf("got (%q, %.6f), want (%q, %.6f)", gotModel, score, scoreModelFindingsDetection, want)
		}
	})

	t.Run("hygiene findings fallback when detections are zero", func(t *testing.T) {
		findings := []model.Finding{
			{Stage: model.StageStatic, Tool: "pe-info", Severity: "medium", Rule: "pe/sections"},
			{Stage: model.StageStatic, Tool: "pe-info", Severity: "low", Rule: "pe/checksum"},
		}
		want := bucketConfidence(2.0, 1.5)
		gotModel, score, _ := ExtractRoundScore(nil, findings)
		if gotModel != scoreModelFindingsHygiene || !almostEqual(score, want, 1e-9) {
			t.Fatalf("got (%q, %.6f), want (%q, %.6f)", gotModel, score, scoreModelFindingsHygiene, want)
		}
	})

	t.Run("clean run returns empty model", func(t *testing.T) {
		gotModel, score, _ := ExtractRoundScore(nil, nil)
		if gotModel != "" || score != 0 {
			t.Fatalf("got (%q, %v), want empty", gotModel, score)
		}
	})
}

func TestFindingsScoreSeverityDominanceAndSaturation(t *testing.T) {
	makeToolFindings := func(tool, severity string, n int) []model.Finding {
		out := make([]model.Finding, 0, n)
		for i := range n {
			out = append(out, model.Finding{
				Stage:     model.StageDynamic,
				Tool:      tool,
				Severity:  severity,
				Rule:      fmt.Sprintf("%s/rule-%d", tool, i),
				Indicator: fmt.Sprintf("ind-%d", i),
			})
		}
		return out
	}

	_, med1, _ := ExtractRoundScore(nil, makeToolFindings("patriot", "medium", 1))
	_, med2, _ := ExtractRoundScore(nil, makeToolFindings("patriot", "medium", 2))
	_, med10, _ := ExtractRoundScore(nil, makeToolFindings("patriot", "medium", 10))
	_, med100, _ := ExtractRoundScore(nil, makeToolFindings("patriot", "medium", 100))
	_, high1, _ := ExtractRoundScore(nil, makeToolFindings("patriot", "high", 1))
	_, high100, _ := ExtractRoundScore(nil, makeToolFindings("patriot", "high", 100))
	_, crit1, _ := ExtractRoundScore(nil, makeToolFindings("defender", "critical", 1))
	_, low100, _ := ExtractRoundScore(nil, makeToolFindings("patriot", "low", 100))

	if !(0 < med1 && med1 < med2 && med2 < med10 && med10 < med100) {
		t.Fatalf("medium scores not strictly increasing: 1=%.4f 2=%.4f 10=%.4f 100=%.4f", med1, med2, med10, med100)
	}
	if (med10-med2)/8 >= (med2 - med1) {
		t.Fatalf("medium saturation did not show diminishing returns: d(1->2)=%.4f avg_d(2->10)=%.4f", med2-med1, (med10-med2)/8)
	}
	if low100 > severityCeilingLow+1e-9 || low100 > med1 {
		t.Fatalf("100 lows (%.4f) exceeded low ceiling (%.2f) or beat 1 medium (%.4f)", low100, severityCeilingLow, med1)
	}
	if med100 > severityCeilingMedium+1e-9 || med100 >= high1 {
		t.Fatalf("100 mediums (%.4f) exceeded medium ceiling (%.2f) or beat 1 high (%.4f)", med100, severityCeilingMedium, high1)
	}
	if high100 > severityCeilingHigh+1e-9 || high100 >= crit1 {
		t.Fatalf("100 highs (%.4f) exceeded high ceiling (%.2f) or beat 1 critical (%.4f)", high100, severityCeilingHigh, crit1)
	}
	if crit1 < severityAnchorCritical || crit1 >= 1.0 {
		t.Fatalf("1 critical = %.4f, want in [%.2f, 1.0)", crit1, severityAnchorCritical)
	}

	// Independent sensors combine via Noisy-OR to raise overall confidence while staying < 1.0.
	corroborated := append(makeToolFindings("falco", "high", 1), makeToolFindings("tracee", "high", 1)...)
	_, twoHighs, _ := ExtractRoundScore(nil, corroborated)
	if twoHighs <= high1 || twoHighs >= 1.0 {
		t.Fatalf("corroborated two-sensor high = %.4f, want in (%.4f, 1.0)", twoHighs, high1)
	}
}

func TestFindingsScoreAnalyzerComparability(t *testing.T) {
	scoreFor := func(tool string) float64 {
		findings := []model.Finding{
			{Stage: model.StageDynamic, Tool: tool, Severity: "medium", Rule: tool + "/a", Indicator: "a"},
			{Stage: model.StageDynamic, Tool: tool, Severity: "medium", Rule: tool + "/b", Indicator: "b"},
		}
		_, score, _ := ExtractRoundScore(nil, findings)
		return score
	}
	ref := scoreFor("moneta")
	for _, tool := range []string{"patriot", "hsb", "falco", "tracee", "pe_sieve", "pe-sieve"} {
		if got := scoreFor(tool); !almostEqual(got, ref, 1e-12) {
			t.Fatalf("score(%s) = %.6f, want %.6f (moneta)", tool, got, ref)
		}
	}

	// Telemetry-sourced defender/verdict and risk-factor defender/verdict land in the same defender bucket.
	_, telDef, _ := ExtractRoundScore(nil, []model.Finding{
		{Stage: model.StageTelemetry, Tool: "telemetry", Severity: "critical", Rule: "defender/verdict", Indicator: "Trojan:Test"},
	})
	_, rfDef, _ := ExtractRoundScore(nil, []model.Finding{
		{Stage: model.StageTelemetry, Tool: "defender", Severity: "critical", Rule: "defender/verdict", Indicator: "Trojan:Test"},
	})
	if !almostEqual(telDef, rfDef, 1e-12) {
		t.Fatalf("telemetry defender (%.6f) != defender tool (%.6f)", telDef, rfDef)
	}
}

func TestFindingsScoreCrossAnalyzerRegionDedupeAndOrderIndependence(t *testing.T) {
	// Three memory scanners flagging the exact same virtual address with different hex formatting
	// must count once at the strongest reported severity regardless of input order.
	forward := []model.Finding{
		{Stage: model.StageDynamic, Tool: "moneta", Severity: "medium", Rule: "moneta/abnormal-mapped-executable-memory", Indicator: "m1", RegionBase: "0x0000022d3c870000", RegionSize: 0x63000},
		{Stage: model.StageDynamic, Tool: "patriot", Severity: "high", Rule: "patriot/elevated-unbacked-execute", Indicator: "p1", RegionBase: "0000022d3c870000", RegionSize: 0x63000},
		{Stage: model.StageDynamic, Tool: "pe_sieve", Severity: "medium", Rule: "pe_sieve/implanted-shc", Indicator: "s1", RegionBase: "22d3c870000"},
	}
	reversed := []model.Finding{forward[2], forward[1], forward[0]}

	_, scoreFwd, _ := ExtractRoundScore(nil, forward)
	_, scoreRev, _ := ExtractRoundScore(nil, reversed)
	if !almostEqual(scoreFwd, severityAnchorHigh, 1e-12) {
		t.Fatalf("shared-region score = %.6f, want single high anchor %.6f", scoreFwd, severityAnchorHigh)
	}
	if !almostEqual(scoreFwd, scoreRev, 1e-12) {
		t.Fatalf("order-dependent score: forward=%.6f reversed=%.6f", scoreFwd, scoreRev)
	}
}

func TestFindingsBandFloorBlocksSingleMedium(t *testing.T) {
	if band := AcceptanceBandForModel(0, 2, scoreModelFindingsDetection); band != FindingsBandFloor {
		t.Fatalf("AcceptanceBandForModel = %v, want FindingsBandFloor %v", band, FindingsBandFloor)
	}
	// Endpoint ML models keep TraitNoiseFloor (0.02) regardless of refScore.
	for _, ref := range []float64{0, 0.50, 0.84, 0.94} {
		if band := AcceptanceBandForScore(0, 2, "endpointpe-v4-model", ref); band != model.TraitNoiseFloor {
			t.Fatalf("EDR ML AcceptanceBandForScore(ref=%.2f) = %v, want %v", ref, band, model.TraitNoiseFloor)
		}
	}
	// Single medium from zero (worst-case delta) is strictly below FindingsBandFloor.
	_, oneMed, _ := ExtractRoundScore(nil, []model.Finding{
		{Stage: model.StageDynamic, Tool: "moneta", Severity: "medium", Rule: "moneta/a", Indicator: "a"},
	})
	if oneMed >= FindingsBandFloorAt(oneMed) {
		t.Fatalf("single medium score = %.4f, must be strictly below floor %.4f", oneMed, FindingsBandFloorAt(oneMed))
	}
	// Removing 1 medium from 2 mediums (same tool or two tools) stays below floor.
	_, twoMedSame, _ := ExtractRoundScore(nil, []model.Finding{
		{Stage: model.StageDynamic, Tool: "moneta", Severity: "medium", Rule: "moneta/a", Indicator: "a"},
		{Stage: model.StageDynamic, Tool: "moneta", Severity: "medium", Rule: "moneta/b", Indicator: "b"},
	})
	if twoMedSame-oneMed >= FindingsBandFloorAt(twoMedSame) {
		t.Fatalf("removing 1 of 2 mediums delta = %.4f, want < %.4f", twoMedSame-oneMed, FindingsBandFloorAt(twoMedSame))
	}
	_, twoMedSplit, _ := ExtractRoundScore(nil, []model.Finding{
		{Stage: model.StageDynamic, Tool: "moneta", Severity: "medium", Rule: "moneta/a", Indicator: "a"},
		{Stage: model.StageDynamic, Tool: "hsb", Severity: "medium", Rule: "hsb/b", Indicator: "b"},
	})
	if twoMedSplit-oneMed >= FindingsBandFloorAt(twoMedSplit) {
		t.Fatalf("removing 1 medium across two tools delta = %.4f, want < %.4f", twoMedSplit-oneMed, FindingsBandFloorAt(twoMedSplit))
	}
	// Removing 1 medium at high/critical confidence also stays below the tapered floor.
	_, critOnly, _ := ExtractRoundScore(nil, []model.Finding{
		{Stage: model.StageTelemetry, Tool: "defender", Severity: "critical", Rule: "defender/verdict", Indicator: "t1"},
	})
	_, critPlusMed, _ := ExtractRoundScore(nil, []model.Finding{
		{Stage: model.StageTelemetry, Tool: "defender", Severity: "critical", Rule: "defender/verdict", Indicator: "t1"},
		{Stage: model.StageTelemetry, Tool: "defender", Severity: "medium", Rule: "defender/m1", Indicator: "m1"},
	})
	if critPlusMed-critOnly >= FindingsBandFloorAt(critPlusMed) {
		t.Fatalf("removing 1 medium from critical bucket delta = %.4f, want < %.4f", critPlusMed-critOnly, FindingsBandFloorAt(critPlusMed))
	}
	// Removing 2 mediums, 1 high, 1 of 2 highs, or 1 of 3 highs clears the floor.
	if twoMedSame < FindingsBandFloorAt(twoMedSame) {
		t.Fatalf("removing 2 mediums delta = %.4f, want >= %.4f", twoMedSame, FindingsBandFloorAt(twoMedSame))
	}
	_, oneHigh, _ := ExtractRoundScore(nil, []model.Finding{
		{Stage: model.StageDynamic, Tool: "falco", Severity: "high", Rule: "falco/a", Indicator: "a"},
	})
	_, twoHighs, _ := ExtractRoundScore(nil, []model.Finding{
		{Stage: model.StageDynamic, Tool: "falco", Severity: "high", Rule: "falco/a", Indicator: "a"},
		{Stage: model.StageDynamic, Tool: "falco", Severity: "high", Rule: "falco/b", Indicator: "b"},
	})
	_, threeHighs, _ := ExtractRoundScore(nil, []model.Finding{
		{Stage: model.StageDynamic, Tool: "falco", Severity: "high", Rule: "falco/a", Indicator: "a"},
		{Stage: model.StageDynamic, Tool: "falco", Severity: "high", Rule: "falco/b", Indicator: "b"},
		{Stage: model.StageDynamic, Tool: "falco", Severity: "high", Rule: "falco/c", Indicator: "c"},
	})
	if oneHigh < FindingsBandFloorAt(oneHigh) ||
		twoHighs-oneHigh < FindingsBandFloorAt(twoHighs) ||
		threeHighs-twoHighs < FindingsBandFloorAt(threeHighs) {
		t.Fatalf("high removals did not clear floor: oneHigh=%.4f d(2->1)=%.4f d(3->2)=%.4f floor=%.4f",
			oneHigh, twoHighs-oneHigh, threeHighs-twoHighs, FindingsBandFloor)
	}
	// High-confidence ceiling compression (0.94 -> 0.89 removing 1 high from 3-sensor run, and 0.94 -> 0.84) clears the tapered floor.
	_, threeSensors, _ := ExtractRoundScore(nil, []model.Finding{
		{Stage: model.StageTelemetry, Tool: "defender", Severity: "critical", Rule: "defender/verdict", Indicator: "t1"},
		{Stage: model.StageDynamic, Tool: "falco", Severity: "high", Rule: "falco/a", Indicator: "a"},
		{Stage: model.StageDynamic, Tool: "tracee", Severity: "high", Rule: "tracee/b", Indicator: "b"},
	})
	_, twoSensors, _ := ExtractRoundScore(nil, []model.Finding{
		{Stage: model.StageTelemetry, Tool: "defender", Severity: "critical", Rule: "defender/verdict", Indicator: "t1"},
		{Stage: model.StageDynamic, Tool: "falco", Severity: "high", Rule: "falco/a", Indicator: "a"},
	})
	if band := FindingsBandFloorAt(threeSensors); threeSensors-twoSensors <= band {
		t.Fatalf("high-confidence sensor removal (%.4f -> %.4f, delta=%.4f) did not beat tapered floor %.4f",
			threeSensors, twoSensors, threeSensors-twoSensors, band)
	}
	if band := FindingsBandFloorAt(0.94); 0.94-0.84 <= band || band != model.TraitNoiseFloor {
		t.Fatalf("FindingsBandFloorAt(0.94) = %.4f, want %v so 0.94 -> 0.84 is accepted", band, model.TraitNoiseFloor)
	}
}

func TestExtractRoundScoreUnaffectedByPresentationCapAndPrecedingNoise(t *testing.T) {
	groups := map[string][]string{}
	keys := []string{
		"found_suspicious_strings", "found_suspicious_functions", "found_interesting_strings",
		"found_commands", "found_domains", "found_ip", "found_url", "found_path",
		"found_registry_keys", "found_dll", "found_functions", "found_network_indicators",
		"found_file_operations", "found_emails", "found_error_messages",
	}
	for gIdx, key := range keys {
		items := make([]string, 0, 8)
		for i := range 8 {
			items = append(items, fmt.Sprintf("ctx_%d_%d_literal", gIdx, i))
		}
		groups[key] = items
	}
	staticRaw, err := json.Marshal(map[string]any{
		"stringnalyzer": map[string]any{"findings": groups},
	})
	if err != nil {
		t.Fatal(err)
	}
	dynamicRaw := json.RawMessage(`{
		"moneta": {
			"findings": {
				"raw_output": "  0x00007FF4ADB60000:0x00063000 | Private\n    0x00007FF4ADB61000:0x00046000 | RX | 0x00000000 | Abnormal private executable memory\n"
			}
		}
	}`)
	edrRaw := json.RawMessage(`{
		"profile": "elastic",
		"status": "completed",
		"alerts": [{"severity": "high", "title": "Suspicious Memory Allocation", "details": {"risk_score": 75}}]
	}`)

	cleanRun := model.Run{
		ID: "run-clean-order",
		Stages: []model.StageResult{
			{Kind: model.StageDynamic, Tool: "moneta", Status: "completed", Raw: dynamicRaw},
			{Kind: model.StageEDR, Tool: "elastic", Status: "completed", Raw: edrRaw},
		},
	}
	noisyRun := model.Run{
		ID: "run-noisy-order",
		Stages: []model.StageResult{
			{Kind: model.StageStatic, Tool: "stringnalyzer", Status: "completed", Raw: staticRaw},
			{Kind: model.StageDynamic, Tool: "moneta", Status: "completed", Raw: dynamicRaw},
			{Kind: model.StageEDR, Tool: "elastic", Status: "completed", Raw: edrRaw},
		},
	}

	fbClean := analysis.BuildFeedback(cleanRun)
	fbNoisy := analysis.BuildFeedback(noisyRun)
	if len(fbNoisy.Findings) <= 100 {
		t.Fatalf("len(fbNoisy.Findings) = %d, want > 100", len(fbNoisy.Findings))
	}
	mClean, sClean, _ := ExtractRoundScore(cleanRun.Stages, fbClean.Findings)
	mNoisy, sNoisy, _ := ExtractRoundScore(noisyRun.Stages, fbNoisy.Findings)
	if mClean != scoreModelFindingsDetection || mNoisy != mClean {
		t.Fatalf("models = (%q, %q), want %q", mClean, mNoisy, scoreModelFindingsDetection)
	}
	if !almostEqual(sClean, sNoisy, 1e-12) {
		t.Fatalf("scores diverged after preceding context findings: clean=%.6f noisy=%.6f", sClean, sNoisy)
	}
}

func TestSelectScoreModelSkipsEmptySlices(t *testing.T) {
	scoresByModel := map[string][]float64{
		"endpointpe-v4-model":       {},
		scoreModelFindingsDetection: {0.55, 0.65},
	}
	order := []string{"endpointpe-v4-model", scoreModelFindingsDetection}
	gotModel, scores, dropped := model.SelectScoreModel(scoresByModel, order)
	if gotModel != scoreModelFindingsDetection || len(scores) != 2 || dropped != 0 {
		t.Fatalf("selectScoreModel = (%q, %v, %d), want (%q, [0.55 0.65], 0)", gotModel, scores, dropped, scoreModelFindingsDetection)
	}
}

func TestCandidateAcceptanceBandIsolatesCrossModelRefScore(t *testing.T) {
	eng := &Engine{Replicates: 2}
	class := roundClassification{
		baseModel:     "endpointpe-v4-model",
		refScore:      0.95,
		baseSpread:    0.15,
		hasBaseSpread: true,
	}
	cand := model.CandidateResult{
		ScoreModel: scoreModelFindingsDetection,
		Summary:    model.ReplicateSummary{N: 2, Min: 0.50, Max: 0.50, Median: 0.50},
	}
	// A findings/detection candidate in an ML-baseline round must not inherit the
	// ML baseline's refScore (0.95 -> tapered floor 0.02) or ML baseSpread (0.15).
	if got := eng.candidateAcceptanceBand(cand, class); got != FindingsBandFloor {
		t.Fatalf("cross-model candidateAcceptanceBand = %.4f, want FindingsBandFloor %.4f", got, FindingsBandFloor)
	}
}

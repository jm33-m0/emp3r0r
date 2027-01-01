package analysis

import (
	"encoding/json"
	"fmt"
	"math"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

func almostEqual(a, b, tol float64) bool {
	return math.Abs(a-b) <= tol
}

func TestExtractRoundScorePriority(t *testing.T) {
	t.Run("above-threshold edr ml verdict wins over findings", func(t *testing.T) {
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

	t.Run("sub-threshold edr ml does not suppress detection or memory findings", func(t *testing.T) {
		stages := []model.StageResult{{
			Kind: model.StageEDR, Status: "completed",
			Raw: json.RawMessage(`{"alerts":[{"severity":"low","raw":{"file":{"Ext":{"malware_classification":{"identifier":"endpointpe-v4-model","score":0.25,"threshold":0.58}}}}}]}`),
		}}
		findings := []model.Finding{
			{Stage: model.StageDynamic, Tool: "pe_sieve", Severity: "high", Rule: "pe_sieve/implanted-shc", Indicator: "implanted_shc=1"},
		}
		b := ExtractRoundScores(stages, findings)
		if b.Model != scoreModelFindingsMemory || !almostEqual(b.Score, severityAnchorHigh, 1e-9) {
			t.Fatalf("got %+v, want findings/memory %.3f", b, severityAnchorHigh)
		}
	})

	t.Run("detection findings separate from memory forensics and skip cleanup and noise", func(t *testing.T) {
		findings := []model.Finding{
			{Stage: model.StageDynamic, Tool: "falco", Severity: "high", Rule: "falco/memfd"},
			{Stage: model.StageDynamic, Tool: "tracee", Severity: "medium", Rule: "tracee/ptrace"},
			{Stage: model.StageDynamic, Tool: "moneta", Severity: "high", Rule: "moneta/private-rwx", RegionBase: "0x1000"},
			{Stage: model.StageEDR, Tool: "elastic", Severity: "medium", Rule: ElasticHarnessCleanupFinding},
			{Stage: model.StageDynamic, Tool: "tracee", Severity: "high", Rule: "tracee/noise", Signal: "noise"},
			{Stage: model.StageStatic, Tool: "pe-info", Severity: "medium", Rule: "pe/sections"},
		}
		// falco high (0.55) combined via Noisy-OR with tracee medium (0.20) => 1 - 0.45*0.80 = 0.640.
		// moneta stays in MemoryScore (0.550) and NEVER inflates DetectionScore.
		wantDet := 1 - (1-severityAnchorHigh)*(1-severityAnchorMedium)
		b := ExtractRoundScores(nil, findings)
		if b.Model != scoreModelFindingsDetection || !almostEqual(b.Score, wantDet, 1e-9) {
			t.Fatalf("got (%q, %.6f), want (%q, %.6f)", b.Model, b.Score, scoreModelFindingsDetection, wantDet)
		}
		if !almostEqual(b.MemoryScore, severityAnchorHigh, 1e-9) {
			t.Fatalf("MemoryScore = %.6f, want %.6f", b.MemoryScore, severityAnchorHigh)
		}
	})

	t.Run("memory wins over static hygiene when real-world detections are zero or low-only", func(t *testing.T) {
		findings := []model.Finding{
			{Stage: model.StageTelemetry, Tool: "telemetry", Severity: "low", Rule: "telemetry/self-alloc", Indicator: "VirtualAlloc"},
			{Stage: model.StageStatic, Tool: "pe-info", Severity: "medium", Rule: "pe/sections"},
			{Stage: model.StageStatic, Tool: "pe-info", Severity: "low", Rule: "pe/checksum"},
			{Stage: model.StageDynamic, Tool: "moneta", Severity: "high", Rule: "moneta/private-rwx", RegionBase: "0x1000"},
		}
		b := ExtractRoundScores(nil, findings)
		if b.Model != scoreModelFindingsMemory || !almostEqual(b.Score, severityAnchorHigh, 1e-9) {
			t.Fatalf("got (%q, %.6f), want (%q, %.6f)", b.Model, b.Score, scoreModelFindingsMemory, severityAnchorHigh)
		}
		if !almostEqual(b.MemoryScore, severityAnchorHigh, 1e-9) {
			t.Fatalf("MemoryScore = %.6f, want %.6f", b.MemoryScore, severityAnchorHigh)
		}
	})

	t.Run("hygiene tier activates once real-world detection and memory forensics are cleared", func(t *testing.T) {
		findings := []model.Finding{
			{Stage: model.StageTelemetry, Tool: "telemetry", Severity: "low", Rule: "telemetry/self-alloc", Indicator: "VirtualAlloc"},
			{Stage: model.StageStatic, Tool: "pe-info", Severity: "medium", Rule: "pe/sections"},
			{Stage: model.StageStatic, Tool: "pe-info", Severity: "low", Rule: "pe/checksum"},
		}
		wantHyg := bucketConfidence(2.0, 1.5)
		b := ExtractRoundScores(nil, findings)
		if b.Model != scoreModelFindingsHygiene || !almostEqual(b.Score, wantHyg, 1e-9) {
			t.Fatalf("got (%q, %.6f), want (%q, %.6f)", b.Model, b.Score, scoreModelFindingsHygiene, wantHyg)
		}
	})

	t.Run("residual low-only noise lands in findings/low", func(t *testing.T) {
		findings := []model.Finding{
			{Stage: model.StageTelemetry, Tool: "telemetry", Severity: "low", Rule: "telemetry/self-alloc", Indicator: "VirtualAlloc"},
		}
		b := ExtractRoundScores(nil, findings)
		if b.Model != scoreModelFindingsLow || !almostEqual(b.Score, severityAnchorLow, 1e-9) {
			t.Fatalf("got %+v, want findings/low %.3f", b, severityAnchorLow)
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
	if low100 > severityCeilingLow+1e-9 || low100 >= 0.40 {
		t.Fatalf("100 lows (%.4f) exceeded low ceiling (%.2f) or left Low band", low100, severityCeilingLow)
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

	// Cross-repo parity check: 2 independent high sensors = 0.7975 (High), 3 = 0.9089 (Critical).
	twoSensors := append(makeToolFindings("falco", "high", 1), makeToolFindings("tracee", "high", 1)...)
	_, twoHighs, _ := ExtractRoundScore(nil, twoSensors)
	if !almostEqual(twoHighs, 0.7975, 1e-4) {
		t.Fatalf("2 independent high sensors = %.4f, want 0.7975", twoHighs)
	}
	threeSensors := append(twoSensors, makeToolFindings("yara", "high", 1)...)
	_, threeHighs, _ := ExtractRoundScore(nil, threeSensors)
	if !almostEqual(threeHighs, 0.908875, 1e-4) {
		t.Fatalf("3 independent high sensors = %.4f, want 0.9089", threeHighs)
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
	// must count once at the strongest reported severity inside findings/memory regardless of order.
	forward := []model.Finding{
		{Stage: model.StageDynamic, Tool: "moneta", Severity: "medium", Rule: "moneta/abnormal-mapped-executable-memory", Indicator: "m1", RegionBase: "0x0000022d3c870000", RegionSize: 0x63000},
		{Stage: model.StageDynamic, Tool: "patriot", Severity: "high", Rule: "patriot/elevated-unbacked-execute", Indicator: "p1", RegionBase: "0000022d3c870000", RegionSize: 0x63000},
		{Stage: model.StageDynamic, Tool: "pe_sieve", Severity: "medium", Rule: "pe_sieve/implanted-shc", Indicator: "s1", RegionBase: "22d3c870000"},
	}
	reversed := []model.Finding{forward[2], forward[1], forward[0]}

	mFwd, scoreFwd, _ := ExtractRoundScore(nil, forward)
	mRev, scoreRev, _ := ExtractRoundScore(nil, reversed)
	if mFwd != scoreModelFindingsMemory || mRev != scoreModelFindingsMemory {
		t.Fatalf("models = (%q, %q), want %q", mFwd, mRev, scoreModelFindingsMemory)
	}
	if !almostEqual(scoreFwd, severityAnchorHigh, 1e-12) {
		t.Fatalf("shared-region score = %.6f, want single high anchor %.6f", scoreFwd, severityAnchorHigh)
	}
	if !almostEqual(scoreFwd, scoreRev, 1e-12) {
		t.Fatalf("order-dependent score: forward=%.6f reversed=%.6f", scoreFwd, scoreRev)
	}
}

func TestFindingsBandFloorCalibration(t *testing.T) {
	if band := AcceptanceBandForModel(0, 2, scoreModelFindingsDetection); band != FindingsBandFloor {
		t.Fatalf("AcceptanceBandForModel = %v, want FindingsBandFloor %v", band, FindingsBandFloor)
	}
	if band := AcceptanceBandForModel(0, 2, scoreModelFindingsMemory); band != FindingsBandFloor {
		t.Fatalf("Memory AcceptanceBandForModel = %v, want FindingsBandFloor %v", band, FindingsBandFloor)
	}
	// Endpoint ML models keep TraitNoiseFloor (0.02) regardless of refScore.
	for _, ref := range []float64{0, 0.50, 0.84, 0.94} {
		if band := AcceptanceBandForScore(0, 2, "endpointpe-v4-model", ref); band != model.TraitNoiseFloor {
			t.Fatalf("EDR ML AcceptanceBandForScore(ref=%.2f) = %v, want %v", ref, band, model.TraitNoiseFloor)
		}
	}
	// Removing 1 low from 2 lows stays strictly below floor.
	_, oneLow, _ := ExtractRoundScore(nil, []model.Finding{
		{Stage: model.StageTelemetry, Tool: "telemetry", Severity: "low", Rule: "telemetry/a", Indicator: "a"},
	})
	_, twoLows, _ := ExtractRoundScore(nil, []model.Finding{
		{Stage: model.StageTelemetry, Tool: "telemetry", Severity: "low", Rule: "telemetry/a", Indicator: "a"},
		{Stage: model.StageTelemetry, Tool: "telemetry", Severity: "low", Rule: "telemetry/b", Indicator: "b"},
	})
	if twoLows-oneLow >= FindingsBandFloorAt(twoLows) {
		t.Fatalf("removing 1 of 2 lows delta = %.4f, want < %.4f", twoLows-oneLow, FindingsBandFloorAt(twoLows))
	}
	// Removing 1 medium inside a high or critical bucket stays below floor.
	_, oneHigh, _ := ExtractRoundScore(nil, []model.Finding{
		{Stage: model.StageDynamic, Tool: "falco", Severity: "high", Rule: "falco/a", Indicator: "a"},
	})
	_, highPlusMed, _ := ExtractRoundScore(nil, []model.Finding{
		{Stage: model.StageDynamic, Tool: "falco", Severity: "high", Rule: "falco/a", Indicator: "a"},
		{Stage: model.StageDynamic, Tool: "falco", Severity: "medium", Rule: "falco/m1", Indicator: "m1"},
	})
	if highPlusMed-oneHigh >= FindingsBandFloorAt(highPlusMed) {
		t.Fatalf("removing 1 medium from high bucket delta = %.4f, want < %.4f", highPlusMed-oneHigh, FindingsBandFloorAt(highPlusMed))
	}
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
	// Removing 1 high from 1, 2, or 3 highs in one bucket clears FindingsBandFloor (0.05).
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
	// High-confidence ceiling compression (critical + 2 high sensors -> critical + 1 high sensor) clears tapered floor.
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

	fbClean := BuildFeedback(cleanRun)
	fbNoisy := BuildFeedback(noisyRun)
	if len(fbNoisy.Findings) <= 100 {
		t.Fatalf("len(fbNoisy.Findings) = %d, want > 100", len(fbNoisy.Findings))
	}
	bClean := ExtractRoundScores(cleanRun.Stages, fbClean.Findings)
	bNoisy := ExtractRoundScores(noisyRun.Stages, fbNoisy.Findings)
	if bClean.Model != scoreModelFindingsDetection || bNoisy.Model != bClean.Model {
		t.Fatalf("models = (%q, %q), want %q", bClean.Model, bNoisy.Model, scoreModelFindingsDetection)
	}
	if !almostEqual(bClean.Score, bNoisy.Score, 1e-12) {
		t.Fatalf("scores diverged after preceding context findings: clean=%.6f noisy=%.6f", bClean.Score, bNoisy.Score)
	}
	if !almostEqual(bClean.MemoryScore, severityAnchorHigh, 1e-9) {
		t.Fatalf("MemoryScore = %.6f, want %.6f (moneta separated from elastic detection)", bClean.MemoryScore, severityAnchorHigh)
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

func TestPersistedMemoryScannerFindingsScoreUnderFindingsMemory(t *testing.T) {
	reloaded := []model.Finding{
		{Stage: model.StageTelemetry, Tool: "telemetry", Severity: "high", Rule: "moneta/abnormal-private-executable-memory", Indicator: "0x1000"},
		{Stage: model.StageTelemetry, Tool: "telemetry", Severity: "high", Rule: "hollows-hunter/implanted-pe", Indicator: "0x2000"},
	}
	b := ExtractRoundScores(nil, reloaded)
	if b.Model != scoreModelFindingsMemory {
		t.Fatalf("Model = %q, want %q", b.Model, scoreModelFindingsMemory)
	}
	if b.DetectionScore != 0 {
		t.Fatalf("DetectionScore = %.4f, want 0", b.DetectionScore)
	}
	if b.MemoryScore <= severityAnchorHigh {
		t.Fatalf("MemoryScore = %.4f, want > %.4f across two memory scanners", b.MemoryScore, severityAnchorHigh)
	}
}

func TestMemoryRegionRangeContainmentDeduplication(t *testing.T) {
	// PE-Sieve reports module base (0x7ffbcbc80000, size=0) while Moneta reports
	// the .text section inside that module (0x7ffbcbc81000, size=0x2e9000).
	// They must merge into ONE memory region (max weight = high = 0.550)
	// instead of double-counting into two separate regions.
	findings := []model.Finding{
		{Stage: model.StageDynamic, Tool: "pe_sieve", Severity: "medium", Rule: "pe_sieve/hooked", RegionBase: "0x7ffbcbc80000"},
		{Stage: model.StageDynamic, Tool: "moneta", Severity: "high", Rule: "moneta/modified-code", RegionBase: "0x7ffbcbc81000", RegionSize: 0x2e9000},
	}
	b := ExtractRoundScores(nil, findings)
	if b.Model != scoreModelFindingsMemory {
		t.Fatalf("Model = %q, want %q", b.Model, scoreModelFindingsMemory)
	}
	if !almostEqual(b.MemoryScore, severityAnchorHigh, 1e-6) {
		t.Fatalf("MemoryScore = %.6f, want merged single-region %.6f", b.MemoryScore, severityAnchorHigh)
	}
}

func TestPESieveHookedVsImplantedPEClassification(t *testing.T) {
	hookedRaw := json.RawMessage(`{
		"pe_sieve": {
			"findings": {
				"total_suspicious": 1,
				"implanted_pe": 0,
				"replaced": 0,
				"hooked": 1,
				"raw_output": "Hooked: 1\nImplanted PE: 0\nDumped module to: C:\\LitterBox\\dumps\\7ffbcbc80000.sxs.dll\n"
			}
		}
	}`)
	fbHooked := BuildFeedback(model.Run{
		ID: "run-hooked",
		Stages: []model.StageResult{{
			Kind: model.StageDynamic, Tool: "pe_sieve", Status: "completed", Raw: hookedRaw,
		}},
	})
	foundHooked := false
	for _, f := range fbHooked.Findings {
		if f.Rule == "pe_sieve/implanted-pe" {
			t.Fatalf("hooked DLL was misclassified as pe_sieve/implanted-pe: %+v", f)
		}
		if f.Rule == "pe_sieve/hooked" && f.Severity == "medium" {
			foundHooked = true
		}
	}
	if !foundHooked {
		t.Fatalf("expected medium pe_sieve/hooked finding, got %+v", fbHooked.Findings)
	}

	implantedRaw := json.RawMessage(`{
		"pe_sieve": {
			"findings": {
				"total_suspicious": 1,
				"implanted_pe": 1,
				"raw_output": "Implanted PE: 1\nDumped module to: C:\\LitterBox\\dumps\\1a2b0000.payload.dll\n"
			}
		}
	}`)
	fbImplanted := BuildFeedback(model.Run{
		ID: "run-implanted",
		Stages: []model.StageResult{{
			Kind: model.StageDynamic, Tool: "pe_sieve", Status: "completed", Raw: implantedRaw,
		}},
	})
	foundImplanted := false
	for _, f := range fbImplanted.Findings {
		if f.Rule == "pe_sieve/implanted-pe" && f.Severity == "high" {
			foundImplanted = true
		}
	}
	if !foundImplanted {
		t.Fatalf("expected high pe_sieve/implanted-pe finding, got %+v", fbImplanted.Findings)
	}
}

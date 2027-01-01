package analysis

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

func TestPatriotDeduplicatesByNormalizedRegionAndCaps(t *testing.T) {
	// Repeated alerts for the same (type, base, size) with varying Details text
	// and hex formatting collapse to one finding with the strongest severity.
	raw := json.RawMessage(`{
		"findings": {
			"findings": [
				{"details": "   ", "level": "suspect", "type": ""},
				{"details": "none", "level": "suspect", "type": "   "},
				{"details": "Unbacked exec at Base: 0000022d3c870000 pass 1", "level": "suspect", "type": "elevatedUnbackedExecute", "parsed_details": {"base": "0000022d3c870000", "size": "0x63000"}},
				{"details": "Unbacked exec at Base: 0x22D3C870000 pass 2", "level": "high", "type": "elevatedUnbackedExecute", "parsed_details": {"base": "0x22D3C870000", "size_decimal": 405504}},
				{"details": "Unbacked exec at Base: 22d3c870000 pass 3", "level": "low", "type": "elevatedUnbackedExecute", "parsed_details": {"base": "22d3c870000", "size": "0x63000"}}
			]
		}
	}`)
	findings := parsePatriotFindings(raw, "medium")
	if len(findings) != 1 {
		t.Fatalf("patriot findings = %d (%+v), want 1 deduplicated finding", len(findings), findings)
	}
	if findings[0].Severity != "high" || findings[0].SeveritySource != "analyzer" {
		t.Fatalf("severity/source = (%q, %q), want (high, analyzer)", findings[0].Severity, findings[0].SeveritySource)
	}

	// Verify per-analyzer cap retains highest-severity entries when > maxAnalyzerFindings.
	var entries []map[string]any
	for i := range maxAnalyzerFindings + 10 {
		lvl := "suspect"
		if i >= maxAnalyzerFindings {
			lvl = "high"
		}
		entries = append(entries, map[string]any{
			"details": fmt.Sprintf("alert %d", i),
			"level":   lvl,
			"type":    "elevatedUnbackedExecute",
			"parsed_details": map[string]any{
				"base": fmt.Sprintf("0x%x", 0x10000+i*0x1000),
				"size": "0x1000",
			},
		})
	}
	payload, err := json.Marshal(map[string]any{"findings": map[string]any{"findings": entries}})
	if err != nil {
		t.Fatal(err)
	}
	capped := parsePatriotFindings(payload, "medium")
	if len(capped) != maxAnalyzerFindings {
		t.Fatalf("capped patriot findings = %d, want %d", len(capped), maxAnalyzerFindings)
	}
	highCount := 0
	for _, f := range capped {
		if f.Severity == "high" {
			highCount++
		}
	}
	if highCount != 10 {
		t.Fatalf("capped patriot high findings = %d, want all 10 high entries preserved", highCount)
	}
}

func TestMonetaPeSieveAndHSBNormalizationAndFallback(t *testing.T) {
	// Moneta: abnormal private executable defaults to high/analyzer; leading-zero hex bases dedupe;
	// Unsigned module noise is excluded.
	monetaRaw := json.RawMessage(`{
		"findings": {
			"memory_regions": [
				{"base": "0x0000022d3c870000", "size": 405504, "state": "Private", "annotation": "Abnormal private executable memory"},
				{"base": "0x00007ff600000000", "size": 65536, "state": "Image", "annotation": "Unsigned module"}
			],
			"raw_output": "  0x22D3C870000:0x00063000 | RX | 0x00000000 | Abnormal private executable memory\n"
		}
	}`)
	moneta := parseMonetaFindings(monetaRaw, "")
	if len(moneta) != 1 {
		t.Fatalf("moneta findings = %d (%+v), want 1 (unsigned module excluded)", len(moneta), moneta)
	}
	if moneta[0].Severity != "high" || moneta[0].SeveritySource != "analyzer" {
		t.Fatalf("moneta severity/source = (%q, %q), want (high, analyzer)", moneta[0].Severity, moneta[0].SeveritySource)
	}

	// pe-sieve: duplicate dumped base addresses collapse; supports .shc/.dll/.exe and defaults to high/analyzer.
	peSieveRaw := json.RawMessage(`{
		"findings": {
			"raw_output": "[*] Dumped module to: C:\\out\\000022d3c870000.shc as VIRTUAL\n[*] Dumped module to: C:\\out\\22d3c870000.shc as VIRTUAL\n[*] Dumped PE to: C:\\out\\7ff600001000.sample.dll as VIRTUAL\n"
		}
	}`)
	peSieve := parsePeSieveFindings(peSieveRaw, "")
	if len(peSieve) != 2 {
		t.Fatalf("pe-sieve findings = %d (%+v), want 2", len(peSieve), peSieve)
	}
	if peSieve[0].Severity != "high" || peSieve[0].SeveritySource != "analyzer" {
		t.Fatalf("pe-sieve severity/source = (%q, %q), want (high, analyzer)", peSieve[0].Severity, peSieve[0].SeveritySource)
	}
	// pe-sieve counter fallback emits component counters without double-counting
	// aggregate totals (implanted, total_suspicious).
	peSieveCounters := parsePeSieveFindings(json.RawMessage(`{"findings":{"implanted_pe":2,"implanted":2,"replaced":1,"hooked":1,"total_suspicious":4}}`), "")
	if len(peSieveCounters) != 3 {
		t.Fatalf("pe-sieve counter findings = %d (%+v), want 3 (no duplicate aggregates)", len(peSieveCounters), peSieveCounters)
	}
	peSieveAggregateOnly := parsePeSieveFindings(json.RawMessage(`{"findings":{"implanted":2,"total_suspicious":2}}`), "")
	if len(peSieveAggregateOnly) != 1 || peSieveAggregateOnly[0].Rule != "pe_sieve/implanted" {
		t.Fatalf("pe-sieve implanted fallback = %+v, want only pe_sieve/implanted", peSieveAggregateOnly)
	}
	peSieveTotalOnly := parsePeSieveFindings(json.RawMessage(`{"findings":{"total_suspicious":3}}`), "")
	if len(peSieveTotalOnly) != 1 || peSieveTotalOnly[0].Rule != "pe_sieve/total-suspicious" {
		t.Fatalf("pe-sieve total_suspicious fallback = %+v, want only pe_sieve/total-suspicious", peSieveTotalOnly)
	}

	// Moneta counter fallback includes total_abnormal_private_exec at high severity.
	monetaCounter := parseMonetaFindings(json.RawMessage(`{"findings":{"total_abnormal_private_exec":2}}`), "")
	if len(monetaCounter) != 1 || monetaCounter[0].Rule != "moneta/total-abnormal-private-exec" || monetaCounter[0].Severity != "high" {
		t.Fatalf("moneta total_abnormal_private_exec = %+v, want 1 high finding", monetaCounter)
	}

	// Structured parser filtering all noise (Unsigned module only) must not fall
	// back to parseGenericAnalyzerBlock in parseDynamicResults.
	unsignedOnly := json.RawMessage(`{
		"moneta": {
			"status": "completed",
			"findings": {
				"severity": "medium",
				"memory_regions": [
					{"base": "0x00007ff600000000", "size": 65536, "state": "Image", "annotation": "Unsigned module"}
				]
			}
		}
	}`)
	if got := parseDynamicResults(unsignedOnly); len(got) != 0 {
		t.Fatalf("parseDynamicResults(unsigned-only moneta) = %+v, want 0 findings", got)
	}

	// HSB: skips non-meaningful indicators and upgrades severity on duplicates.
	hsbRaw := json.RawMessage(`{
		"findings": {
			"findings": [
				{"type": "Empty", "description": "none", "severity": "HIGH"},
				{"type": "Callstack", "description": "Abnormal page in callstack", "severity": "LOW"},
				{"type": "Callstack", "description": "Abnormal page in callstack", "severity": "HIGH"}
			]
		}
	}`)
	hsb := parseHSBFindings(hsbRaw, "medium")
	if len(hsb) != 1 {
		t.Fatalf("hsb findings = %d (%+v), want 1", len(hsb), hsb)
	}
	if hsb[0].Severity != "high" || hsb[0].SeveritySource != "analyzer" {
		t.Fatalf("hsb severity/source = (%q, %q), want (high, analyzer)", hsb[0].Severity, hsb[0].SeveritySource)
	}
}

func TestBuildFeedbackDoesNotTruncateScoringFindingsPastPresentationCap(t *testing.T) {
	// Build 120 unrelated static stringnalyzer context findings (exceeding maxFeedbackFindings=100)
	// in an earlier stage followed by a dynamic moneta finding and an EDR elastic alert.
	groups := map[string][]string{}
	keys := []string{
		"found_suspicious_strings", "found_suspicious_functions", "found_interesting_strings",
		"found_commands", "found_domains", "found_ip", "found_url", "found_path",
		"found_registry_keys", "found_dll", "found_functions", "found_network_indicators",
		"found_file_operations", "found_emails", "found_error_messages",
	}
	for gIdx, key := range keys {
		items := make([]string, 0, maxStringAnalyzerItems)
		for i := range maxStringAnalyzerItems {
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

	runWithNoise := Run{
		ID: "run-with-noise",
		Stages: []StageResult{
			{Kind: StageStatic, Tool: "stringnalyzer", Status: "completed", Raw: staticRaw},
			{Kind: StageDynamic, Tool: "moneta", Status: "completed", Raw: dynamicRaw},
			{Kind: StageEDR, Tool: "elastic", Status: "completed", Raw: edrRaw},
		},
	}
	fb := BuildFeedback(runWithNoise)
	if len(fb.Findings) <= maxFeedbackFindings {
		t.Fatalf("len(fb.Findings) = %d, want > %d so test exercises beyond presentation cap", len(fb.Findings), maxFeedbackFindings)
	}
	var sawMoneta, sawElastic bool
	for _, f := range fb.Findings {
		if f.Rule == "moneta/abnormal-private-executable-memory" {
			sawMoneta = true
		}
		if f.Rule == "elastic/suspicious-memory-allocation" {
			sawElastic = true
		}
	}
	if !sawMoneta || !sawElastic {
		t.Fatalf("later-stage detections dropped after >100 earlier context findings: moneta=%v elastic=%v", sawMoneta, sawElastic)
	}

	// DisplayFindings caps presentation view to 100 without mutating fb.Findings.
	display := fb.DisplayFindings(0)
	if len(display) != maxFeedbackFindings {
		t.Fatalf("len(DisplayFindings(0)) = %d, want %d", len(display), maxFeedbackFindings)
	}
	if len(fb.Findings) <= maxFeedbackFindings {
		t.Fatalf("DisplayFindings mutated fb.Findings length to %d", len(fb.Findings))
	}

	// Telemetry duplicate must not mask richer EDR stage finding arriving later.
	runWithTelDup := Run{
		ID: "run-tel-dup",
		Telemetry: &model.TelemetryRun{
			Findings: []Finding{
				{Stage: StageTelemetry, Tool: "telemetry", Severity: "medium", Rule: "elastic/suspicious-memory-allocation", Indicator: "Suspicious Memory Allocation"},
			},
		},
		Stages: []StageResult{
			{Kind: StageEDR, Tool: "elastic", Status: "completed", Raw: edrRaw},
		},
	}
	fbDup := BuildFeedback(runWithTelDup)
	if len(fbDup.Findings) != 1 {
		t.Fatalf("deduped findings = %d (%+v), want 1", len(fbDup.Findings), fbDup.Findings)
	}
	if fbDup.Findings[0].Stage != StageEDR || !strings.EqualFold(fbDup.Findings[0].Severity, "high") {
		t.Fatalf("expected EDR high finding to supersede telemetry medium, got %+v", fbDup.Findings[0])
	}
}

func TestParsePatriotRegionAddressAndSkipDynamicErrorEnvelope(t *testing.T) {
	patriotRaw := json.RawMessage(`{
		"findings": {
			"findings": [
				{
					"type": "peIntegrity",
					"level": "suspect",
					"details": "Executable region 0000026093d91000 likely modified",
					"parsed_details": {
						"region_address": "0000026093d91000",
						"region_decimal": 2613820592128
					}
				}
			]
		}
	}`)
	patriot := parsePatriotFindings(patriotRaw, "medium")
	if len(patriot) != 1 {
		t.Fatalf("patriot findings = %d (%+v), want 1", len(patriot), patriot)
	}
	if got := NormalizeHexKey(patriot[0].RegionBase); got != "26093d91000" {
		t.Fatalf("patriot RegionBase = %q (norm %q), want 26093d91000", patriot[0].RegionBase, got)
	}

	earlyTerm := json.RawMessage(`{
		"status": "early_termination",
		"error": {
			"details": "Failed to start process: Process terminated after 0.3 seconds",
			"message": "Process terminated before initialization period (5s)"
		}
	}`)
	if got := parseDynamicResults(earlyTerm); len(got) != 0 {
		t.Fatalf("parseDynamicResults(early_termination) = %+v, want empty", got)
	}

	// Non-hex Patriot target must not pollute RegionBase or Detail with base=0x...;
	// region_decimal fallback populates RegionBase when string addresses are absent.
	patriotEdge := json.RawMessage(`{
		"findings": {
			"findings": [
				{
					"type": "hook",
					"level": "suspect",
					"details": "Suspicious target symbol",
					"parsed_details": {
						"target": "ntdll!NtCreateThread"
					}
				},
				{
					"type": "peIntegrity",
					"level": "suspect",
					"details": "Numeric-only region address",
					"parsed_details": {
						"region_decimal": 2613820592128
					}
				}
			]
		}
	}`)
	edgeFindings := parsePatriotFindings(patriotEdge, "medium")
	if len(edgeFindings) != 2 {
		t.Fatalf("patriot edge findings = %d (%+v), want 2", len(edgeFindings), edgeFindings)
	}
	if edgeFindings[0].RegionBase != "" || strings.Contains(edgeFindings[0].Detail, "base=0x") {
		t.Fatalf("non-hex target polluted RegionBase/Detail: base=%q detail=%q", edgeFindings[0].RegionBase, edgeFindings[0].Detail)
	}
	if edgeFindings[1].RegionBase != "26093d91000" {
		t.Fatalf("region_decimal fallback RegionBase = %q, want 26093d91000", edgeFindings[1].RegionBase)
	}

	// Dynamic metadata blocks (errors/warnings/timestamp) are skipped while
	// results-wrapped analyzer blocks are unwrapped and parsed structurally.
	wrapped := json.RawMessage(`{
		"status": "completed",
		"timestamp": "2026-12-30T00:00:00Z",
		"errors": {"moneta": "timed out"},
		"warnings": [{"message": "partial capture"}],
		"results": {
			"rededr": {"trimmed": true},
			"pe_sieve": {
				"findings": {
					"raw_output": "[*] Dumped module to: C:\\out\\240012e0000.shc as VIRTUAL\n"
				}
			}
		}
	}`)
	wrappedFindings := parseDynamicResults(wrapped)
	if len(wrappedFindings) != 1 || wrappedFindings[0].Tool != "pe_sieve" || wrappedFindings[0].RegionBase != "240012e0000" {
		t.Fatalf("parseDynamicResults(wrapped) = %+v, want single pe_sieve finding", wrappedFindings)
	}
}

func TestActionableTelemetryRuleDerivedFromActiveRuleSet(t *testing.T) {
	t.Cleanup(model.ResetActiveRuleSet)

	// Previously missing rules and correlations must be actionable by default.
	for _, rule := range []string{
		"telemetry/self-rwx",
		"telemetry/remote-thread",
		"telemetry/injection-chain",
		"telemetry/self-loader-chain",
		"telemetry/lolbin-child",
		"telemetry/ptrace",
	} {
		if !ActionableTelemetryRule(rule) {
			t.Fatalf("ActionableTelemetryRule(%q) = false, want true", rule)
		}
	}
	// Low-severity rules remain non-actionable.
	for _, rule := range []string{"telemetry/self-alloc", "telemetry/network", "telemetry/process-query"} {
		if ActionableTelemetryRule(rule) {
			t.Fatalf("ActionableTelemetryRule(%q) = true, want false", rule)
		}
	}
	// Hot-loaded custom YAML rule automatically becomes actionable.
	rs, err := model.ParseRuleSet([]byte(`
version: 1
rules:
  - id: telemetry/custom-syscall
    category: memory
    severity: high
    indicator: CustomSyscall
    match: {}
`), "test")
	if err != nil {
		t.Fatal(err)
	}
	model.SetActiveRuleSet(rs)
	if !ActionableTelemetryRule("telemetry/custom-syscall") {
		t.Fatal("custom YAML rule telemetry/custom-syscall not recognized as actionable")
	}
}

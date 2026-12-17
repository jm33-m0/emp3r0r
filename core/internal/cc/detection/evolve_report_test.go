package detection

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

func TestReportUsesLastVerifiedVerdictFreePayload(t *testing.T) {
	cycles := []Cycle{
		{
			Iteration: 1, PayloadKey: "sha256:baseline", Execution: executionVerified, Findings: 48, Verdicts: 0,
			Summary: `{"execution":"verified","high_findings":3,"medium_findings":23,"static_findings":28,` +
				`"detection_classified":true,"detection_high":2,"detection_medium":13,"hygiene_high":1,` +
				`"hygiene_medium":10,"stable_total":27}`,
		},
		{
			Iteration: 20, PayloadKey: "sha256:verdict", Execution: executionVerified, Findings: 12, Verdicts: 1,
			Summary: `{"execution":"verified","high_findings":1,"medium_findings":9,"static_findings":0,` +
				`"detection_classified":true,"detection_high":1,"detection_medium":6,"hygiene_medium":3,` +
				`"stable_total":11,"verdicts":["Defender: HIT (Cache CacheLookup)"]}`,
		},
		{
			Iteration: 30, PayloadKey: "sha256:clean", Execution: executionVerified, Findings: 18, Verdicts: 0,
			Summary: `{"execution":"verified","high_findings":0,"medium_findings":16,"static_findings":0,` +
				`"detection_classified":true,"detection_high":0,"detection_medium":12,"hygiene_medium":3,` +
				`"stable_total":16,"coverage_missing":["dynamic/pe_sieve: failed"]}`,
		},
	}
	answer := map[string]any{
		"loop_id":                "loop-verdict",
		"last_executing_payload": "sha256:verdict",
		"last_verified_payload":  "sha256:clean",
		// A mistaken model summary must not relabel the verdict-free payload.
		"verdicts_before": []any{"Defender: HIT (Cache CacheLookup)"},
		"verdicts_after":  []any{"Defender: HIT (Cache CacheLookup)"},
	}
	report := RenderLoopReport(answer, cycles, nil)
	for _, want := range []string{
		"Final payload: `clean`",
		"| Before | none |",
		"| After | none |",
		"| Defender verdicts | 0 | 0 | 0 |",
		"| High findings | 3 | 0 | -3 |",
		"Finding baseline: cycle 20 `verdict` (verdicts=1, high=1, medium=9, total=12)",
	} {
		if !strings.Contains(report, want) {
			t.Fatalf("report missing %q:\n%s", want, report)
		}
	}
	if strings.Contains(report, "Final payload: `verdict`") {
		t.Fatalf("report kept the verdict-positive baseline as the final payload:\n%s", report)
	}
	if strings.Contains(report, "rejected or restored") {
		t.Fatalf("report claimed the final payload was rejected or restored:\n%s", report)
	}
	executive := RenderLoopSummary(answer, cycles, nil)
	for _, want := range []string{
		"| High findings | 3 | 0 | -3 |",
		"| Defender verdicts | 0 | 0 | 0 |",
		"finding baseline is cycle 20 (`verdict`",
	} {
		if !strings.Contains(executive, want) {
			t.Fatalf("executive summary missing %q:\n%s", want, executive)
		}
	}
}

func TestReportFindingChangesSkipsVolatileFindings(t *testing.T) {
	cycles := []Cycle{
		{
			Iteration: 1, Execution: executionVerified,
			Summary: `{"execution":"verified","top_findings":["medium Elevated unbacked execute at Base: 0x1, Protection: 0x20, Size: 0x1","medium Callstack contains private memory regions","medium pe/checksum PE checksum"]}`,
		},
		{
			Iteration: 2, Execution: executionVerified,
			Summary: `{"execution":"verified","top_findings":[]}`,
		},
	}
	changes, _ := reportFindingChanges(cycles, 1, nil)
	if len(changes) != 1 {
		t.Fatalf("changes = %+v, want only the stable pe/checksum finding", changes)
	}
	if !strings.Contains(changes[0].Finding, "pe/checksum") {
		t.Fatalf("change = %+v, want pe/checksum", changes[0])
	}
}

func TestReportUsesBlockedCycleEvidenceAndSeparatesFindingSources(t *testing.T) {
	baseline, _ := json.Marshal(cycleSummary{
		Findings: 11, HighFindings: 3, MediumFindings: 5, StaticFindings: 5,
		DetectionClassified: true, DetectionHigh: 1, DetectionMedium: 1,
		HygieneHigh: 1, StableTotal: 3,
		BuildTail: []string{"pack: 401345 bytes encrypted with a 16-byte RC4 key"},
		TopFindings: []string{
			"high elastic/malware-prevention-alert Malware Prevention Alert",
			"high pe/entropy .rdata",
			"medium elastic/execution-virus Antivirus blocked spawn",
		},
	})
	blocked, _ := json.Marshal(cycleSummary{
		Findings: 26, HighFindings: 2, MediumFindings: 6, StaticFindings: 20,
		DetectionClassified: true, DetectionHigh: 1, DetectionMedium: 1,
		StableTotal: 2,
		BuildTail: []string{
			"pack: 401345 bytes encrypted with a 16-byte RC4 key",
			"pack: 401345 bytes base64-encoded into 543490 bytes",
		},
		Edits: []EditRecord{{
			Module: "loader_windows", File: "build.sh", Reason: "base64-bound the embedded ciphertext",
		}},
		TopFindings: []string{
			"high elastic/malware-prevention-alert Malware Prevention Alert",
			"medium elastic/execution-virus Antivirus blocked spawn",
		},
	})
	final, _ := json.Marshal(cycleSummary{
		Findings: 34, HighFindings: 1, MediumFindings: 15, StaticFindings: 22,
		DetectionClassified: true, DetectionHigh: 0, DetectionMedium: 8,
		StableTotal: 8,
		// These are the planner's claims; the report must not present them as
		// the verified cause.
		Mechanism: "static-hygiene",
		Technique: "pe-versioninfo-manifest-timestamp",
		Note:      "move the blob to an overlay and use a real timestamp",
		BuildTail: []string{
			"pack: 401345 bytes encrypted with a 16-byte RC4 key",
			"pack: 401345 bytes base64-encoded into 543490 bytes",
			"pack: appended .rsrc identity (VERSIONINFO + manifest) -> 562176 bytes",
		},
		TopFindings: []string{
			"medium Process Termination followed by Deletion Endpoint file event",
			"medium Process Termination followed by Deletion Endpoint process event",
			"medium Process Termination followed by Deletion T1036",
			"medium Process Termination followed by Deletion T1070",
			"medium Process Termination followed by Deletion process event",
			"medium Process Termination followed by Deletion file event",
			"medium Process Termination followed by Deletion rule",
			"medium Process Termination followed by Deletion reason",
		},
	})
	cycles := []Cycle{
		{Iteration: 1, PayloadKey: "sha256:one", Execution: executionVerified, Findings: 11, Summary: string(baseline)},
		{Iteration: 2, PayloadKey: "sha256:two", Execution: executionBlocked, Findings: 26, Summary: string(blocked)},
		{Iteration: 3, PayloadKey: "sha256:three", Execution: executionVerified, Findings: 34, Summary: string(final)},
	}
	answer := map[string]any{"loop_id": "loop-source", "summary": "the payload checked in"}
	report := RenderLoopReport(answer, cycles, nil)
	for _, want := range []string{
		"## Findings by source",
		"EDR / dynamic detection",
		"LitterBox static stage",
		"| high pe/entropy .rdata | not in final top findings | First absent in cycle 2",
		"First absent in cycle 3",
		"artifact delta vs cycle 1: added `pack: 401345 bytes base64-encoded into 543490 bytes`",
		"artifact delta vs cycle 2: added `pack: appended .rsrc identity (VERSIONINFO + manifest) -> 562176 bytes`",
		"No `malware-prevention` whole-file classifier finding remains in the final top findings.",
		"The final detection rows are one rule (`Process Termination followed by Deletion`)",
		"## Verified changes",
		"Artifact: `pack: appended .rsrc identity (VERSIONINFO + manifest) -> 562176 bytes`",
	} {
		if !strings.Contains(report, want) {
			t.Fatalf("report missing %q:\n%s", want, report)
		}
	}
	for _, unwanted := range []string{"pe-versioninfo-manifest-timestamp", "real timestamp", "overlay"} {
		if strings.Contains(report, unwanted) {
			t.Fatalf("report credited %q from the planner note instead of the verified artifact:\n%s", unwanted, report)
		}
	}
	executive := RenderLoopSummary(answer, cycles, nil)
	for _, want := range []string{"**Verified artifact changes:**", "base64-encoded", ".rsrc identity", "Findings by source"} {
		if !strings.Contains(executive, want) {
			t.Fatalf("executive summary missing %q:\n%s", want, executive)
		}
	}
	for _, unwanted := range []string{"pe-versioninfo-manifest-timestamp", "real timestamp", "overlay"} {
		if strings.Contains(executive, unwanted) {
			t.Fatalf("executive summary credited %q:\n%s", unwanted, executive)
		}
	}
}

func TestReportCaveatsModelOverlayAndTimestampClaims(t *testing.T) {
	summary, _ := json.Marshal(cycleSummary{
		Execution: executionVerified,
		BuildTail: []string{
			"pack: 100 bytes base64-encoded into 200 bytes",
			"pack: appended .rsrc identity (VERSIONINFO + manifest) -> 300 bytes",
		},
	})
	cycles := []Cycle{{Iteration: 1, PayloadKey: "sha256:one", Execution: executionVerified, Summary: string(summary)}}
	answer := map[string]any{
		"loop_id": "loop-narrative",
		"summary": "Moved the blob to an unmapped overlay with a real timestamp.",
	}
	report := RenderLoopReport(answer, cycles, nil)
	for _, want := range []string{
		"## Verified changes",
		"did not survive",
		"mentions an overlay",
		"mentions a timestamp",
	} {
		if !strings.Contains(report, want) {
			t.Fatalf("report missing %q:\n%s", want, report)
		}
	}
	executive := RenderLoopSummary(answer, cycles, nil)
	if !strings.Contains(executive, "mentions an overlay") || !strings.Contains(executive, "mentions a timestamp") {
		t.Fatalf("executive summary lacks the narrative caveat:\n%s", executive)
	}
}

func TestPlannerSystemPromptNoDuplicateBuildOptionsRule(t *testing.T) {
	const needle = "Build options are a hypothesis dimension:"
	withProducer := plannerSystemPromptFor([]string{"static", "edr"}, true)
	if got := strings.Count(withProducer, needle); got != 1 {
		t.Fatalf("withProducer build-options rule count = %d, want 1", got)
	}
	if !strings.Contains(withProducer, "Crystal Palace link options are mechanism=producer.") {
		t.Fatal("withProducer prompt missing Crystal Palace link options rule")
	}
	withoutProducer := plannerSystemPromptFor([]string{"static", "edr"}, false)
	if got := strings.Count(withoutProducer, needle); got != 1 {
		t.Fatalf("withoutProducer build-options rule count = %d, want 1", got)
	}
	if strings.Contains(withoutProducer, "Crystal Palace link options are mechanism=producer.") {
		t.Fatal("withoutProducer prompt should not mention Crystal Palace link options")
	}
}

func TestCompleteAnswerHandlesNilMap(t *testing.T) {
	e := &evolver{
		cfg:        EvolveConfig{LoopID: "loop-nil-answer"},
		baseLoopID: "loop-nil-answer",
		attempt:    1,
		logf:       func(logging.Class, string, ...any) {},
	}
	coord := &coordinator{
		e:             e,
		lastDiagnosis: &debugDiagnosis{Cause: "missing dll"},
	}
	got := e.completeAnswer(t.Context(), e.cfg, coord, nil)
	if got["debugger_diagnosis"] == nil {
		t.Fatalf("debugger_diagnosis missing from completed nil answer: %+v", got)
	}
	if got["summary"] != "the coordinator returned no answer" {
		t.Fatalf("summary = %v, want default summary", got["summary"])
	}
}

func TestReportRenderHandlesOutOfBoundsFinalIndex(t *testing.T) {
	cycles := []Cycle{{Iteration: 1}}
	answer := map[string]any{"mechanism": "pe-image"}
	for _, idx := range []int{-1, len(cycles)} {
		var b strings.Builder
		renderLoopSummaryArtifactChanges(&b, answer, cycles, idx)
		if !strings.Contains(b.String(), "pe-image") {
			t.Fatalf("idx=%d renderLoopSummaryArtifactChanges = %q, want fallback mechanism", idx, b.String())
		}
		writeLoopReportFinalPayload(&b, answer, cycles, idx)
		writeLoopReportTelemetryCoverage(&b, cycles, idx)
	}
}

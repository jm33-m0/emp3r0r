package detection

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRenderLoopReportWarnsAboutCoverage(t *testing.T) {
	summary, _ := json.Marshal(cycleSummary{
		Execution:       executionVerified,
		HighFindings:    1,
		CoverageMissing: []string{"dynamic/yara: failed", "dynamic/pe_sieve: failed"},
	})
	cycles := []Cycle{{Iteration: 1, PayloadKey: "sha256:gap", Execution: executionVerified, Summary: string(summary)}}
	report := RenderLoopReport(map[string]any{"loop_id": "loop-coverage"}, cycles, nil)
	if !strings.Contains(report, "Final payload coverage is incomplete") || !strings.Contains(report, "dynamic/yara") {
		t.Fatalf("report does not warn about coverage:\n%s", report)
	}
	executive := RenderLoopSummary(map[string]any{"loop_id": "loop-coverage"}, cycles, nil)
	if !strings.Contains(executive, "| Coverage | incomplete") {
		t.Fatalf("summary does not warn about coverage:\n%s", executive)
	}
}

func TestReportMarksInstrumentationAndOverlayBlindSpots(t *testing.T) {
	reportCycle := func(iteration int, delivered []string, tops []string, note string, buildTail []string, high, static int) Cycle {
		summary, err := json.Marshal(cycleSummary{
			Execution:      executionVerified,
			TopFindings:    tops,
			Note:           note,
			BuildTail:      buildTail,
			HighFindings:   high,
			StaticFindings: static,
			Telemetry:      &TelemetryStats{Coverage: TelemetryCoverage{Delivered: delivered}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return Cycle{LoopID: "loop", Iteration: iteration, Execution: executionVerified, Findings: len(tops), Summary: string(summary)}
	}
	cycles := []Cycle{
		reportCycle(1, []string{"etw", "etwti"}, []string{"high telemetry/thread-suspend SuspendThread", "high pe/entropy .rdata"}, "baseline", nil, 2, 29),
		reportCycle(2, []string{"etw"}, []string{"high telemetry/process-access OpenProcess"}, "Container move", []string{"pack: appended 100-byte container as overlay at 1234"}, 1, 31),
	}
	out := RenderLoopSummary(map[string]any{"loop_id": "loop"}, cycles, nil)
	for _, want := range []string{"Counts are not comparable", "removed `etwti`", "Not attributable", "analyzer blind spot"} {
		if !strings.Contains(out, want) {
			t.Errorf("summary missing %q:\n%s", want, out)
		}
	}
}

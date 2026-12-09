package detection

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

func TestCoverageGapDoesNotReplaceComparableBaseline(t *testing.T) {
	e := &evolver{}
	good := &Cycle{ID: 1, PayloadKey: "sha256:good", Findings: 10, Summary: `{"execution":"verified","high_findings":1}`}
	e.lastExecuting = good
	e.lastComparable = good

	gap := &Cycle{ID: 2, PayloadKey: "sha256:gap", Findings: 10}
	gate := e.recordExecution(gap, cycleSummary{
		Execution:       executionVerified,
		HighFindings:    0,
		CoverageMissing: []string{"dynamic/yara: failed"},
	})
	if gate != gateUnchanged {
		t.Fatalf("gate = %v, want gateUnchanged for a coverage gap", gate)
	}
	if e.lastExecuting != gap {
		t.Fatalf("lastExecuting = %+v, want the executing gap cycle", e.lastExecuting)
	}
	if e.lastComparable != good {
		t.Fatalf("lastComparable = %+v, want the complete baseline", e.lastComparable)
	}

	worse := &Cycle{ID: 3, PayloadKey: "sha256:worse", Findings: 10}
	gate = e.recordExecution(worse, cycleSummary{Execution: executionVerified, HighFindings: 2})
	if gate != gateRegressed {
		t.Fatalf("gate = %v, want regression against the last comparable baseline", gate)
	}
	if e.lastComparable != good {
		t.Fatalf("regression replaced the comparable baseline: %+v", e.lastComparable)
	}
}

func TestCoverageGapIsNotComparableProgress(t *testing.T) {
	summary := func(execution string, high int, missing ...string) string {
		encoded, _ := json.Marshal(cycleSummary{
			Mechanism: "build-flags", Execution: execution, HighFindings: high,
			CoverageMissing: missing,
		})
		return string(encoded)
	}
	e := &evolver{cycles: []Cycle{
		{LoopID: "loop", Iteration: 1, Execution: executionVerified, Summary: summary(executionVerified, 1, "dynamic/yara: failed")},
		{LoopID: "loop", Iteration: 2, Execution: executionVerified, Summary: summary(executionVerified, 1, "dynamic/yara: failed")},
	}}
	e.cfg.MechanismAttempts = 2
	// A coverage-gapped cycle cannot prove progress, so a run whose only
	// comparable result is "nothing improved" stays spent.
	if _, blocked := e.progressGate("build-flags", ""); !blocked {
		t.Fatal("a coverage-gapped mechanism run was treated as progress")
	}
	e.cycles = append(e.cycles, Cycle{
		LoopID: "loop", Iteration: 3, Execution: executionVerified, Summary: summary(executionVerified, 0),
	})
	if _, blocked := e.progressGate("build-flags", ""); blocked {
		t.Fatal("a complete verified cycle that removed a high finding did not count as progress")
	}
}

func TestProgressGateUnverifiedCycleDoesNotSpendBudget(t *testing.T) {
	verified := func(high int) Cycle {
		summary, _ := json.Marshal(cycleSummary{
			Mechanism: "section-map", Execution: executionVerified, HighFindings: high,
		})
		return Cycle{Findings: 10, Execution: executionVerified, Summary: string(summary)}
	}
	offline := Cycle{
		Findings:  10,
		Execution: executionOffline,
		Summary:   `{"mechanism":"section-map","execution":"offline","high_findings":1}`,
	}
	e := &evolver{cycles: []Cycle{verified(1), offline, verified(1)}, logf: func(logging.Class, string, ...any) {}}
	e.cfg.MechanismAttempts = 2
	// Two verified cycles without progress spend the per-technique budget...
	if _, blocked := e.progressGate("section-map", ""); !blocked {
		t.Fatal("two non-improving verified cycles were accepted")
	}
	// ...but the offline cycle between them neither added an attempt nor reset
	// the streak.
	gate, blocked := e.progressGate("section-map", "")
	if !blocked || gate.Attempts != 2 {
		t.Fatalf("gate = %+v blocked=%v, want two verified attempts", gate, blocked)
	}
}

func TestProgressGateCoverageClosureCountsAsProgress(t *testing.T) {
	gap := func() Cycle {
		summary, _ := json.Marshal(cycleSummary{
			Mechanism: "build-flags", Execution: executionVerified, HighFindings: 1,
			CoverageMissing: []string{"dynamic/yara: failed"},
		})
		return Cycle{Findings: 10, Execution: executionVerified, Summary: string(summary)}
	}
	complete := func() Cycle {
		summary, _ := json.Marshal(cycleSummary{
			Mechanism: "build-flags", Execution: executionVerified, HighFindings: 1,
		})
		return Cycle{Findings: 10, Execution: executionVerified, Summary: string(summary)}
	}
	e := &evolver{cycles: []Cycle{gap(), complete(), complete()}, logf: func(logging.Class, string, ...any) {}}
	e.cfg.MechanismAttempts = 3
	// Closing the gap is progress, so only the two complete cycles after it
	// count against the budget of three.
	if _, blocked := e.progressGate("build-flags", ""); blocked {
		t.Fatal("closing a coverage gap did not reset the attempt count")
	}
	e.cycles = append(e.cycles, complete())
	if _, blocked := e.progressGate("build-flags", ""); !blocked {
		t.Fatal("three verifiable cycles after the gap did not spend the budget")
	}
}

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

func TestBlockedCyclesSpendAttemptBudget(t *testing.T) {
	mk := func(execution string, score float64) Cycle {
		summary, _ := json.Marshal(cycleSummary{
			Mechanism: "static-hygiene", Technique: "container",
			Execution: execution, MLScore: score, MLThreshold: 0.58,
			PredictionResult: predictionNotObserved,
		})
		return Cycle{Execution: execution, Summary: string(summary)}
	}
	offline := Cycle{
		Execution: executionOffline,
		Summary:   `{"mechanism":"static-hygiene","technique":"container","execution":"offline"}`,
	}
	e := &evolver{
		cycles: []Cycle{mk(executionBlocked, 0.93), offline, mk(executionBlocked, 0.95)},
		logf:   func(logging.Class, string, ...any) {},
	}
	e.cfg.MechanismAttempts = 2
	// The blocked cycle is a detection result: two non-improving attempts
	// spend the budget, and the offline repair between them does not.
	gate, blocked := e.progressGate("static-hygiene", "container")
	if !blocked || gate.Attempts != 2 {
		t.Fatalf("gate = %+v blocked=%v, want two detection attempts", gate, blocked)
	}
	if attempts := len(e.predictionStreak("static-hygiene", "container")); attempts != 2 {
		t.Fatalf("predictionStreak = %d, want the two blocked predictions", attempts)
	}

	// A lower endpoint score is progress and resets the same budget.
	e.cycles = []Cycle{mk(executionBlocked, 0.95), mk(executionBlocked, 0.90)}
	if gate, blocked := e.progressGate("static-hygiene", "container"); blocked {
		t.Fatalf("gate = %+v, want the score improvement to reset the budget", gate)
	}

	// A cleared verdict is progress too.
	e.cycles = []Cycle{mk(executionBlocked, 0.95), mk(executionVerified, 0)}
	if gate, blocked := e.progressGate("static-hygiene", "container"); blocked {
		t.Fatalf("gate = %+v, want the cleared verdict to reset the budget", gate)
	}

	// A static-only cycle is also a detection attempt, not an execution repair.
	e.cycles = []Cycle{mk(executionStatic, 0), mk(executionStatic, 0)}
	if gate, blocked := e.progressGate("static-hygiene", "container"); !blocked || gate.Attempts != 2 {
		t.Fatalf("gate = %+v blocked=%v, want two static-only attempts", gate, blocked)
	}
}

func TestBudgetBriefShowsBlockedAttempts(t *testing.T) {
	mk := func() Cycle {
		summary, _ := json.Marshal(cycleSummary{
			Mechanism: "static-hygiene", Technique: "container",
			Execution: executionBlocked, MLScore: 0.93, MLThreshold: 0.58,
		})
		return Cycle{Execution: executionBlocked, Summary: string(summary)}
	}
	e := &evolver{
		cycles: []Cycle{mk(), mk()},
		logf:   func(logging.Class, string, ...any) {},
	}
	c := &coordinator{e: e}
	brief := c.budgetBrief()
	if !strings.Contains(brief, "static-hygiene/container 2/4") {
		t.Fatalf("budget brief did not show the blocked attempts:\n%s", brief)
	}
}

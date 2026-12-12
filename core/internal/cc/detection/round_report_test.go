package detection

import (
	"path/filepath"
	"strings"
	"testing"
)

// The round report must name the winning edits, list analyzer findings when
// there are any, and state scanner coverage so a zero finding count is not read
// as a clean process.
func TestRoundReportListsWinningEditsAndCoverage(t *testing.T) {
	ctx := t.Context()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const loopID = "loop-round-report"
	if err := db.SaveRound(ctx, RoundRecord{
		LoopID: loopID, Round: 1, Verdict: "accepted", Decision: "promote trait-a", ChampionCandidate: 2,
	}); err != nil {
		t.Fatal(err)
	}
	baselineID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Name: "champion", Round: 1, State: CandidateStateEvaluated,
		Verdict: "baseline", BaseCommit: "base",
	})
	if err != nil {
		t.Fatal(err)
	}
	candidateID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Name: "trait-a", Round: 1, TraitNames: []string{"trait-a"},
		State: CandidateStateEvaluated, Verdict: "accepted", BaseCommit: "base",
	})
	if err != nil {
		t.Fatal(err)
	}
	champion := ChampionState{
		LoopID: loopID, CommitSHA: "deadbeefcafe", Candidate: candidateID,
		Traits: []string{"trait-a"}, Execution: executionVerified,
		Findings: []string{"medium elastic/process-termination-followed-by-deletion Process Termination followed by Deletion"},
	}
	if err := db.SetChampion(ctx, champion); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: baselineID, Replicate: 0, Model: "endpointpe-v4-model",
		Score: 0.9946, Threshold: 0.58, Execution: executionBlocked, DetectionHigh: true,
		Findings: []string{"high elastic/malware-prevention-alert Malware Prevention Alert"},
	}); err != nil {
		t.Fatal(err)
	}
	coverage := &TelemetryCoverage{
		Delivered: []string{"rededr"},
		Expected:  []string{"rededr", "moneta"},
		Missing:   []string{"moneta: disabled"},
		Analyzers: map[string]string{"rededr": "ok", "moneta": "failed: disabled"},
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: candidateID, Replicate: 0, Execution: executionVerified, Verified: true,
		Findings: []string{
			"medium elastic/process-termination-followed-by-deletion Process Termination followed by Deletion",
			"medium pe/sections Non-standard PE sections",
		},
		Coverage: coverage,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SaveTrait(ctx, Trait{
		LoopID: loopID, Name: "trait-a", Kind: TraitKindSourcePatch, Files: []string{"pack.c"},
		Status: TraitStatusAccepted, Round: 1, CommitSHA: "abc123",
		Note: "Add the x64 exception directory",
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEdit(ctx, EditRecord{
		LoopID: loopID, Iteration: 1, Module: "loader_windows", File: "pack.c",
		Reason: "Add the pdata exception directory", Kind: EditKindModel,
	}); err != nil {
		t.Fatal(err)
	}
	edits, err := db.LoopEdits(ctx, loopID)
	if err != nil {
		t.Fatal(err)
	}
	e := &evolver{db: db, cfg: EvolveConfig{LoopID: loopID, Platform: platformWindows}}
	answer := map[string]any{"loop_id": loopID, "summary": "the loader evades the endpoint verdict"}

	report := e.loopReport(ctx, answer, edits)
	for _, want := range []string{
		"## Detection and bypass",
		"**Bypassed by:** `trait-a`",
		"## Winning edits",
		"### `trait-a` (round 1)",
		"Add the pdata exception directory",
		"### LitterBox analyzer findings (final payload)",
		"pe/sections",
		"## Scanner coverage",
		"No memory scanner",
	} {
		if !strings.Contains(report, want) {
			t.Fatalf("report missing %q:\n%s", want, report)
		}
	}
	if strings.Contains(report, "No cycle completed") {
		t.Fatalf("round report fell back to the cycle template:\n%s", report)
	}

	summary := e.loopSummary(ctx, answer, edits)
	for _, want := range []string{
		"| Winning edits | `trait-a` |",
		"| LitterBox findings | 1 recorded |",
		"| Scanner coverage | incomplete (1 missing) |",
		"No memory scanner",
	} {
		if !strings.Contains(summary, want) {
			t.Fatalf("summary missing %q:\n%s", want, summary)
		}
	}
}

func TestCoverageHasMemoryScannerRejectsNonDeliveredStatuses(t *testing.T) {
	cases := []struct {
		status string
		want   bool
	}{
		{"ok", true},
		{"completed", true},
		{"failed: disabled", false},
		{"disabled", false},
		{"skipped", false},
		{"timeout", false},
		{"error: exit 1", false},
		{"", false},
	}
	for _, tc := range cases {
		cov := &TelemetryCoverage{Analyzers: map[string]string{"moneta": tc.status}}
		if got := coverageHasMemoryScanner(cov); got != tc.want {
			t.Errorf("coverageHasMemoryScanner(moneta=%q) = %v, want %v", tc.status, got, tc.want)
		}
	}
}

func TestTraitOwnsFileDistinguishesSubdirs(t *testing.T) {
	trait := Trait{Files: []string{"src/util.c"}}
	if !traitOwnsFile(trait, "src/util.c") {
		t.Fatal("expected exact relative path match")
	}
	if !traitOwnsFile(trait, "util.c") {
		t.Fatal("expected basename fallback when query omits directory")
	}
	if traitOwnsFile(trait, "test/util.c") {
		t.Fatal("different directory with same basename should not match")
	}
}

func TestRenderRoundDetectionHighAvoidsBypassWording(t *testing.T) {
	ctx := t.Context()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const loopID = "loop-high-no-bypass"
	if err := db.SaveRound(ctx, RoundRecord{
		LoopID: loopID, Round: 1, Verdict: "accepted", Decision: "promote trait-a", ChampionCandidate: 2,
	}); err != nil {
		t.Fatal(err)
	}
	baselineID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Name: "champion", Round: 1, State: CandidateStateEvaluated,
		Verdict: "baseline", BaseCommit: "base",
	})
	if err != nil {
		t.Fatal(err)
	}
	candidateID, err := db.SaveCandidate(ctx, Candidate{
		LoopID: loopID, Name: "trait-a", Round: 1, TraitNames: []string{"trait-a"},
		State: CandidateStateEvaluated, Verdict: "accepted", BaseCommit: "base",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetChampion(ctx, ChampionState{
		LoopID: loopID, CommitSHA: "deadbeefcafe", Candidate: candidateID,
		Traits: []string{"trait-a"}, Execution: executionBlocked, High: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: baselineID, Replicate: 0, Model: "endpointpe-v4-model",
		Score: 0.99, Threshold: 0.58, Execution: executionBlocked, DetectionHigh: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, CandidateEvaluation{
		CandidateID: candidateID, Replicate: 0, Model: "endpointpe-v4-model",
		Score: 0.75, Threshold: 0.58, Execution: executionBlocked, DetectionHigh: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SaveTrait(ctx, Trait{
		LoopID: loopID, Name: "trait-a", Kind: TraitKindSourcePatch, Files: []string{"pack.c"},
		Status: TraitStatusAccepted, Round: 1, CommitSHA: "abc123",
	}); err != nil {
		t.Fatal(err)
	}
	e := &evolver{db: db, cfg: EvolveConfig{LoopID: loopID, Platform: platformWindows}}
	report := e.loopReport(ctx, map[string]any{"loop_id": loopID}, nil)
	if strings.Contains(report, "**Bypassed by:**") || strings.Contains(report, "- Bypass:") {
		t.Fatalf("report claimed a bypass while DetectionHigh is true:\n%s", report)
	}
	if !strings.Contains(report, "**Accepted score-reducing traits:**") ||
		!strings.Contains(report, "- Accepted score-reducing traits:") {
		t.Fatalf("report missing score-reducing traits wording:\n%s", report)
	}
}

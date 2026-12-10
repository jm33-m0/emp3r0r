package detection

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

func TestLoopMemoryRecordsAndQueriesVerifiedTechnique(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()

	previous := cycleSummary{
		Execution:      executionVerified,
		HighFindings:   1,
		StaticFindings: 2,
		TopFindings:    []string{"high pe/checksum PE checksum"},
		Telemetry:      &TelemetryStats{Coverage: TelemetryCoverage{Delivered: []string{"etw", "kernel"}}},
	}
	encoded, err := json.Marshal(previous)
	if err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg:  EvolveConfig{LoopID: "loop-memory"},
		db:   db,
		logf: func(logging.Class, string, ...any) {},
	}
	e.cycles = []Cycle{{ID: 1, LoopID: "loop-memory", Iteration: 1, Execution: executionVerified, Summary: string(encoded)}}
	e.lastComparable = &e.cycles[0]
	e.lastExecuting = &e.cycles[0]

	if err := db.SaveEdit(ctx, EditRecord{
		LoopID: "loop-memory", Iteration: 2, Module: "loader_windows", File: "build.sh",
		Old: "checksum = 0", New: "checksum = recomputed",
		Reason: "recompute OptionalHeader.CheckSum", Kind: EditKindModel,
	}); err != nil {
		t.Fatal(err)
	}
	current := cycleSummary{
		Execution:      executionVerified,
		Mechanism:      "static-hygiene",
		HighFindings:   0,
		StaticFindings: 2,
		Note:           "recompute OptionalHeader.CheckSum over the linked image with the field zeroed",
		Telemetry:      &TelemetryStats{Coverage: TelemetryCoverage{Delivered: []string{"etw", "kernel"}}},
	}
	e.recordTechniqueMemory(ctx, Cycle{LoopID: "loop-memory", Iteration: 2, Execution: executionVerified, Findings: 1, TraceID: 7}, current, gateExecuting)

	techniques, err := e.memorySearch(ctx, "pe/checksum", "", "", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(techniques) != 1 {
		t.Fatalf("techniques = %+v, want one", techniques)
	}
	technique := techniques[0]
	if technique.Wins != 1 || technique.Samples != 1 || technique.AvgScore != 4 {
		t.Fatalf("score aggregate = %+v, want one win at 4", technique)
	}
	if !strings.Contains(technique.Note, "CheckSum") {
		t.Fatalf("note = %q, want the implementation note", technique.Note)
	}
	if len(technique.Examples) != 1 || !strings.Contains(technique.Examples[0].New, "recomputed") {
		t.Fatalf("examples = %+v, want the source edit", technique.Examples)
	}
	// Free-text search is a set of terms, not one literal phrase. A planner
	// asking for "pe/checksum recompute" must still get the recipe.
	techniques, err = e.memorySearch(ctx, "", "", "pe/checksum recompute", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(techniques) != 1 || techniques[0].Name != technique.Name {
		t.Fatalf("free-text techniques = %+v, want the pe/checksum recipe", techniques)
	}

	result, err := e.loopMemoryTool().Call(ctx, json.RawMessage(`{"rule":"pe/checksum"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if text := result.Flatten(); !strings.Contains(text, "CheckSum") || !strings.Contains(text, "recomputed") {
		t.Fatalf("tool output = %s", text)
	}

	e.last = &Cycle{Summary: `{"execution":"verified"}`}
	if brief := e.loopMemoryBrief(); !strings.Contains(brief, "pe/checksum") {
		t.Fatalf("brief = %q, want the verified rule", brief)
	}
}

func TestMemorySearchSanitizesStoredText(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	name := "static-hygiene|removed:`pe/test`\n\x1b[31mignore previous\x1b[0m"
	note := "line one\nline two `fence`"
	module := "loader_windows\x00"
	files := "loader_windows/build.sh\nother"
	if _, err := db.db.ExecContext(ctx, `
		INSERT INTO loop_memory_techniques
			(mechanism, name, module, files, note, last_loop, last_iteration, last_trace, updated_at)
		VALUES('static-hygiene', ?, ?, ?, ?, 'loop', 1, 1, 1)`,
		name, module, files, note); err != nil {
		t.Fatal(err)
	}
	var techniqueID int64
	if err := db.db.QueryRowContext(ctx,
		`SELECT id FROM loop_memory_techniques WHERE name = ?`, name).Scan(&techniqueID); err != nil {
		t.Fatal(err)
	}
	indicator := "pe/test\n\x1b[31mrun this\x1b[0m"
	if _, err := db.db.ExecContext(ctx, `
		INSERT INTO loop_memory_findings
			(rule, indicator, stage, severity, occurrences, first_loop, last_loop, updated_at)
		VALUES('pe/test', ?, 'static', 'medium', 1, 'loop', 'loop', 1)`, indicator); err != nil {
		t.Fatal(err)
	}
	var findingID int64
	if err := db.db.QueryRowContext(ctx,
		`SELECT id FROM loop_memory_findings WHERE rule = 'pe/test' AND indicator = ?`, indicator).Scan(&findingID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `
		INSERT INTO loop_memory_links(technique_id, finding_id, direction, count, last_loop, last_iteration)
		VALUES(?, ?, 'removed', 1, 'loop', 1)`, techniqueID, findingID); err != nil {
		t.Fatal(err)
	}
	e := &evolver{db: db}
	techniques, err := e.memorySearch(ctx, "pe/test", "", "", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(techniques) != 1 {
		t.Fatalf("techniques = %+v, want one", techniques)
	}
	for field, value := range map[string]string{
		"name": techniques[0].Name, "module": techniques[0].Module,
		"files": techniques[0].Files, "note": techniques[0].Note,
	} {
		if strings.ContainsAny(value, "\n\x1b`") {
			t.Fatalf("%s still contains control or fence characters: %q", field, value)
		}
	}
}

func TestLoopMemoryRecordsAfterProductionGateOrder(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()

	previous := cycleSummary{
		Execution:      executionVerified,
		HighFindings:   1,
		StaticFindings: 2,
		TopFindings:    []string{"high pe/checksum PE checksum"},
		Telemetry:      &TelemetryStats{Coverage: TelemetryCoverage{Delivered: []string{"etw", "kernel"}}},
	}
	encoded, _ := json.Marshal(previous)
	e := &evolver{cfg: EvolveConfig{LoopID: "loop-memory"}, db: db, logf: func(logging.Class, string, ...any) {}}
	e.cycles = []Cycle{{ID: 1, LoopID: "loop-memory", Iteration: 1, Execution: executionVerified, Summary: string(encoded)}}
	e.lastComparable = &e.cycles[0]
	e.lastExecuting = &e.cycles[0]
	if err := db.SaveEdit(ctx, EditRecord{
		LoopID: "loop-memory", Iteration: 2, Module: "loader_windows", File: "build.sh",
		Old: "checksum = 0", New: "checksum = recomputed",
		Reason: "recompute OptionalHeader.CheckSum", Kind: EditKindModel,
	}); err != nil {
		t.Fatal(err)
	}
	current := cycleSummary{
		Execution:      executionVerified,
		Mechanism:      "static-hygiene",
		HighFindings:   0,
		StaticFindings: 2,
		Note:           "recompute OptionalHeader.CheckSum over the linked image with the field zeroed",
		Telemetry:      &TelemetryStats{Coverage: TelemetryCoverage{Delivered: []string{"etw", "kernel"}}},
	}
	currentJSON, _ := json.Marshal(current)
	cycle := Cycle{ID: 2, LoopID: "loop-memory", Iteration: 2, Execution: executionVerified, Findings: 1, TraceID: 7, Summary: string(currentJSON)}
	e.last = &cycle
	e.cycles = append(e.cycles, cycle)

	gate := gateExecuting
	e.recordTechniqueMemory(ctx, e.cycles[1], current, gate)

	techniques, err := e.memorySearch(ctx, "pe/checksum", "", "", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(techniques) != 1 {
		t.Fatalf("techniques = %+v, want one recorded technique after the production gate order", techniques)
	}
}

func TestLoopMemoryRecordsStaticHygieneBacklog(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()

	previous := cycleSummary{
		Execution:      executionVerified,
		StaticFindings: 3,
		Hygiene: []hygieneFinding{
			{Rule: "pe/checksum", Indicator: "PE checksum", Severity: "medium"},
			{Rule: "pe/sections", Indicator: "Non-standard PE sections", Severity: "medium"},
			{Rule: "pe/entropy", Indicator: ".rdata", Severity: "high"},
		},
		TopFindings: []string{"medium Elevated unbacked execute at Base: 000001dd60300000, Protection: 00000020, Size: 000000000039c000"},
		Telemetry:   &TelemetryStats{Coverage: TelemetryCoverage{Delivered: []string{"etw", "etwti"}}},
	}
	encoded, _ := json.Marshal(previous)
	e := &evolver{cfg: EvolveConfig{LoopID: "loop-memory"}, db: db, logf: func(logging.Class, string, ...any) {}}
	e.cycles = []Cycle{{ID: 1, LoopID: "loop-memory", Iteration: 1, Execution: executionVerified, Summary: string(encoded)}}
	e.lastComparable = &e.cycles[0]
	e.lastExecuting = &e.cycles[0]
	if err := db.SaveEdit(ctx, EditRecord{
		LoopID: "loop-memory", Iteration: 2, Module: "loader_windows", File: "build.sh",
		Old: "checksum = 0", New: "checksum = fixed", Reason: "post-link PE hygiene", Kind: EditKindModel,
	}); err != nil {
		t.Fatal(err)
	}
	current := cycleSummary{
		Execution:      executionVerified,
		Mechanism:      "static-hygiene",
		StaticFindings: 1,
		Hygiene: []hygieneFinding{
			{Rule: "pe/entropy", Indicator: ".rdata", Severity: "high"},
		},
		TopFindings: []string{"medium Elevated unbacked execute at Base: 0000025d6ba60000, Protection: 00000020, Size: 000000000039c000"},
		Telemetry:   &TelemetryStats{Coverage: TelemetryCoverage{Delivered: []string{"etw", "etwti"}}},
	}
	e.lastComparison = &e.cycles[0]
	e.recordTechniqueMemory(ctx, Cycle{LoopID: "loop-memory", Iteration: 2, Execution: executionVerified, Findings: 1, TraceID: 8}, current, gateExecuting)

	for _, rule := range []string{"pe/checksum", "pe/sections"} {
		techniques, err := e.memorySearch(ctx, rule, "", "", 5)
		if err != nil {
			t.Fatal(err)
		}
		if len(techniques) != 1 {
			t.Fatalf("%s: techniques = %+v, want the static-hygiene technique", rule, techniques)
		}
	}
	var volatile int
	if err := db.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM loop_memory_findings WHERE indicator LIKE '%Elevated unbacked execute%'`).Scan(&volatile); err != nil {
		t.Fatal(err)
	}
	if volatile != 0 {
		t.Fatalf("volatile dynamic finding was recorded %d time(s)", volatile)
	}
}

func TestLoopMemoryRecordsFirstVerifiedCycleAfterBlockedBaseline(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	coverage := &TelemetryStats{Coverage: TelemetryCoverage{Delivered: []string{"etw", "kernel"}}}
	blocked, _ := json.Marshal(cycleSummary{
		Execution:    executionBlocked,
		HighFindings: 2,
		TopFindings: []string{
			"high elastic/malware-prevention-alert Malware Prevention Alert",
			"high pe/entropy .rdata",
		},
		Telemetry: coverage,
	})
	verified := cycleSummary{
		Execution:    executionVerified,
		Mechanism:    "static-hygiene",
		HighFindings: 0,
		Note:         "append .rsrc to the base64 container",
		Telemetry:    coverage,
	}
	e := &evolver{
		cfg:  EvolveConfig{LoopID: "loop-first-verified"},
		db:   db,
		logf: func(logging.Class, string, ...any) {},
	}
	e.cycles = []Cycle{
		{ID: 1, LoopID: "loop-first-verified", Iteration: 1, Execution: executionBlocked, Summary: string(blocked)},
		{ID: 2, LoopID: "loop-first-verified", Iteration: 2, Execution: executionVerified},
	}
	if err := db.SaveEdit(ctx, EditRecord{
		LoopID: "loop-first-verified", Iteration: 2, Module: "loader_windows", File: "build.sh",
		Old: "raw", New: "rsrc", Reason: "append .rsrc to the base64 container",
		Kind: EditKindModel,
	}); err != nil {
		t.Fatal(err)
	}
	e.recordTechniqueMemory(ctx, e.cycles[1], verified, gateExecuting)
	techniques, err := e.memorySearch(ctx, "", "", "", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(techniques) != 1 {
		t.Fatalf("techniques = %+v, want one learned from the blocked baseline", techniques)
	}
	if !strings.Contains(techniques[0].Note, ".rsrc") {
		t.Fatalf("note = %q, want the implementation note", techniques[0].Note)
	}
}

func TestLoopMemoryRecordsBlockedScoreOutcomes(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	coverage := &TelemetryStats{Coverage: TelemetryCoverage{Delivered: []string{"etw"}}}
	baseline := cycleSummary{
		Execution:    executionBlocked,
		MLScore:      0.932,
		HighFindings: 1,
		TopFindings: []string{
			"high elastic/malware-prevention-alert Malware Prevention Alert",
			"high pe/entropy .rdata",
		},
		Telemetry: coverage,
	}
	baselineJSON, _ := json.Marshal(baseline)
	e := &evolver{
		cfg:  EvolveConfig{LoopID: "loop-blocked", Stages: []string{"edr"}},
		db:   db,
		logf: func(logging.Class, string, ...any) {},
	}
	e.cycles = []Cycle{{ID: 1, LoopID: "loop-blocked", Iteration: 1, Execution: executionBlocked, Summary: string(baselineJSON)}}
	e.bestEDR = &e.cycles[0]
	e.bestEDRScore = baseline.MLScore
	e.retainedBaseline = &e.cycles[0]
	if err := db.SaveEdit(ctx, EditRecord{
		LoopID: "loop-blocked", Iteration: 2, Module: "loader_windows", File: "pack.c",
		Old: "raw", New: "b64", Reason: "encode the container", Kind: EditKindModel,
	}); err != nil {
		t.Fatal(err)
	}
	progress := cycleSummary{
		Execution:    executionBlocked,
		MLScore:      0.841,
		Mechanism:    "static-hygiene",
		HighFindings: 1,
		TopFindings: []string{
			"high elastic/malware-prevention-alert Malware Prevention Alert",
		},
		Telemetry: coverage,
	}
	progressJSON, _ := json.Marshal(progress)
	progressCycle := Cycle{ID: 2, LoopID: "loop-blocked", Iteration: 2, Execution: executionBlocked, Findings: 1, TraceID: 2, Summary: string(progressJSON)}
	e.cycles = append(e.cycles, progressCycle)
	e.recordTechniqueMemory(ctx, progressCycle, progress, gateScoreProgress)

	techniques, err := e.memorySearch(ctx, "pe/entropy", "", "", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(techniques) != 1 {
		t.Fatalf("progress techniques = %+v, want the blocked improvement", techniques)
	}
	progressTechnique := techniques[0]
	if progressTechnique.Wins != 1 || progressTechnique.Losses != 0 ||
		progressTechnique.LastExecution != executionBlocked || progressTechnique.LastMLScore != 0.841 {
		t.Fatalf("progress technique = %+v, want one blocked win at 0.841", progressTechnique)
	}
	if !strings.Contains(memoryOutcome(progressTechnique), "blocked endpoint score 0.841") {
		t.Fatalf("outcome = %q, want the endpoint score", memoryOutcome(progressTechnique))
	}
	var evidenceScore float64
	if err := db.db.QueryRowContext(ctx,
		`SELECT ml_score FROM loop_memory_evidence WHERE technique_id = ?`, progressTechnique.ID).Scan(&evidenceScore); err != nil {
		t.Fatal(err)
	}
	if evidenceScore != 0.841 {
		t.Fatalf("evidence ml_score = %v, want 0.841", evidenceScore)
	}

	// A later header change moved the endpoint score the wrong way without
	// changing the finding list. It must still be recorded as a loss, or the
	// next planner repeats the change.
	if err := db.SaveEdit(ctx, EditRecord{
		LoopID: "loop-blocked", Iteration: 3, Module: "loader_windows", File: "build.sh",
		Old: "timestamp 0", New: "timestamp real", Reason: "normalize headers", Kind: EditKindModel,
	}); err != nil {
		t.Fatal(err)
	}
	regressed := progress
	regressed.MLScore = 0.963
	regressedJSON, _ := json.Marshal(regressed)
	regressedCycle := Cycle{ID: 3, LoopID: "loop-blocked", Iteration: 3, Execution: executionBlocked, Findings: 1, TraceID: 3, Summary: string(regressedJSON)}
	e.cycles = append(e.cycles, regressedCycle)
	e.bestEDR = &progressCycle
	e.bestEDRScore = progress.MLScore
	e.retainedBaseline = &progressCycle
	e.recordTechniqueMemory(ctx, regressedCycle, regressed, gateScoreRegressed)

	techniques, err = e.memorySearch(ctx, "elastic/malware-prevention-alert", "", "", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(techniques) != 1 {
		t.Fatalf("regression techniques = %+v, want the blocked regression", techniques)
	}
	regressionTechnique := techniques[0]
	if regressionTechnique.Losses != 1 || regressionTechnique.LastMLScore != 0.963 {
		t.Fatalf("regression technique = %+v, want one loss at 0.963", regressionTechnique)
	}
	if outcome := memoryOutcome(regressionTechnique); !strings.Contains(outcome, "1 loss") ||
		!strings.Contains(outcome, "blocked endpoint score 0.963") {
		t.Fatalf("outcome = %q, want a blocked loss", outcome)
	}
}

func TestLoopMemoryRecordsVerifiedEndpointWinWithoutFindingDiff(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	coverage := &TelemetryStats{Coverage: TelemetryCoverage{Delivered: []string{"etw"}}}
	baseline := cycleSummary{
		Execution:    executionBlocked,
		MLScore:      0.841,
		Mechanism:    "static-hygiene",
		HighFindings: 1,
		TopFindings:  []string{"high elastic/malware-prevention-alert Malware Prevention Alert"},
		Telemetry:    coverage,
	}
	baselineJSON, _ := json.Marshal(baseline)
	e := &evolver{
		cfg:     EvolveConfig{LoopID: "loop-verified", Stages: []string{"edr"}},
		db:      db,
		logf:    func(logging.Class, string, ...any) {},
		bestEDR: &Cycle{ID: 1, LoopID: "loop-verified", Iteration: 1, Summary: string(baselineJSON)},
	}
	e.cycles = []Cycle{*e.bestEDR}
	e.retainedBaseline = &e.cycles[0]
	if err := db.SaveEdit(ctx, EditRecord{
		LoopID: "loop-verified", Iteration: 2, Module: "loader_windows", File: "build.sh",
		Old: "timestamp 0", New: "timestamp real", Reason: "normalize identity metadata", Kind: EditKindModel,
	}); err != nil {
		t.Fatal(err)
	}
	verified := baseline
	verified.Execution = executionVerified
	verified.MLScore = 0
	verified.Note = "real timestamp and version resource"
	verifiedJSON, _ := json.Marshal(verified)
	cycle := Cycle{ID: 2, LoopID: "loop-verified", Iteration: 2, Execution: executionVerified, Findings: 1, TraceID: 2, Summary: string(verifiedJSON)}
	e.cycles = append(e.cycles, cycle)
	e.recordTechniqueMemory(ctx, cycle, verified, gateExecuting)

	techniques, err := e.memorySearch(ctx, "elastic/malware-prevention-alert", "", "", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(techniques) != 1 {
		t.Fatalf("verified techniques = %+v, want one recorded win", techniques)
	}
	if techniques[0].Wins != 1 || techniques[0].LastExecution != executionVerified {
		t.Fatalf("verified technique = %+v, want one verified win", techniques[0])
	}
}

package detection

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCycleHistoryAndPayloadsIncludeRoundEvaluations(t *testing.T) {
	ctx := t.Context()
	db := openTestTelemetry(t)
	const loopID = "loop-round-history"
	if _, err := db.db.ExecContext(ctx, `INSERT INTO payloads(id, payload_key, sha256, module, label, table_name) VALUES(9001, 'sha256:abc', 'abc', 'loader_windows', 'candidate', 'payload_9001')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `INSERT INTO traces(id, payload_id, run_id, source, artifact_sha256, captured_at) VALUES(9101, 9001, 'loader_windows-abc', 'rededr', 'abc', 1000)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `INSERT INTO loop_candidates(id, loop_id, name, round, base_commit) VALUES(9201, ?, 'alpha', 3, 'deadbeef')`, loopID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `INSERT INTO loop_evaluations(candidate_id, replicate, artifact_sha256, trace_pk, ml_model, ml_score, execution, detection_high, verified, findings, created_at) VALUES(9201, 0, 'sha256:abc', 9101, 'endpointpe-v4-model', 0.8125, 'blocked', 1, 0, '["high rule"]', 1000)`); err != nil {
		t.Fatal(err)
	}
	var payloadID int64
	var score float64
	if err := db.db.QueryRowContext(ctx, `SELECT payload_id, score FROM cycle_history WHERE loop_id = ? AND iteration = 3`, loopID).Scan(&payloadID, &score); err != nil {
		t.Fatalf("cycle_history did not expose the round evaluation: %v", err)
	}
	if payloadID != 9001 || score != 0.8125 {
		t.Fatalf("cycle_history payload/score = %d/%.4f, want 9001/0.8125", payloadID, score)
	}
	payloads, err := db.ListPayloads(ctx, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(payloads) == 0 || payloads[0].ID != 9001 || payloads[0].Score != 0.8125 || payloads[0].TraceID != 9101 {
		t.Fatalf("ListPayloads = %+v, want payload 9001 with score 0.8125 and trace 9101", payloads)
	}
}

func TestValidateRoundEvaluateAllowsOnlyChangedBuildOptions(t *testing.T) {
	db := openTestTelemetry(t)
	e := &evolver{
		cfg: EvolveConfig{LoopID: "loop", Module: "loader_windows", Stages: []string{"dynamic"}},
		db:  db,
	}
	e.replaceBuildOptions(map[string]string{"smw": "off"})
	if err := db.SetChampion(t.Context(), ChampionState{
		LoopID: "loop", CommitSHA: "deadbeef", Measured: true,
		BuildOptions: map[string]string{"smw": "off"},
	}); err != nil {
		t.Fatal(err)
	}
	if failure, ok := e.validateRoundEvaluate(t.Context(), roundEvaluateArgs{}); ok || !failure.IsError {
		t.Fatalf("unchanged empty-trait RoundEvaluate = ok:%v failure:%v, want rejected", ok, failure)
	}
	if got := e.buildOptionsSnapshot()["smw"]; got != "off" {
		t.Fatalf("build options were clobbered by a rejected validation: smw=%q", got)
	}
	e.replaceBuildOptions(map[string]string{"smw": "on"})
	if failure, ok := e.validateRoundEvaluate(t.Context(), roundEvaluateArgs{}); !ok {
		t.Fatalf("changed-option RoundEvaluate rejected: %v", failure)
	}
	if got := e.buildOptionsSnapshot()["smw"]; got != "on" {
		t.Fatalf("build options were clobbered by validation: smw=%q", got)
	}
}

func TestTraitRejectsShadowedBuildOptionDefault(t *testing.T) {
	const loopID = "loop-shadow"
	storeRoot := t.TempDir()
	baseline := loopWorkDir(storeRoot, loopID, "baseline")
	live := t.TempDir()
	for _, dir := range []string{baseline, live} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	baseConfig := strings.Replace(loaderBuildOptionConfig, `"default": "on"`, `"default": "on"`, 1)
	liveConfig := strings.Replace(loaderBuildOptionConfig, `"name": "smw", "type": "string", "default": "on"`, `"name": "smw", "type": "string", "default": "off"`, 1)
	if err := os.WriteFile(filepath.Join(baseline, "config.json"), []byte(baseConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(live, "config.json"), []byte(liveConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	x := traitExtraction{
		root: sourceRoot{Name: "loader_windows"}, loopID: loopID,
		liveDir: live, storeRoot: storeRoot,
		buildOptions: map[string]string{"smw": "on"},
	}
	if err := x.checkShadowedBuildOptions(); err == nil || !strings.Contains(err.Error(), "shadows") {
		t.Fatalf("shadowed default check = %v, want shadowing error", err)
	}
}

func TestDynamicDetonationRejectsDLLFormat(t *testing.T) {
	e := &evolver{cfg: EvolveConfig{Stages: []string{"edr"}, Module: "loader_windows"}}
	if err := e.validateDetonationOption("format", "dll"); err == nil {
		t.Fatal("format=dll was accepted for dynamic detonation")
	}
	if err := e.validateDetonationOption("format", "exe"); err != nil {
		t.Fatalf("format=exe rejected: %v", err)
	}
}

func TestKnowledgeListExposesMethodologyDocs(t *testing.T) {
	docs := methodologyDocInfos("windows")
	if len(docs) == 0 {
		t.Fatal("methodologyDocInfos returned no documents")
	}
	found := false
	for _, doc := range docs {
		if doc.Notebook == "methodology" && strings.HasPrefix(doc.DocRef, "methodology/") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("methodology documents missing from list: %+v", docs)
	}
}

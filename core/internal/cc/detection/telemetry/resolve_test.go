package telemetry

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

func TestResolvePayloadLatestArtifactAndRoundFeedback(t *testing.T) {
	ctx := context.Background()
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	const (
		loopID    = "loop-resolve"
		commitSHA = "ee96933f8b92dace12852a689db543316d3536f7"
		shaA      = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		shaB      = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	)
	artDir := t.TempDir()
	artPathA := filepath.Join(artDir, "cand-a.dll")
	artPathB := filepath.Join(artDir, "cand-b.dll")
	if err := os.WriteFile(artPathA, []byte("MZ-a"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(artPathB, []byte("MZ-b"), 0o600); err != nil {
		t.Fatal(err)
	}

	fixtureA := `[{"type":"meta","func":"init","trace_id":1,"targets":["cand-a.dll"],"event_time":100},{"type":"process_query","func":"peb","id":1,"pid":10,"image_path":"C:\\cand-a.dll","trace_id":1,"event_time":101}]`
	fixtureB := `[{"type":"meta","func":"init","trace_id":2,"targets":["cand-b.dll"],"event_time":200},{"type":"process_query","func":"peb","id":2,"pid":20,"image_path":"C:\\cand-b.dll","trace_id":2,"event_time":201}]`
	trA, err := db.Import(ctx, []byte(fixtureA), ImportOptions{RunID: "run-a", Module: "loader_windows", Path: artPathA, ArtifactSHA256: shaA})
	if err != nil {
		t.Fatal(err)
	}
	trB, err := db.Import(ctx, []byte(fixtureB), ImportOptions{RunID: "run-b", Module: "loader_windows", Path: artPathB, ArtifactSHA256: shaB})
	if err != nil {
		t.Fatal(err)
	}

	candA, err := db.SaveCandidate(ctx, model.Candidate{
		LoopID: loopID, Round: 15, Name: "authenticode-certificate-table",
		BaseCommit: "3210851bfbad0000000000000000000000000000",
		State:      model.CandidateStateEvaluated, Verdict: string(model.CandidateVerdictAccepted),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, model.CandidateEvaluation{
		CandidateID: candA, Replicate: 0, ArtifactSHA: "sha256:" + shaA, TracePK: trA.ID,
		Model: "endpointpe-v4-model", Score: 0.592, Execution: "blocked", DetectionHigh: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetChampion(ctx, model.ChampionState{
		LoopID: loopID, CommitSHA: commitSHA, Candidate: candA, Measured: true, Score: 0.592,
	}); err != nil {
		t.Fatal(err)
	}

	candB, err := db.SaveCandidate(ctx, model.Candidate{
		LoopID: loopID, Round: 17, Name: "exception-directory",
		BaseCommit: commitSHA,
		State:      model.CandidateStateEvaluated, Verdict: string(model.CandidateVerdictNeutral),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEvaluation(ctx, model.CandidateEvaluation{
		CandidateID: candB, Replicate: 0, ArtifactSHA: "sha256:" + shaB, TracePK: trB.ID,
		Model: "endpointpe-v4-model", Score: 0.589, Execution: "blocked", DetectionHigh: true,
	}); err != nil {
		t.Fatal(err)
	}

	// ResolvePayload accepts payload_key, bare SHA, SHA prefix, candidate ID,
	// commit SHA, short commit SHA, sha256:<commit_sha>, and candidate name.
	for _, ref := range []string{
		"sha256:" + shaA,
		shaA,
		shaA[:12],
		"1", // candidate ID candA
		commitSHA,
		commitSHA[:12],
		"sha256:" + commitSHA,
		"sha256:" + commitSHA[:12],
		"authenticode-certificate-table",
	} {
		got, err := db.ResolvePayload(ctx, loopID, ref)
		if err != nil {
			t.Fatalf("ResolvePayload(%q) error: %v", ref, err)
		}
		if got.Key != "sha256:"+shaA {
			t.Fatalf("ResolvePayload(%q) = %q, want sha256:%s", ref, got.Key, shaA)
		}
	}

	// LatestArtifactForLoop resolves round 17's artifact even with 0 rows in loop_builds.
	gotArt, err := db.LatestArtifactForLoop(ctx, loopID, 17)
	if err != nil {
		t.Fatalf("LatestArtifactForLoop(17) error: %v", err)
	}
	if gotArt != artPathB {
		t.Fatalf("LatestArtifactForLoop(17) = %q, want %q", gotArt, artPathB)
	}

	// RoundFeedbackSummary works with 0 rows in loop_feedback, using commit SHA or run_id.
	fb, err := db.RoundFeedbackSummary(ctx, loopID, "", commitSHA[:12])
	if err != nil {
		t.Fatalf("RoundFeedbackSummary(commit) error: %v", err)
	}
	if fb.Payload.Key != "sha256:"+shaA || fb.RunID != "run-a" || fb.Score != 0.592 || fb.Execution != "blocked" || fb.MLModel != "endpointpe-v4-model" {
		t.Fatalf("RoundFeedbackSummary(commit) = %+v", fb)
	}
	if fb.Telemetry == nil || fb.Telemetry.TraceID != trA.ID {
		t.Fatalf("RoundFeedbackSummary telemetry = %+v, want trace %d", fb.Telemetry, trA.ID)
	}

	fbByRun, err := db.RoundFeedbackSummary(ctx, loopID, "run-b", "")
	if err != nil {
		t.Fatalf("RoundFeedbackSummary(run-b) error: %v", err)
	}
	if fbByRun.Payload.Key != "sha256:"+shaB || fbByRun.Score != 0.589 {
		t.Fatalf("RoundFeedbackSummary(run-b) = %+v", fbByRun)
	}

	stats, err := db.Stats(ctx, trA.ID)
	if err != nil {
		t.Fatalf("Stats(trA) error: %v", err)
	}
	if stats.TraceID != trA.ID || stats.Events == 0 {
		t.Fatalf("Stats(trA) = %+v, want non-zero events", stats)
	}
}

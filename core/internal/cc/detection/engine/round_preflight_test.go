package engine

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

func TestRoundEvaluatePreflightBuildFailureDoesNotAllocateRound(t *testing.T) {
	ctx := t.Context()
	db := openTestTelemetry(t)
	defer func() { _ = db.Close() }()
	const loopID = "loop-preflight"
	moduleDir := t.TempDir()
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: loopID, Module: "loader_windows", ModuleDir: moduleDir,
			Shellcode: filepath.Join(t.TempDir(), "agent.bin"),
			StoreRoot: t.TempDir(), Stages: []string{"edr"},
			Build: func(string, map[string]string) (string, error) {
				return "lld-link: error: undefined symbol: staged_loader_stage_end", errors.New("link failed")
			},
		},
		db:   db,
		logf: func(logging.Class, string, ...any) {},
	}
	res, err := e.executeRoundEvaluate(ctx, roundEvaluateArgs{Note: "dll overlay", Prediction: "score drops"})
	if err != nil {
		t.Fatalf("executeRoundEvaluate error: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "preflight build failed") || !strings.Contains(res.Flatten(), "did not consume the round") {
		t.Fatalf("preflight result = error:%v %s", res.IsError, res.Flatten())
	}
	rounds, err := db.Rounds(ctx, loopID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rounds) != 0 {
		t.Fatalf("preflight failure allocated rounds: %+v", rounds)
	}
	var candidates int
	if err := db.SQL().QueryRowContext(ctx, `SELECT COUNT(*) FROM loop_candidates WHERE loop_id = ?`, loopID).Scan(&candidates); err != nil {
		t.Fatal(err)
	}
	if candidates != 0 {
		t.Fatalf("preflight failure allocated %d candidates", candidates)
	}
	if e.sessionCycles.Load() != 0 {
		t.Fatalf("preflight failure consumed sessionCycles: %d", e.sessionCycles.Load())
	}
}

func TestPreflightBuildFailureAbortsActiveEditorSession(t *testing.T) {
	db := openTestTelemetry(t)
	defer func() { _ = db.Close() }()
	moduleDir := t.TempDir()
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop-preflight-abort", Module: "loader_windows", ModuleDir: moduleDir,
			Shellcode: filepath.Join(t.TempDir(), "agent.bin"),
			StoreRoot: t.TempDir(), Stages: []string{"edr"},
			Build: func(string, map[string]string) (string, error) {
				return "error: invalid PE resource directory", errors.New("build failed")
			},
		},
		db:   db,
		logf: func(logging.Class, string, ...any) {},
	}
	ctx, cancel := context.WithCancel(context.Background())
	state := e.beginWorkerAttempt(roleEditor, cancel)
	res, err := e.executeRoundEvaluate(ctx, roundEvaluateArgs{Note: "resource move", Prediction: "score drops"})
	if err != nil {
		t.Fatalf("executeRoundEvaluate error: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "ended this editor session") {
		t.Fatalf("preflight result = error:%v %s", res.IsError, res.Flatten())
	}
	if ctx.Err() == nil {
		t.Fatal("preflight build failure did not cancel the active editor session")
	}
	if abortErr := e.endWorkerAttempt(state); !errors.Is(abortErr, errBuildFailed) {
		t.Fatalf("worker abort error = %v, want ErrBuildFailed", abortErr)
	}
}

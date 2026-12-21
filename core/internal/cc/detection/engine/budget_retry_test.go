package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

func TestWorkerReadBudgetPersistsAcrossSessionRetries(t *testing.T) {
	moduleDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(moduleDir, "selfload.c"), []byte("void f(void) {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg: EvolveConfig{
			Module: "loader_windows", ModuleDir: moduleDir,
			StoreRoot: t.TempDir(), EditorReadBudget: 2,
		},
		roots: mustRoots(t, moduleDir),
		logf:  func(logging.Class, string, ...any) {},
	}
	read := []byte(`{"path":"selfload.c"}`)
	first := e.hooksFor(roleEditor)
	for i := range 2 {
		if blocked, message, _ := first.PreToolUse(context.Background(), "SourceRead", read); blocked {
			t.Fatalf("read %d was blocked early: %s", i+1, message)
		}
	}
	// A new session for the same logical step shares the budget and stays
	// blocked instead of restarting the read count at zero.
	second := e.hooksFor(roleEditor)
	if blocked, message, _ := second.PreToolUse(context.Background(), "SourceRead", read); !blocked || !strings.Contains(message, "read budget") {
		t.Fatalf("restarted editor session bypassed the read budget: blocked=%v message=%q", blocked, message)
	}
	// A mutation no longer resets the read budget; the model cannot create a
	// scratch file or call a build tool to buy another full round of reads.
	second.PostToolUse(context.Background(), "EditSource", nil, []byte("ok"), false)
	if blocked, message, _ := second.PreToolUse(context.Background(), "SourceRead", read); !blocked {
		t.Fatalf("mutation reset the read budget: %s", message)
	}
	e.resetWorkerBudget(roleEditor)
	third := e.hooksFor(roleEditor)
	if blocked, message, _ := third.PreToolUse(context.Background(), "SourceRead", read); blocked {
		t.Fatalf("explicit budget reset was ignored: %s", message)
	}
}

func TestResetWorkerBudgetUpdatesCapturedHooks(t *testing.T) {
	moduleDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(moduleDir, "selfload.c"), []byte("void f(void) {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg: EvolveConfig{
			Module: "loader_windows", ModuleDir: moduleDir,
			StoreRoot: t.TempDir(), EditorReadBudget: 1,
		},
		roots: mustRoots(t, moduleDir),
		logf:  func(logging.Class, string, ...any) {},
	}
	hooks := e.hooksFor(roleEditor)
	read := []byte(`{"path":"selfload.c"}`)
	if blocked, message, _ := hooks.PreToolUse(context.Background(), "SourceRead", read); blocked {
		t.Fatalf("first read blocked: %s", message)
	}
	if blocked, _, _ := hooks.PreToolUse(context.Background(), "SourceRead", read); !blocked {
		t.Fatal("second read was not blocked before reset")
	}
	e.resetWorkerBudget(roleEditor)
	if blocked, message, _ := hooks.PreToolUse(context.Background(), "SourceRead", read); blocked {
		t.Fatalf("captured hooks kept stale budget after reset: %s", message)
	}
}

func TestPendingPlanRetryResetsEditorReadBudget(t *testing.T) {
	e := &evolver{
		cfg:  EvolveConfig{EditorReadBudget: 1},
		logf: func(logging.Class, string, ...any) {},
	}
	e.workerBudgetFor(roleEditor).readOnlyCalls.Store(1)
	c := &coordinator{e: e, PendingPlan: &plannerPlan{Action: "test", Mechanism: "pe-image"}}
	if _, _, _, err := c.NextPlan(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := e.workerBudgetFor(roleEditor).readOnlyCalls.Load(); got != 0 {
		t.Fatalf("readOnlyCalls after retried plan = %d, want a fresh budget", got)
	}
}

package loopmem

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/telemetry"
)

func TestStoreNilSafeAndLoopIDResolution(t *testing.T) {
	var nilStore *Store
	if got := nilStore.RoundLoopID(); got != "" {
		t.Fatalf("nil Store.RoundLoopID() = %q, want empty", got)
	}
	if got := nilStore.ActiveScoreModel(context.Background()); got != "" {
		t.Fatalf("nil Store.ActiveScoreModel() = %q, want empty", got)
	}
	if got := nilStore.CurrentRoundMechanism(); got != "" {
		t.Fatalf("nil Store.CurrentRoundMechanism() = %q, want empty", got)
	}

	s := &Store{Cfg: evolvecore.EvolveConfig{LoopID: "loop-a", BaseLoopID: "base-a"}}
	if got := s.RoundLoopID(); got != "base-a" {
		t.Fatalf("RoundLoopID() = %q, want base-a", got)
	}
	s.RoundLoopIDFn = func() string { return "override-loop" }
	if got := s.RoundLoopID(); got != "override-loop" {
		t.Fatalf("RoundLoopID() with callback = %q, want override-loop", got)
	}
}

func TestStoreMemorySearchEmptyDB(t *testing.T) {
	ctx := context.Background()
	db, err := telemetry.OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	s := &Store{DB: db, Cfg: evolvecore.EvolveConfig{LoopID: "loop-search"}}
	items, err := s.MemorySearchTechniques(ctx, "pe/entropy", "", "", "", 10)
	if err != nil {
		t.Fatalf("MemorySearchTechniques error: %v", err)
	}
	if len(items) != 0 {
		t.Fatalf("items = %+v, want empty", items)
	}
}

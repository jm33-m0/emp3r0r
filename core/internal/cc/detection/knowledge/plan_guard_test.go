package knowledge

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/telemetry"
)

func TestKnownBadPlanMatchRejectsBridgeComponentsButNotNegatedMentions(t *testing.T) {
	ctx := context.Background()
	db, err := telemetry.OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	now := time.Now().UnixMilli()
	if _, err := db.SQL().ExecContext(ctx, `
		INSERT INTO loop_memory_techniques
			(mechanism, name, score_model, note, samples, wins, losses, neutral, last_loop, last_iteration, last_execution, last_ml_score, best_ml_score, updated_at)
		VALUES
			('round-trait', 'trait|low-entropy-resource-dilution', 'model', 'replace resources with an RT_GROUP_ICON + RT_ICON pair', 1, 0, 1, 0, 'loop-a', 23, 'blocked', 0.830, 0.830, ?),
			('round-trait', 'trait|legacy-authenticity-shape', 'model', 'emits IMAGE_DIRECTORY_ENTRY_EXCEPTION and IMAGE_LOAD_CONFIG_DIRECTORY', 1, 0, 1, 0, 'loop-a', 5, 'blocked', 0.698, 0.698, ?),
			('round-trait', 'trait|vendor-dll-identity', 'model', 'writes VERSIONINFO and our own vendor identity', 1, 1, 0, 0, 'loop-a', 1, 'blocked', 0.672, 0.672, ?)`,
		now, now, now); err != nil {
		t.Fatal(err)
	}
	s := &Store{DB: db, Cfg: model.EvolveConfig{LoopID: "loop-plan", Module: "loader_windows"}}
	bad, found := s.KnownBadPlanMatch(ctx,
		"resource-tree-depth",
		"add an RT_GROUP_ICON + RT_ICON pair and an extended manifest")
	if !found || MemoryTraitSlug(bad.Name) != "low-entropy-resource-dilution" {
		t.Fatalf("icon component match = %+v found=%v, want low-entropy-resource-dilution", bad, found)
	}
	if _, found := s.KnownBadPlanMatch(ctx,
		"resource-section-mimic",
		"add realistic version resource; do not add RT_GROUP_ICON or RT_ICON"); found {
		t.Fatal("negated icon mention was treated as a positive plan component")
	}
	if _, found := s.KnownBadPlanMatch(ctx,
		"manifest-identity-coherence",
		"avoid section moves, low-entropy resource dilution, and import/export tables — all are measured regressions"); found {
		t.Fatal("trailing list negation was treated as a positive plan component")
	}
	if _, found := s.KnownBadPlanMatch(ctx,
		"manifest-identity-coherence",
		"relocation/chaining, low-entropy resource dilution, import/export tables — all are measured regressions; extend the manifest"); found {
		t.Fatal("negated exact slug mention was treated as a positive plan component")
	}
	if _, found := s.KnownBadPlanMatch(ctx,
		"manifest-identity-coherence",
		"the known-bad list includes rdata-wrapped-base64, low-entropy-resource-dilution, and payload-section-relocate; add a manifest"); found {
		t.Fatal("known-bad list mention was treated as a positive plan component")
	}
	if _, found := s.KnownBadPlanMatch(ctx,
		"finally-equivalent-shape",
		"emits IMAGE_DIRECTORY_ENTRY_EXCEPTION and IMAGE_LOAD_CONFIG_DIRECTORY; do not touch payload blob location (dll-own-overlay 0.942, rdata-carrier 0.768, payload-section-relocate 0.919, rdata-entropy-removal 0.988)"); found {
		t.Fatal("generic PE constants or a long negated regression list triggered a known-bad match")
	}
	if brief := s.KnownBadTraitBrief(ctx, 10); !strings.Contains(brief, "low-entropy-resource-dilution") || strings.Contains(brief, "vendor-dll-identity") {
		t.Fatalf("KnownBadTraitBrief = %q", brief)
	}
	if !genericPlanComponent("PROT_EXEC") || !genericPlanComponent("MAP_ANONYMOUS") || !genericPlanComponent("ELF_MAGIC") {
		t.Fatal("expected Linux ELF/mmap constants to be recognized as generic")
	}
}

package report

import (
	"strings"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/telemetry"
)

func TestRenderLoopReportAndSummaryFallback(t *testing.T) {
	answer := map[string]any{
		"loop_id":   "loop-fallback",
		"mechanism": "pe-image",
		"summary":   "Stopped before completing round 1.",
		"git_dir":   "/tmp/shadow",
		"git_heads": map[string]string{"loader_windows": "abc1234"},
		"residual":  []any{"static/yara"},
		"token_usage": model.Usage{
			Input:  1200,
			Output: 300,
			Roles:  []model.RoleBreakdown{{Role: "planner", Input: 1200, Output: 300}},
		},
	}
	edits := []model.EditRecord{
		{Module: "loader_windows", File: "selfload.c", Reason: "test edit", Kind: telemetry.EditKindModel},
		{Module: "loader_windows", File: "selfload.c", Reason: "restore", Kind: telemetry.EditKindRestore},
	}

	full := RenderLoopReport(answer, edits)
	for _, want := range []string{
		"# Detection loop `loop-fallback`",
		"Stopped before completing round 1.",
		"`loader_windows/selfload.c`: test edit",
		"Shadow repository: `/tmp/shadow`",
		"## Model usage",
		"static/yara",
	} {
		if !strings.Contains(full, want) {
			t.Fatalf("report missing %q:\n%s", want, full)
		}
	}
	if strings.Count(full, "## Source history") != 1 {
		t.Fatalf("expected one Source history section:\n%s", full)
	}
	if strings.Contains(full, "restore") {
		t.Fatalf("report included non-model restore edit:\n%s", full)
	}

	summary := RenderLoopSummary(answer, edits)
	for _, want := range []string{
		"# Detection loop `loop-fallback`",
		"**Model-reported mechanism (unverified):** `pe-image`",
		"Applied edit: `loader_windows/selfload.c`",
		"static/yara",
	} {
		if !strings.Contains(summary, want) {
			t.Fatalf("summary missing %q:\n%s", want, summary)
		}
	}
}

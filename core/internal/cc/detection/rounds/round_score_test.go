package rounds

import (
	"encoding/json"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

func TestExtractRoundScorePriority(t *testing.T) {
	t.Run("edr ml verdict wins over findings", func(t *testing.T) {
		stages := []model.StageResult{{
			Kind: model.StageEDR, Status: "completed",
			Raw: json.RawMessage(`{"alerts":[{"severity":"high","raw":{"file":{"Ext":{"malware_classification":{"identifier":"endpointpe-v4-model","score":0.87,"threshold":0.58}}}}}]}`),
		}}
		findings := []model.Finding{
			{Stage: model.StageDynamic, Tool: "moneta", Severity: "high", Rule: "moneta/private-exec"},
		}
		model, score, threshold := ExtractRoundScore(stages, findings)
		if model != "endpointpe-v4-model" || score != 0.87 || threshold != 0.58 {
			t.Fatalf("got (%q, %v, %v), want (endpointpe-v4-model, 0.87, 0.58)", model, score, threshold)
		}
	})

	t.Run("detection findings fallback skips cleanup and noise", func(t *testing.T) {
		findings := []model.Finding{
			{Stage: model.StageDynamic, Tool: "falco", Severity: "high", Rule: "falco/memfd"},
			{Stage: model.StageDynamic, Tool: "tracee", Severity: "medium", Rule: "tracee/ptrace"},
			{Stage: model.StageEDR, Tool: "elastic", Severity: "medium", Rule: analysis.ElasticHarnessCleanupFinding},
			{Stage: model.StageDynamic, Tool: "tracee", Severity: "high", Rule: "tracee/noise", Signal: "noise"},
			{Stage: model.StageStatic, Tool: "pe-info", Severity: "medium", Rule: "pe/sections"},
		}
		model, score, _ := ExtractRoundScore(nil, findings)
		if model != scoreModelFindingsDetection || score != 5.5 {
			t.Fatalf("got (%q, %v), want (%q, 5.5)", model, score, scoreModelFindingsDetection)
		}
	})

	t.Run("hygiene findings fallback when detections are zero", func(t *testing.T) {
		findings := []model.Finding{
			{Stage: model.StageStatic, Tool: "pe-info", Severity: "medium", Rule: "pe/sections"},
			{Stage: model.StageStatic, Tool: "pe-info", Severity: "low", Rule: "pe/checksum"},
		}
		model, score, _ := ExtractRoundScore(nil, findings)
		if model != scoreModelFindingsHygiene || score != 2.0 {
			t.Fatalf("got (%q, %v), want (%q, 2.0)", model, score, scoreModelFindingsHygiene)
		}
	})

	t.Run("clean run returns empty model", func(t *testing.T) {
		model, score, _ := ExtractRoundScore(nil, nil)
		if model != "" || score != 0 {
			t.Fatalf("got (%q, %v), want empty", model, score)
		}
	})
}

func TestSelectScoreModelSkipsEmptySlices(t *testing.T) {
	scoresByModel := map[string][]float64{
		"endpointpe-v4-model":       {},
		scoreModelFindingsDetection: {5.0, 6.0},
	}
	order := []string{"endpointpe-v4-model", scoreModelFindingsDetection}
	model, scores, dropped := model.SelectScoreModel(scoresByModel, order)
	if model != scoreModelFindingsDetection || len(scores) != 2 || dropped != 0 {
		t.Fatalf("selectScoreModel = (%q, %v, %d), want (%q, [5 6], 0)", model, scores, dropped, scoreModelFindingsDetection)
	}
}

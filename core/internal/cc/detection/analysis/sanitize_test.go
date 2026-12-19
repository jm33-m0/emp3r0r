package analysis

import (
	"strings"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

func TestSanitizeFeedbackStripsTargetText(t *testing.T) {
	feedback := Feedback{
		Notes:       []string{"note\x1b]0;pwn\x07"},
		RiskFactors: []string{"factor\x1b[31m"},
		Findings: []model.Finding{{
			Stage: StageTelemetry, Tool: "telemetry", Severity: "high",
			Rule: "telemetry/test", Indicator: "indicator\x1b]0;pwn\x07",
			Detail: "detail\x1b[31m", Sources: []model.SourceLocation{{File: "file\x1b[31m", Excerpt: "excerpt\x1b[31m"}},
		}},
		SourceEdits: []SourceEdit{{
			File: "file\x1b[31m", Excerpt: "excerpt\x1b[31m",
			Reason: "reason\x1b[31m", Action: "action\x1b[31m",
		}},
		Pending: []PendingStage{{
			Kind: StageDynamic, Tool: "tool\x1b[31m",
			Status: "status\x1b[31m", Reason: "reason\x1b[31m",
		}},
		Telemetry: &TelemetryRun{
			Source:       "rededr\x1b[31m",
			PayloadImage: "image\x1b[31m",
			Coverage: TelemetryCoverage{
				Delivered: []string{"etw\x1b[31m"},
				Providers: map[string]int{"provider\x1b[31m": 1},
			},
			Stats: &TelemetryStats{
				ByRule: map[string]int{"rule\x1b[31m": 1},
				Coverage: TelemetryCoverage{
					Missing:   []string{"hook\x1b[31m"},
					Providers: map[string]int{"stats\x1b[31m": 1},
				},
			},
		},
	}
	SanitizeFeedback(&feedback)
	text := strings.Join([]string{
		strings.Join(feedback.Notes, " "),
		strings.Join(feedback.RiskFactors, " "),
		feedback.Findings[0].Indicator, feedback.Findings[0].Detail,
		feedback.Findings[0].Sources[0].File, feedback.Findings[0].Sources[0].Excerpt,
		feedback.SourceEdits[0].Reason, feedback.SourceEdits[0].Action,
		feedback.Pending[0].Reason, feedback.Telemetry.Source,
		feedback.Telemetry.PayloadImage,
	}, " ")
	if strings.ContainsRune(text, '\x1b') {
		t.Fatalf("feedback still contains ESC: %q", text)
	}
	for provider := range feedback.Telemetry.Coverage.Providers {
		if strings.ContainsRune(provider, '\x1b') {
			t.Fatalf("provider still contains ESC: %q", provider)
		}
	}
	for rule := range feedback.Telemetry.Stats.ByRule {
		if strings.ContainsRune(rule, '\x1b') {
			t.Fatalf("rule still contains ESC: %q", rule)
		}
	}
}

func TestSanitizeRiskStripsTerminalEscapes(t *testing.T) {
	risk := model.Risk{Level: "high\x1b]0;pwn\x07", Factors: []string{"factor\x1b[31m"}}
	SanitizeRisk(&risk)
	if strings.ContainsRune(risk.Level, '\x1b') || strings.ContainsRune(strings.Join(risk.Factors, " "), '\x1b') {
		t.Fatalf("risk still contains ESC: %+v", risk)
	}
}

package report

import (
	"fmt"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
)

func StageNames(stages []string) []string {
	seen, _ := evolvecore.StageSet(stages)
	var out []string
	for _, name := range []string{string(model.StageStatic), string(model.StageDynamic), string(model.StageEDR)} {
		if seen[name] {
			out = append(out, name)
		}
	}
	return out
}

// TopFindingLines renders the findings a brief prioritizes: severity, rule,
// and indicator, skipping context-only rows.
func TopFindingLines(findings []model.Finding, limit int) []string {
	var out []string
	for _, finding := range findings {
		if analysis.ClassifyFinding(finding) == analysis.FindingContext {
			continue
		}
		out = append(out, model.ClipUTF8(fmt.Sprintf("%s %s %s", sanitize.SanitizeOneLine(finding.Severity),
			sanitize.SanitizeOneLine(finding.Rule), sanitize.SanitizeOneLine(finding.Indicator)), 500))
		if len(out) >= limit {
			break
		}
	}
	return out
}

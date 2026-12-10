package detection

import (
	"fmt"
)

func stageNames(stages []string) []string {
	seen, _ := stageSet(stages)
	var out []string
	for _, name := range []string{string(StageStatic), string(StageDynamic), string(StageEDR)} {
		if seen[name] {
			out = append(out, name)
		}
	}
	return out
}

// topFindingLines renders the findings a brief prioritizes: severity, rule,
// and indicator, skipping context-only rows.
func topFindingLines(findings []Finding, limit int) []string {
	var out []string
	for _, finding := range findings {
		if classifyFinding(finding) == findingContext {
			continue
		}
		out = append(out, clipUTF8(fmt.Sprintf("%s %s %s", sanitizeLine(finding.Severity),
			sanitizeLine(finding.Rule), sanitizeLine(finding.Indicator)), 500))
		if len(out) >= limit {
			break
		}
	}
	return out
}

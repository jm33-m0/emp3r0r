package report

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	detusage "github.com/jm33-m0/emp3r0r/core/internal/cc/detection/usage"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
)

// renderLoopSummaryArtifactChanges states the verified artifact delta before
// the model's prose, or names the mechanism when no delta was verified.
func renderLoopSummaryArtifactChanges(b *strings.Builder, answer map[string]any, cycles []model.Cycle, finalIndex int) {
	if finalIndex >= 0 && finalIndex < len(cycles) {
		if changes := cycleArtifactChanges(cycles[finalIndex]); len(changes) > 0 {
			fmt.Fprintf(b, "**Verified artifact changes:** %s\n\n", InlineCodeList(changes))
			return
		}
	}
	if mechanism := AnswerString(answer, "mechanism"); mechanism != "" {
		fmt.Fprintf(b, "**Model-reported mechanism (unverified):** `%s`\n\n", sanitize.SanitizeOneLine(mechanism))
	}
}

func renderLoopSummaryDeltaTable(b *strings.Builder, first, last model.Cycle, verdictLabel string) {
	firstCounts, lastCounts := evolvecore.CycleFindingCounts(&first), evolvecore.CycleFindingCounts(&last)
	fmt.Fprintf(b, "| Metric | Baseline | Final | Change |\n")
	fmt.Fprintf(b, "| --- | ---: | ---: | ---: |\n")
	fmt.Fprintf(b, "| High findings | %d | %d | %s |\n", firstCounts.High, lastCounts.High, signedChange(lastCounts.High-firstCounts.High))
	fmt.Fprintf(b, "| Detection high | %d | %d | %s |\n", firstCounts.DetectionHigh, lastCounts.DetectionHigh, signedChange(lastCounts.DetectionHigh-firstCounts.DetectionHigh))
	fmt.Fprintf(b, "| Hygiene high | %d | %d | %s |\n", firstCounts.HygieneHigh, lastCounts.HygieneHigh, signedChange(lastCounts.HygieneHigh-firstCounts.HygieneHigh))
	fmt.Fprintf(b, "| Detection medium | %d | %d | %s |\n", firstCounts.DetectionMedium, lastCounts.DetectionMedium, signedChange(lastCounts.DetectionMedium-firstCounts.DetectionMedium))
	fmt.Fprintf(b, "| Hygiene medium | %d | %d | %s |\n", firstCounts.HygieneMedium, lastCounts.HygieneMedium, signedChange(lastCounts.HygieneMedium-firstCounts.HygieneMedium))
	fmt.Fprintf(b, "| Static findings | %d | %d | %s |\n", firstCounts.Static, lastCounts.Static, signedChange(lastCounts.Static-firstCounts.Static))
	fmt.Fprintf(b, "| Total findings | %d | %d | %s |\n", firstCounts.Total, lastCounts.Total, signedChange(lastCounts.Total-firstCounts.Total))
	fmt.Fprintf(b, "| %s | %d | %d | %s |\n\n", verdictLabel, firstCounts.Verdicts, lastCounts.Verdicts, signedChange(lastCounts.Verdicts-firstCounts.Verdicts))
}

func executingCycleCount(cycles []model.Cycle) int {
	executing := 0
	for i := range cycles {
		if cycles[i].Execution == evolvecore.ExecutionVerified {
			executing++
		}
	}
	return executing
}

func renderLoopSummaryRunRows(b *strings.Builder, answer map[string]any, cycles []model.Cycle, last model.Cycle, executing int) {
	var finalSummary evolvecore.CycleSummary
	_ = json.Unmarshal([]byte(last.Summary), &finalSummary)
	fmt.Fprintf(b, "| Run | Value |\n| --- | --- |\n")
	fmt.Fprintf(b, "| Cycles | %d |\n", len(cycles))
	fmt.Fprintf(b, "| Verified | %d/%d |\n", executing, len(cycles))
	if len(finalSummary.Hygiene) > 0 {
		fmt.Fprintf(b, "| Static hygiene | %d open |\n", len(finalSummary.Hygiene))
	}
	if len(finalSummary.CoverageMissing) > 0 {
		fmt.Fprintf(b, "| Coverage | incomplete (%d missing analyzer(s)) |\n", len(finalSummary.CoverageMissing))
	}
	if usage, ok := TokenUsageFromAnswer(answer); ok {
		fmt.Fprintf(b, "| Tokens | %s in / %s out |\n", detusage.FormatTokenCount(usage.Input), detusage.FormatTokenCount(usage.Output))
		fmt.Fprintf(b, "| Estimated cost | %s |\n", detusage.CostLabel(usage))
	}
}

func renderLoopSummaryComparabilityNotes(b *strings.Builder, answer map[string]any, cycles []model.Cycle, finalIndex int, first, last model.Cycle) {
	if last.Execution == evolvecore.ExecutionOffline {
		fmt.Fprintf(b, "\n> The final cycle did not execute; its finding counts are not comparable with an executing cycle.\n")
	}
	if last.Execution == evolvecore.ExecutionBlocked {
		fmt.Fprintf(b, "\n> The final cycle was blocked by the EDR before the agent checked in; its findings are a detection result, not an execution failure.\n")
	}
	if removed, added := deliveredDiff(cycleDelivered(first), cycleDelivered(last)); len(removed) > 0 || len(added) > 0 {
		fmt.Fprintf(b, "\n> **Counts are not comparable:** cycle 1 delivered `%s`; cycle %d delivered `%s`",
			strings.Join(cycleDelivered(first), ", "), last.Iteration, strings.Join(cycleDelivered(last), ", "))
		if len(removed) > 0 {
			fmt.Fprintf(b, " (removed `%s`)", strings.Join(removed, ", "))
		}
		if len(added) > 0 {
			fmt.Fprintf(b, " (added `%s`)", strings.Join(added, ", "))
		}
		fmt.Fprintf(b, ". Telemetry findings that vanished with a removed source were not observed, not evaded.\n")
	}
	if note := reportLastCycleNote(cycles, finalIndex); note != "" {
		fmt.Fprintf(b, "\n> %s\n", note)
	}
	if baselineIndex := reportBaselineIndex(cycles, answer); baselineIndex >= 0 && baselineIndex != finalIndex {
		baseline := cycles[baselineIndex]
		baselineCounts := evolvecore.CycleFindingCounts(&baseline)
		fmt.Fprintf(b, "\n> The host's finding baseline is cycle %d (`%s`, verdicts=%d, high=%d, medium=%d, total=%d); the final counts above are the last verified payload, which did not replace it.\n",
			baseline.Iteration, evolvecore.ShortPayloadKey(baseline.PayloadKey), baseline.Verdicts,
			baselineCounts.High, baselineCounts.Medium, baselineCounts.Total)
	}
}

func renderLoopSummaryFindingMap(b *strings.Builder, cycles []model.Cycle, finalIndex int, edits []model.EditRecord) {
	fmt.Fprintf(b, "\n## Finding-to-change map\n\n")
	changes, newFinal := reportFindingChanges(cycles, finalIndex, edits)
	if len(changes) == 0 {
		if len(newFinal) > 0 {
			fmt.Fprintf(b, "- The baseline did not report a top finding; the final cycle introduced: %s\n",
				model.ClipUTF8(strings.Join(evolvecore.LimitStrings(newFinal, 4), "; "), 300))
		} else {
			fmt.Fprintf(b, "- The baseline did not report a top finding, so no finding mapping was possible.\n")
		}
		for i, edit := range edits {
			if i >= 4 {
				break
			}
			fmt.Fprintf(b, "- Applied edit: `%s`: %s\n", sanitize.SanitizeOneLine(EditPath(edit)), ClipProse(sanitize.SanitizeOneLine(edit.Reason), 160))
		}
		return
	}
	for i, change := range changes {
		if i >= 4 {
			fmt.Fprintf(b, "- and %d more\n", len(changes)-i)
			break
		}
		fmt.Fprintf(b, "- %s: %s; %s\n", ClipProse(change.Finding, 180), change.Final, ClipProse(change.Change, 240))
	}
}

func renderLoopSummaryResiduals(b *strings.Builder, answer map[string]any) {
	residual := AnswerStrings(answer, "residual")
	if len(residual) == 0 {
		return
	}
	fmt.Fprintf(b, "\n## Residuals\n\n")
	for i, item := range residual {
		if i >= 5 {
			fmt.Fprintf(b, "- and %d more\n", len(residual)-i)
			break
		}
		fmt.Fprintf(b, "- %s\n", ClipProse(item, 180))
	}
}

func writeLoopReportVerdictTable(b *strings.Builder, cycles []model.Cycle, finalIndex int) (before, after []string, verdictLabel string) {
	if len(cycles) > 0 && finalIndex >= 0 {
		before = cycleVerdictNames(cycles[0])
		after = cycleVerdictNames(cycles[finalIndex])
	}
	verdictLabel = "Real Defender verdicts"
	if reportPlatform(cycles) == model.PlatformLinux {
		verdictLabel = "High-confidence Falco alerts"
	}
	if len(cycles) > 0 {
		fmt.Fprintf(b, "| %s | Value |\n| --- | --- |\n", verdictLabel)
		fmt.Fprintf(b, "| Before | %s |\n", verdictCell(before))
		fmt.Fprintf(b, "| After | %s |\n\n", verdictCell(after))
	}
	return before, after, verdictLabel
}

func writeLoopReportFindingTransitions(b *strings.Builder, cycles []model.Cycle, finalIndex int, edits []model.EditRecord, before, after []string, verdictLabel string) bool {
	achieved := false
	if len(before) > 0 && len(after) == 0 {
		fmt.Fprintf(b, "- Removed all recorded %s (%s).\n", strings.ToLower(verdictLabel), strings.Join(before, ", "))
		achieved = true
	}
	changes, _ := reportFindingChanges(cycles, finalIndex, edits)
	for _, change := range changes {
		switch change.Final {
		case "not in final top findings":
			fmt.Fprintf(b, "- %s: not in the final top findings. %s\n", model.ClipUTF8(change.Finding, 220), model.ClipUTF8(change.Change, 320))
			achieved = true
		case "still present":
			fmt.Fprintf(b, "- %s remained in the final top findings; it was not counted as removed.\n", model.ClipUTF8(change.Finding, 220))
			achieved = true
		}
	}
	return achieved
}

func writeLoopReportFinalPayload(b *strings.Builder, answer map[string]any, cycles []model.Cycle, finalIndex int) {
	if finalIndex < 0 || finalIndex >= len(cycles) {
		return
	}
	last := cycles[finalIndex]
	counts := evolvecore.CycleFindingCounts(&last)
	fmt.Fprintf(b, "- Final payload: `%s` (high=%d, medium=%d, static=%d, total=%d, verdicts=%d, execution=%s).\n",
		evolvecore.ShortPayloadKey(last.PayloadKey), counts.High, counts.Medium, counts.Static, counts.Total, last.Verdicts, evolvecore.HeaderOrNone(last.Execution))
	if last.Execution == evolvecore.ExecutionOffline {
		fmt.Fprintf(b, "- Final payload did not execute; its finding counts are not comparable with an executing cycle.\n")
	}
	if last.Execution == evolvecore.ExecutionBlocked {
		fmt.Fprintf(b, "- Final payload was blocked by the EDR before check-in; its findings are a detection result, not an execution failure.\n")
	}
	if counts.Static == 0 && last.Execution == evolvecore.ExecutionVerified {
		fmt.Fprintf(b, "- No static YARA/CheckPlz/Stringnalyzer signature finding was recorded in the final cycle.\n")
	}
	var finalSummary evolvecore.CycleSummary
	if json.Unmarshal([]byte(last.Summary), &finalSummary) == nil {
		if len(finalSummary.Hygiene) > 0 {
			fmt.Fprintf(b, "- Static hygiene backlog: %d item(s) remain; see the Static hygiene table.\n", len(finalSummary.Hygiene))
		}
		if len(finalSummary.CoverageMissing) > 0 {
			fmt.Fprintf(b, "- Final payload coverage is incomplete: %s. Its finding counts are not a clean result.\n",
				model.ClipUTF8(sanitize.SanitizeOneLine(strings.Join(finalSummary.CoverageMissing, "; ")), 500))
		}
	}
	if baselineIndex := reportBaselineIndex(cycles, answer); baselineIndex >= 0 && baselineIndex != finalIndex {
		baseline := cycles[baselineIndex]
		baselineCounts := evolvecore.CycleFindingCounts(&baseline)
		fmt.Fprintf(b, "- Finding baseline: cycle %d `%s` (verdicts=%d, high=%d, medium=%d, total=%d); the final payload above did not replace it.\n",
			baseline.Iteration, evolvecore.ShortPayloadKey(baseline.PayloadKey), baseline.Verdicts,
			baselineCounts.High, baselineCounts.Medium, baselineCounts.Total)
	}
	if note := reportLastCycleNote(cycles, finalIndex); note != "" {
		fmt.Fprintf(b, "- %s\n", note)
	}
}

func writeLoopReportFindingsStatus(b *strings.Builder, answer map[string]any, cycles []model.Cycle, finalIndex int, edits []model.EditRecord, before, after []string, verdictLabel string) {
	b.WriteString("## Findings status\n\n")
	achieved := writeLoopReportFindingTransitions(b, cycles, finalIndex, edits, before, after, verdictLabel)
	if finalIndex >= 0 {
		writeLoopReportFinalPayload(b, answer, cycles, finalIndex)
		achieved = true
	}
	if !achieved {
		fmt.Fprintf(b, "- No source change was completed in this run.\n")
	}
	b.WriteString("\n")
}

func writeLoopReportCycleTable(b *strings.Builder, cycles []model.Cycle) {
	b.WriteString("## Cycles\n\n")
	if len(cycles) == 0 {
		b.WriteString("No cycle completed.\n\n")
		return
	}
	b.WriteString("| # | Payload | High | Medium | Static | Total | Verdicts | Execution | Trace |\n")
	b.WriteString("| ---: | --- | ---: | ---: | ---: | ---: | ---: | --- | ---: |\n")
	for _, cycle := range cycles {
		counts := evolvecore.CycleFindingCounts(&cycle)
		fmt.Fprintf(b, "| %d | `%s` | %d | %d | %d | %d | %d | %s | %d |\n",
			cycle.Iteration, evolvecore.ShortPayloadKey(cycle.PayloadKey),
			counts.High, counts.Medium, counts.Static, counts.Total, cycle.Verdicts,
			evolvecore.HeaderOrNone(cycle.Execution), cycle.TraceID)
	}
	b.WriteString("\n")
}

func writeLoopReportBuildOptions(b *strings.Builder, cycles []model.Cycle) {
	if len(cycles) == 0 {
		return
	}
	var optionRows []string
	for _, cycle := range cycles {
		var summary evolvecore.CycleSummary
		if json.Unmarshal([]byte(cycle.Summary), &summary) != nil {
			continue
		}
		if len(summary.BuildOptions) == 0 && len(summary.ProducerOptions) == 0 {
			continue
		}
		row := fmt.Sprintf("- Cycle %d: build options `%s`", cycle.Iteration, sanitize.SanitizeOneLine(evolvecore.FormatBuildOptions(summary.BuildOptions)))
		if summary.Producer != "" {
			row += fmt.Sprintf("; producer `%s` options `%s`", sanitize.SanitizeOneLine(summary.Producer), sanitize.SanitizeOneLine(evolvecore.FormatBuildOptions(summary.ProducerOptions)))
		}
		optionRows = append(optionRows, row)
	}
	if len(optionRows) == 0 {
		return
	}
	b.WriteString("## Build options\n\n")
	for _, row := range optionRows {
		fmt.Fprintf(b, "%s\n", row)
	}
	b.WriteString("\n")
}

func writeLoopReportTelemetryCoverage(b *strings.Builder, cycles []model.Cycle, finalIndex int) {
	if finalIndex < 0 || finalIndex >= len(cycles) {
		return
	}
	stats := telemetryStatsFromSummary(cycles[finalIndex].Summary)
	if stats == nil {
		return
	}
	b.WriteString("## Telemetry coverage\n\n")
	b.WriteString("| Events | Payload events | Signal events | Findings |\n")
	b.WriteString("| ---: | ---: | ---: | ---: |\n")
	fmt.Fprintf(b, "| %d | %d | %d | %d |\n\n",
		stats.Events, stats.PayloadEvents, stats.SignalEvents, stats.Findings)
	b.WriteString("| Source | Status |\n| --- | --- |\n")
	delivered := map[string]bool{}
	for _, name := range stats.Coverage.Delivered {
		name = sanitize.SanitizeOneLine(name)
		delivered[name] = true
		fmt.Fprintf(b, "| `%s` | delivered |\n", name)
	}
	for _, name := range stats.Coverage.Missing {
		fmt.Fprintf(b, "| `%s` | **missing** |\n", sanitize.SanitizeOneLine(name))
	}
	if len(delivered) == 0 && len(stats.Coverage.Missing) == 0 {
		fmt.Fprintf(b, "| none | no RedEdr source produced events |\n")
	}
	b.WriteString("\n")
}

func writeLoopReportSourceEdits(b *strings.Builder, edits []model.EditRecord) {
	if len(edits) == 0 {
		return
	}
	b.WriteString("## Source edits\n\n")
	for _, edit := range edits {
		fmt.Fprintf(b, "### `%s`\n\n%s\n\n", sanitize.SanitizeOneLine(EditPath(edit)), analysis.SanitizeMultiline(edit.Reason))
	}
}

func writeLoopReportResiduals(b *strings.Builder, answer map[string]any) {
	residual := AnswerStrings(answer, "residual")
	if len(residual) == 0 {
		return
	}
	b.WriteString("## Residual findings\n\n")
	for _, item := range residual {
		fmt.Fprintf(b, "- %s\n", item)
	}
	b.WriteString("\n")
}

func writeLoopReportFinalPayloadViews(b *strings.Builder, cycles []model.Cycle) {
	b.WriteString("## Final payload views\n\n")
	seen := map[string]bool{}
	for _, cycle := range cycles {
		table := cycle.PayloadTable
		if table == "" {
			table = payloadTableFromSummary(cycle.Summary)
		}
		if table == "" || seen[table] {
			continue
		}
		seen[table] = true
		fmt.Fprintf(b, "- `%s` (iteration %d)\n", table, cycle.Iteration)
	}
	if len(seen) == 0 {
		b.WriteString("No payload view was recorded.\n")
	}
}

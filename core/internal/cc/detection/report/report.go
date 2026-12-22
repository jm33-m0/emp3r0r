package report

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/telemetry"
	detusage "github.com/jm33-m0/emp3r0r/core/internal/cc/detection/usage"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
)

// reportPlatform reads the sandbox runtime from the first cycle summary.
func reportPlatform(cycles []model.Cycle) string {
	for _, cycle := range cycles {
		var summary evolvecore.CycleSummary
		if json.Unmarshal([]byte(cycle.Summary), &summary) == nil && summary.Platform != "" {
			return summary.Platform
		}
	}
	return model.PlatformWindows
}

// RenderLoopSummary returns a compact Markdown summary for the operator
// console. The full report remains next to it for the log pane and the report
// file.
func RenderLoopSummary(answer map[string]any, cycles []model.Cycle, edits []model.EditRecord) string {
	edits = ModelEdits(edits)
	var b strings.Builder
	loopID := AnswerString(answer, "loop_id")
	if loopID == "" && len(cycles) > 0 {
		loopID = cycles[0].LoopID
	}
	fmt.Fprintf(&b, "# Detection loop `%s`\n\n", loopID)

	summary := AnswerString(answer, "summary")
	if summary == "" {
		summary = "The agent did not return a final summary."
	}
	finalIndex := -1
	if len(cycles) > 0 {
		finalIndex = reportFinalIndex(cycles, answer)
		renderLoopSummaryArtifactChanges(&b, answer, cycles, finalIndex)
	}
	fmt.Fprintf(&b, "**Outcome (model-reported):** %s\n\n", ClipProse(summary, 700))
	RenderRuntimeValidation(&b, answer)
	if len(cycles) > 0 {
		renderNarrativeCaveats(&b, answer, cycles, finalIndex)
		first, last := cycles[0], cycles[finalIndex]
		verdictLabel := "Defender verdicts"
		if reportPlatform(cycles) == model.PlatformLinux {
			verdictLabel = "Falco verdicts"
		}
		renderLoopSummaryDeltaTable(&b, first, last, verdictLabel)
		renderLoopSummaryRunRows(&b, answer, cycles, last, executingCycleCount(cycles))
		renderLoopSummaryComparabilityNotes(&b, answer, cycles, finalIndex, first, last)
	} else if usage, ok := TokenUsageFromAnswer(answer); ok {
		fmt.Fprintf(&b, "| Run | Value |\n| --- | --- |\n")
		fmt.Fprintf(&b, "| Tokens | %s in / %s out |\n", detusage.FormatTokenCount(usage.Input), detusage.FormatTokenCount(usage.Output))
		fmt.Fprintf(&b, "| Estimated cost | %s |\n\n", detusage.CostLabel(usage))
	}

	if len(cycles) > 0 {
		renderFindingSources(&b, cycles, finalIndex, true)
	}
	renderLoopSummaryFindingMap(&b, cycles, finalIndex, edits)

	RenderGitHistory(&b, answer)
	renderLoopSummaryResiduals(&b, answer)
	return b.String()
}

// RenderLoopReport turns the agent's JSON answer and the persisted cycles into
// a human-readable Markdown report. The raw JSON remains in loop_results.
func RenderLoopReport(answer map[string]any, cycles []model.Cycle, edits []model.EditRecord) string {
	edits = ModelEdits(edits)
	var b strings.Builder
	loopID := AnswerString(answer, "loop_id")
	if loopID == "" && len(cycles) > 0 {
		loopID = cycles[0].LoopID
	}
	fmt.Fprintf(&b, "# Detection loop `%s`\n\n", loopID)

	finalIndex := reportFinalIndex(cycles, answer)
	renderVerifiedChanges(&b, cycles, finalIndex, edits)

	summary := AnswerString(answer, "summary")
	if summary == "" {
		summary = "The agent did not return a final summary."
	}
	fmt.Fprintf(&b, "## Outcome (model-reported)\n\n%s\n\n", summary)
	RenderRuntimeValidation(&b, answer)
	renderNarrativeCaveats(&b, answer, cycles, finalIndex)

	before, after, verdictLabel := writeLoopReportVerdictTable(&b, cycles, finalIndex)
	if parseErr := AnswerString(answer, "parse_error"); parseErr != "" {
		fmt.Fprintf(&b, "> The agent's final text was not the requested JSON object: %s\n\n", parseErr)
	}

	renderFindingObjective(&b, cycles, finalIndex)
	renderFindingSources(&b, cycles, finalIndex, false)
	renderFindingChangeMap(&b, cycles, finalIndex, edits)
	writeLoopReportFindingsStatus(&b, answer, cycles, finalIndex, edits, before, after, verdictLabel)

	RenderGitHistory(&b, answer)
	RenderModelUsage(&b, answer)
	writeLoopReportCycleTable(&b, cycles)
	writeLoopReportBuildOptions(&b, cycles)
	renderHygieneBacklog(&b, cycles, finalIndex)
	writeLoopReportTelemetryCoverage(&b, cycles, finalIndex)
	writeLoopReportSourceEdits(&b, edits)
	RenderGitHistory(&b, answer)
	writeLoopReportResiduals(&b, answer)
	writeLoopReportFinalPayloadViews(&b, cycles)
	return b.String()
}

func telemetryStatsFromSummary(summary string) *model.TelemetryStats {
	if strings.TrimSpace(summary) == "" {
		return nil
	}
	var value struct {
		Telemetry *model.TelemetryStats `json:"telemetry"`
	}
	if json.Unmarshal([]byte(summary), &value) != nil {
		return nil
	}
	return value.Telemetry
}

func ModelEdits(edits []model.EditRecord) []model.EditRecord {
	out := make([]model.EditRecord, 0, len(edits))
	for _, edit := range edits {
		if telemetry.EditKind(edit.Kind) == telemetry.EditKindModel && !edit.Reverted {
			out = append(out, edit)
		}
	}
	return out
}

// ClipProse shortens a summary without cutting a word in half. The full
// report keeps the complete text; only the compact executive summary clips.
func ClipProse(text string, limit int) string {
	if limit <= 0 || len(text) <= limit {
		return text
	}
	cut := model.ClipUTF8(text, limit)
	if index := strings.LastIndexAny(cut, " \t\n"); index > 0 {
		cut = strings.TrimRight(cut[:index], " \t\n,;:-")
	}
	return cut + "…"
}

func AnswerString(answer map[string]any, key string) string {
	value, _ := answer[key].(string)
	return analysis.SanitizeMultiline(value)
}

func AnswerStrings(answer map[string]any, key string) []string {
	raw, ok := answer[key].([]any)
	if !ok {
		values, _ := answer[key].([]string)
		return analysis.SanitizeStrings(values)
	}
	var out []string
	for _, item := range raw {
		if text, ok := item.(string); ok && strings.TrimSpace(text) != "" {
			out = append(out, sanitize.SanitizeOneLine(text))
		}
	}
	return out
}

func verdictCell(values []string) string {
	if len(values) == 0 {
		return "none"
	}
	return strings.Join(values, "<br>")
}

func payloadTableFromSummary(summary string) string {
	var value map[string]any
	if json.Unmarshal([]byte(summary), &value) != nil {
		return ""
	}
	table, _ := value["payload_table"].(string)
	return table
}

// LoopReportStore is the persisted loop data the report needs.
type LoopReportStore interface {
	SQL() *sql.DB
	CyclesForLoop(ctx context.Context, loopID string) ([]model.Cycle, error)
	LoopEdits(ctx context.Context, loopID string) ([]model.EditRecord, error)
}

// LoopReport returns the persisted Markdown report for one loop. If an older
// row has no report yet, it renders and stores one from the answer and cycles.
func LoopReport(ctx context.Context, t LoopReportStore, loopID string) (string, error) {
	var answerRaw, report string
	err := t.SQL().QueryRowContext(ctx,
		`SELECT answer, report FROM loop_results WHERE loop_id = ?`, loopID).
		Scan(&answerRaw, &report)
	if errors.Is(err, sql.ErrNoRows) {
		answerRaw, report = "{}", ""
	} else if err != nil {
		return "", fmt.Errorf("loop %q: %w", loopID, err)
	}
	if strings.TrimSpace(report) != "" {
		return report, nil
	}
	var answer map[string]any
	_ = json.Unmarshal([]byte(answerRaw), &answer)
	if answer == nil {
		answer = map[string]any{}
	}
	cycles, err := t.CyclesForLoop(ctx, loopID)
	if err != nil {
		return "", err
	}
	edits, err := t.LoopEdits(ctx, loopID)
	if err != nil {
		return "", err
	}
	report = RenderLoopReport(answer, cycles, edits)
	if _, err := t.SQL().ExecContext(ctx,
		`UPDATE loop_results SET report = ? WHERE loop_id = ?`, report, loopID); err != nil {
		return report, err
	}
	return report, nil
}

func EditPath(edit model.EditRecord) string {
	if strings.TrimSpace(edit.Module) == "" {
		return edit.File
	}
	return edit.Module + "/" + edit.File
}

// RenderGitHistory adds the shadow-repository record when versioning ran.
func RenderGitHistory(b *strings.Builder, answer map[string]any) {
	dir := AnswerString(answer, "git_dir")
	if dir == "" {
		return
	}
	fmt.Fprintf(b, "\n## Source history\n\n")
	fmt.Fprintf(b, "Shadow repository: `%s`\n\n", sanitize.SanitizeOneLine(dir))
	heads := make(map[string]string)
	switch value := answer["git_heads"].(type) {
	case map[string]string:
		for name, commit := range value {
			heads[name] = commit
		}
	case map[string]any:
		for name, commit := range value {
			if text, ok := commit.(string); ok {
				heads[name] = text
			}
		}
	}
	if len(heads) == 0 {
		fmt.Fprintf(b, "No commit was recorded.\n\n")
		return
	}
	names := make([]string, 0, len(heads))
	for name := range heads {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Fprintf(b, "- `%s`: `%s`\n", sanitize.SanitizeOneLine(name), sanitize.SanitizeOneLine(heads[name]))
	}
	b.WriteString("\n")
}

// renderHygieneBacklog shows stable static findings across the executing
// payloads. It stops at the final executing cycle; rejected attempts are not a
// hygiene baseline.
func renderHygieneBacklog(b *strings.Builder, cycles []model.Cycle, finalIndex int) {
	if len(cycles) == 0 || finalIndex < 0 || finalIndex >= len(cycles) {
		return
	}
	type row struct {
		item        evolvecore.HygieneFinding
		first, last int
		final       bool
	}
	rows := map[string]*row{}
	order := make([]string, 0, 8)
	for i := 0; i <= finalIndex && i < len(cycles); i++ {
		var summary evolvecore.CycleSummary
		if json.Unmarshal([]byte(cycles[i].Summary), &summary) != nil {
			continue
		}
		for _, item := range summary.Hygiene {
			key := evolvecore.HygieneKey(item)
			if key == "|" {
				continue
			}
			entry, ok := rows[key]
			if !ok {
				if len(order) >= 32 {
					continue
				}
				entry = &row{item: item, first: i, last: i}
				rows[key] = entry
				order = append(order, key)
			} else {
				entry.item = item
				entry.last = i
			}
			if i == finalIndex {
				entry.final = true
			}
		}
	}
	if len(order) == 0 {
		return
	}
	b.WriteString("## Static hygiene\n\n")
	if reportPlatform(cycles) == model.PlatformLinux {
		b.WriteString("Stable elf/*, YARA, and CheckPlz findings first, then high/medium stringnalyzer rows; low stringnalyzer fragments change per build and are omitted.\n\n")
	} else {
		b.WriteString("Stable pe/*, YARA, and CheckPlz findings first, then high/medium stringnalyzer rows; low stringnalyzer fragments change per build and are omitted.\n\n")
	}
	b.WriteString("| Finding | Severity | First seen | Last seen | Final status | Source |\n")
	b.WriteString("| --- | --- | ---: | ---: | --- | --- |\n")
	for _, key := range order {
		entry := rows[key]
		finding := strings.TrimSpace(strings.Join([]string{entry.item.Rule, entry.item.Indicator}, " "))
		if finding == "" {
			continue
		}
		status := "not in final payload"
		if entry.final {
			status = "present"
		}
		source := entry.item.Source
		if source == "" {
			source = "—"
		}
		fmt.Fprintf(b, "| `%s` | %s | %d | %d | %s | %s |\n",
			markdownCell(finding), markdownCell(entry.item.Severity), cycles[entry.first].Iteration,
			cycles[entry.last].Iteration, markdownCell(status), markdownCell(source))
	}
	b.WriteString("\n")
}

// renderFindingObjective puts the loop's actual objective before the change
// log: high findings, static findings, total findings, and real verdicts.
// reportFinalIndex picks the payload whose findings the report should show.
// A cycle can have run in the sandbox without checking in, so execution is
// required. last_verified_payload is the newest artifact whose agent checked
// in; last_executing_payload is the host's finding baseline, which a held or
// regressed cycle does not replace.
func reportFinalIndex(cycles []model.Cycle, answer map[string]any) int {
	if len(cycles) == 0 {
		return -1
	}
	for _, name := range []string{"last_verified_payload", "last_executing_payload"} {
		key := strings.TrimSpace(AnswerString(answer, name))
		if key == "" {
			continue
		}
		for i := len(cycles) - 1; i >= 0; i-- {
			if cycles[i].PayloadKey == key && cycles[i].Execution == evolvecore.ExecutionVerified {
				return i
			}
		}
	}
	for i := len(cycles) - 1; i >= 0; i-- {
		if cycles[i].Execution == evolvecore.ExecutionVerified {
			return i
		}
	}
	return len(cycles) - 1
}

// reportBaselineIndex returns the cycle the host kept as the finding baseline.
// It can differ from reportFinalIndex when a verified payload did not replace
// the baseline, so the report names both instead of calling the baseline the
// final artifact.
func reportBaselineIndex(cycles []model.Cycle, answer map[string]any) int {
	key := strings.TrimSpace(AnswerString(answer, "last_executing_payload"))
	if key == "" {
		return -1
	}
	for i := len(cycles) - 1; i >= 0; i-- {
		if cycles[i].PayloadKey == key && cycles[i].Execution == evolvecore.ExecutionVerified {
			return i
		}
	}
	return -1
}

// cycleVerdictNames returns the sandbox's named verdicts for one cycle. The
// report derives the before/after table from the cycles, not from the model's
// final text, so a mistaken summary cannot relabel a verdict-free payload as
// one that still carries a verdict.
func cycleVerdictNames(cycle model.Cycle) []string {
	var summary evolvecore.CycleSummary
	if json.Unmarshal([]byte(cycle.Summary), &summary) == nil {
		if names := analysis.SanitizeStrings(summary.Verdicts); len(names) > 0 {
			return names
		}
	}
	if cycle.Verdicts > 0 {
		return []string{fmt.Sprintf("%d verdict(s) recorded without a stored name", cycle.Verdicts)}
	}
	return nil
}

// reportLastCycleNote explains why the report's final payload is not the last
// attempted cycle. A cycle can fail to check in, or it can check in without
// replacing the finding baseline (a regression the host held). The two cases
// need different wording: only the first one failed to execute.
func reportLastCycleNote(cycles []model.Cycle, finalIndex int) string {
	if len(cycles) == 0 || finalIndex == len(cycles)-1 {
		return ""
	}
	last := cycles[len(cycles)-1]
	if last.Execution != evolvecore.ExecutionVerified {
		return fmt.Sprintf("The last attempted cycle (%d) did not check in (execution=%s); the final column is the last verified payload.",
			last.Iteration, evolvecore.HeaderOrNone(last.Execution))
	}
	if finalIndex >= 0 && cycles[finalIndex].Execution == evolvecore.ExecutionVerified {
		return fmt.Sprintf("The last attempted cycle (%d) checked in but did not replace the finding baseline; the final column is the finding baseline payload.",
			last.Iteration)
	}
	return fmt.Sprintf("The last attempted cycle (%d) did not count as a verified payload; the final column is the last verified payload.",
		last.Iteration)
}

func renderFindingObjective(b *strings.Builder, cycles []model.Cycle, finalIndex int) {
	if len(cycles) == 0 || finalIndex < 0 || finalIndex >= len(cycles) {
		return
	}
	first, last := cycles[0], cycles[finalIndex]
	before, after := evolvecore.CycleFindingCounts(&first), evolvecore.CycleFindingCounts(&last)
	executing := 0
	for i := range cycles {
		if cycles[i].Execution == evolvecore.ExecutionVerified {
			executing++
		}
	}
	fmt.Fprintf(b, "## Findings objective\n\n")
	fmt.Fprintf(b, "| Metric | Baseline | Final | Change |\n")
	fmt.Fprintf(b, "| --- | ---: | ---: | ---: |\n")
	fmt.Fprintf(b, "| High findings | %d | %d | %s |\n", before.High, after.High, signedChange(after.High-before.High))
	fmt.Fprintf(b, "| Detection high | %d | %d | %s |\n", before.DetectionHigh, after.DetectionHigh, signedChange(after.DetectionHigh-before.DetectionHigh))
	fmt.Fprintf(b, "| Hygiene high | %d | %d | %s |\n", before.HygieneHigh, after.HygieneHigh, signedChange(after.HygieneHigh-before.HygieneHigh))
	fmt.Fprintf(b, "| Detection medium | %d | %d | %s |\n", before.DetectionMedium, after.DetectionMedium, signedChange(after.DetectionMedium-before.DetectionMedium))
	fmt.Fprintf(b, "| Hygiene medium | %d | %d | %s |\n", before.HygieneMedium, after.HygieneMedium, signedChange(after.HygieneMedium-before.HygieneMedium))
	fmt.Fprintf(b, "| Static findings | %d | %d | %s |\n", before.Static, after.Static, signedChange(after.Static-before.Static))
	fmt.Fprintf(b, "| Stable findings | %d | %d | %s |\n", before.StableTotal, after.StableTotal, signedChange(after.StableTotal-before.StableTotal))
	fmt.Fprintf(b, "| Total findings | %d | %d | %s |\n", before.Total, after.Total, signedChange(after.Total-before.Total))
	verdictLabel := "Defender verdicts"
	if reportPlatform(cycles) == model.PlatformLinux {
		verdictLabel = "Falco verdicts"
	}
	fmt.Fprintf(b, "| %s | %d | %d | %s |\n", verdictLabel, first.Verdicts, last.Verdicts, signedChange(last.Verdicts-first.Verdicts))
	fmt.Fprintf(b, "\nExecuting cycles: %d/%d.", executing, len(cycles))
	if removed, added := deliveredDiff(cycleDelivered(first), cycleDelivered(last)); len(removed) > 0 || len(added) > 0 {
		fmt.Fprintf(b, "\n\n> **Counts are not comparable:** cycle 1 delivered `%s`; cycle %d delivered `%s`",
			strings.Join(cycleDelivered(first), ", "), last.Iteration, strings.Join(cycleDelivered(last), ", "))
		if len(removed) > 0 {
			fmt.Fprintf(b, " (removed `%s`)", strings.Join(removed, ", "))
		}
		if len(added) > 0 {
			fmt.Fprintf(b, " (added `%s`)", strings.Join(added, ", "))
		}
		fmt.Fprintf(b, ". Telemetry findings that vanished with a removed source were not observed, not evaded.\n")
	}
	if last.Execution != evolvecore.ExecutionVerified {
		fmt.Fprintf(b, " The final cycle did not execute, so its counts are not a detection result.")
	}
	var finalSummary evolvecore.CycleSummary
	if json.Unmarshal([]byte(last.Summary), &finalSummary) == nil && len(finalSummary.CoverageMissing) > 0 {
		fmt.Fprintf(b, " The final payload has incomplete coverage: %s; its counts are not a clean result.",
			model.ClipUTF8(sanitize.SanitizeOneLine(strings.Join(finalSummary.CoverageMissing, "; ")), 400))
	}
	if note := reportLastCycleNote(cycles, finalIndex); note != "" {
		fmt.Fprintf(b, " %s", note)
	}
	b.WriteString("\n\n")
}

type findingChange struct {
	Finding string
	Final   string
	Change  string
}

// reportFindingKey compares top-finding text across cycles without the
// severity prefix, which can change while the rule and indicator stay the
// same.
func reportFindingKey(text string) string {
	text = strings.ToLower(strings.TrimSpace(text))
	for _, prefix := range []string{"high ", "medium ", "low ", "info "} {
		text = strings.TrimSpace(strings.TrimPrefix(text, prefix))
	}
	return strings.Join(strings.Fields(text), " ")
}

func containsFindingKey(keys []string, key string) bool {
	for _, candidate := range keys {
		if candidate == key {
			return true
		}
	}
	return false
}

func cycleDelivered(cycle model.Cycle) []string {
	var summary evolvecore.CycleSummary
	if json.Unmarshal([]byte(cycle.Summary), &summary) != nil || summary.Telemetry == nil {
		return nil
	}
	return summary.Telemetry.Coverage.Delivered
}

func deliveredDiff(baseline, current []string) (removed, added []string) {
	before := evolvecore.StringSet(baseline)
	after := evolvecore.StringSet(current)
	for feature := range before {
		if !after[feature] {
			removed = append(removed, feature)
		}
	}
	for feature := range after {
		if !before[feature] {
			added = append(added, feature)
		}
	}
	sort.Strings(removed)
	sort.Strings(added)
	return removed, added
}

func telemetryFinding(text string) bool {
	return strings.Contains(text, "telemetry/")
}

func cycleReportEdits(cycles []model.Cycle, edits []model.EditRecord, index int) []model.EditRecord {
	if index < 0 || index >= len(cycles) {
		return nil
	}
	var summary evolvecore.CycleSummary
	if json.Unmarshal([]byte(cycles[index].Summary), &summary) == nil && len(summary.Edits) > 0 {
		return summary.Edits
	}
	var fallback []model.EditRecord
	for _, edit := range edits {
		if edit.Iteration == cycles[index].Iteration {
			fallback = append(fallback, edit)
		}
	}
	return fallback
}

// reportAttributableFinding reports whether a top-finding line can be tied to
// a source edit. Address-specific dynamic lines and lines without a stable
// rule are observations, not a rule the loop can patch.
func reportAttributableFinding(top string) bool {
	finding, ok := evolvecore.ParseMemoryFinding(top)
	return ok && finding.Rule != "" && !evolvecore.MemoryVolatileFinding(finding)
}

// reportCycleObservedFinding reports whether one cycle's stored findings can
// show whether this finding was reported. A blocked cycle still ran the static
// scanners and the EDR, so absence there is evidence for those findings; a
// dynamic finding needs a payload that actually ran.
func reportCycleObservedFinding(cycle model.Cycle, top string) bool {
	switch cycle.Execution {
	case evolvecore.ExecutionVerified, evolvecore.ExecutionBlocked:
		return true
	case evolvecore.ExecutionOffline:
		return false
	}
	return reportStaticOrEDRFinding(top)
}

func reportStaticOrEDRFinding(top string) bool {
	key := reportFindingKey(top)
	for _, prefix := range []string{
		"pe/", "elf/", "static/", "yara", "checkplz",
		"elastic/", "edr/", "defender/", "falco/",
	} {
		if strings.HasPrefix(key, prefix) {
			return true
		}
	}
	return false
}

// cycleArtifactChanges returns the factual container changes from the build
// log. The planner's note is a hypothesis, and it can name an edit that was
// reverted or neutralized later in the loop.
func cycleArtifactChanges(cycle model.Cycle) []string {
	if cycle.Execution == evolvecore.ExecutionOffline {
		return nil
	}
	var summary evolvecore.CycleSummary
	if json.Unmarshal([]byte(cycle.Summary), &summary) != nil {
		return nil
	}
	var out []string
	for _, line := range summary.BuildTail {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "pack:") {
			continue
		}
		out = append(out, model.ClipUTF8(sanitize.SanitizeOneLine(line), 220))
		if len(out) >= 3 {
			break
		}
	}
	return out
}

// artifactChangeDelta names what one cycle's build log added or removed
// relative to the artifact attempted before it. That delta is the verifiable
// change, not the planner's note and not a later edit that was reverted.
func artifactChangeDelta(cycles []model.Cycle, index int) (added, removed []string, previous int) {
	if index <= 0 || index >= len(cycles) {
		return nil, nil, 0
	}
	before := cycleArtifactChanges(cycles[index-1])
	after := cycleArtifactChanges(cycles[index])
	if len(before) == 0 || len(after) == 0 {
		return nil, nil, 0
	}
	beforeSet := map[string]struct{}{}
	for _, line := range before {
		beforeSet[artifactChangeKey(line)] = struct{}{}
	}
	afterSet := map[string]struct{}{}
	for _, line := range after {
		key := artifactChangeKey(line)
		afterSet[key] = struct{}{}
		if _, ok := beforeSet[key]; !ok {
			added = append(added, line)
		}
	}
	for _, line := range before {
		if _, ok := afterSet[artifactChangeKey(line)]; !ok {
			removed = append(removed, line)
		}
	}
	return added, removed, cycles[index-1].Iteration
}

// artifactChangeKey drops the size/count numbers that change when the agent
// is rotated, so a delta names the structural change (base64, overlay, .rsrc)
// rather than a new byte count for the same operation.
func artifactChangeKey(line string) string {
	lower := strings.ToLower(line)
	switch {
	case strings.Contains(lower, "base64-encoded"):
		return "base64"
	case strings.Contains(lower, "as overlay"):
		return "overlay"
	case strings.Contains(lower, ".rsrc identity"):
		return "rsrc"
	case strings.Contains(lower, "encrypted with"):
		return "encrypted"
	}
	return lower
}

func quoteCode(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		out = append(out, "`"+value+"`")
	}
	return out
}

func InlineCodeList(values []string) string {
	return strings.Join(quoteCode(values), ", ")
}

func editPaths(edits []model.EditRecord) []string {
	var out []string
	for _, edit := range edits {
		path := sanitize.SanitizeOneLine(EditPath(edit))
		if path != "" {
			out = analysis.AppendUnique(out, path)
		}
	}
	return out
}

// reportFindingChanges maps each baseline top finding to its final status and
// the first cycle where it was no longer reported. It deliberately says
// "not in final top findings" rather than "removed": the stored top-finding
// list is capped and the sandbox can vary between runs.
func reportFindingChanges(cycles []model.Cycle, finalIndex int, edits []model.EditRecord) ([]findingChange, []string) {
	if len(cycles) == 0 || finalIndex < 0 || finalIndex >= len(cycles) {
		return nil, nil
	}
	type cycleFindings struct {
		keys    []string
		summary evolvecore.CycleSummary
	}
	findings := make([]cycleFindings, len(cycles))
	for i := range cycles {
		var summary evolvecore.CycleSummary
		_ = json.Unmarshal([]byte(cycles[i].Summary), &summary)
		findings[i].summary = summary
		for _, top := range summary.TopFindings {
			if key := reportFindingKey(top); key != "" {
				findings[i].keys = append(findings[i].keys, key)
			}
		}
	}
	finalKeys := findings[finalIndex].keys
	baselineKeys := map[string]bool{}
	var changes []findingChange
	for _, top := range findings[0].summary.TopFindings {
		key := reportFindingKey(top)
		if key == "" || baselineKeys[key] {
			continue
		}
		if !reportAttributableFinding(top) {
			continue
		}
		baselineKeys[key] = true
		change := findingChange{Finding: sanitize.SanitizeOneLine(top), Final: "not in final top findings"}
		if containsFindingKey(finalKeys, key) {
			changes = append(changes, findingChange{
				Finding: sanitize.SanitizeOneLine(top),
				Final:   "still present",
				Change:  "No removal recorded; the finding is still in the final top findings.",
			})
			continue
		}
		firstAbsent := -1
		for i := 1; i < len(cycles); i++ {
			if !reportCycleObservedFinding(cycles[i], top) {
				continue
			}
			if !containsFindingKey(findings[i].keys, key) {
				firstAbsent = i
				break
			}
		}
		if firstAbsent < 0 || firstAbsent >= len(cycles) {
			change.Change = "No later cycle recorded the finding as absent."
			changes = append(changes, change)
			continue
		}
		cycle := cycles[firstAbsent]
		artifactChanges := cycleArtifactChanges(cycle)
		if telemetryFinding(top) {
			if removed, _ := deliveredDiff(cycleDelivered(cycles[0]), cycleDelivered(cycle)); len(removed) > 0 {
				change.Change = fmt.Sprintf("Not attributable: cycle %d was captured without `%s`; the telemetry finding was not observed.",
					cycle.Iteration, strings.Join(removed, ", "))
				changes = append(changes, change)
				continue
			}
		}
		if strings.Contains(key, "pe/entropy") && strings.Contains(strings.ToLower(strings.Join(artifactChanges, " ")), "overlay") {
			change.Change = fmt.Sprintf("Section entropy is no longer reported because the blob moved to a PE overlay in cycle %d; pe-info does not scan overlays, so this is an analyzer blind spot rather than a reduction in the blob's entropy.",
				cycle.Iteration)
			changes = append(changes, change)
			continue
		}
		parts := []string{fmt.Sprintf("First absent in cycle %d", cycle.Iteration)}
		added, removed, previous := artifactChangeDelta(cycles, firstAbsent)
		switch {
		case len(added)+len(removed) > 0:
			var delta []string
			if len(added) > 0 {
				delta = append(delta, "added "+strings.Join(quoteCode(added), ", "))
			}
			if len(removed) > 0 {
				delta = append(delta, "removed "+strings.Join(quoteCode(removed), ", "))
			}
			parts = append(parts, fmt.Sprintf("artifact delta vs cycle %d: %s", previous, strings.Join(delta, "; ")))
		case len(artifactChanges) > 0:
			parts = append(parts, "artifact log: "+strings.Join(quoteCode(artifactChanges), "; "))
		}
		cycleEdits := ModelEdits(cycleReportEdits(cycles, edits, firstAbsent))
		if files := editPaths(cycleEdits); len(files) == 0 {
			parts = append(parts, "no source edit recorded in that cycle")
		} else {
			parts = append(parts, "source edits: "+strings.Join(quoteCode(files), ", "))
		}
		change.Change = strings.Join(parts, "; ")
		changes = append(changes, change)
	}
	var newFinal []string
	for _, top := range findings[finalIndex].summary.TopFindings {
		key := reportFindingKey(top)
		if key != "" && !baselineKeys[key] {
			newFinal = append(newFinal, sanitize.SanitizeOneLine(top))
		}
	}
	return changes, newFinal
}

func markdownCell(text string) string {
	text = sanitize.SanitizeOneLine(text)
	text = strings.ReplaceAll(text, "|", "\\|")
	if text == "" {
		return "—"
	}
	return text
}

func renderFindingChangeMap(b *strings.Builder, cycles []model.Cycle, finalIndex int, edits []model.EditRecord) {
	fmt.Fprintf(b, "## Finding-to-change map\n\n")
	if len(cycles) == 0 || finalIndex < 0 || finalIndex >= len(cycles) {
		fmt.Fprintf(b, "No cycle completed, so no finding-to-change mapping exists.\n\n")
		return
	}
	changes, newFinal := reportFindingChanges(cycles, finalIndex, edits)
	if len(changes) == 0 {
		if len(newFinal) > 0 {
			fmt.Fprintf(b, "The baseline reported no top finding. The final cycle introduced: %s.\n\n",
				model.ClipUTF8(strings.Join(evolvecore.LimitStrings(newFinal, 4), "; "), 500))
		} else {
			fmt.Fprintf(b, "The baseline and final cycles reported no top finding, so no mapping exists.\n\n")
		}
		return
	}
	fmt.Fprintf(b, "| Baseline finding | Final status | First change / evidence |\n")
	fmt.Fprintf(b, "| --- | --- | --- |\n")
	for _, change := range changes {
		fmt.Fprintf(b, "| %s | %s | %s |\n",
			markdownCell(change.Finding), markdownCell(change.Final), markdownCell(change.Change))
	}
	b.WriteString("\n")
	if len(newFinal) > 0 {
		fmt.Fprintf(b, "New top findings in the final cycle (no baseline counterpart): %s.\n\n",
			model.ClipUTF8(strings.Join(evolvecore.LimitStrings(newFinal, 4), "; "), 500))
	}
	fmt.Fprintf(b, "> Top findings are capped at eight per cycle. A finding absent from the final top findings is not proof of removal; use the counts above and the saved feedback for the full picture.\n\n")
}

// renderVerifiedChanges lists what the final build log and the surviving
// source edits actually changed. The outcome paragraph is model prose and can
// credit an edit that was reverted or neutralized later in the loop.
func renderVerifiedChanges(b *strings.Builder, cycles []model.Cycle, finalIndex int, edits []model.EditRecord) {
	if len(cycles) == 0 || finalIndex < 0 || finalIndex >= len(cycles) {
		return
	}
	changes := cycleArtifactChanges(cycles[finalIndex])
	finalEdits := ModelEdits(cycleReportEdits(cycles, edits, finalIndex))
	if len(changes) == 0 && len(finalEdits) == 0 {
		return
	}
	b.WriteString("## Verified changes\n\n")
	b.WriteString("Read from the final build log and the non-reverted source edits. Where the model's outcome paragraph names a change that is not listed here, that change did not survive in the final artifact.\n\n")
	for _, change := range changes {
		fmt.Fprintf(b, "- Artifact: `%s`\n", change)
	}
	if files := editPaths(finalEdits); len(files) > 0 {
		fmt.Fprintf(b, "- Source edits: %s\n", strings.Join(quoteCode(files), ", "))
	}
	b.WriteString("\n")
}

// renderNarrativeCaveats names a mechanism the model summary claims but the
// final build log does not show. A reverted edit or a scrubbed build field is
// not part of the delivered artifact.
func renderNarrativeCaveats(b *strings.Builder, answer map[string]any, cycles []model.Cycle, finalIndex int) {
	if len(cycles) == 0 || finalIndex < 0 || finalIndex >= len(cycles) {
		return
	}
	text := strings.ToLower(AnswerString(answer, "summary"))
	if text == "" {
		return
	}
	artifact := strings.ToLower(strings.Join(cycleArtifactChanges(cycles[finalIndex]), " "))
	var caveats []string
	if strings.Contains(text, "overlay") && !strings.Contains(artifact, "overlay") {
		caveats = append(caveats, "the model outcome mentions an overlay, but the final build log has no overlay; that change did not survive")
	}
	if strings.Contains(text, "timestamp") && !strings.Contains(artifact, "timestamp") {
		caveats = append(caveats, "the model outcome mentions a timestamp, but the final build log does not verify that the artifact kept it")
	}
	var final evolvecore.CycleSummary
	_ = json.Unmarshal([]byte(cycles[finalIndex].Summary), &final)
	if strings.Contains(text, "score") && final.MLScore <= 0 && !topFindingsContain(final.TopFindings, "malware-prevention") {
		caveats = append(caveats, "the final trace has no malware-prevention verdict or classifier score; the absence of a verdict is not a score of zero")
	}
	if len(caveats) > 0 {
		fmt.Fprintf(b, "> %s.\n\n", strings.Join(caveats, "; "))
	}
}

type reportSourceRow struct {
	Label             string
	High, Medium, Low int
	Rows              int
	Rules             []string
}

type reportSourcePair struct {
	Label    string
	Baseline reportSourceRow
	Final    reportSourceRow
}

// renderFindingSources separates the EDR result from LitterBox scanner rows.
// The raw finding count mixes Elastic alerts, static string matches, and
// analyzer summary bookkeeping, so a count increase can look like a detection
// increase when no EDR verdict changed.
func renderFindingSources(b *strings.Builder, cycles []model.Cycle, finalIndex int, compact bool) {
	if len(cycles) == 0 || finalIndex < 0 || finalIndex >= len(cycles) {
		return
	}
	var firstSummary, finalSummary evolvecore.CycleSummary
	if json.Unmarshal([]byte(cycles[0].Summary), &firstSummary) != nil {
		return
	}
	if json.Unmarshal([]byte(cycles[finalIndex].Summary), &finalSummary) != nil {
		return
	}
	pairs := mergeSourceRows(reportSourceRows(firstSummary), reportSourceRows(finalSummary))
	if len(pairs) == 0 {
		return
	}
	fmt.Fprintf(b, "\n## Findings by source\n\n")
	if compact {
		fmt.Fprintf(b, "| Source | Baseline | Final |\n| --- | --- | --- |\n")
		for _, pair := range pairs {
			fmt.Fprintf(b, "| %s | %s | %s |\n", markdownCell(pair.Label),
				markdownCell(reportSourceCell(pair.Baseline)), markdownCell(reportSourceCell(pair.Final)))
		}
		b.WriteString("\n")
	} else {
		fmt.Fprintf(b, "| Source | Baseline | Final | Rules |\n| --- | --- | --- | --- |\n")
		for _, pair := range pairs {
			var rules []string
			for _, rule := range pair.Baseline.Rules {
				rules = analysis.AppendUnique(rules, rule)
			}
			for _, rule := range pair.Final.Rules {
				rules = analysis.AppendUnique(rules, rule)
			}
			fmt.Fprintf(b, "| %s | %s | %s | %s |\n", markdownCell(pair.Label),
				markdownCell(reportSourceCell(pair.Baseline)), markdownCell(reportSourceCell(pair.Final)),
				markdownCell(strings.Join(rules, ", ")))
		}
		b.WriteString("\n")
	}
	b.WriteString("Detection-class rows are EDR/dynamic results. Static-stage rows are LitterBox analyzers; `stringnalyzer` strings change with every build and are not EDR detections.\n\n")
	if cycleSummaryDetectionRows(finalSummary) == len(finalSummary.TopFindings) {
		if rule := sharedTopFindingPrefix(finalSummary.TopFindings); rule != "" {
			fmt.Fprintf(b, "The final detection rows are one rule (`%s`) expanded per alert field, not separate detections.\n\n", rule)
			if strings.Contains(strings.ToLower(rule), analysis.ElasticHarnessCleanupRule) {
				b.WriteString("The current parser marks this sandbox-cleanup rule as baseline and excludes it from detection counts.\n\n")
			}
		}
	}
	if finalSummary.HighFindings > finalSummary.DetectionHigh {
		b.WriteString("The difference between total high findings and detection high is static-scanner or analyzer context, not another EDR detection.\n\n")
	}
	if topFindingsContain(firstSummary.TopFindings, "malware-prevention") &&
		!topFindingsContain(finalSummary.TopFindings, "malware-prevention") {
		b.WriteString("No `malware-prevention` whole-file classifier finding remains in the final top findings.\n\n")
	}
}

func reportSourceRows(summary evolvecore.CycleSummary) []reportSourceRow {
	if len(summary.Sources) > 0 {
		grouped := map[string]*reportSourceRow{}
		for _, source := range summary.Sources {
			label := reportSourceLabel(source)
			row := grouped[label]
			if row == nil {
				row = &reportSourceRow{Label: label}
				grouped[label] = row
			}
			row.High += source.High
			row.Medium += source.Medium
			row.Low += source.Low
			row.Rows += source.High + source.Medium + source.Low
			for _, rule := range source.Rules {
				row.Rules = analysis.AppendUnique(row.Rules, rule)
			}
		}
		out := make([]reportSourceRow, 0, len(grouped))
		for _, row := range grouped {
			out = append(out, *row)
		}
		sort.SliceStable(out, func(i, j int) bool { return out[i].Label < out[j].Label })
		return out
	}
	var out []reportSourceRow
	detectionRows := cycleSummaryDetectionRows(summary)
	if detectionRows > 0 {
		out = append(out, reportSourceRow{
			Label: "EDR / dynamic detection",
			High:  summary.DetectionHigh, Medium: summary.DetectionMedium,
			Rows: detectionRows,
		})
	}
	if summary.StaticFindings > 0 {
		out = append(out, reportSourceRow{
			Label: "LitterBox static stage",
			High:  summary.HygieneHigh, Medium: summary.HygieneMedium,
			Rows: summary.StaticFindings,
		})
	}
	if other := summary.Findings - detectionRows - summary.StaticFindings; other > 0 {
		out = append(out, reportSourceRow{Label: "Telemetry / other", Rows: other})
	}
	return out
}

// detectionRows is the detection-class count the stored summary can back.
// Older summaries only carry high and medium detection counts.
func cycleSummaryDetectionRows(s evolvecore.CycleSummary) int {
	return s.DetectionHigh + s.DetectionMedium
}

func reportSourceLabel(source evolvecore.FindingSourceCounts) string {
	if source.Class == "context" && (source.Stage == string(model.StageEDR) || source.Stage == string(model.StageDynamic)) {
		return "EDR / dynamic baseline"
	}
	switch source.Stage {
	case string(model.StageEDR), string(model.StageDynamic):
		return "EDR / dynamic detection"
	case string(model.StageStatic):
		return "LitterBox static stage"
	case string(model.StageTelemetry):
		return "Telemetry / other"
	}
	if source.Stage != "" {
		return source.Stage
	}
	return "Unclassified"
}

func mergeSourceRows(first, final []reportSourceRow) []reportSourcePair {
	byLabel := map[string]*reportSourcePair{}
	for _, row := range first {
		pair := byLabel[row.Label]
		if pair == nil {
			pair = &reportSourcePair{Label: row.Label}
			byLabel[row.Label] = pair
		}
		pair.Baseline = row
	}
	for _, row := range final {
		pair := byLabel[row.Label]
		if pair == nil {
			pair = &reportSourcePair{Label: row.Label}
			byLabel[row.Label] = pair
		}
		pair.Final = row
	}
	out := make([]reportSourcePair, 0, len(byLabel))
	for _, pair := range byLabel {
		out = append(out, *pair)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Label < out[j].Label })
	return out
}

func reportSourceCell(row reportSourceRow) string {
	if row.Rows == 0 && row.High == 0 && row.Medium == 0 && row.Low == 0 {
		return "—"
	}
	var parts []string
	if row.High > 0 {
		parts = append(parts, fmt.Sprintf("%d high", row.High))
	}
	if row.Medium > 0 {
		parts = append(parts, fmt.Sprintf("%d medium", row.Medium))
	}
	if row.Low > 0 {
		parts = append(parts, fmt.Sprintf("%d low", row.Low))
	}
	if len(parts) == 0 {
		return fmt.Sprintf("%d rows", row.Rows)
	}
	return fmt.Sprintf("%d rows (%s)", row.Rows, strings.Join(parts, ", "))
}

func topFindingsContain(findings []string, needle string) bool {
	needle = strings.ToLower(needle)
	for _, finding := range findings {
		if strings.Contains(strings.ToLower(finding), needle) {
			return true
		}
	}
	return false
}

func sharedTopFindingPrefix(findings []string) string {
	prefix := ""
	for i, finding := range findings {
		body := reportFindingBody(finding)
		if body == "" {
			return ""
		}
		if i == 0 {
			prefix = body
			continue
		}
		prefix = commonPrefixFold(prefix, body)
	}
	prefix = strings.TrimSpace(prefix)
	if len(prefix) < 12 {
		return ""
	}
	return prefix
}

func reportFindingBody(text string) string {
	text = strings.TrimSpace(text)
	lower := strings.ToLower(text)
	for _, prefix := range []string{"high ", "medium ", "low ", "info "} {
		if strings.HasPrefix(lower, prefix) {
			return strings.TrimSpace(text[len(prefix):])
		}
	}
	return text
}

func commonPrefixFold(a, b string) string {
	la, lb := strings.ToLower(a), strings.ToLower(b)
	limit := len(la)
	if len(lb) < limit {
		limit = len(lb)
	}
	for i := range limit {
		if la[i] != lb[i] {
			return a[:i]
		}
	}
	return a[:limit]
}

func signedChange(delta int) string {
	if delta > 0 {
		return fmt.Sprintf("+%d", delta)
	}
	return fmt.Sprintf("%d", delta)
}

// RenderModelUsage shows where the model budget went. Rates are optional; a
// report without rates still gives the exact token counts.
func RenderModelUsage(b *strings.Builder, answer map[string]any) {
	usage, ok := TokenUsageFromAnswer(answer)
	if !ok {
		return
	}
	fmt.Fprintf(b, "## Model usage\n\n")
	if !usage.PricingConfigured {
		fmt.Fprintf(b, "Cost rates were not configured; token counts are exact and the cost column is omitted. Pass `--input-price`, `--output-price`, `--cache-read-price`, and `--cache-write-price` in USD per million tokens to estimate cost.\n\n")
	}
	fmt.Fprintf(b, "| Role | Input | Output | Cache read | Cache write | Cost |\n")
	fmt.Fprintf(b, "| --- | ---: | ---: | ---: | ---: | ---: |\n")
	for _, role := range usage.Roles {
		cost := "—"
		if usage.PricingConfigured {
			cost = detusage.FormatUSD(role.CostUSD)
		}
		fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %s |\n",
			sanitize.SanitizeOneLine(role.Role), detusage.FormatTokenCount(role.Input), detusage.FormatTokenCount(role.Output),
			detusage.FormatTokenCount(role.CacheRead), detusage.FormatTokenCount(role.CacheWrite), cost)
	}
	totalCost := "—"
	if usage.PricingConfigured {
		totalCost = detusage.FormatUSD(usage.CostUSD)
	}
	fmt.Fprintf(b, "| **total** | **%s** | **%s** | **%s** | **%s** | **%s** |\n\n",
		detusage.FormatTokenCount(usage.Input), detusage.FormatTokenCount(usage.Output),
		detusage.FormatTokenCount(usage.CacheRead), detusage.FormatTokenCount(usage.CacheWrite), totalCost)
}

// TokenUsageFromAnswer accepts the live struct and the JSON-decoded map that a
// persisted loop report carries.
func TokenUsageFromAnswer(answer map[string]any) (detusage.Usage, bool) {
	raw, ok := answer["token_usage"]
	if !ok {
		return detusage.Usage{}, false
	}
	if usage, ok := raw.(detusage.Usage); ok {
		return usage, true
	}
	body, err := json.Marshal(raw)
	if err != nil {
		return detusage.Usage{}, false
	}
	var usage detusage.Usage
	if json.Unmarshal(body, &usage) != nil {
		return detusage.Usage{}, false
	}
	return usage, true
}

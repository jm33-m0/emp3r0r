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
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/telemetry"

	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
)

// RenderLoopSummary returns a compact Markdown summary for a loop that ended
// before completing any round. Loops with rounds render via roundsSummaryBody.
func RenderLoopSummary(answer map[string]any, edits []model.EditRecord) string {
	edits = ModelEdits(edits)
	var b strings.Builder
	fmt.Fprintf(&b, "# Detection loop `%s`\n\n", AnswerString(answer, "loop_id"))
	if mechanism := AnswerString(answer, "mechanism"); mechanism != "" {
		fmt.Fprintf(&b, "**Model-reported mechanism (unverified):** `%s`\n\n", sanitize.SanitizeOneLine(mechanism))
	}
	summary := AnswerString(answer, "summary")
	if summary == "" {
		summary = "The agent did not return a final summary."
	}
	fmt.Fprintf(&b, "**Outcome (model-reported):** %s\n\n", ClipProse(summary, 700))
	RenderRuntimeValidation(&b, answer)
	if usage, ok := TokenUsageFromAnswer(answer); ok {
		fmt.Fprintf(&b, "| Run | Value |\n| --- | --- |\n")
		fmt.Fprintf(&b, "| Tokens | %s in / %s out |\n", model.FormatTokenCount(usage.Input), model.FormatTokenCount(usage.Output))
		fmt.Fprintf(&b, "| Estimated cost | %s |\n\n", model.CostLabel(usage))
	}
	for i, edit := range edits {
		if i >= 4 {
			break
		}
		fmt.Fprintf(&b, "- Applied edit: `%s`: %s\n", sanitize.SanitizeOneLine(EditPath(edit)), ClipProse(sanitize.SanitizeOneLine(edit.Reason), 160))
	}
	RenderGitHistory(&b, answer)
	writeResiduals(&b, answer, 5, 180)
	return b.String()
}

// RenderLoopReport turns a loop's final JSON answer and edits into a Markdown
// fallback report when no rounds were persisted.
func RenderLoopReport(answer map[string]any, edits []model.EditRecord) string {
	edits = ModelEdits(edits)
	var b strings.Builder
	fmt.Fprintf(&b, "# Detection loop `%s`\n\n", AnswerString(answer, "loop_id"))
	summary := AnswerString(answer, "summary")
	if summary == "" {
		summary = "The agent did not return a final summary."
	}
	fmt.Fprintf(&b, "## Outcome (model-reported)\n\n%s\n\n", summary)
	RenderRuntimeValidation(&b, answer)
	if parseErr := AnswerString(answer, "parse_error"); parseErr != "" {
		fmt.Fprintf(&b, "> The agent's final text was not the requested JSON object: %s\n\n", parseErr)
	}
	if len(edits) > 0 {
		b.WriteString("## Source edits\n\n")
		for _, edit := range edits {
			fmt.Fprintf(&b, "- `%s`: %s\n", sanitize.SanitizeOneLine(EditPath(edit)), ClipProse(sanitize.SanitizeOneLine(edit.Reason), 220))
		}
		b.WriteString("\n")
	}
	RenderGitHistory(&b, answer)
	RenderModelUsage(&b, answer)
	writeResiduals(&b, answer, 8, 220)
	return b.String()
}

func writeResiduals(b *strings.Builder, answer map[string]any, limit, clipLen int) {
	residual := AnswerStrings(answer, "residual")
	if len(residual) == 0 {
		return
	}
	fmt.Fprintf(b, "\n## Residuals\n\n")
	for i, item := range residual {
		if i >= limit {
			fmt.Fprintf(b, "- and %d more\n", len(residual)-i)
			break
		}
		fmt.Fprintf(b, "- %s\n", ClipProse(item, clipLen))
	}
	b.WriteString("\n")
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

// ClipProse shortens a summary without cutting a word in half.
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

// LoopReportStore is the persisted loop data LoopReport needs.
type LoopReportStore interface {
	SQL() *sql.DB
	LoopEdits(ctx context.Context, loopID string) ([]model.EditRecord, error)
}

// LoopReport returns the persisted Markdown report for one loop. If a row has
// no rendered report yet, it renders and stores one from the answer and edits.
func LoopReport(ctx context.Context, t LoopReportStore, loopID string) (string, error) {
	var answerRaw, rendered string
	err := t.SQL().QueryRowContext(ctx,
		`SELECT answer, report FROM loop_results WHERE loop_id = ?`, loopID).
		Scan(&answerRaw, &rendered)
	if errors.Is(err, sql.ErrNoRows) {
		answerRaw, rendered = "{}", ""
	} else if err != nil {
		return "", fmt.Errorf("loop %q: %w", loopID, err)
	}
	if strings.TrimSpace(rendered) != "" {
		return rendered, nil
	}
	var answer map[string]any
	_ = json.Unmarshal([]byte(answerRaw), &answer)
	if answer == nil {
		answer = map[string]any{}
	}
	edits, err := t.LoopEdits(ctx, loopID)
	if err != nil {
		return "", err
	}
	rendered = RenderLoopReport(answer, edits)
	if _, err := t.SQL().ExecContext(ctx,
		`UPDATE loop_results SET report = ? WHERE loop_id = ?`, rendered, loopID); err != nil {
		return rendered, err
	}
	return rendered, nil
}

func EditPath(edit model.EditRecord) string {
	if strings.TrimSpace(edit.Module) == "" {
		return edit.File
	}
	return edit.Module + "/" + edit.File
}

func InlineCodeList(values []string) string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		out = append(out, "`"+value+"`")
	}
	return strings.Join(out, ", ")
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

// RenderModelUsage shows where the model budget went.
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
			cost = model.FormatUSD(role.CostUSD)
		}
		fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %s |\n",
			sanitize.SanitizeOneLine(role.Role), model.FormatTokenCount(role.Input), model.FormatTokenCount(role.Output),
			model.FormatTokenCount(role.CacheRead), model.FormatTokenCount(role.CacheWrite), cost)
	}
	totalCost := "—"
	if usage.PricingConfigured {
		totalCost = model.FormatUSD(usage.CostUSD)
	}
	fmt.Fprintf(b, "| **total** | **%s** | **%s** | **%s** | **%s** | **%s** |\n\n",
		model.FormatTokenCount(usage.Input), model.FormatTokenCount(usage.Output),
		model.FormatTokenCount(usage.CacheRead), model.FormatTokenCount(usage.CacheWrite), totalCost)
}

// TokenUsageFromAnswer accepts the live struct and the JSON-decoded map that a
// persisted loop report carries.
func TokenUsageFromAnswer(answer map[string]any) (model.Usage, bool) {
	raw, ok := answer["token_usage"]
	if !ok {
		return model.Usage{}, false
	}
	if usage, ok := raw.(model.Usage); ok {
		return usage, true
	}
	body, err := json.Marshal(raw)
	if err != nil {
		return model.Usage{}, false
	}
	var usage model.Usage
	if json.Unmarshal(body, &usage) != nil {
		return model.Usage{}, false
	}
	return usage, true
}

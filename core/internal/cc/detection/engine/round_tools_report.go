package engine

import (
	"context"
	"fmt"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/pathutil"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/report"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
)

// roundReportLoopID names the loop the report belongs to.
func roundReportLoopID(answer map[string]any, fallback string) string {
	loopID := report.AnswerString(answer, "loop_id")
	if loopID == "" {
		loopID = fallback
	}
	return loopID
}

// writeRoundReportOutcome writes the report title and the model-reported
// outcome, including the parse error when the answer was not JSON.
func writeRoundReportOutcome(b *strings.Builder, answer map[string]any, loopID string) {
	fmt.Fprintf(b, "# Detection loop `%s`\n\n", loopID)

	summary := report.AnswerString(answer, "summary")
	if summary == "" {
		summary = "The agent did not return a final summary."
	}
	fmt.Fprintf(b, "## Outcome (model-reported)\n\n%s\n\n", summary)
	if parseErr := report.AnswerString(answer, "parse_error"); parseErr != "" {
		fmt.Fprintf(b, "> The agent's final text was not the requested JSON object: %s\n\n", parseErr)
	}
}

// writeRoundReportChampion names the retained commit and its measured state.
func writeRoundReportChampion(b *strings.Builder, champion model.ChampionState, valid bool) {
	if !valid {
		return
	}
	fmt.Fprintf(b, "**Champion:** `%s`, %s, execution %s, detection high %s, traits: %s.\n\n",
		pathutil.ShortSHA(champion.CommitSHA), championScoreLabel(champion),
		evolvecore.HeaderOrNone(champion.Execution), yesNoLabel(champion.High),
		evolvecore.HeaderOrNone(strings.Join(champion.Traits, ", ")))
	if len(champion.Findings) > 0 {
		b.WriteString("Champion findings:\n\n")
		for _, finding := range evolvecore.LimitStrings(champion.Findings, 6) {
			fmt.Fprintf(b, "- %s\n", analysis.Clip(sanitize.SanitizeOneLine(finding), 240))
		}
		b.WriteString("\n")
	}
}

// loadRoundResults decodes every persisted round that can still be read.
func (e *evolver) loadRoundResults(ctx context.Context, rounds []model.RoundRecord) []model.RoundResult {
	loaded := make([]model.RoundResult, 0, len(rounds))
	for _, round := range rounds {
		result, err := e.db.LoadRound(ctx, e.roundLoopID(), round.Round)
		if err != nil {
			continue
		}
		loaded = append(loaded, result)
	}
	return loaded
}

func writeRoundReportRoundsTable(b *strings.Builder, rounds []model.RoundRecord) {
	b.WriteString("## Rounds\n\n")
	b.WriteString("| Round | Verdict | Champion candidate | Decision |\n| ---: | --- | ---: | --- |\n")
	for _, round := range rounds {
		champ := "—"
		if round.ChampionCandidate > 0 {
			champ = fmt.Sprintf("%d", round.ChampionCandidate)
		}
		fmt.Fprintf(b, "| %d | %s | %s | %s |\n", round.Round, evolvecore.HeaderOrNone(round.Verdict), champ,
			analysis.Clip(sanitize.SanitizeOneLine(round.Decision), 200))
	}
	b.WriteString("\n")
}

// writeRoundReportCandidatesTable renders every measured candidate and collects
// the per-candidate finding lines shown below the table.
func (e *evolver) writeRoundReportCandidatesTable(ctx context.Context, b *strings.Builder, loadedRounds []model.RoundResult) (total, verified int, findingLines []string) {
	b.WriteString("## Candidates\n\n")
	b.WriteString("| Round | Candidate | Traits | Score | Mem | Verdict | Execution | Runtime | Verified | High | Findings | Coverage |\n")
	b.WriteString("| ---: | --- | --- | --- | --- | --- | --- | --- | --- | --- | ---: | --- |\n")
	for _, result := range loadedRounds {
		for _, candidate := range result.Candidates {
			total++
			if candidate.Verified {
				verified++
			}
			score := "unmeasured"
			if candidate.Summary.N > 0 {
				score = fmt.Sprintf("%.3f", candidate.Summary.Median)
			}
			mem := "—"
			if candidate.MemoryScore > 0 {
				mem = fmt.Sprintf("%.3f", candidate.MemoryScore)
			}
			runtimeLabel := evolvecore.HeaderOrNone(candidate.RuntimeSummary)
			evaluations, _ := e.db.Evaluations(ctx, candidate.Candidate.ID)
			var coverage *model.TelemetryCoverage
			if len(evaluations) > 0 {
				coverage = evaluations[len(evaluations)-1].Coverage
			}
			fmt.Fprintf(b, "| %d | %s | %s | %s | %s | %s | %s | %s | %s | %s | %d | %s |\n",
				result.Round, evolvecore.HeaderOrNone(candidate.Candidate.Name),
				evolvecore.HeaderOrNone(strings.Join(candidate.Candidate.TraitNames, "+")),
				score, mem, evolvecore.HeaderOrNone(string(candidate.Verdict)), evolvecore.HeaderOrNone(candidate.Execution),
				runtimeLabel, yesNoLabel(candidate.Verified), yesNoLabel(candidate.DetectionHigh),
				len(candidate.Findings), coverageLabel(coverage))
			if len(candidate.Findings) > 0 {
				findingLines = append(findingLines, fmt.Sprintf("- `%s` (round %d): %s",
					evolvecore.HeaderOrNone(candidate.Candidate.Name), result.Round,
					analysis.Clip(strings.Join(evolvecore.LimitStrings(candidate.Findings, 4), "; "), 600)))
			}
		}
	}
	b.WriteString("\n")
	return total, verified, findingLines
}

func writeRoundReportFindingLines(b *strings.Builder, findingLines []string, total, verified int) {
	b.WriteString("Finding columns list only the analyzers that ran. When coverage is incomplete or no memory scanner is delivered, a zero count is a coverage gap, not a clean result.\n\n")
	if len(findingLines) > 0 {
		b.WriteString("Findings per candidate:\n\n")
		for _, line := range findingLines {
			b.WriteString(line + "\n")
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(b, "Measured candidates: %d; verified executions: %d.\n\n", total, verified)
}

func writeRoundReportTraits(b *strings.Builder, traits []model.Trait) {
	if len(traits) == 0 {
		return
	}
	b.WriteString("## Traits\n\n")
	for _, trait := range traits {
		note := ""
		if strings.TrimSpace(trait.Note) != "" {
			note = " — " + analysis.Clip(sanitize.SanitizeOneLine(trait.Note), 200)
		}
		fmt.Fprintf(b, "- `%s` (%s, %s): %s, commit `%s`%s\n",
			trait.Name, evolvecore.HeaderOrNone(trait.Kind), evolvecore.HeaderOrNone(trait.EffectClass),
			evolvecore.HeaderOrNone(trait.Status), pathutil.ShortSHA(trait.CommitSHA), note)
	}
	b.WriteString("\n")
}

func writeRoundReportResiduals(b *strings.Builder, answer map[string]any) {
	residual := report.AnswerStrings(answer, "residual")
	if len(residual) == 0 {
		return
	}
	b.WriteString("## Residuals\n\n")
	for _, item := range evolvecore.LimitStrings(residual, 6) {
		fmt.Fprintf(b, "- %s\n", report.ClipProse(item, 220))
	}
	b.WriteString("\n")
}

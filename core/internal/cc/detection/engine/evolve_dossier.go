package engine

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/report"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
)

// dossier is the compact state carried into a fresh agent session. It spans
// attempts so a restart sees the logical loop's history, not just its own
// baseline.
func (e *evolver) dossier() string {
	if hash := e.computeSourceTreeHash(); hash != "" {
		e.sourceTreeHash = hash
	}
	var b strings.Builder
	e.dossierWriteAttempt(&b)
	e.dossierWritePriorAnswer(&b)
	e.dossierWritePendingEdits(&b)
	e.dossierWriteEnvironment(&b)
	e.dossierWriteCycles(&b)
	e.dossierWriteLastAnswer(&b)
	return b.String()
}

func (e *evolver) dossierWriteAttempt(b *strings.Builder) {
	fmt.Fprintf(b, "- logical loop: %s; attempt %d (%s)\n", e.baseLoopID, e.attempt, evolvecore.AttemptLabel(e.attempt))
	fmt.Fprintf(b, "- rounds used: %d of %d global; %d in this attempt\n", e.usedRounds(), e.cfg.Iterations, e.iteration())
	if e.globalUsed > 0 {
		fmt.Fprintf(b, "- prior attempts used %d rounds before this attempt\n", e.globalUsed)
	}
	if e.sourceTreeHash != "" {
		fmt.Fprintf(b, "- source tree: %s\n", e.sourceTreeHash)
	}
	priorHash := report.AnswerString(e.priorAnswer, "source_tree_hash")
	if priorHash == "" {
		priorHash = e.priorSourceHash
	}
	if priorHash != "" && priorHash != e.sourceTreeHash {
		fmt.Fprintf(b, "- prior attempt source tree: %s\n", priorHash)
	}
	if e.priorLastGood != nil {
		fmt.Fprintf(b, "- last executing payload from a prior attempt: %s\n", evolvecore.LastGoodRef(e.priorLastGood))
	}
}

func (e *evolver) dossierWritePriorAnswer(b *strings.Builder) {
	if len(e.priorAnswer) == 0 {
		return
	}
	if summary := report.AnswerString(e.priorAnswer, "summary"); summary != "" {
		fmt.Fprintf(b, "- prior attempt summary: %s\n", analysis.Clip(sanitize.SanitizeOneLine(summary), 600))
	}
	if residual, ok := e.priorAnswer["residual"]; ok {
		fmt.Fprintf(b, "- prior attempt residuals: %s\n", analysis.Clip(fmt.Sprintf("%v", residual), 600))
	}
	if verifyErr := report.AnswerString(e.priorAnswer, "payload_verification_error"); verifyErr != "" {
		fmt.Fprintf(b, "- prior attempt verification error: %s\n", analysis.Clip(sanitize.SanitizeOneLine(verifyErr), 400))
	}
}

func (e *evolver) dossierWritePendingEdits(b *strings.Builder) {
	for _, line := range e.pendingEditLines(6) {
		fmt.Fprintf(b, "- %s\n", line)
	}
}

func (e *evolver) dossierWriteEnvironment(b *strings.Builder) {
	fmt.Fprintf(b, "- active shellcode: %s\n", e.shellcode)
	fmt.Fprintf(b, "- active shellcode producer: %s\n", evolvecore.HeaderOrNone(e.activeProducer))
	fmt.Fprintf(b, "- build options: %s\n", evolvecore.FormatBuildOptions(e.buildOptionsSnapshot()))
	if producer := strings.TrimSpace(e.activeProducer); producer != "" {
		fmt.Fprintf(b, "- producer options (%s): %s\n", producer, evolvecore.FormatBuildOptions(e.activeProducerOptions()))
	}
	if backlog := e.hygieneLines(); len(backlog) > 0 {
		fmt.Fprintf(b, "- static hygiene backlog: %s\n", strings.Join(backlog, " | "))
	}
	if names := e.producerNames(); len(names) > 0 {
		fmt.Fprintf(b, "- producers: %s\n", strings.Join(names, ", "))
	}
	fmt.Fprintf(b, "- editable roots: %s\n", e.roots.Describe())
}

func (e *evolver) dossierWriteCycles(b *strings.Builder) {
	for _, cycle := range e.recentCycles(8) {
		e.dossierWriteCycle(b, cycle)
	}
}

func (e *evolver) dossierWriteCycle(b *strings.Builder, cycle model.Cycle) {
	var summary cycleSummary
	_ = json.Unmarshal([]byte(cycle.Summary), &summary)
	files := make([]string, 0, len(summary.Edits))
	for _, edit := range summary.Edits {
		files = append(files, edit.Module+"/"+edit.File)
	}
	attempt := cycle.Attempt
	if attempt < 1 {
		attempt = model.LogicalAttempt(e.baseLoopID, cycle.LoopID)
	}
	global := cycle.GlobalIteration
	if global < 1 {
		global = e.globalUsed + cycle.Iteration
	}
	fmt.Fprintf(b, "- attempt %d cycle %d (global %d): mechanism=%s technique=%s findings=%d high=%d medium=%d static=%d verdicts=%d execution=%s network=%d shellcode=%s files=%s\n",
		attempt, cycle.Iteration, global, evolvecore.HeaderOrNone(summary.Mechanism), evolvecore.HeaderOrNone(summary.Technique),
		cycle.Findings, summary.HighFindings, summary.MediumFindings, summary.StaticFindings, cycle.Verdicts,
		evolvecore.HeaderOrNone(summary.Execution), summary.NetworkEvents,
		evolvecore.HeaderOrNone(filepath.Base(summary.Shellcode)), evolvecore.JoinOrNone(files))
	e.dossierWriteCycleBuild(b, summary)
	e.dossierWriteCycleCoverage(b, summary)
	e.dossierWriteCycleRecovery(b, summary)
	e.dossierWriteCycleNotes(b, summary)
	e.dossierWriteCycleEdits(b, summary)
	e.dossierWriteCycleFindings(b, summary)
}

func (e *evolver) dossierWriteCycleBuild(b *strings.Builder, summary cycleSummary) {
	if len(summary.BuildOptions) == 0 && len(summary.ProducerOptions) == 0 {
		return
	}
	fmt.Fprintf(b, "  build: %s; producer %s: %s\n",
		evolvecore.FormatBuildOptions(summary.BuildOptions), evolvecore.HeaderOrNone(summary.Producer),
		evolvecore.FormatBuildOptions(summary.ProducerOptions))
}

func (e *evolver) dossierWriteCycleCoverage(b *strings.Builder, summary cycleSummary) {
	if len(summary.CoverageMissing) == 0 {
		return
	}
	fmt.Fprintf(b, "  coverage: missing %s\n", analysis.Clip(strings.Join(summary.CoverageMissing, "; "), 400))
}

func (e *evolver) dossierWriteCycleRecovery(b *strings.Builder, summary cycleSummary) {
	if summary.RecoveredBy == "" {
		return
	}
	fmt.Fprintf(b, "  recovered_by=%s cause=%s\n", summary.RecoveredBy, analysis.Clip(sanitize.SanitizeOneLine(summary.DebuggerCause), 240))
}

func (e *evolver) dossierWriteCycleNotes(b *strings.Builder, summary cycleSummary) {
	if strings.TrimSpace(summary.Note) != "" {
		fmt.Fprintf(b, "  tested: %s\n", analysis.Clip(sanitize.SanitizeOneLine(summary.Note), 240))
	}
	if strings.TrimSpace(summary.Prediction) != "" {
		fmt.Fprintf(b, "  predicted: %s -> %s\n", analysis.Clip(sanitize.SanitizeOneLine(summary.Prediction), 240), evolvecore.HeaderOrNone(summary.PredictionResult))
	}
}

func (e *evolver) dossierWriteCycleEdits(b *strings.Builder, summary cycleSummary) {
	for i, edit := range summary.Edits {
		if i >= 2 {
			break
		}
		fmt.Fprintf(b, "  edit: %s/%s — %s\n", edit.Module, edit.File, analysis.Clip(sanitize.SanitizeOneLine(edit.Reason), 220))
	}
}

func (e *evolver) dossierWriteCycleFindings(b *strings.Builder, summary cycleSummary) {
	if len(summary.TopFindings) > 0 {
		fmt.Fprintf(b, "  top: %s\n", strings.Join(evolvecore.LimitStrings(summary.TopFindings, 4), " | "))
	}
	if len(summary.EffectiveBuild) > 0 {
		fmt.Fprintf(b, "  built: %s\n", evolvecore.FormatBuildOptions(summary.EffectiveBuild))
	}
	if len(summary.Regions) > 0 {
		fmt.Fprintf(b, "  regions: %s\n", strings.Join(summary.Regions, "; "))
	}
	if len(summary.Evidence) > 0 {
		fmt.Fprintf(b, "  evidence: %s\n", strings.Join(evolvecore.LimitStrings(summary.Evidence, 6), "; "))
	}
	if len(summary.ResidualFindings) > 0 {
		fmt.Fprintf(b, "  residual (no source location; not fixable by an edit): %s\n",
			strings.Join(evolvecore.LimitStrings(summary.ResidualFindings, 4), " | "))
	}
	if len(summary.KBRefs) > 0 {
		fmt.Fprintf(b, "  kb: %s\n", strings.Join(evolvecore.LimitStrings(summary.KBRefs, 4), ", "))
	}
}

func (e *evolver) dossierWriteLastAnswer(b *strings.Builder) {
	if len(e.lastAnswer) == 0 {
		return
	}
	if mechanism, ok := e.lastAnswer["mechanism"]; ok {
		fmt.Fprintf(b, "- last mechanism: %s\n", analysis.Clip(fmt.Sprintf("%v", mechanism), 80))
	}
	if summary, ok := e.lastAnswer["summary"]; ok {
		fmt.Fprintf(b, "- last answer summary: %s\n", analysis.Clip(fmt.Sprintf("%v", summary), 600))
	}
	if residual, ok := e.lastAnswer["residual"]; ok {
		fmt.Fprintf(b, "- decided residuals: %s\n", analysis.Clip(fmt.Sprintf("%v", residual), 600))
	}
}

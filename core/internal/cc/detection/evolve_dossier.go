package detection

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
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
	fmt.Fprintf(b, "- logical loop: %s; attempt %d (%s)\n", e.baseLoopID, e.attempt, attemptLabel(e.attempt))
	fmt.Fprintf(b, "- rounds used: %d of %d global; %d in this attempt\n", e.usedRounds(), e.cfg.Iterations, e.iteration())
	if e.globalUsed > 0 {
		fmt.Fprintf(b, "- prior attempts used %d rounds before this attempt\n", e.globalUsed)
	}
	if e.sourceTreeHash != "" {
		fmt.Fprintf(b, "- source tree: %s\n", e.sourceTreeHash)
	}
	priorHash := answerString(e.priorAnswer, "source_tree_hash")
	if priorHash == "" {
		priorHash = e.priorSourceHash
	}
	if priorHash != "" && priorHash != e.sourceTreeHash {
		fmt.Fprintf(b, "- prior attempt source tree: %s\n", priorHash)
	}
	if e.priorLastGood != nil {
		fmt.Fprintf(b, "- last executing payload from a prior attempt: %s\n", lastGoodRef(e.priorLastGood))
	}
}

func (e *evolver) dossierWritePriorAnswer(b *strings.Builder) {
	if len(e.priorAnswer) == 0 {
		return
	}
	if summary := answerString(e.priorAnswer, "summary"); summary != "" {
		fmt.Fprintf(b, "- prior attempt summary: %s\n", clip(sanitizeLine(summary), 600))
	}
	if residual, ok := e.priorAnswer["residual"]; ok {
		fmt.Fprintf(b, "- prior attempt residuals: %s\n", clip(fmt.Sprintf("%v", residual), 600))
	}
	if verifyErr := answerString(e.priorAnswer, "payload_verification_error"); verifyErr != "" {
		fmt.Fprintf(b, "- prior attempt verification error: %s\n", clip(sanitizeLine(verifyErr), 400))
	}
}

func (e *evolver) dossierWritePendingEdits(b *strings.Builder) {
	for _, line := range e.pendingEditLines(6) {
		fmt.Fprintf(b, "- %s\n", line)
	}
}

func (e *evolver) dossierWriteEnvironment(b *strings.Builder) {
	fmt.Fprintf(b, "- active shellcode: %s\n", e.shellcode)
	fmt.Fprintf(b, "- active shellcode producer: %s\n", headerOrNone(e.activeProducer))
	fmt.Fprintf(b, "- build options: %s\n", formatBuildOptions(e.buildOptionsSnapshot()))
	if producer := strings.TrimSpace(e.activeProducer); producer != "" {
		fmt.Fprintf(b, "- producer options (%s): %s\n", producer, formatBuildOptions(e.activeProducerOptions()))
	}
	if backlog := e.hygieneLines(); len(backlog) > 0 {
		fmt.Fprintf(b, "- static hygiene backlog: %s\n", strings.Join(backlog, " | "))
	}
	if names := e.producerNames(); len(names) > 0 {
		fmt.Fprintf(b, "- producers: %s\n", strings.Join(names, ", "))
	}
	fmt.Fprintf(b, "- editable roots: %s\n", e.roots.describe())
}

func (e *evolver) dossierWriteCycles(b *strings.Builder) {
	for _, cycle := range e.recentCycles(8) {
		e.dossierWriteCycle(b, cycle)
	}
}

func (e *evolver) dossierWriteCycle(b *strings.Builder, cycle Cycle) {
	var summary cycleSummary
	_ = json.Unmarshal([]byte(cycle.Summary), &summary)
	files := make([]string, 0, len(summary.Edits))
	for _, edit := range summary.Edits {
		files = append(files, edit.Module+"/"+edit.File)
	}
	attempt := cycle.Attempt
	if attempt < 1 {
		attempt = logicalAttempt(e.baseLoopID, cycle.LoopID)
	}
	global := cycle.GlobalIteration
	if global < 1 {
		global = e.globalUsed + cycle.Iteration
	}
	fmt.Fprintf(b, "- attempt %d cycle %d (global %d): mechanism=%s technique=%s findings=%d high=%d medium=%d static=%d verdicts=%d execution=%s network=%d shellcode=%s files=%s\n",
		attempt, cycle.Iteration, global, headerOrNone(summary.Mechanism), headerOrNone(summary.Technique),
		cycle.Findings, summary.HighFindings, summary.MediumFindings, summary.StaticFindings, cycle.Verdicts,
		headerOrNone(summary.Execution), summary.NetworkEvents,
		headerOrNone(filepath.Base(summary.Shellcode)), joinOrNone(files))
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
		formatBuildOptions(summary.BuildOptions), headerOrNone(summary.Producer),
		formatBuildOptions(summary.ProducerOptions))
}

func (e *evolver) dossierWriteCycleCoverage(b *strings.Builder, summary cycleSummary) {
	if len(summary.CoverageMissing) == 0 {
		return
	}
	fmt.Fprintf(b, "  coverage: missing %s\n", clip(strings.Join(summary.CoverageMissing, "; "), 400))
}

func (e *evolver) dossierWriteCycleRecovery(b *strings.Builder, summary cycleSummary) {
	if summary.RecoveredBy == "" {
		return
	}
	fmt.Fprintf(b, "  recovered_by=%s cause=%s\n", summary.RecoveredBy, clip(sanitizeLine(summary.DebuggerCause), 240))
}

func (e *evolver) dossierWriteCycleNotes(b *strings.Builder, summary cycleSummary) {
	if strings.TrimSpace(summary.Note) != "" {
		fmt.Fprintf(b, "  tested: %s\n", clip(sanitizeLine(summary.Note), 240))
	}
	if strings.TrimSpace(summary.Prediction) != "" {
		fmt.Fprintf(b, "  predicted: %s -> %s\n", clip(sanitizeLine(summary.Prediction), 240), headerOrNone(summary.PredictionResult))
	}
}

func (e *evolver) dossierWriteCycleEdits(b *strings.Builder, summary cycleSummary) {
	for i, edit := range summary.Edits {
		if i >= 2 {
			break
		}
		fmt.Fprintf(b, "  edit: %s/%s — %s\n", edit.Module, edit.File, clip(sanitizeLine(edit.Reason), 220))
	}
}

func (e *evolver) dossierWriteCycleFindings(b *strings.Builder, summary cycleSummary) {
	if len(summary.TopFindings) > 0 {
		fmt.Fprintf(b, "  top: %s\n", strings.Join(limitStrings(summary.TopFindings, 4), " | "))
	}
	if len(summary.EffectiveBuild) > 0 {
		fmt.Fprintf(b, "  built: %s\n", formatBuildOptions(summary.EffectiveBuild))
	}
	if len(summary.Regions) > 0 {
		fmt.Fprintf(b, "  regions: %s\n", strings.Join(summary.Regions, "; "))
	}
	if len(summary.Evidence) > 0 {
		fmt.Fprintf(b, "  evidence: %s\n", strings.Join(limitStrings(summary.Evidence, 6), "; "))
	}
	if len(summary.ResidualFindings) > 0 {
		fmt.Fprintf(b, "  residual (no source location; not fixable by an edit): %s\n",
			strings.Join(limitStrings(summary.ResidualFindings, 4), " | "))
	}
	if len(summary.KBRefs) > 0 {
		fmt.Fprintf(b, "  kb: %s\n", strings.Join(limitStrings(summary.KBRefs, 4), ", "))
	}
}

func (e *evolver) dossierWriteLastAnswer(b *strings.Builder) {
	if len(e.lastAnswer) == 0 {
		return
	}
	if mechanism, ok := e.lastAnswer["mechanism"]; ok {
		fmt.Fprintf(b, "- last mechanism: %s\n", clip(fmt.Sprintf("%v", mechanism), 80))
	}
	if summary, ok := e.lastAnswer["summary"]; ok {
		fmt.Fprintf(b, "- last answer summary: %s\n", clip(fmt.Sprintf("%v", summary), 600))
	}
	if residual, ok := e.lastAnswer["residual"]; ok {
		fmt.Fprintf(b, "- decided residuals: %s\n", clip(fmt.Sprintf("%v", residual), 600))
	}
}

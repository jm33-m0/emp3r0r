package engine

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evidence"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

const (
	debuggerEvidenceCrash           = evidence.KindCrash
	debuggerEvidenceEDR             = evidence.KindEDR
	debuggerEvidenceNoProcess       = evidence.KindNoProcess
	debuggerEvidenceConnectivity    = evidence.KindConnectivity
	debuggerEvidenceGuestInspection = evidence.KindGuestInspection
)

const (
	minDebuggerCommandMatch = evidence.MinCommandMatch
	minDebuggerStackFrame   = evidence.MinStackFrame
)

type (
	debuggerEvidence      = evidence.Evidence
	debuggerGuestExchange = evidence.Exchange
)

var citedElasticRulePattern = regexp.MustCompile(`(?i)(?:behavior:|\brule(?:[\s_]+id)?\s*[:=]?\s*)([0-9a-f]{8})`)

func parseDebuggerEvidence(value any) *debuggerEvidence {
	return evidence.Parse(value)
}

func (e *evolver) resetDebuggerEvidence() {
	e.debuggerMu.Lock()
	e.debuggerGuest = nil
	e.debuggerMu.Unlock()
	e.debuggerToolCalls.Store(0)
	e.debuggerSourceEdits.Store(0)
	e.debuggerBuilds.Store(0)
	e.debuggerRunCalls.Store(0)
	e.debuggerRunVerified.Store(false)
	e.debugBuiltArtifact.Store(nil)
	e.debugTargetArtifact.Store(nil)
}

func (e *evolver) recordDebuggerGuestExchange(command, output string) {
	command = strings.TrimSpace(command)
	if command == "" {
		return
	}
	output = evidence.DecodeGuestExecOutput(output)
	e.debuggerMu.Lock()
	e.debuggerGuest = append(e.debuggerGuest, debuggerGuestExchange{
		Command: model.ClipUTF8(command, 4000),
		Output:  model.ClipUTF8(output, 32<<10),
	})
	e.debuggerMu.Unlock()
}

func (e *evolver) debuggerGuestEvidenceSnapshot() []debuggerGuestExchange {
	e.debuggerMu.Lock()
	defer e.debuggerMu.Unlock()
	return append([]debuggerGuestExchange(nil), e.debuggerGuest...)
}

// validateNarrativeRuleClaims rejects Elastic rule ids that appear only in
// catalog or model text and are absent from recorded findings telemetry.
func (e *evolver) validateNarrativeRuleClaims(ctx context.Context, text string) error {
	matches := citedElasticRulePattern.FindAllStringSubmatch(text, -1)
	if len(matches) == 0 {
		return nil
	}
	if e.db == nil {
		return fmt.Errorf("cannot verify cited Elastic rule ids without the telemetry store")
	}
	checked := make(map[string]bool, len(matches))
	loopIDs := e.observedRuleLoopIDs()
	for _, match := range matches {
		id := strings.ToLower(match[1])
		if checked[id] {
			continue
		}
		checked[id] = true
		observed, err := e.ruleObservedInLoop(ctx, loopIDs, id)
		if err != nil {
			return fmt.Errorf("verify cited Elastic rule %s: %w", id, err)
		}
		if !observed {
			return fmt.Errorf("cited Elastic rule %s is not observed in any recorded finding; ElasticRuleSearch returns catalog definitions, not alert evidence", id)
		}
	}
	return nil
}

func (e *evolver) observedRuleLoopIDs() []string {
	var ids []string
	if id := strings.TrimSpace(e.roundLoopID()); id != "" {
		ids = analysis.AppendUnique(ids, id)
	}
	if id := strings.TrimSpace(e.cfg.LoopID); id != "" {
		ids = analysis.AppendUnique(ids, id)
	}
	return ids
}

func (e *evolver) ruleObservedInLoop(ctx context.Context, loopIDs []string, rule string) (bool, error) {
	if len(loopIDs) == 0 {
		return e.db.RuleObserved(ctx, "", rule)
	}
	for _, loopID := range loopIDs {
		observed, err := e.db.RuleObserved(ctx, loopID, rule)
		if err != nil {
			return false, err
		}
		if observed {
			return true, nil
		}
	}
	return false, nil
}

func (c *coordinator) ValidateDebugDiagnosis(ctx context.Context, req debugRequest, diag debugDiagnosis) error {
	e := c.e
	findings := c.DebuggerFindings(ctx, req)
	if err := validateDiagnosisRuleCitations(diag, findings); err != nil {
		return err
	}
	if err := validateDebuggerEvidence(diag, e.debuggerGuestEvidenceSnapshot(), findingsPreventionObserved(findings)); err != nil {
		return err
	}
	edits := e.debuggerSourceEdits.Load()
	if diag.SourceFixRequired {
		if edits == 0 {
			return fmt.Errorf("source_fix_required=true requires the debugger to apply the source fix in this session through the editor subagent; delegate the fix with Agent agent_type=editor and rebuild before returning")
		}
		if e.debuggerBuilds.Load() == 0 || !e.debuggerRunVerified.Load() {
			return fmt.Errorf("the source fix was not verified: after the editor subagent rebuilds the payload, call DebugRun so the rebuilt artifact is staged and launched inside the guest exclusion directory")
		}
		return nil
	}
	if edits > 0 {
		return fmt.Errorf("the debugger edited source during this pass but reported source_fix_required=false; report source_fix_required=true with the applied fix in editor_brief")
	}
	return nil
}

func (c *coordinator) DebuggerFindings(ctx context.Context, req debugRequest) []model.Finding {
	e := c.e
	if e.db == nil {
		return nil
	}
	var traceIDs []int64
	seen := make(map[int64]bool)
	addTrace := func(id int64) {
		if id > 0 && !seen[id] {
			seen[id] = true
			traceIDs = append(traceIDs, id)
		}
	}
	if len(req.Targets) > 0 {
		for _, target := range req.Targets {
			addTrace(target.TracePK)
		}
	} else {
		if champion, ok, err := e.db.Champion(ctx, e.roundLoopID()); err == nil && ok && champion.Candidate > 0 {
			addTrace(e.lastEvaluation(ctx, champion.Candidate).TracePK)
		}
		for _, loopID := range e.observedRuleLoopIDs() {
			tracePK, err := e.db.LatestLoopTraceID(ctx, loopID)
			if err != nil {
				e.logClass(logging.ClassWarning, "debugger validation: load latest trace for %s: %v", loopID, err)
				continue
			}
			addTrace(tracePK)
		}
		if recent := e.recentCycles(1); len(recent) > 0 {
			addTrace(recent[len(recent)-1].TraceID)
		}
	}
	var findings []model.Finding
	for _, tracePK := range traceIDs {
		traceFindings, err := e.db.Findings(ctx, tracePK)
		if err != nil {
			e.logClass(logging.ClassWarning, "debugger validation: load trace %d findings: %v", tracePK, err)
			continue
		}
		findings = append(findings, traceFindings...)
	}
	return findings
}

func validateDiagnosisRuleCitations(diag debugDiagnosis, findings []model.Finding) error {
	var observed strings.Builder
	for _, finding := range findings {
		for _, part := range []string{finding.Rule, finding.Indicator, finding.Detail} {
			observed.WriteString(part)
			observed.WriteByte('\n')
		}
	}
	observedText := strings.ToLower(observed.String())
	for _, match := range citedElasticRulePattern.FindAllStringSubmatch(diag.narrative(), -1) {
		id := strings.ToLower(match[1])
		if !strings.Contains(observedText, id) {
			return fmt.Errorf("diagnosis cites Elastic rule %s, which no finding in the inspected trace carries; ElasticRuleSearch returns catalog definitions, not observed telemetry", id)
		}
	}
	return nil
}

func (diag debugDiagnosis) narrative() string {
	parts := []string{diag.Cause, diag.EditorBrief}
	parts = append(parts, diag.Evidence...)
	return strings.Join(parts, "\n")
}

func findingsPreventionObserved(findings []model.Finding) bool {
	for _, finding := range findings {
		if findingPreventionEvidence(finding) {
			return true
		}
	}
	return false
}

func findingPreventionEvidence(finding model.Finding) bool {
	if strings.EqualFold(strings.TrimSpace(finding.Signal), "baseline") {
		return false
	}
	severity := strings.ToLower(strings.TrimSpace(finding.Severity))
	rule := strings.ToLower(finding.Rule)
	detail := strings.ToLower(finding.Detail)
	if (finding.Stage == model.StageEDR || strings.Contains(rule, "elastic") || strings.Contains(rule, "edr")) &&
		(severity == "high" || severity == "critical") {
		return true
	}
	return strings.Contains(rule, "execution-virus") || strings.Contains(rule, "malware-prevention") ||
		strings.Contains(detail, "blocked_by_av=true") || strings.Contains(detail, "exec_status=virus")
}

func validatePreventionDiagnosis(diag debugDiagnosis, preventionObserved bool) error {
	return evidence.ValidatePrevention(evidence.Diagnosis{
		DebuggerEvidence: diag.DebuggerEvidence, SourceFixRequired: diag.SourceFixRequired,
	}, preventionObserved)
}

func validateDebuggerEvidence(diag debugDiagnosis, exchanges []debuggerGuestExchange, preventionObserved bool) error {
	return evidence.Validate(evidence.Diagnosis{
		DebuggerEvidence: diag.DebuggerEvidence, SourceFixRequired: diag.SourceFixRequired,
	}, exchanges, preventionObserved)
}

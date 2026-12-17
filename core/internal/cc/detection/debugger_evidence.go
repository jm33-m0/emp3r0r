package detection

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

const (
	debuggerEvidenceCrash           = "crash_analysis"
	debuggerEvidenceEDR             = "edr_prevention"
	debuggerEvidenceNoProcess       = "no_process"
	debuggerEvidenceConnectivity    = "connectivity"
	debuggerEvidenceGuestInspection = "guest_inspection"
)

const (
	minDebuggerCommandMatch = 12
	minDebuggerStackFrame   = 4
)

var (
	citedElasticRulePattern = regexp.MustCompile(`(?i)(?:behavior:|\brule(?:\s+id)?\s*[:=]?\s*)([0-9a-f]{8})`)
	debuggerEvidenceKinds   = []string{
		debuggerEvidenceCrash, debuggerEvidenceEDR, debuggerEvidenceNoProcess,
		debuggerEvidenceConnectivity, debuggerEvidenceGuestInspection,
	}
	debuggerAnalysisTools = []string{"cdb", "windbg", "gdb", "lldb"}
)

type debuggerEvidence struct {
	Kind           string   `json:"kind"`
	Tool           string   `json:"tool"`
	Command        string   `json:"command"`
	DumpPath       string   `json:"dump_path,omitempty"`
	ExceptionCode  string   `json:"exception_code,omitempty"`
	FaultingModule string   `json:"faulting_module,omitempty"`
	Stack          []string `json:"stack,omitempty"`
}

type debuggerGuestExchange struct {
	Command string
	Output  string
}

func parseDebuggerEvidence(value any) *debuggerEvidence {
	raw, ok := value.(map[string]any)
	if !ok {
		return nil
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return nil
	}
	var evidence debuggerEvidence
	if json.Unmarshal(data, &evidence) != nil {
		return nil
	}
	return &evidence
}

func (e *evolver) resetDebuggerEvidence() {
	e.debuggerMu.Lock()
	e.debuggerGuest = nil
	e.debuggerMu.Unlock()
}

func (e *evolver) recordDebuggerGuestExchange(command, output string) {
	command = strings.TrimSpace(command)
	if command == "" {
		return
	}
	e.debuggerMu.Lock()
	e.debuggerGuest = append(e.debuggerGuest, debuggerGuestExchange{
		Command: clipUTF8(command, 4000),
		Output:  clipUTF8(output, 32<<10),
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
	for _, match := range matches {
		id := strings.ToLower(match[1])
		if checked[id] {
			continue
		}
		checked[id] = true
		observed, err := e.db.RuleObserved(ctx, id)
		if err != nil {
			return fmt.Errorf("verify cited Elastic rule %s: %w", id, err)
		}
		if !observed {
			return fmt.Errorf("cited Elastic rule %s is not observed in any recorded finding; ElasticRuleSearch returns catalog definitions, not alert evidence", id)
		}
	}
	return nil
}

func (c *coordinator) validateDebugDiagnosis(ctx context.Context, req debugRequest, diag debugDiagnosis) error {
	findings := c.debuggerFindings(ctx, req)
	if err := validateDiagnosisRuleCitations(diag, findings); err != nil {
		return err
	}
	return validateDebuggerEvidence(diag, c.e.debuggerGuestEvidenceSnapshot(), findingsPreventionObserved(findings))
}

func (c *coordinator) debuggerFindings(ctx context.Context, req debugRequest) []Finding {
	if c.e.db == nil || len(req.Targets) == 0 {
		return nil
	}
	var findings []Finding
	seen := make(map[int64]bool, len(req.Targets))
	for _, target := range req.Targets {
		if target.TracePK <= 0 || seen[target.TracePK] {
			continue
		}
		seen[target.TracePK] = true
		traceFindings, err := c.e.db.Findings(ctx, target.TracePK)
		if err != nil {
			c.e.logClass(logging.ClassWarning, "debugger validation: load trace %d findings: %v", target.TracePK, err)
			continue
		}
		findings = append(findings, traceFindings...)
	}
	return findings
}

func validateDiagnosisRuleCitations(diag debugDiagnosis, findings []Finding) error {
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

func findingsPreventionObserved(findings []Finding) bool {
	for _, finding := range findings {
		if findingPreventionEvidence(finding) {
			return true
		}
	}
	return false
}

func findingPreventionEvidence(finding Finding) bool {
	if strings.EqualFold(strings.TrimSpace(finding.Signal), "baseline") {
		return false
	}
	severity := strings.ToLower(strings.TrimSpace(finding.Severity))
	rule := strings.ToLower(finding.Rule)
	detail := strings.ToLower(finding.Detail)
	if (finding.Stage == StageEDR || strings.Contains(rule, "elastic") || strings.Contains(rule, "edr")) &&
		(severity == "high" || severity == "critical") {
		return true
	}
	return strings.Contains(rule, "execution-virus") || strings.Contains(rule, "malware-prevention") ||
		strings.Contains(detail, "blocked_by_av=true") || strings.Contains(detail, "exec_status=virus")
}

func validatePreventionDiagnosis(diag debugDiagnosis, preventionObserved bool) error {
	if diag.DebuggerEvidence == nil || !strings.EqualFold(strings.TrimSpace(diag.DebuggerEvidence.Kind), debuggerEvidenceEDR) || preventionObserved {
		return nil
	}
	return fmt.Errorf("debugger_evidence.kind=%s requires an observed prevention finding (blocked_by_av, exec_status=virus, or a high/critical malware-prevention alert) in the inspected trace", debuggerEvidenceEDR)
}

func validateDebuggerEvidence(diag debugDiagnosis, exchanges []debuggerGuestExchange, preventionObserved bool) error {
	evidence := diag.DebuggerEvidence
	if evidence == nil {
		return fmt.Errorf("debugger_evidence is required with kind, tool, command, and crash fields when applicable")
	}
	kind := strings.ToLower(strings.TrimSpace(evidence.Kind))
	tool := strings.ToLower(strings.TrimSpace(evidence.Tool))
	command := strings.TrimSpace(evidence.Command)
	if kind == "" || tool == "" || command == "" {
		return fmt.Errorf("debugger_evidence requires non-empty kind, tool, and command")
	}
	if err := validatePreventionDiagnosis(diag, preventionObserved); err != nil {
		return err
	}
	switch kind {
	case debuggerEvidenceCrash:
		return validateCrashAnalysisEvidence(*evidence, exchanges)
	case debuggerEvidenceEDR:
		return requireRecordedCommand(command, exchanges, false)
	case debuggerEvidenceNoProcess, debuggerEvidenceConnectivity:
		return requireRecordedCommand(command, exchanges, diag.SourceFixRequired)
	case debuggerEvidenceGuestInspection:
		if diag.SourceFixRequired {
			return fmt.Errorf("source_fix_required cannot use debugger_evidence.kind=%s; use %s, %s, %s, or %s",
				debuggerEvidenceGuestInspection, debuggerEvidenceCrash, debuggerEvidenceNoProcess,
				debuggerEvidenceConnectivity, debuggerEvidenceEDR)
		}
		return requireRecordedCommand(command, exchanges, false)
	default:
		return fmt.Errorf("debugger_evidence.kind %q is not one of %s", evidence.Kind, strings.Join(debuggerEvidenceKinds, ", "))
	}
}

func requireRecordedCommand(command string, exchanges []debuggerGuestExchange, requireOutput bool) error {
	exchange, ok := matchDebuggerExchange(command, exchanges)
	if !ok {
		return fmt.Errorf("debugger_evidence.command was not executed through GuestSSH during this debugger pass")
	}
	if requireOutput && strings.TrimSpace(exchange.Output) == "" {
		return fmt.Errorf("debugger_evidence.command has no recorded GuestSSH exec output for this diagnosis")
	}
	return nil
}

func validateCrashAnalysisEvidence(evidence debuggerEvidence, exchanges []debuggerGuestExchange) error {
	tool := strings.ToLower(strings.TrimSpace(evidence.Tool))
	if !slices.Contains(debuggerAnalysisTools, tool) {
		return fmt.Errorf("debugger_evidence.kind=%s requires an analysis tool: %s (procdump only captures a dump)", debuggerEvidenceCrash, strings.Join(debuggerAnalysisTools, ", "))
	}
	if command := strings.TrimSpace(evidence.Command); !strings.Contains(strings.ToLower(command), tool) {
		return fmt.Errorf("debugger_evidence.command does not invoke the declared crash-analysis tool %q", evidence.Tool)
	}
	stack := nonBlank(evidence.Stack)
	if strings.TrimSpace(evidence.DumpPath) == "" {
		return fmt.Errorf("debugger_evidence.kind=%s requires dump_path from the captured crash dump", debuggerEvidenceCrash)
	}
	if strings.TrimSpace(evidence.ExceptionCode) == "" || strings.TrimSpace(evidence.FaultingModule) == "" || len(stack) == 0 {
		return fmt.Errorf("debugger_evidence.kind=%s requires exception_code, faulting_module, and a non-empty stack", debuggerEvidenceCrash)
	}
	exchange, ok := matchDebuggerExchange(evidence.Command, exchanges)
	if !ok {
		return fmt.Errorf("debugger_evidence.command was not executed through GuestSSH during this debugger pass")
	}
	output := strings.ToLower(exchange.Output)
	if !exchangesContain(exchanges, evidence.DumpPath) {
		return fmt.Errorf("debugger_evidence.dump_path %q does not appear in any recorded debugger command or output", evidence.DumpPath)
	}
	if code := normalizeExceptionCode(evidence.ExceptionCode); code == "" || !strings.Contains(output, code) {
		return fmt.Errorf("debugger_evidence.exception_code %q does not appear in the recorded command output", evidence.ExceptionCode)
	}
	if module := normalizeFaultingModule(evidence.FaultingModule); module == "" || !strings.Contains(output, module) {
		return fmt.Errorf("debugger_evidence.faulting_module %q does not appear in the recorded command output", evidence.FaultingModule)
	}
	for _, frame := range stack {
		if normalized := normalizeStackFrame(frame); normalized == "" || !strings.Contains(output, normalized) {
			return fmt.Errorf("debugger_evidence.stack frame %q does not match the recorded command output", frame)
		}
	}
	return nil
}

func matchDebuggerExchange(command string, exchanges []debuggerGuestExchange) (debuggerGuestExchange, bool) {
	needle := normalizeDebuggerCommand(command)
	if needle == "" {
		return debuggerGuestExchange{}, false
	}
	for _, exchange := range exchanges {
		recorded := normalizeDebuggerCommand(exchange.Command)
		if recorded == needle || (len(needle) >= minDebuggerCommandMatch && strings.Contains(recorded, needle)) {
			return exchange, true
		}
	}
	return debuggerGuestExchange{}, false
}

func exchangesContain(exchanges []debuggerGuestExchange, needle string) bool {
	needle = strings.ToLower(strings.TrimSpace(needle))
	if needle == "" {
		return false
	}
	for _, exchange := range exchanges {
		if strings.Contains(strings.ToLower(exchange.Command), needle) || strings.Contains(strings.ToLower(exchange.Output), needle) {
			return true
		}
	}
	return false
}

func normalizeDebuggerCommand(command string) string {
	return strings.Join(strings.Fields(strings.ToLower(strings.TrimSpace(command))), " ")
}

func normalizeExceptionCode(raw string) string {
	value := strings.ToLower(strings.TrimSpace(raw))
	if strings.HasPrefix(value, "0x") {
		value = strings.TrimPrefix(value, "0x")
	}
	if parsed, err := strconv.ParseInt(value, 10, 64); err == nil && strings.HasPrefix(value, "-") {
		return fmt.Sprintf("%08x", uint32(parsed))
	}
	return value
}

func normalizeFaultingModule(raw string) string {
	value := strings.ToLower(strings.TrimSpace(raw))
	if index := strings.IndexAny(value, "+! \t"); index >= 0 {
		value = value[:index]
	}
	if index := strings.LastIndexAny(value, `\/`); index >= 0 {
		value = value[index+1:]
	}
	for _, suffix := range []string{".dll", ".exe", ".sys"} {
		value = strings.TrimSuffix(value, suffix)
	}
	return value
}

func normalizeStackFrame(raw string) string {
	value := strings.ToLower(strings.TrimSpace(raw))
	if index := strings.Index(value, "+"); index > 0 {
		value = value[:index]
	}
	if len(value) < minDebuggerStackFrame {
		return ""
	}
	return value
}

func nonBlank(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			out = append(out, value)
		}
	}
	return out
}

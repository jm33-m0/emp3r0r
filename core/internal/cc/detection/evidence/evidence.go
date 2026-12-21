// Package evidence validates debugger diagnoses against recorded guest
// exchanges and observed prevention evidence.
package evidence

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	KindCrash           = "crash_analysis"
	KindEDR             = "edr_prevention"
	KindNoProcess       = "no_process"
	KindConnectivity    = "connectivity"
	KindGuestInspection = "guest_inspection"

	MinCommandMatch = 12
	MinStackFrame   = 4
)

var (
	citedRulePattern = regexp.MustCompile(`(?i)(?:behavior:|\brule(?:[\s_]+id)?\s*[:=]?\s*)([0-9a-f]{8})`)
	kinds            = []string{
		KindCrash, KindEDR, KindNoProcess, KindConnectivity, KindGuestInspection,
	}
	analysisTools = []string{"cdb", "windbg", "gdb", "lldb"}
)

// Evidence is the structured evidence a debugger returns for one diagnosis.
type Evidence struct {
	Kind           string   `json:"kind"`
	Tool           string   `json:"tool"`
	Command        string   `json:"command"`
	DumpPath       string   `json:"dump_path,omitempty"`
	ExceptionCode  string   `json:"exception_code,omitempty"`
	FaultingModule string   `json:"faulting_module,omitempty"`
	Stack          []string `json:"stack,omitempty"`
}

// Exchange is one command and decoded output recorded during a debugger pass.
type Exchange struct {
	Command string
	Output  string
}

// Diagnosis is the subset of a debugger answer needed by evidence validation.
type Diagnosis struct {
	DebuggerEvidence  *Evidence
	SourceFixRequired bool
}

// Parse decodes a model-provided debugger_evidence object.
func Parse(value any) *Evidence {
	raw, ok := value.(map[string]any)
	if !ok {
		return nil
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return nil
	}
	var parsed Evidence
	if json.Unmarshal(data, &parsed) != nil {
		return nil
	}
	return &parsed
}

// DecodeGuestExecOutput unwraps the JSON GuestSSH exec result into readable
// stdout/stderr text.
func DecodeGuestExecOutput(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, "{") {
		return raw
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &fields); err != nil {
		return raw
	}
	_, hasStdout := fields["stdout"]
	_, hasStderr := fields["stderr"]
	_, hasExit := fields["exit_code"]
	if !hasStdout && !hasStderr && !hasExit {
		return raw
	}
	var result struct {
		Stdout   string `json:"stdout"`
		Stderr   string `json:"stderr"`
		ExitCode int    `json:"exit_code"`
	}
	if err := json.Unmarshal([]byte(trimmed), &result); err != nil {
		return raw
	}
	switch {
	case result.Stdout != "" && result.Stderr != "":
		return result.Stdout + "\n" + result.Stderr
	case result.Stdout != "":
		return result.Stdout
	case result.Stderr != "":
		return result.Stderr
	default:
		return ""
	}
}

// ValidatePrevention rejects an edr_prevention diagnosis without observed
// prevention evidence.
func ValidatePrevention(d Diagnosis, preventionObserved bool) error {
	if d.DebuggerEvidence == nil || !strings.EqualFold(strings.TrimSpace(d.DebuggerEvidence.Kind), KindEDR) || preventionObserved {
		return nil
	}
	return fmt.Errorf("debugger_evidence.kind=%s requires an observed prevention finding (blocked_by_av, exec_status=virus, or a high/critical malware-prevention alert) in the inspected trace", KindEDR)
}

// Validate checks kind-specific fields and verifies the cited command against
// the exchanges recorded during the debugger pass.
func Validate(d Diagnosis, exchanges []Exchange, preventionObserved bool) error {
	evidence := d.DebuggerEvidence
	if evidence == nil {
		return fmt.Errorf("debugger_evidence is required with kind, tool, command, and crash fields when applicable")
	}
	kind := strings.ToLower(strings.TrimSpace(evidence.Kind))
	tool := strings.ToLower(strings.TrimSpace(evidence.Tool))
	command := strings.TrimSpace(evidence.Command)
	if kind == "" || tool == "" || command == "" {
		return fmt.Errorf("debugger_evidence requires non-empty kind, tool, and command")
	}
	if err := ValidatePrevention(d, preventionObserved); err != nil {
		return err
	}
	switch kind {
	case KindCrash:
		return validateCrashAnalysis(*evidence, exchanges)
	case KindEDR:
		return requireRecordedCommand(command, exchanges, false)
	case KindNoProcess, KindConnectivity, KindGuestInspection:
		return requireRecordedCommand(command, exchanges, d.SourceFixRequired)
	default:
		return fmt.Errorf("debugger_evidence.kind %q is not one of %s", evidence.Kind, strings.Join(kinds, ", "))
	}
}

func requireRecordedCommand(command string, exchanges []Exchange, requireOutput bool) error {
	matches := matchingExchanges(command, exchanges)
	if len(matches) == 0 {
		return fmt.Errorf("debugger_evidence.command was not executed through GuestSSH during this debugger pass")
	}
	if !requireOutput {
		return nil
	}
	for _, exchange := range matches {
		if strings.TrimSpace(exchange.Output) != "" {
			return nil
		}
	}
	return fmt.Errorf("debugger_evidence.command has no recorded GuestSSH exec output for this diagnosis")
}

func validateCrashAnalysis(e Evidence, exchanges []Exchange) error {
	tool := strings.ToLower(strings.TrimSpace(e.Tool))
	if !slices.Contains(analysisTools, tool) {
		return fmt.Errorf("debugger_evidence.kind=%s requires an analysis tool: %s (procdump only captures a dump)", KindCrash, strings.Join(analysisTools, ", "))
	}
	if command := strings.TrimSpace(e.Command); !strings.Contains(strings.ToLower(command), tool) {
		return fmt.Errorf("debugger_evidence.command does not invoke the declared crash-analysis tool %q", e.Tool)
	}
	stack := nonBlank(e.Stack)
	dumpPath := strings.TrimSpace(e.DumpPath)
	if dumpPath == "" && commandUsesDumpFlag(e.Command) {
		return fmt.Errorf("debugger_evidence.kind=%s requires dump_path when analyzing a crash dump", KindCrash)
	}
	if strings.TrimSpace(e.ExceptionCode) == "" || strings.TrimSpace(e.FaultingModule) == "" || len(stack) == 0 {
		return fmt.Errorf("debugger_evidence.kind=%s requires exception_code, faulting_module, and a non-empty stack", KindCrash)
	}
	matches := matchingExchangesForTool(e.Command, tool, exchanges)
	if len(matches) == 0 {
		// The diagnosis often summarizes a long PowerShell/cdb invocation.
		// Any recorded exchange that actually invoked the declared tool is
		// valid evidence as long as its output verifies the crash fields.
		for _, exchange := range exchanges {
			if strings.Contains(strings.ToLower(exchange.Command), tool) {
				matches = append(matches, exchange)
			}
		}
	}
	if len(matches) == 0 {
		return fmt.Errorf("debugger_evidence.command was not executed through GuestSSH during this debugger pass")
	}
	if dumpPath != "" && !exchangesContainDumpPath(exchanges, dumpPath) {
		return fmt.Errorf("debugger_evidence.dump_path %q does not appear in any recorded debugger command or output", e.DumpPath)
	}
	var firstErr error
	for _, exchange := range matches {
		err := verifyCrashOutput(e, stack, strings.ToLower(exchange.Output))
		if err == nil {
			return nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func verifyCrashOutput(e Evidence, stack []string, output string) error {
	if code := normalizeExceptionCode(e.ExceptionCode); code == "" || !strings.Contains(output, code) {
		return fmt.Errorf("debugger_evidence.exception_code %q does not appear in the recorded command output", e.ExceptionCode)
	}
	if module := normalizeFaultingModule(e.FaultingModule); module == "" || !strings.Contains(output, module) {
		return fmt.Errorf("debugger_evidence.faulting_module %q does not appear in the recorded command output", e.FaultingModule)
	}
	for _, frame := range stack {
		if normalized := normalizeStackFrame(frame); normalized == "" || !strings.Contains(output, normalized) {
			return fmt.Errorf("debugger_evidence.stack frame %q does not match the recorded command output", frame)
		}
	}
	return nil
}

func commandUsesDumpFlag(command string) bool {
	for _, token := range strings.Fields(strings.ToLower(command)) {
		if token == "-z" || token == "/z" {
			return true
		}
	}
	return false
}

func matchingExchanges(command string, exchanges []Exchange) []Exchange {
	return matchingExchangesForTool(command, "", exchanges)
}

func matchingExchangesForTool(command, requiredTool string, exchanges []Exchange) []Exchange {
	needle := normalizeCommand(command)
	if needle == "" {
		return nil
	}
	requiredTool = strings.ToLower(strings.TrimSpace(requiredTool))
	var matches []Exchange
	for i := len(exchanges) - 1; i >= 0; i-- {
		recorded := normalizeCommand(exchanges[i].Command)
		if requiredTool != "" && !strings.Contains(recorded, requiredTool) {
			continue
		}
		if recorded == needle ||
			(len(needle) >= MinCommandMatch && strings.Contains(recorded, needle)) ||
			(len(recorded) >= MinCommandMatch && strings.Contains(needle, recorded)) {
			matches = append(matches, exchanges[i])
		}
	}
	if len(matches) > 0 {
		return matches
	}
	// Multi-line scripts (such as PowerShell here-strings passed to cdb/gdb)
	// are frequently clipped or lightly paraphrased in the JSON summary; match
	// any concrete line from the declared command against recorded exchanges.
	lines := strings.Split(command, "\n")
	if len(lines) <= 1 && requiredTool == "" {
		return nil
	}
	var clauses []string
	for _, line := range lines {
		if norm := normalizeCommand(line); len(norm) >= MinCommandMatch {
			clauses = append(clauses, norm)
		}
	}
	if requiredTool != "" {
		for _, part := range strings.Split(command, ";") {
			if norm := normalizeCommand(part); len(norm) >= MinCommandMatch && strings.Contains(norm, requiredTool) {
				clauses = append(clauses, norm)
			}
		}
	}
	if len(clauses) == 0 {
		return nil
	}
	for i := len(exchanges) - 1; i >= 0; i-- {
		recorded := normalizeCommand(exchanges[i].Command)
		if requiredTool != "" && !strings.Contains(recorded, requiredTool) {
			continue
		}
		for _, clause := range clauses {
			if strings.Contains(recorded, clause) {
				matches = append(matches, exchanges[i])
				break
			}
		}
	}
	return matches
}

func exchangesContainDumpPath(exchanges []Exchange, dumpPath string) bool {
	cleaned := normalizeDumpPath(dumpPath)
	if cleaned == "" {
		return false
	}
	if exchangesContain(exchanges, cleaned) {
		return true
	}
	// cdb -c consumes single backslashes in Windows paths (e.g. C:\dir\a.dmp -> C:dira.dmp).
	if len(cleaned) >= 3 && cleaned[1] == ':' && cleaned[2] == '\\' {
		noSlash := cleaned[:2] + strings.ReplaceAll(cleaned[2:], `\`, "")
		if exchangesContain(exchanges, noSlash) {
			return true
		}
	}
	return false
}

func normalizeDumpPath(raw string) string {
	value := strings.TrimSpace(raw)
	if idx := strings.Index(value, " ("); idx > 0 {
		value = value[:idx]
	}
	value = strings.Trim(strings.TrimSpace(value), `"'`+"`")
	return value
}

func exchangesContain(exchanges []Exchange, needle string) bool {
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

func normalizeCommand(command string) string {
	return strings.Join(strings.Fields(strings.ToLower(strings.TrimSpace(command))), " ")
}

func normalizeExceptionCode(raw string) string {
	value := strings.ToLower(strings.TrimSpace(raw))
	if strings.HasPrefix(value, "0x") {
		value = strings.TrimPrefix(value, "0x")
	}
	if strings.HasPrefix(value, "-") {
		if parsed, err := strconv.ParseInt(value, 10, 32); err == nil && parsed < 0 {
			return fmt.Sprintf("%08x", parsed+(int64(1)<<32))
		}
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
	if idx := strings.Index(value, " ("); idx > 0 {
		value = value[:idx]
	}
	value = strings.Trim(strings.TrimSpace(value), `"'`)
	if fields := strings.Fields(value); len(fields) > 0 {
		value = fields[0]
	}
	if index := strings.Index(value, "+"); index > 0 {
		value = value[:index]
	}
	if len(value) < MinStackFrame {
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

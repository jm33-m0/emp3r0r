// Package evidence validates debugger diagnoses against recorded guest
// exchanges and observed prevention evidence.
package evidence

import (
	"encoding/json"
	"fmt"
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
	kinds = []string{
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
	matchIndices := matchingExchangeIndicesForTool(e.Command, tool, exchanges)
	if len(matchIndices) == 0 {
		// The diagnosis often summarizes a long PowerShell/cdb invocation.
		// Any recorded exchange that actually invoked the declared tool is
		// valid evidence as long as its output verifies the crash fields.
		for i := len(exchanges) - 1; i >= 0; i-- {
			if strings.Contains(strings.ToLower(exchanges[i].Command), tool) {
				matchIndices = append(matchIndices, i)
			}
		}
	}
	if len(matchIndices) == 0 {
		return fmt.Errorf("debugger_evidence.command was not executed through GuestSSH during this debugger pass")
	}
	if dumpPath != "" && !exchangesContainDumpPath(exchanges, dumpPath) {
		return fmt.Errorf("debugger_evidence.dump_path %q does not appear in any recorded debugger command or output", e.DumpPath)
	}
	var firstErr error
	for _, matchIdx := range matchIndices {
		exchange := exchanges[matchIdx]
		err := verifyCrashOutput(e, stack, strings.ToLower(exchange.Output))
		if err == nil {
			return nil
		}
		if firstErr == nil {
			firstErr = err
		}
		if combined := linkedCrashOutputForMatch(matchIdx, dumpPath, exchanges); combined != "" {
			if err := verifyCrashOutput(e, stack, combined); err == nil {
				return nil
			}
		}
	}
	return firstErr
}

// linkedCrashOutputForMatch combines one matched crash-analysis exchange's
// output with subsequent GuestSSH exchanges that read a log or dump file
// produced by that command (for example `cdb ... -cf cmd.txt | Out-Null`
// writing `.logopen c43log.txt` followed by `Get-Content c43log.txt`).
// Restricting linkage to a single match and later exchanges prevents stale
// prior reads or unrelated debugger runs from cross-contaminating evidence.
func linkedCrashOutputForMatch(matchIdx int, dumpPath string, exchanges []Exchange) string {
	refs := collectCrashArtifactRefs(matchIdx, dumpPath, exchanges)
	if len(refs) == 0 {
		return ""
	}
	var b strings.Builder
	appendOutput := func(out string) {
		out = strings.TrimSpace(out)
		if out == "" {
			return
		}
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(strings.ToLower(out))
	}
	appendOutput(exchanges[matchIdx].Output)
	for i := matchIdx + 1; i < len(exchanges); i++ {
		ex := exchanges[i]
		if strings.TrimSpace(ex.Output) == "" {
			continue
		}
		for _, ref := range refs {
			if containsArtifactRef(ex.Command, ref) || containsArtifactRef(ex.Output, ref) {
				appendOutput(ex.Output)
				break
			}
		}
	}
	return b.String()
}

func collectCrashArtifactRefs(matchIdx int, dumpPath string, exchanges []Exchange) []string {
	var refs []string
	seen := make(map[string]bool)
	addRef := func(raw string) {
		cleaned := normalizeArtifactPathText(strings.Trim(strings.TrimSpace(raw), `"'`+"`.,;()[]{}<>"))
		if cleaned == "" || strings.ContainsAny(cleaned, "*?") {
			return
		}
		if !seen[cleaned] {
			seen[cleaned] = true
			refs = append(refs, cleaned)
		}
		if idx := strings.LastIndexByte(cleaned, '\\'); idx >= 0 {
			base := cleaned[idx+1:]
			if base != "" && !seen[base] {
				seen[base] = true
				refs = append(refs, base)
			}
		}
	}
	match := exchanges[matchIdx]
	extractArtifactRefs(match.Command, addRef)
	extractArtifactRefs(match.Output, addRef)

	// Follow one backward hop from script/config refs referenced by the matched
	// debugger command (for example `Set-Content cmd43.txt ".logopen c43log.txt..."`
	// executed before `cdb -cf cmd43.txt`) so the output log written by the
	// script links to subsequent `Get-Content` reads without trusting an
	// unreferenced dump_path.
	directRefs := append([]string(nil), refs...)
	if len(directRefs) > 0 {
		for j := 0; j < matchIdx; j++ {
			cmd := exchanges[j].Command
			for _, ref := range directRefs {
				if containsArtifactRef(cmd, ref) {
					extractArtifactRefs(cmd, addRef)
					break
				}
			}
		}
	}
	if cleaned := normalizeDumpPath(dumpPath); cleaned != "" {
		// Only include dumpPath when the matched debugger command itself
		// referenced it (handles cdb single-backslash path mangling too).
		if exchangesContainDumpPath([]Exchange{match}, cleaned) {
			addRef(cleaned)
		}
	}
	return refs
}

func extractArtifactRefs(text string, addRef func(string)) {
	for _, tok := range strings.FieldsFunc(text, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\r' || r == '\n' ||
			r == ';' || r == '|' || r == '"' || r == '\'' || r == '`' ||
			r == '(' || r == ')' || r == '[' || r == ']' || r == '{' || r == '}' ||
			r == ',' || r == '=' || r == '<' || r == '>'
	}) {
		cleaned := strings.Trim(strings.TrimSpace(tok), `"'`+"`.,;()[]{}<>")
		cleaned = stripArtifactFlagPrefix(cleaned)
		cleaned = strings.Trim(strings.TrimSpace(cleaned), `"'`+"`.,;()[]{}<>")
		if cleaned == "" || strings.ContainsAny(cleaned, "*?") {
			continue
		}
		lower := strings.ToLower(cleaned)
		for _, ext := range []string{".log", ".txt", ".out", ".dmp"} {
			if strings.HasSuffix(lower, ext) && len(lower) > len(ext) {
				stem := lower[:len(lower)-len(ext)]
				if stem != "" && !strings.HasSuffix(stem, `\`) && !strings.HasSuffix(stem, "/") {
					addRef(cleaned)
				}
				break
			}
		}
	}
}

func stripArtifactFlagPrefix(tok string) string {
	if len(tok) < 3 || (tok[0] != '-' && tok[0] != '/') {
		return tok
	}
	idx := strings.IndexByte(tok, ':')
	if idx < 2 || idx == len(tok)-1 {
		return tok
	}
	for i := 1; i < idx; i++ {
		c := tok[i]
		isWord := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' || c == '_'
		if !isWord {
			return tok
		}
	}
	return tok[idx+1:]
}

func normalizeArtifactPathText(s string) string {
	s = strings.ToLower(strings.ReplaceAll(s, "/", `\`))
	for strings.Contains(s, `\\`) {
		s = strings.ReplaceAll(s, `\\`, `\`)
	}
	return s
}

func isArtifactNameChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_' || b == '-' || b == '.'
}

func containsArtifactRef(text, ref string) bool {
	needle := normalizeArtifactPathText(strings.TrimSpace(ref))
	if needle == "" {
		return false
	}
	hay := normalizeArtifactPathText(text)
	for offset := 0; offset <= len(hay)-len(needle); {
		idx := strings.Index(hay[offset:], needle)
		if idx < 0 {
			return false
		}
		pos := offset + idx
		end := pos + len(needle)
		leftOK := pos == 0 || !isArtifactNameChar(hay[pos-1])
		rightOK := end == len(hay) || !isArtifactNameChar(hay[end])
		if leftOK && rightOK {
			return true
		}
		offset = pos + 1
	}
	return false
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
	indices := matchingExchangeIndicesForTool(command, requiredTool, exchanges)
	if len(indices) == 0 {
		return nil
	}
	matches := make([]Exchange, 0, len(indices))
	for _, idx := range indices {
		matches = append(matches, exchanges[idx])
	}
	return matches
}

func matchingExchangeIndicesForTool(command, requiredTool string, exchanges []Exchange) []int {
	needle := normalizeCommand(command)
	if needle == "" {
		return nil
	}
	requiredTool = strings.ToLower(strings.TrimSpace(requiredTool))
	var matches []int
	for i := len(exchanges) - 1; i >= 0; i-- {
		recorded := normalizeCommand(exchanges[i].Command)
		if requiredTool != "" && !strings.Contains(recorded, requiredTool) {
			continue
		}
		if recorded == needle ||
			(len(needle) >= MinCommandMatch && strings.Contains(recorded, needle)) ||
			(len(recorded) >= MinCommandMatch && strings.Contains(needle, recorded)) {
			matches = append(matches, i)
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
				matches = append(matches, i)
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
	value := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(raw)), "0x")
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

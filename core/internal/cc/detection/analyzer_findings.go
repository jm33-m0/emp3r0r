package detection

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// parseDynamicResults converts one dynamic sandbox result into findings. Each
// finding keeps the analyzer that produced it, the analyzer's own rule or
// annotation, its message, and the evidence (pid, thread, region) verbatim.
// The stage tool is only a fallback label for an analyzer block this package
// does not parse; it never replaces an analyzer's own identity.
func parseDynamicResults(raw json.RawMessage) []Finding {
	var blocks map[string]json.RawMessage
	if json.Unmarshal(raw, &blocks) != nil {
		return nil
	}
	var out []Finding
	for name, block := range blocks {
		tool := strings.ToLower(strings.TrimSpace(name))
		switch tool {
		case "rededr", "process_output", "analysis_metadata", "info", "":
			// RedEdr is imported as its own event stream; the other blocks are
			// run status, not analyzer output.
			continue
		}
		fallbackSeverity, _ := analyzerReport(block)
		parsed := parseAnalyzerBlock(tool, block, fallbackSeverity)
		if len(parsed) == 0 {
			// Unknown analyzer: keep the generic walker, but label the
			// findings with the block that contained them.
			for _, finding := range parseGeneric(block, StageDynamic) {
				finding.Tool = tool
				parsed = append(parsed, finding)
			}
		}
		out = append(out, parsed...)
	}
	return out
}

// parseAnalyzerBlock dispatches one analyzer result block to its adapter.
func parseAnalyzerBlock(tool string, block json.RawMessage, fallbackSeverity string) []Finding {
	switch tool {
	case "hsb":
		return parseHSBFindings(block, fallbackSeverity)
	case "patriot":
		return parsePatriotFindings(block, fallbackSeverity)
	case "moneta":
		return parseMonetaFindings(block, fallbackSeverity)
	case "pe_sieve", "pe-sieve":
		return parsePeSieveFindings(block, fallbackSeverity)
	}
	return nil
}

// analyzerLevelSeverity maps an analyzer's own level to a finding severity.
// The analyzer's label is the source; an unknown label falls back.
func analyzerLevelSeverity(level string) string {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "critical":
		return "critical"
	case "high", "malicious", "severe":
		return "high"
	case "medium", "mid", "moderate", "suspect", "suspicious":
		return "medium"
	case "low", "minor":
		return "low"
	case "info", "informational":
		return "info"
	case "100", "80":
		return "high"
	case "50":
		return "medium"
	case "20", "5":
		return "low"
	}
	return ""
}

// analyzerRule is the stable, parseable rule id for one analyzer finding:
// the tool plus the analyzer's own type or annotation. The rule never carries
// a volatile address; addresses stay in the indicator and detail.
func analyzerRule(tool, kind string) string {
	slug := slugRule(kind)
	if slug == "" {
		slug = "finding"
	}
	return tool + "/" + slug
}

func slugRule(value string) string {
	var b strings.Builder
	dash := true
	for _, r := range strings.TrimSpace(value) {
		switch {
		case r >= 'A' && r <= 'Z':
			if !dash {
				b.WriteByte('-')
			}
			b.WriteRune(r + ('a' - 'A'))
			dash = false
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			dash = false
		default:
			if !dash {
				b.WriteByte('-')
				dash = true
			}
		}
	}
	return strings.Trim(b.String(), "-")
}

type hsbBlock struct {
	Findings struct {
		Detections []struct {
			Findings []hsbEntry `json:"findings"`
		} `json:"detections"`
		Findings []hsbEntry `json:"findings"`
	} `json:"findings"`
}

type hsbEntry struct {
	Description string `json:"description"`
	PID         int64  `json:"pid"`
	ProcessName string `json:"process_name"`
	RawMessage  string `json:"raw_message"`
	Severity    string `json:"severity"`
	ThreadID    int64  `json:"thread_id"`
	Timestamp   string `json:"timestamp"`
	Type        string `json:"type"`
}

func parseHSBFindings(raw json.RawMessage, fallbackSeverity string) []Finding {
	var block hsbBlock
	if json.Unmarshal(raw, &block) != nil {
		return nil
	}
	entries := block.Findings.Findings
	for _, detection := range block.Findings.Detections {
		entries = append(entries, detection.Findings...)
	}
	var out []Finding
	seen := map[string]bool{}
	for _, entry := range entries {
		kind := firstNonEmpty(entry.Type, entry.Description)
		indicator := firstNonEmpty(entry.Description, entry.RawMessage, entry.Type)
		if indicator == "" {
			continue
		}
		key := strings.ToLower(kind + "|" + indicator)
		if seen[key] {
			continue
		}
		seen[key] = true
		detail := firstNonEmpty(entry.RawMessage, kind)
		if entry.PID != 0 {
			detail += fmt.Sprintf("; pid=%d", entry.PID)
		}
		if entry.ThreadID != 0 {
			detail += fmt.Sprintf(" thread=%d", entry.ThreadID)
		}
		if entry.ProcessName != "" {
			detail += " process=" + entry.ProcessName
		}
		if entry.Timestamp != "" {
			detail += " at=" + entry.Timestamp
		}
		severity := analyzerLevelSeverity(entry.Severity)
		severitySource := "analyzer"
		if severity == "" {
			severity, severitySource = firstNonEmpty(fallbackSeverity, "medium"), "host"
		}
		out = append(out, Finding{
			Stage: StageDynamic, Tool: "hsb", Source: "litterbox", SeveritySource: severitySource,
			Rule: analyzerRule("hsb", kind), Severity: severity,
			Indicator: indicator, Detail: detail, Executes: true,
		})
	}
	return out
}

type patriotBlock struct {
	Findings struct {
		Findings []struct {
			Details     string `json:"details"`
			Level       string `json:"level"`
			Type        string `json:"type"`
			PID         int64  `json:"pid"`
			ProcessName string `json:"process_name"`
			Timestamp   string `json:"timestamp"`
			Parsed      struct {
				Base       string   `json:"base"`
				Size       string   `json:"size"`
				SizeDec    int64    `json:"size_decimal"`
				Protection string   `json:"protection"`
				Flags      []string `json:"protection_flags"`
			} `json:"parsed_details"`
		} `json:"findings"`
	} `json:"findings"`
}

func parsePatriotFindings(raw json.RawMessage, fallbackSeverity string) []Finding {
	var block patriotBlock
	if json.Unmarshal(raw, &block) != nil {
		return nil
	}
	var out []Finding
	seen := map[string]bool{}
	for _, entry := range block.Findings.Findings {
		indicator := firstNonEmpty(entry.Details, entry.Type)
		if indicator == "" {
			continue
		}
		key := strings.ToLower(entry.Type + "|" + indicator)
		if seen[key] {
			continue
		}
		seen[key] = true
		size := entry.Parsed.SizeDec
		if size == 0 {
			size = parseHexRegion(entry.Parsed.Size)
		}
		detail := indicator
		if entry.Parsed.Base != "" {
			detail += fmt.Sprintf("; base=0x%s", strings.TrimPrefix(strings.ToLower(entry.Parsed.Base), "0x"))
		}
		if size > 0 {
			detail += fmt.Sprintf(" size=0x%x", size)
		}
		if entry.Parsed.Protection != "" {
			detail += " protection=0x" + strings.TrimPrefix(strings.ToLower(entry.Parsed.Protection), "0x")
		}
		if len(entry.Parsed.Flags) > 0 {
			detail += " (" + strings.Join(entry.Parsed.Flags, ",") + ")"
		}
		if entry.PID != 0 {
			detail += fmt.Sprintf(" pid=%d", entry.PID)
		}
		if entry.ProcessName != "" {
			detail += " process=" + entry.ProcessName
		}
		if entry.Timestamp != "" {
			detail += " at=" + entry.Timestamp
		}
		detail += fmt.Sprintf("; analyzer level=%s", firstNonEmpty(entry.Level, "unset"))
		severity := analyzerLevelSeverity(entry.Level)
		severitySource := "analyzer"
		if severity == "" {
			severity, severitySource = firstNonEmpty(fallbackSeverity, "medium"), "host"
		}
		out = append(out, Finding{
			Stage: StageDynamic, Tool: "patriot", Source: "litterbox", SeveritySource: severitySource,
			Rule: analyzerRule("patriot", firstNonEmpty(entry.Type, entry.Details)), Severity: severity,
			Indicator: indicator, Detail: detail, Executes: true,
			RegionBase: strings.TrimPrefix(strings.ToLower(entry.Parsed.Base), "0x"),
			RegionSize: size,
		})
	}
	return out
}

type monetaBlock struct {
	Findings struct {
		MemoryRegions []map[string]any `json:"memory_regions"`
		RawOutput     string           `json:"raw_output"`
	} `json:"findings"`
}

// monetaRegionLine matches one moneta memory region line:
// "0xBASE:0xSIZE | STATE | ... | ANNOTATION".
func parseMonetaFindings(raw json.RawMessage, fallbackSeverity string) []Finding {
	var block monetaBlock
	if json.Unmarshal(raw, &block) != nil {
		return nil
	}
	var out []Finding
	seen := map[string]bool{}
	add := func(base string, size int64, state, annotation, evidence string) {
		annotation = strings.TrimSpace(annotation)
		if annotation == "" || !strings.Contains(strings.ToLower(annotation), "abnormal") &&
			!strings.Contains(strings.ToLower(annotation), "modified") &&
			!strings.Contains(strings.ToLower(annotation), "executable") {
			return
		}
		key := strings.ToLower(base + "|" + annotation)
		if seen[key] {
			return
		}
		seen[key] = true
		indicator := fmt.Sprintf("0x%s:0x%x %s", base, size, annotation)
		detail := evidence
		if state != "" {
			detail += "; state=" + state
		}
		out = append(out, Finding{
			Stage: StageDynamic, Tool: "moneta", Source: "litterbox", SeveritySource: "host",
			Rule: analyzerRule("moneta", annotation), Severity: fallbackSeverity,
			Indicator: indicator, Detail: detail, Executes: true,
			RegionBase: base, RegionSize: size,
		})
	}
	for _, region := range block.Findings.MemoryRegions {
		base := stringField(region, "base", "address")
		size := int64Field(region, "size", "size_decimal")
		state := stringField(region, "state", "type", "protection")
		annotation := stringField(region, "description", "annotation", "name")
		add(strings.TrimPrefix(strings.ToLower(base), "0x"), size, state, annotation, strings.TrimSpace(fmt.Sprintf("%v", region)))
	}
	// A region header covers every sub-range that follows it, which is how
	// moneta prints a Private block and its RX/R/RW children. Track the
	// headers as ranges so a child line inherits its parent's state.
	type monetaRange struct {
		base, size uint64
		state      string
	}
	var ranges []monetaRange
	stateAt := func(base uint64) string {
		for _, r := range ranges {
			if base >= r.base && base < r.base+r.size {
				return r.state
			}
		}
		return ""
	}
	for _, line := range strings.Split(block.Findings.RawOutput, "\n") {
		parts := strings.Split(line, "|")
		if len(parts) < 2 {
			continue
		}
		baseText, size, ok := parseRegionHeader(strings.TrimSpace(parts[0]))
		if !ok {
			continue
		}
		baseValue, err := strconv.ParseUint(baseText, 16, 64)
		if err != nil {
			continue
		}
		state := strings.TrimSpace(parts[1])
		if len(parts) >= 3 {
			state += " " + strings.TrimSpace(parts[2])
		}
		isHeader := false
		switch strings.ToLower(strings.TrimSpace(parts[1])) {
		case "mapped", "private":
			isHeader = true
		}
		if !isHeader && strings.Contains(strings.ToLower(strings.TrimSpace(parts[1])), "image") {
			isHeader = true
		}
		if isHeader {
			ranges = append(ranges, monetaRange{base: baseValue, size: uint64(size), state: state})
			continue
		}
		protection := strings.TrimSpace(parts[1])
		state = stateAt(baseValue)
		if state == "" {
			state = protection
		}
		annotation := strings.TrimSpace(parts[len(parts)-1])
		if annotation == protection {
			continue
		}
		add(baseText, size, state+" "+protection, annotation, strings.TrimSpace(line))
	}
	return out
}

// parseRegionHeader parses "0xBASE:0xSIZE".
func parseRegionHeader(text string) (base string, size int64, ok bool) {
	text = strings.TrimSpace(text)
	index := strings.Index(text, ":")
	if index <= 0 {
		return "", 0, false
	}
	base = strings.TrimPrefix(strings.ToLower(text[:index]), "0x")
	if _, err := strconv.ParseUint(base, 16, 64); err != nil {
		return "", 0, false
	}
	size = parseHexRegion(text[index+1:])
	return base, size, size > 0
}

func parseHexRegion(value string) int64 {
	value = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(value)), "0x")
	if value == "" {
		return 0
	}
	parsed, err := strconv.ParseUint(value, 16, 64)
	if err != nil || parsed > math.MaxInt64 {
		return 0
	}
	return int64(parsed)
}

type peSieveBlock struct {
	Findings map[string]any `json:"findings"`
}

func parsePeSieveFindings(raw json.RawMessage, fallbackSeverity string) []Finding {
	var block peSieveBlock
	if json.Unmarshal(raw, &block) != nil {
		return nil
	}
	rawText, _ := block.Findings["raw_output"].(string)
	summary := peSieveSummary(rawText)
	// pe-sieve dumps every implanted region. Report one finding per dumped
	// region so each carries its own base and can be attributed to one owner;
	// the counters alone cannot say which region belongs to which component.
	if bases := peSieveDumpedRegions(rawText); len(bases) > 0 {
		out := make([]Finding, 0, len(bases))
		for _, base := range bases {
			detail := fmt.Sprintf("pe-sieve dumped an implanted region at 0x%s as VIRTUAL", base)
			if summary != "" {
				detail += "; " + summary
			}
			out = append(out, Finding{
				Stage: StageDynamic, Tool: "pe_sieve", Source: "litterbox", SeveritySource: "host",
				Rule: analyzerRule("pe_sieve", "implanted-shc"), Severity: fallbackSeverity,
				Indicator: "implanted_shc at 0x" + base, Detail: detail, Executes: true,
				RegionBase: base,
			})
		}
		return out
	}
	for _, name := range []string{"implanted_shc", "implanted_pe", "implanted", "replaced", "hdrs_modified", "hooked", "iat_hooks", "total_suspicious"} {
		count := int64Field(block.Findings, name)
		if count <= 0 {
			continue
		}
		detail := fmt.Sprintf("pe-sieve reported %s=%d", name, count)
		if summary != "" {
			detail += "; " + summary
		}
		return []Finding{{
			Stage: StageDynamic, Tool: "pe_sieve", Source: "litterbox", SeveritySource: "host",
			Rule: analyzerRule("pe_sieve", name), Severity: fallbackSeverity,
			Indicator: fmt.Sprintf("%s=%d", name, count), Detail: detail, Executes: true,
		}}
	}
	return nil
}

func peSieveDumpedRegions(raw string) []string {
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		lower := strings.ToLower(line)
		if !strings.Contains(lower, "dumped module to:") && !strings.Contains(lower, "dumped pe to:") {
			continue
		}
		base := ""
		for _, token := range strings.FieldsFunc(line, func(r rune) bool { return r == '\\' || r == ' ' }) {
			if !strings.HasSuffix(token, ".shc") {
				continue
			}
			candidate := strings.TrimSuffix(token, ".shc")
			if _, err := strconv.ParseUint(candidate, 16, 64); err == nil {
				base = candidate
				break
			}
		}
		if base != "" {
			out = append(out, base)
		}
	}
	return out
}

func peSieveSummary(raw string) string {
	var lines []string
	inSummary := false
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "SUMMARY:") {
			inSummary = true
			continue
		}
		if !inSummary {
			continue
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "---") {
			if len(lines) > 0 {
				break
			}
			continue
		}
		lines = append(lines, trimmed)
		if len(lines) >= 4 {
			break
		}
	}
	return strings.Join(lines, ", ")
}

func stringField(values map[string]any, keys ...string) string {
	for _, key := range keys {
		if text, ok := values[key].(string); ok && strings.TrimSpace(text) != "" {
			return strings.TrimSpace(text)
		}
	}
	return ""
}

func int64Field(values map[string]any, keys ...string) int64 {
	for _, key := range keys {
		switch typed := values[key].(type) {
		case float64:
			return int64(typed)
		case json.Number:
			value, err := typed.Int64()
			if err == nil {
				return value
			}
		case int64:
			return typed
		case int:
			return int64(typed)
		}
	}
	return 0
}

// elasticBlock is one LitterBox EDR profile result. Only the fields this
// package reports are decoded; each alert is kept whole in the telemetry event
// attrs so a query can still read the ECS document.
type elasticBlock struct {
	Profile   string `json:"profile"`
	Hostname  string `json:"hostname"`
	Status    string `json:"status"`
	AgentInfo struct {
		AgentVersion string `json:"agent_version"`
		OSVersion    string `json:"os_version"`
	} `json:"agent_info"`
	Execution struct {
		ExecStatus string     `json:"exec_status"`
		Message    string     `json:"message"`
		PID        elasticInt `json:"pid"`
		ExitCode   elasticInt `json:"exit_code"`
	} `json:"execution"`
	Summary struct {
		TotalAlerts        elasticInt `json:"total_alerts"`
		HighSeverityAlerts elasticInt `json:"high_severity_alerts"`
		BlockedByAV        bool       `json:"blocked_by_av"`
	} `json:"summary"`
	Alerts []elasticAlert `json:"alerts"`
}

// elasticText decodes Elastic's event_action, which is a single string for a
// malware-prevention verdict and an array for a behavior correlation. Treating
// the array as a decode failure silently dropped the structured alert parser.
type elasticText string

func (value *elasticText) UnmarshalJSON(data []byte) error {
	var text string
	if json.Unmarshal(data, &text) == nil {
		*value = elasticText(text)
		return nil
	}
	var list []string
	if json.Unmarshal(data, &list) == nil {
		*value = elasticText(strings.Join(list, ","))
		return nil
	}
	*value = ""
	return nil
}

// elasticInt decodes an analyzer integer without trusting its range. A value
// outside int64 would otherwise fail the whole result decode; here it is
// clamped or zeroed, so the rest of the alert still parses.
type elasticInt int64

func (value *elasticInt) UnmarshalJSON(data []byte) error {
	text := strings.TrimSpace(strings.Trim(string(data), `"`))
	if parsed, err := strconv.ParseInt(text, 10, 64); err == nil {
		if parsed < 0 {
			parsed = 0
		}
		*value = elasticInt(parsed)
		return nil
	}
	// ParseFloat still returns the clamped +Inf for an out-of-range literal.
	parsed, _ := strconv.ParseFloat(text, 64)
	switch {
	case math.IsNaN(parsed), parsed <= 0:
		*value = 0
	case parsed >= math.MaxInt64:
		*value = math.MaxInt64
	default:
		*value = elasticInt(parsed)
	}
	return nil
}

type elasticAlert struct {
	DetectedAt string `json:"detected_at"`
	Severity   string `json:"severity"`
	Title      string `json:"title"`
	RuleID     string `json:"rule_id"`
	RuleUUID   string `json:"rule_uuid"`
	Details    struct {
		EventAction     elasticText `json:"event_action"`
		EventCategory   []string    `json:"event_category"`
		EventCode       string      `json:"event_code"`
		EventOutcome    string      `json:"event_outcome"`
		Reason          string      `json:"reason"`
		RuleDescription string      `json:"rule_description"`
		RuleTags        []string    `json:"rule_tags"`
		RiskScore       float64     `json:"risk_score"`
		File            struct {
			Name      string     `json:"name"`
			Path      string     `json:"path"`
			Directory string     `json:"directory"`
			SHA256    string     `json:"sha256"`
			Size      elasticInt `json:"size"`
			PE        struct {
				Architecture string `json:"architecture"`
			} `json:"pe"`
		} `json:"file"`
		Process struct {
			Name           string     `json:"name"`
			CommandLine    string     `json:"command_line"`
			Executable     string     `json:"executable"`
			EntityID       string     `json:"entity_id"`
			IntegrityLevel string     `json:"integrity_level"`
			SHA256         string     `json:"sha256"`
			Args           []string   `json:"args"`
			PID            elasticInt `json:"pid"`
		} `json:"process"`
		Parent struct {
			Name        string     `json:"name"`
			CommandLine string     `json:"command_line"`
			Executable  string     `json:"executable"`
			PID         elasticInt `json:"pid"`
		} `json:"parent"`
		User struct {
			Name   string `json:"name"`
			Domain string `json:"domain"`
		} `json:"user"`
	} `json:"details"`
	// Raw is the full Elastic document. Malware prevention records the model
	// that made the verdict here, which the projected details omit. Without it
	// a blocked file looks like an entropy problem instead of an ML verdict.
	Raw struct {
		File struct {
			Ext struct {
				MalwareClassification struct {
					Identifier string  `json:"identifier"`
					Score      float64 `json:"score"`
					Threshold  float64 `json:"threshold"`
					Version    string  `json:"version"`
				} `json:"malware_classification"`
				QuarantineMessage string `json:"quarantine_message"`
			} `json:"Ext"`
		} `json:"file"`
	} `json:"raw"`
}

// edrBlockedExecution reports whether a completed EDR stage recorded that the
// EDR stopped the payload before it ran. LitterBox marks an AV-denied spawn
// with summary.blocked_by_av and exec_status=virus; an EDR-killed harness run
// reports killed_by_edr. That evidence is independent of the C2, so it must
// decide execution before the host waits for a check-in that cannot happen.
func edrBlockedExecution(stages []StageResult) (bool, string) {
	for _, stage := range stages {
		if stage.Kind != StageEDR || stage.Status != "completed" || len(stage.Raw) == 0 {
			continue
		}
		var block elasticBlock
		if json.Unmarshal(stage.Raw, &block) != nil {
			continue
		}
		status := strings.ToLower(strings.TrimSpace(block.Execution.ExecStatus))
		blocked := block.Summary.BlockedByAV ||
			strings.EqualFold(strings.TrimSpace(block.Status), "blocked_by_av") ||
			status == "virus" || status == "killed_by_edr"
		if !blocked {
			continue
		}
		reason := strings.TrimSpace(block.Execution.Message)
		if reason == "" {
			reason = "exec_status=" + status
		}
		return true, reason
	}
	return false, ""
}

// edrDetection reports whether a completed EDR stage recorded a malware
// detection even when the harness did not mark the spawn blocked. A high or
// critical alert, or an ML score at or above its threshold, is a real endpoint
// verdict; when the agent did not check in, the host classifies the cycle as
// blocked instead of offline and skips the guest debugger.
func edrDetection(stages []StageResult) (bool, string) {
	for _, stage := range stages {
		if stage.Kind != StageEDR || stage.Status != "completed" || len(stage.Raw) == 0 {
			continue
		}
		var block elasticBlock
		if json.Unmarshal(stage.Raw, &block) != nil {
			continue
		}
		for _, alert := range block.Alerts {
			severity, _ := elasticSeverity(alert.Severity, alert.Details.RiskScore)
			ml := alert.Raw.File.Ext.MalwareClassification
			detected := severity == "high" || severity == "critical" ||
				(ml.Score > 0 && (ml.Threshold <= 0 || ml.Score >= ml.Threshold))
			if !detected {
				continue
			}
			reason := firstNonEmpty(alert.Title, alert.Details.Reason,
				alert.Details.RuleDescription, alert.Details.EventCode, "EDR alert")
			if ml.Identifier != "" {
				reason = fmt.Sprintf("%s (ml=%s score=%.3f threshold=%.3f)", reason, ml.Identifier, ml.Score, ml.Threshold)
			}
			return true, strings.TrimSpace(reason)
		}
	}
	return false, ""
}

// edrMalwareVerdict returns the strongest malware-classification verdict from
// the completed EDR stages. The score is the only fitness signal the endpoint
// exposes, so the loop records it alongside the block reason.
func edrMalwareVerdict(stages []StageResult) (model string, score, threshold float64) {
	for _, stage := range stages {
		if stage.Kind != StageEDR || stage.Status != "completed" || len(stage.Raw) == 0 {
			continue
		}
		var block elasticBlock
		if json.Unmarshal(stage.Raw, &block) != nil {
			continue
		}
		for _, alert := range block.Alerts {
			ml := alert.Raw.File.Ext.MalwareClassification
			if ml.Identifier != "" && ml.Score > score {
				model, score, threshold = ml.Identifier, ml.Score, ml.Threshold
			}
		}
	}
	return model, score, threshold
}

// parseEDRResults converts one EDR profile result into findings. A profile with
// a structured adapter keeps the analyzer's own rule, severity, and evidence;
// any other profile falls back to the generic walker.
func parseEDRResults(profile string, raw json.RawMessage) []Finding {
	if strings.EqualFold(strings.TrimSpace(profile), "elastic") {
		if findings, ok := parseElasticFindings(raw); ok {
			return findings
		}
	}
	return parseGeneric(raw, StageEDR)
}

// elasticHarnessCleanupRule is Elastic's process-end-plus-file-deletion
// correlation. LitterBox's harness terminates the sample and deletes it after
// every run, so this rule reports sandbox cleanup, not payload behavior.
const elasticHarnessCleanupRule = "process termination followed by deletion"

// elasticHarnessCleanupFinding is the rule name analyzerRule assigns to that
// correlation. A round carries findings as rendered lines, so the baseline rule
// is matched by name when deciding whether actionable work remains.
const elasticHarnessCleanupFinding = "elastic/process-termination-followed-by-deletion"

func isElasticHarnessCleanup(alert elasticAlert) bool {
	title := strings.ToLower(strings.TrimSpace(firstNonEmpty(alert.Title, alert.Details.Reason, alert.Details.RuleDescription)))
	if !strings.Contains(title, elasticHarnessCleanupRule) {
		return false
	}
	return alert.Raw.File.Ext.MalwareClassification.Identifier == ""
}

// parseElasticFindings reads the alerts Elastic Defend saved for one
// detonation. Each alert keeps its own title, severity, rule id, risk score,
// and process/file evidence instead of collapsing into the analyzed message.
func parseElasticFindings(raw json.RawMessage) ([]Finding, bool) {
	var block elasticBlock
	if json.Unmarshal(raw, &block) != nil {
		return nil, false
	}
	profile := blockProfile(block)
	var out []Finding
	seen := map[string]bool{}
	for _, alert := range block.Alerts {
		title := firstNonEmpty(alert.Title, alert.Details.Reason, alert.Details.RuleDescription,
			alert.Details.EventCode, string(alert.Details.EventAction))
		severity, severitySource := elasticSeverity(alert.Severity, alert.Details.RiskScore)
		if title == "" && severity == "" {
			continue
		}
		if title == "" {
			title = "alert"
		}
		indicator := firstNonEmpty(alert.Title, alert.Details.Reason, alert.Details.RuleDescription,
			alert.Details.EventCode, string(alert.Details.EventAction), "elastic alert")
		key := strings.ToLower(title + "|" + indicator)
		if seen[key] {
			continue
		}
		seen[key] = true
		if severity == "" {
			severity, severitySource = "medium", "host"
		}
		signal := ""
		if isElasticHarnessCleanup(alert) {
			signal = "baseline"
		}
		out = append(out, Finding{
			Stage: StageEDR, Tool: profile, Source: "litterbox",
			SeveritySource: severitySource, Rule: analyzerRule(profile, title),
			Severity: severity, Indicator: indicator, Signal: signal,
			Detail: clipUTF8(sanitizeMultiline(elasticAlertDetail(alert, block)), 1000), Executes: true,
		})
	}
	// A denied spawn is the harness result, not an Elastic detection, but it
	// explains an otherwise empty alert list and must stay visible.
	status := strings.ToLower(strings.TrimSpace(block.Execution.ExecStatus))
	if status != "" && status != "ok" && status != "success" && strings.TrimSpace(block.Execution.Message) != "" {
		detail := "Elastic profile " + profile + " reported exec_status=" + status
		if block.Hostname != "" {
			detail += " host=" + block.Hostname
		}
		if block.Summary.BlockedByAV {
			detail += " blocked_by_av=true"
		}
		detail += "; " + strings.TrimSpace(block.Execution.Message)
		out = append(out, Finding{
			Stage: StageEDR, Tool: profile, Source: "litterbox", SeveritySource: "host",
			Rule: analyzerRule(profile, "execution-"+status), Severity: "medium",
			Indicator: strings.TrimSpace(block.Execution.Message),
			Detail:    clipUTF8(sanitizeMultiline(detail), 1000), Executes: true,
		})
	}
	return out, true
}

// elasticSeverity prefers the alert's own severity label, then its risk score.
// Elastic's risk bands are fixed: 90+ critical, 70+ high, 40+ medium.
func elasticSeverity(level string, risk float64) (string, string) {
	if severity := analyzerLevelSeverity(level); severity != "" {
		return severity, "analyzer"
	}
	switch {
	case risk >= 90:
		return "critical", "analyzer"
	case risk >= 70:
		return "high", "analyzer"
	case risk >= 40:
		return "medium", "analyzer"
	case risk > 0:
		return "low", "analyzer"
	}
	return "", ""
}

// elasticRiskScore bounds an untrusted risk_score to Elastic's 0-100 scale
// before it is converted to an integer; a float outside int64 range must not
// wrap into a bogus value.
func elasticRiskScore(score float64) int64 {
	switch {
	case math.IsNaN(score), score <= 0:
		return 0
	case score >= 100:
		return 100
	default:
		return int64(score)
	}
}

// elasticAlertDetail renders the fields an operator needs to reproduce the
// detection: rule identity, event action and code, risk score, the detected
// file, the acting process and its parent, and the host and profile.
func elasticAlertDetail(alert elasticAlert, block elasticBlock) string {
	details := alert.Details
	var parts []string
	add := func(key, value string) {
		if value = strings.TrimSpace(value); value != "" {
			parts = append(parts, key+"="+value)
		}
	}
	add("profile", blockProfile(block))
	add("host", block.Hostname)
	if block.Status != "" {
		add("status", block.Status)
	}
	add("action", string(details.EventAction))
	add("code", details.EventCode)
	add("outcome", details.EventOutcome)
	if risk := elasticRiskScore(details.RiskScore); risk > 0 {
		parts = append(parts, fmt.Sprintf("risk=%d", risk))
	}
	add("rule_id", alert.RuleID)
	add("rule_uuid", alert.RuleUUID)
	add("detected_at", alert.DetectedAt)
	if details.File.Path != "" || details.File.Name != "" {
		add("file", firstNonEmpty(details.File.Path, details.File.Name))
	} else if details.File.Directory != "" {
		add("directory", details.File.Directory)
	}
	add("sha256", details.File.SHA256)
	if details.File.Size > 0 {
		parts = append(parts, fmt.Sprintf("size=%d", details.File.Size))
	}
	add("arch", details.File.PE.Architecture)
	add("process", details.Process.Name)
	if details.Process.PID != 0 {
		parts = append(parts, fmt.Sprintf("pid=%d", details.Process.PID))
	}
	add("cmd", details.Process.CommandLine)
	add("entity_id", details.Process.EntityID)
	add("integrity", details.Process.IntegrityLevel)
	if details.Process.SHA256 != "" && !strings.EqualFold(details.Process.SHA256, details.File.SHA256) {
		add("process_sha256", details.Process.SHA256)
	}
	add("parent", details.Parent.Name)
	if details.Parent.PID != 0 {
		parts = append(parts, fmt.Sprintf("parent_pid=%d", details.Parent.PID))
	}
	add("parent_cmd", details.Parent.CommandLine)
	user := details.User.Name
	if user != "" && details.User.Domain != "" {
		user = details.User.Domain + `\` + user
	}
	add("user", user)
	if ml := alert.Raw.File.Ext.MalwareClassification; ml.Identifier != "" {
		parts = append(parts, fmt.Sprintf("ml=%s score=%.3f threshold=%.3f", ml.Identifier, ml.Score, ml.Threshold))
		if ml.Version != "" {
			parts = append(parts, "ml_version="+ml.Version)
		}
	}
	if q := strings.TrimSpace(alert.Raw.File.Ext.QuarantineMessage); q != "" && !strings.EqualFold(q, "Not found") {
		parts = append(parts, "quarantine="+q)
	}
	return strings.Join(parts, "; ")
}

func blockProfile(block elasticBlock) string {
	return firstNonEmpty(block.Profile, "elastic")
}

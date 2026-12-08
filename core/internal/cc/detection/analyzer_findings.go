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

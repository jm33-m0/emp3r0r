package analysis

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
)

// maxAnalyzerFindings bounds any single structured dynamic analyzer adapter
// after deduplication so a verbose scanner cannot flood the finding list.
const maxAnalyzerFindings = 24

// analyzerSkipBlocks are non-analyzer blocks: RedEdr is imported as its own
// event stream; the others are run status, not analyzer output.
var analyzerSkipBlocks = map[string]bool{
	"rededr":            true,
	"process_output":    true,
	"analysis_metadata": true,
	"info":              true,
	"":                  true,
}

// analyzerParsers maps an analyzer block name to its structured adapter.
var analyzerParsers = map[string]func(json.RawMessage, string) []Finding{
	"hsb":      parseHSBFindings,
	"patriot":  parsePatriotFindings,
	"moneta":   parseMonetaFindings,
	"pe_sieve": parsePeSieveFindings,
	"pe-sieve": parsePeSieveFindings,
}

// parseDynamicResults converts one dynamic sandbox result into findings. Each
// finding keeps the analyzer that produced it, the analyzer's own rule or
// annotation, its message, and the evidence (pid, thread, region) verbatim.
// The stage tool is only a fallback label for an analyzer block this package
// does not parse; it never replaces an analyzer's own identity.
func parseDynamicResults(raw json.RawMessage) []Finding {
	var out []Finding
	forEachAnalyzer(raw, func(name string, block json.RawMessage) {
		tool := strings.ToLower(strings.TrimSpace(name))
		if analyzerSkipBlocks[tool] {
			return
		}
		fallbackSeverity, _ := analyzerReport(block)
		parsed, handled := parseAnalyzerBlock(tool, block, fallbackSeverity)
		if !handled {
			parsed = parseGenericAnalyzerBlock(block, tool)
		}
		out = append(out, parsed...)
	})
	return out
}

func parseGenericAnalyzerBlock(block json.RawMessage, tool string) []Finding {
	// Unknown analyzer: keep the generic walker, but label the findings with
	// the block that contained them.
	var out []Finding
	for _, finding := range parseGeneric(block, StageDynamic) {
		finding.Tool = tool
		out = append(out, finding)
	}
	return out
}

// parseAnalyzerBlock dispatches one analyzer result block to its adapter.
// It reports handled=true when tool has a structured adapter so intentionally
// filtered noise does not fall back to the generic JSON walker.
func parseAnalyzerBlock(tool string, block json.RawMessage, fallbackSeverity string) ([]Finding, bool) {
	if parse := analyzerParsers[tool]; parse != nil {
		return parse(block, fallbackSeverity), true
	}
	return nil, false
}

func analyzerFindingSeverity(level, fallbackSeverity string) (string, string) {
	severity := analyzerLevelSeverity(level)
	if severity != "" {
		return severity, "analyzer"
	}
	return firstNonEmpty(fallbackSeverity, "medium"), "host"
}

func trimHexPrefix(value string) string {
	return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(value)), "0x")
}

// NormalizeHexKey parses a hex memory address (with or without 0x or leading
// zeros) into a canonical lowercase hex string for deduplication and scoring.
// Zero and invalid values return empty so non-region records never collide.
func NormalizeHexKey(value string) string {
	cleaned := trimHexPrefix(value)
	if cleaned == "" {
		return ""
	}
	parsed, err := strconv.ParseUint(cleaned, 16, 64)
	if err != nil || parsed == 0 {
		return ""
	}
	return strconv.FormatUint(parsed, 16)
}

func normalizedFindingKey(parts ...string) string {
	normalized := make([]string, 0, len(parts))
	for _, part := range parts {
		cleaned := strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(part)), " "))
		normalized = append(normalized, cleaned)
	}
	return strings.Join(normalized, "|")
}

func upsertAnalyzerFinding(out *[]Finding, seen map[string]int, key string, finding Finding) {
	if idx, ok := seen[key]; ok {
		if severityRank(finding.Severity) < severityRank((*out)[idx].Severity) {
			(*out)[idx] = finding
		}
		return
	}
	seen[key] = len(*out)
	*out = append(*out, finding)
}

func capAnalyzerFindings(findings []Finding, limit int) []Finding {
	if limit <= 0 || len(findings) <= limit {
		return findings
	}
	sort.SliceStable(findings, func(i, j int) bool {
		return severityRank(findings[i].Severity) < severityRank(findings[j].Severity)
	})
	return findings[:limit]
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
	case "100":
		return "critical"
	case "80":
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

func hsbEntries(block hsbBlock) []hsbEntry {
	entries := block.Findings.Findings
	for _, detection := range block.Findings.Detections {
		entries = append(entries, detection.Findings...)
	}
	return entries
}

func hsbDetail(entry hsbEntry, kind string) string {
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
	return detail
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
	entries := hsbEntries(block)
	var out []Finding
	seen := map[string]int{}
	for _, entry := range entries {
		entryType := strings.TrimSpace(entry.Type)
		description := strings.TrimSpace(entry.Description)
		rawMsg := strings.TrimSpace(entry.RawMessage)
		kind := firstNonEmpty(entryType, description)
		indicator := firstNonEmpty(description, rawMsg, entryType)
		if !analyzerMeaningfulString(indicator) {
			continue
		}
		rule := analyzerRule("hsb", kind)
		key := normalizedFindingKey(rule, indicator)
		detail := hsbDetail(entry, kind)
		severity, severitySource := analyzerFindingSeverity(entry.Severity, fallbackSeverity)
		upsertAnalyzerFinding(&out, seen, key, Finding{
			Stage: StageDynamic, Tool: "hsb", Source: "litterbox", SeveritySource: severitySource,
			Rule: rule, Severity: severity,
			Indicator: indicator, Detail: detail, Executes: true,
		})
	}
	return capAnalyzerFindings(out, maxAnalyzerFindings)
}

type patriotBlock struct {
	Findings struct {
		Findings []patriotEntry `json:"findings"`
	} `json:"findings"`
}

type patriotEntry struct {
	Details     string `json:"details"`
	Level       string `json:"level"`
	Type        string `json:"type"`
	PID         int64  `json:"pid"`
	ProcessName string `json:"process_name"`
	Timestamp   string `json:"timestamp"`
	Parsed      struct {
		Base          string   `json:"base"`
		RegionAddress string   `json:"region_address"`
		RegionDec     uint64   `json:"region_decimal"`
		Target        string   `json:"target"`
		Size          string   `json:"size"`
		SizeDec       int64    `json:"size_decimal"`
		Protection    string   `json:"protection"`
		Flags         []string `json:"protection_flags"`
	} `json:"parsed_details"`
}

func patriotEntryBase(entry patriotEntry) string {
	for _, candidate := range []string{entry.Parsed.Base, entry.Parsed.RegionAddress, entry.Parsed.Target} {
		if NormalizeHexKey(candidate) != "" {
			return candidate
		}
	}
	if entry.Parsed.RegionDec > 0 {
		return strconv.FormatUint(entry.Parsed.RegionDec, 16)
	}
	return ""
}

func patriotEntrySize(entry patriotEntry) int64 {
	if entry.Parsed.SizeDec != 0 {
		return entry.Parsed.SizeDec
	}
	return parseHexRegion(entry.Parsed.Size)
}

func patriotDetail(entry patriotEntry, indicator string, size int64) string {
	detail := indicator
	if base := patriotEntryBase(entry); base != "" {
		detail += fmt.Sprintf("; base=0x%s", trimHexPrefix(base))
	}
	if size > 0 {
		detail += fmt.Sprintf(" size=0x%x", size)
	}
	if entry.Parsed.Protection != "" {
		detail += " protection=0x" + trimHexPrefix(entry.Parsed.Protection)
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
	return detail + fmt.Sprintf("; analyzer level=%s", firstNonEmpty(entry.Level, "unset"))
}

func parsePatriotFindings(raw json.RawMessage, fallbackSeverity string) []Finding {
	var block patriotBlock
	if json.Unmarshal(raw, &block) != nil {
		return nil
	}
	var out []Finding
	seen := map[string]int{}
	for _, entry := range block.Findings.Findings {
		entryType := strings.TrimSpace(entry.Type)
		details := strings.TrimSpace(entry.Details)
		indicator := firstNonEmpty(details, entryType)
		if !analyzerMeaningfulString(indicator) {
			continue
		}
		rule := analyzerRule("patriot", firstNonEmpty(entryType, details))
		size := patriotEntrySize(entry)
		rawBase := patriotEntryBase(entry)
		normBase := NormalizeHexKey(rawBase)
		key := normalizedFindingKey(rule, indicator)
		if normBase != "" {
			key = normalizedFindingKey(rule, normBase, strconv.FormatInt(size, 10))
		}
		severity, severitySource := analyzerFindingSeverity(entry.Level, fallbackSeverity)
		upsertAnalyzerFinding(&out, seen, key, Finding{
			Stage: StageDynamic, Tool: "patriot", Source: "litterbox", SeveritySource: severitySource,
			Rule: rule, Severity: severity,
			Indicator: indicator, Detail: patriotDetail(entry, indicator, size), Executes: true,
			RegionBase: trimHexPrefix(rawBase),
			RegionSize: size,
		})
	}
	return capAnalyzerFindings(out, maxAnalyzerFindings)
}

type monetaBlock struct {
	Findings map[string]any `json:"findings"`
}

var monetaCounterNames = []string{
	"total_private_rwx",
	"total_abnormal_private_exec",
	"total_modified_code",
	"total_heap_executable",
	"total_modified_pe_header",
	"total_private_rx",
	"total_inconsistent_x",
	"total_missing_peb",
	"total_mismatching_peb",
	"total_threads_non_image",
}

type monetaCollector struct {
	explicitSeverity string
	seen             map[string]int
	out              []Finding
}

func newMonetaCollector(explicitSeverity string) *monetaCollector {
	return &monetaCollector{
		explicitSeverity: explicitSeverity,
		seen:             map[string]int{},
	}
}

func monetaAnnotationRelevant(annotation string) bool {
	annotation = strings.TrimSpace(annotation)
	if annotation == "" {
		return false
	}
	lower := strings.ToLower(annotation)
	if strings.Contains(lower, "unsigned module") {
		return false
	}
	return strings.Contains(lower, "abnormal") ||
		strings.Contains(lower, "modified") ||
		strings.Contains(lower, "executable") ||
		strings.Contains(lower, "non-image") ||
		strings.Contains(lower, "inconsistent") ||
		strings.Contains(lower, "missing peb") ||
		strings.Contains(lower, "mismatching peb")
}

func monetaFindingSeverity(annotationOrKey, perms, explicitSeverity string) (string, string) {
	if sev := analyzerLevelSeverity(explicitSeverity); sev != "" {
		return sev, "analyzer"
	}
	lower := strings.ToLower(strings.TrimSpace(annotationOrKey))
	permsLower := strings.ToLower(strings.TrimSpace(perms))
	if strings.Contains(lower, "rwx") ||
		strings.Contains(permsLower, "rwx") ||
		strings.Contains(lower, "modified code") ||
		strings.Contains(lower, "total_modified_code") ||
		strings.Contains(lower, "non-image") ||
		strings.Contains(lower, "total_threads_non_image") ||
		strings.Contains(lower, "heap_executable") ||
		(strings.Contains(lower, "heap") && strings.Contains(lower, "executable")) ||
		strings.Contains(lower, "inconsistent") ||
		strings.Contains(lower, "abnormal private executable") ||
		strings.Contains(lower, "total_abnormal_private_exec") ||
		strings.Contains(lower, "total_private_rwx") {
		return "high", "analyzer"
	}
	return "medium", "host"
}

func (c *monetaCollector) add(base string, size int64, state, annotation, evidence string) {
	annotation = strings.TrimSpace(annotation)
	if !monetaAnnotationRelevant(annotation) {
		return
	}
	normBase := NormalizeHexKey(base)
	rule := analyzerRule("moneta", annotation)
	indicator := annotation
	if normBase != "" {
		if size > 0 {
			indicator = fmt.Sprintf("0x%s:0x%x %s", normBase, size, annotation)
		} else {
			indicator = fmt.Sprintf("0x%s %s", normBase, annotation)
		}
	}
	key := normalizedFindingKey(rule, indicator)
	if normBase != "" {
		key = normalizedFindingKey(rule, normBase)
	}
	detail := evidence
	if state != "" {
		detail += "; state=" + state
	}
	severity, severitySource := monetaFindingSeverity(annotation, state, c.explicitSeverity)
	upsertAnalyzerFinding(&c.out, c.seen, key, Finding{
		Stage: StageDynamic, Tool: "moneta", Source: "litterbox", SeveritySource: severitySource,
		Rule: rule, Severity: severity,
		Indicator: indicator, Detail: detail, Executes: true,
		RegionBase: normBase, RegionSize: size,
	})
}

type monetaRange struct {
	base, size uint64
	state      string
}

func monetaStateAt(ranges []monetaRange, base uint64) string {
	for _, r := range ranges {
		if base >= r.base && base < r.base+r.size {
			return r.state
		}
	}
	return ""
}

func isMonetaHeader(state string) bool {
	state = strings.ToLower(strings.TrimSpace(state))
	switch state {
	case "mapped", "private":
		return true
	}
	return strings.Contains(state, "image")
}

// monetaRegionLine matches one moneta memory region line:
// "0xBASE:0xSIZE | STATE | ... | ANNOTATION".
func parseMonetaFindings(raw json.RawMessage, _ string) []Finding {
	var block monetaBlock
	if json.Unmarshal(raw, &block) != nil || block.Findings == nil {
		return nil
	}
	explicitSev := stringField(block.Findings, "severity")
	collector := newMonetaCollector(explicitSev)
	if regions, ok := block.Findings["memory_regions"].([]any); ok {
		for _, item := range regions {
			region, ok := item.(map[string]any)
			if !ok {
				continue
			}
			base := stringField(region, "base", "address")
			size := int64Field(region, "size", "size_decimal")
			state := stringField(region, "state", "type", "permissions", "perms", "protection")
			annotation := stringField(region, "description", "annotation", "name")
			collector.add(trimHexPrefix(base), size, state, annotation,
				strings.TrimSpace(fmt.Sprintf("%v", region)))
		}
	}
	if rawOutput, ok := block.Findings["raw_output"].(string); ok && rawOutput != "" {
		parseMonetaRawOutput(collector, rawOutput)
	}
	if len(collector.out) == 0 {
		for _, key := range monetaCounterNames {
			count := int64Field(block.Findings, key)
			if count <= 0 {
				continue
			}
			sev, sevSrc := monetaFindingSeverity(key, "", explicitSev)
			collector.out = append(collector.out, Finding{
				Stage: StageDynamic, Tool: "moneta", Source: "litterbox", SeveritySource: sevSrc,
				Rule: analyzerRule("moneta", key), Severity: sev,
				Indicator: fmt.Sprintf("%s=%d", key, count),
				Detail:    fmt.Sprintf("moneta reported %s=%d", key, count),
				Executes:  true,
			})
		}
	}
	return capAnalyzerFindings(collector.out, maxAnalyzerFindings)
}

// A region header covers every sub-range that follows it, which is how moneta
// prints a Private block and its RX/R/RW children. Track the headers as ranges
// so a child line inherits its parent's state.
func parseMonetaRawOutput(collector *monetaCollector, rawOutput string) {
	var ranges []monetaRange
	for _, line := range strings.Split(rawOutput, "\n") {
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
		stateText := strings.TrimSpace(parts[1])
		state := stateText
		if len(parts) >= 3 {
			state += " " + strings.TrimSpace(parts[2])
		}
		if isMonetaHeader(stateText) {
			ranges = append(ranges, monetaRange{base: baseValue, size: uint64(size), state: state})
			continue
		}
		protection := stateText
		state = monetaStateAt(ranges, baseValue)
		if state == "" {
			state = protection
		}
		annotation := strings.TrimSpace(parts[len(parts)-1])
		if annotation == protection {
			continue
		}
		collector.add(baseText, size, state+" "+protection, annotation, strings.TrimSpace(line))
	}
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

var peSieveCounterNames = []string{
	"implanted_shc", "implanted_pe", "implanted", "replaced",
	"hdrs_modified", "hooked", "iat_hooks", "total_suspicious",
}

func parsePeSieveFindings(raw json.RawMessage, _ string) []Finding {
	var block peSieveBlock
	if json.Unmarshal(raw, &block) != nil {
		return nil
	}
	explicitSev := stringField(block.Findings, "severity")
	rawText, _ := block.Findings["raw_output"].(string)
	summary := peSieveSummary(rawText)
	// pe-sieve dumps every implanted region. Report one finding per dumped
	// region so each carries its own base and can be attributed to one owner;
	// the counters alone cannot say which region belongs to which component.
	if bases := peSieveDumpedRegions(rawText); len(bases) > 0 {
		return peSieveDumpedFindings(bases, summary, explicitSev)
	}
	return peSieveCounterFindings(block.Findings, summary, explicitSev)
}

type peSieveDump struct {
	base string
	ext  string
}

func peSieveDumpedFindings(dumps []peSieveDump, summary, fallbackSeverity string) []Finding {
	severity := analyzerLevelSeverity(fallbackSeverity)
	severitySource := "analyzer"
	if severity == "" {
		severity = "high"
	}
	out := make([]Finding, 0, len(dumps))
	for _, dump := range dumps {
		kind := "implanted_pe"
		if dump.ext == ".shc" {
			kind = "implanted_shc"
		}
		detail := fmt.Sprintf("pe-sieve dumped an implanted region (%s) at 0x%s as VIRTUAL", kind, dump.base)
		if summary != "" {
			detail += "; " + summary
		}
		out = append(out, Finding{
			Stage: StageDynamic, Tool: "pe_sieve", Source: "litterbox", SeveritySource: severitySource,
			Rule: analyzerRule("pe_sieve", kind), Severity: severity,
			Indicator: fmt.Sprintf("%s at 0x%s", kind, dump.base), Detail: detail, Executes: true,
			RegionBase: dump.base,
		})
	}
	return capAnalyzerFindings(out, maxAnalyzerFindings)
}

func peSieveCounterSeverity(name, fallbackSeverity string) (string, string) {
	if sev := analyzerLevelSeverity(fallbackSeverity); sev != "" {
		return sev, "analyzer"
	}
	switch name {
	case "implanted_shc", "implanted_pe", "implanted", "replaced":
		return "high", "analyzer"
	case "other":
		return "low", "host"
	default:
		return "medium", "host"
	}
}

func peSieveCounterFindings(values map[string]any, summary, explicitSev string) []Finding {
	var out []Finding
	hasImplantedSpecific := false
	for _, name := range peSieveCounterNames {
		if name == "implanted" && hasImplantedSpecific {
			continue
		}
		if name == "total_suspicious" && len(out) > 0 {
			continue
		}
		count := int64Field(values, name)
		if count <= 0 {
			continue
		}
		if name == "implanted_shc" || name == "implanted_pe" {
			hasImplantedSpecific = true
		}
		severity, severitySource := peSieveCounterSeverity(name, explicitSev)
		detail := fmt.Sprintf("pe-sieve reported %s=%d", name, count)
		if summary != "" {
			detail += "; " + summary
		}
		out = append(out, Finding{
			Stage: StageDynamic, Tool: "pe_sieve", Source: "litterbox", SeveritySource: severitySource,
			Rule: analyzerRule("pe_sieve", name), Severity: severity,
			Indicator: fmt.Sprintf("%s=%d", name, count), Detail: detail, Executes: true,
		})
	}
	return capAnalyzerFindings(out, maxAnalyzerFindings)
}

func peSieveDumpedRegions(raw string) []peSieveDump {
	var out []peSieveDump
	seen := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		base, ext := peSieveDumpedBase(line)
		if base == "" {
			continue
		}
		key := firstNonEmpty(NormalizeHexKey(base), strings.ToLower(base))
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, peSieveDump{base: key, ext: ext})
	}
	return out
}

func peSieveDumpedBase(line string) (string, string) {
	lower := strings.ToLower(line)
	if !strings.Contains(lower, "dumped module to:") && !strings.Contains(lower, "dumped pe to:") {
		return "", ""
	}
	for _, token := range strings.FieldsFunc(line, func(r rune) bool { return r == '\\' || r == ' ' }) {
		tlow := strings.ToLower(token)
		ext := ""
		for _, suffix := range []string{".shc", ".dll", ".exe"} {
			if strings.HasSuffix(tlow, suffix) {
				ext = suffix
				break
			}
		}
		if ext == "" {
			continue
		}
		trimmed := token[:len(token)-len(ext)]
		candidate, _, _ := strings.Cut(trimmed, ".")
		if norm := NormalizeHexKey(candidate); norm != "" {
			return norm, ext
		}
	}
	return "", ""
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
	DetectedAt string              `json:"detected_at"`
	Severity   string              `json:"severity"`
	Title      string              `json:"title"`
	RuleID     string              `json:"rule_id"`
	RuleUUID   string              `json:"rule_uuid"`
	Details    elasticAlertDetails `json:"details"`
	// Raw is the full Elastic document. Malware prevention records the model
	// that made the verdict here, which the projected details omit. Without it
	// a blocked file looks like an entropy problem instead of an ML verdict.
	Raw struct {
		File struct {
			Ext struct {
				MalwareClassification elasticMalwareClassification `json:"malware_classification"`
				QuarantineMessage     string                       `json:"quarantine_message"`
			} `json:"Ext"`
		} `json:"file"`
	} `json:"raw"`
}

type elasticAlertDetails struct {
	EventAction     elasticText         `json:"event_action"`
	EventCategory   []string            `json:"event_category"`
	EventCode       string              `json:"event_code"`
	EventOutcome    string              `json:"event_outcome"`
	Reason          string              `json:"reason"`
	RuleDescription string              `json:"rule_description"`
	RuleTags        []string            `json:"rule_tags"`
	RiskScore       float64             `json:"risk_score"`
	File            elasticAlertFile    `json:"file"`
	Process         elasticAlertProcess `json:"process"`
	Parent          elasticAlertParent  `json:"parent"`
	User            elasticAlertUser    `json:"user"`
}

type elasticAlertFile struct {
	Name      string     `json:"name"`
	Path      string     `json:"path"`
	Directory string     `json:"directory"`
	SHA256    string     `json:"sha256"`
	Size      elasticInt `json:"size"`
	PE        struct {
		Architecture string `json:"architecture"`
	} `json:"pe"`
}

type elasticAlertProcess struct {
	Name           string     `json:"name"`
	CommandLine    string     `json:"command_line"`
	Executable     string     `json:"executable"`
	EntityID       string     `json:"entity_id"`
	IntegrityLevel string     `json:"integrity_level"`
	SHA256         string     `json:"sha256"`
	Args           []string   `json:"args"`
	PID            elasticInt `json:"pid"`
}

type elasticAlertParent struct {
	Name        string     `json:"name"`
	CommandLine string     `json:"command_line"`
	Executable  string     `json:"executable"`
	PID         elasticInt `json:"pid"`
}

type elasticAlertUser struct {
	Name   string `json:"name"`
	Domain string `json:"domain"`
}

type elasticMalwareClassification struct {
	Identifier string  `json:"identifier"`
	Score      float64 `json:"score"`
	Threshold  float64 `json:"threshold"`
	Version    string  `json:"version"`
}

// edrCompletedBlocks decodes each completed EDR stage and calls visit until it
// returns true.
func edrCompletedBlocks(stages []StageResult, visit func(elasticBlock) bool) {
	for _, stage := range stages {
		if stage.Kind != StageEDR || stage.Status != "completed" || len(stage.Raw) == 0 {
			continue
		}
		var block elasticBlock
		if json.Unmarshal(stage.Raw, &block) != nil {
			continue
		}
		if visit(block) {
			return
		}
	}
}

// edrBlockedExecution reports whether a completed EDR stage recorded that the
// EDR stopped the payload before it ran. LitterBox marks an AV-denied spawn
// with summary.blocked_by_av and exec_status=virus. A killed_by_edr status
// alone is not a block: a crashed loader reports it with a nonzero exit code
// and no high-severity detection, and must stay offline so the debugger runs.
func edrBlockedExecution(stages []StageResult) (bool, string) {
	var blocked bool
	var reason string
	edrCompletedBlocks(stages, func(block elasticBlock) bool {
		status := strings.ToLower(strings.TrimSpace(block.Execution.ExecStatus))
		blocked = block.Summary.BlockedByAV ||
			strings.EqualFold(strings.TrimSpace(block.Status), "blocked_by_av") ||
			status == "virus"
		if !blocked {
			return false
		}
		reason = strings.TrimSpace(block.Execution.Message)
		if reason == "" {
			reason = "exec_status=" + status
		}
		return true
	})
	return blocked, reason
}

// edrDetection reports whether a completed EDR stage recorded a malware
// detection even when the harness did not mark the spawn blocked. A high or
// critical alert, or an ML score at or above its threshold, is a real endpoint
// verdict; when the agent did not check in, the host classifies the cycle as
// blocked instead of offline and skips the guest debugger.
func edrDetection(stages []StageResult) (bool, string) {
	var detected bool
	var reason string
	edrCompletedBlocks(stages, func(block elasticBlock) bool {
		for _, alert := range block.Alerts {
			ok, alertReason := edrAlertVerdict(alert)
			if !ok {
				continue
			}
			detected, reason = true, alertReason
			return true
		}
		return false
	})
	return detected, reason
}

// malwareModelKey combines a classifier identifier and version so scores from
// different model releases are never compared or merged in memory.
func malwareModelKey(identifier, version string) string {
	identifier = strings.TrimSpace(identifier)
	version = strings.TrimSpace(version)
	if identifier == "" {
		return ""
	}
	if version == "" {
		return identifier
	}
	return identifier + "@" + version
}

func edrAlertVerdict(alert elasticAlert) (bool, string) {
	severity, _ := elasticSeverity(alert.Severity, alert.Details.RiskScore)
	ml := alert.Raw.File.Ext.MalwareClassification
	highSeverity := severity == "high" || severity == "critical"
	mlVerdict := ml.Score > 0 && (ml.Threshold <= 0 || ml.Score >= ml.Threshold)
	if !highSeverity && !mlVerdict {
		return false, ""
	}
	reason := firstNonEmpty(alert.Title, alert.Details.Reason,
		alert.Details.RuleDescription, alert.Details.EventCode, "EDR alert")
	if modelKey := malwareModelKey(ml.Identifier, ml.Version); modelKey != "" {
		reason = fmt.Sprintf("%s (ml=%s score=%.3f threshold=%.3f)", reason, modelKey, ml.Score, ml.Threshold)
	}
	return true, strings.TrimSpace(reason)
}

// edrMalwareVerdict returns the strongest malware-classification verdict from
// the completed EDR stages. The score is the only fitness signal the endpoint
// exposes, so the loop records it alongside the block reason.
func edrMalwareVerdict(stages []StageResult) (model string, score, threshold float64) {
	edrCompletedBlocks(stages, func(block elasticBlock) bool {
		for _, alert := range block.Alerts {
			ml := alert.Raw.File.Ext.MalwareClassification
			if modelKey := malwareModelKey(ml.Identifier, ml.Version); modelKey != "" && ml.Score > score {
				model, score, threshold = modelKey, ml.Score, ml.Threshold
			}
		}
		return false
	})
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

// elasticAlertSummary is the alert's best available one-line description.
func elasticAlertSummary(alert elasticAlert) string {
	return firstNonEmpty(alert.Title, alert.Details.Reason, alert.Details.RuleDescription,
		alert.Details.EventCode, string(alert.Details.EventAction))
}

func elasticAlertFinding(alert elasticAlert, block elasticBlock, profile string) (Finding, string, bool) {
	summary := elasticAlertSummary(alert)
	title := summary
	severity, severitySource := elasticSeverity(alert.Severity, alert.Details.RiskScore)
	if title == "" && severity == "" {
		return Finding{}, "", false
	}
	if title == "" {
		title = "alert"
	}
	indicator := firstNonEmpty(summary, "elastic alert")
	key := normalizedFindingKey(title, indicator)
	if severity == "" {
		severity, severitySource = "medium", "host"
	}
	signal := ""
	if isElasticHarnessCleanup(alert) {
		signal = "baseline"
	}
	return Finding{
		Stage: StageEDR, Tool: profile, Source: "litterbox",
		SeveritySource: severitySource, Rule: analyzerRule(profile, title),
		Severity: severity, Indicator: indicator, Signal: signal,
		Detail: clipUTF8(sanitizeMultiline(elasticAlertDetail(alert, block)), 1000), Executes: true,
	}, key, true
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
	seen := map[string]int{}
	for _, alert := range block.Alerts {
		if finding, key, ok := elasticAlertFinding(alert, block, profile); ok {
			upsertAnalyzerFinding(&out, seen, key, finding)
		}
	}
	if finding, ok := elasticExecStatusFinding(block, profile); ok {
		out = append(out, finding)
	}
	return out, true
}

func elasticBlockHasCriticalAlert(block elasticBlock) bool {
	for _, alert := range block.Alerts {
		if isElasticHarnessCleanup(alert) {
			continue
		}
		if sev, _ := elasticSeverity(alert.Severity, alert.Details.RiskScore); sev == "critical" {
			return true
		}
	}
	return false
}

// elasticExecStatusFinding keeps a denied spawn visible: it is the harness
// result, not an Elastic detection, but it explains an otherwise empty alert
// list. killed_by_edr is ignored because LitterBox emits it for ordinary
// crashes; real blocks arrive with blocked_by_av, exec_status=virus, or a high
// prevention alert.
func elasticExecStatusFinding(block elasticBlock, profile string) (Finding, bool) {
	status := strings.ToLower(strings.TrimSpace(block.Execution.ExecStatus))
	message := strings.TrimSpace(block.Execution.Message)
	avBlocked := block.Summary.BlockedByAV ||
		strings.EqualFold(strings.TrimSpace(block.Status), "blocked_by_av") ||
		status == "virus"
	if avBlocked && len(block.Alerts) == 0 {
		indicator := firstNonEmpty(message, "blocked_by_av")
		detail := "Elastic profile " + profile + " blocked binary (AV intercept)"
		if block.Hostname != "" {
			detail += " host=" + block.Hostname
		}
		if block.Summary.BlockedByAV {
			detail += " blocked_by_av=true"
		}
		if message != "" {
			detail += "; " + message
		}
		return Finding{
			Stage: StageEDR, Tool: profile, Source: "litterbox", SeveritySource: "analyzer",
			Rule: analyzerRule(profile, "blocked-by-av"), Severity: "critical",
			Indicator: indicator, Detail: clipUTF8(sanitizeMultiline(detail), 1000), Executes: true,
		}, true
	}
	if status == "" || (status == "killed_by_edr" && !block.Summary.BlockedByAV) || status == "ok" || status == "success" || message == "" {
		return Finding{}, false
	}
	detail := "Elastic profile " + profile + " reported exec_status=" + status
	if block.Hostname != "" {
		detail += " host=" + block.Hostname
	}
	if block.Summary.BlockedByAV {
		detail += " blocked_by_av=true"
	}
	detail += "; " + message
	severity := "medium"
	if avBlocked && !elasticBlockHasCriticalAlert(block) {
		severity = "critical"
	}
	return Finding{
		Stage: StageEDR, Tool: profile, Source: "litterbox", SeveritySource: "host",
		Rule: analyzerRule(profile, "execution-"+status), Severity: severity,
		Indicator: message, Detail: clipUTF8(sanitizeMultiline(detail), 1000), Executes: true,
	}, true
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

type elasticDetailParts []string

func (parts *elasticDetailParts) add(key, value string) {
	if value = strings.TrimSpace(value); value != "" {
		*parts = append(*parts, key+"="+value)
	}
}

func (parts *elasticDetailParts) addFormatted(format string, args ...any) {
	*parts = append(*parts, fmt.Sprintf(format, args...))
}

// elasticAlertDetail renders the fields an operator needs to reproduce the
// detection: rule identity, event action and code, risk score, the detected
// file, the acting process and its parent, and the host and profile.
func elasticAlertDetail(alert elasticAlert, block elasticBlock) string {
	var parts elasticDetailParts
	elasticAlertContextDetail(&parts, alert, block)
	elasticAlertFileDetail(&parts, alert.Details.File)
	elasticAlertProcessDetail(&parts, alert.Details)
	elasticAlertParentDetail(&parts, alert.Details)
	elasticAlertMalwareDetail(&parts, alert.Raw.File.Ext.MalwareClassification,
		alert.Raw.File.Ext.QuarantineMessage)
	return strings.Join(parts, "; ")
}

func elasticAlertContextDetail(parts *elasticDetailParts, alert elasticAlert, block elasticBlock) {
	details := alert.Details
	parts.add("profile", blockProfile(block))
	parts.add("host", block.Hostname)
	parts.add("status", block.Status)
	parts.add("action", string(details.EventAction))
	parts.add("code", details.EventCode)
	parts.add("outcome", details.EventOutcome)
	if risk := elasticRiskScore(details.RiskScore); risk > 0 {
		parts.addFormatted("risk=%d", risk)
	}
	parts.add("rule_id", alert.RuleID)
	parts.add("rule_uuid", alert.RuleUUID)
	parts.add("detected_at", alert.DetectedAt)
}

func elasticAlertFileDetail(parts *elasticDetailParts, file elasticAlertFile) {
	if file.Path != "" || file.Name != "" {
		parts.add("file", firstNonEmpty(file.Path, file.Name))
	} else if file.Directory != "" {
		parts.add("directory", file.Directory)
	}
	parts.add("sha256", file.SHA256)
	if file.Size > 0 {
		parts.addFormatted("size=%d", file.Size)
	}
	parts.add("arch", file.PE.Architecture)
}

func elasticAlertProcessDetail(parts *elasticDetailParts, details elasticAlertDetails) {
	parts.add("process", details.Process.Name)
	if details.Process.PID != 0 {
		parts.addFormatted("pid=%d", details.Process.PID)
	}
	parts.add("cmd", details.Process.CommandLine)
	parts.add("entity_id", details.Process.EntityID)
	parts.add("integrity", details.Process.IntegrityLevel)
	if details.Process.SHA256 != "" && !strings.EqualFold(details.Process.SHA256, details.File.SHA256) {
		parts.add("process_sha256", details.Process.SHA256)
	}
}

func elasticAlertParentDetail(parts *elasticDetailParts, details elasticAlertDetails) {
	parts.add("parent", details.Parent.Name)
	if details.Parent.PID != 0 {
		parts.addFormatted("parent_pid=%d", details.Parent.PID)
	}
	parts.add("parent_cmd", details.Parent.CommandLine)
	user := details.User.Name
	if user != "" && details.User.Domain != "" {
		user = details.User.Domain + `\` + user
	}
	parts.add("user", user)
}

func elasticAlertMalwareDetail(parts *elasticDetailParts, ml elasticMalwareClassification, quarantine string) {
	if ml.Identifier != "" {
		parts.addFormatted("ml=%s score=%.3f threshold=%.3f", ml.Identifier, ml.Score, ml.Threshold)
		if ml.Version != "" {
			parts.addFormatted("ml_version=%s", ml.Version)
		}
	}
	if q := strings.TrimSpace(quarantine); q != "" && !strings.EqualFold(q, "Not found") {
		parts.addFormatted("quarantine=%s", q)
	}
}

func blockProfile(block elasticBlock) string {
	return firstNonEmpty(block.Profile, "elastic")
}

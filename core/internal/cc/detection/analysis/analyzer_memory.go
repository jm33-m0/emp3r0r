package analysis

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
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
	ignored := model.ActiveRuleSet().Analyzers.Moneta.IgnoreAnnotations
	if len(ignored) == 0 {
		ignored = []string{"unsigned module"}
	}
	for _, pat := range ignored {
		p := strings.ToLower(strings.TrimSpace(pat))
		if p != "" && strings.Contains(lower, p) {
			return false
		}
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
		return peSieveDumpedFindings(bases, block.Findings, rawText, summary, explicitSev)
	}
	return peSieveCounterFindings(block.Findings, summary, explicitSev)
}

type peSieveDump struct {
	base string
	ext  string
}

func peSieveSummaryCount(values map[string]any, rawText, field, label string) int64 {
	if c := int64Field(values, field); c > 0 {
		return c
	}
	want := strings.ToLower(label) + ":"
	for _, line := range strings.Split(rawText, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(trimmed), want) {
			rest := strings.TrimSpace(trimmed[len(want):])
			if n, err := strconv.ParseInt(rest, 10, 64); err == nil && n > 0 {
				return n
			}
		}
	}
	return 0
}

func peSieveDumpedFindings(dumps []peSieveDump, values map[string]any, rawText, summary, fallbackSeverity string) []Finding {
	implantedPE := peSieveSummaryCount(values, rawText, "implanted_pe", "Implanted PE")
	replaced := peSieveSummaryCount(values, rawText, "replaced", "Replaced")
	hooked := peSieveSummaryCount(values, rawText, "hooked", "Hooked")
	hdrsMod := peSieveSummaryCount(values, rawText, "hdrs_modified", "Hdrs Modified")
	iatHooks := peSieveSummaryCount(values, rawText, "iat_hooks", "IAT Hooks")
	peDumpsAreHooked := implantedPE == 0 && replaced == 0 && (hooked > 0 || hdrsMod > 0 || iatHooks > 0)

	explicitSev := analyzerLevelSeverity(fallbackSeverity)
	out := make([]Finding, 0, len(dumps))
	for _, dump := range dumps {
		kind := "implanted_pe"
		sev := explicitSev
		sevSource := "analyzer"
		if dump.ext == ".shc" {
			kind = "implanted_shc"
			if sev == "" {
				sev = "high"
			}
		} else if peDumpsAreHooked {
			kind = "hooked"
			if sev == "" {
				sev = "medium"
				sevSource = "host"
			}
		} else if sev == "" {
			sev = "high"
		}
		detail := fmt.Sprintf("pe-sieve dumped a modified region (%s) at 0x%s", kind, dump.base)
		if summary != "" {
			detail += "; " + summary
		}
		out = append(out, Finding{
			Stage: StageDynamic, Tool: "pe_sieve", Source: "litterbox", SeveritySource: sevSource,
			Rule: analyzerRule("pe_sieve", kind), Severity: sev,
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

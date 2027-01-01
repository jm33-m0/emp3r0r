package analysis

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"unicode"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

// --- static result parsing -------------------------------------------------

// yaraMatch mirrors the YARA JSON output the sandbox saves.
type yaraMatch struct {
	Rule      string         `json:"rule"`
	Namespace string         `json:"namespace"`
	Tags      []string       `json:"tags"`
	Meta      map[string]any `json:"meta"`
	Metadata  map[string]any `json:"metadata"`
	Strings   []any          `json:"strings"`
}

type stringAnalyzerFindings struct {
	SuspiciousStrings   []string `json:"found_suspicious_strings"`
	SuspiciousFunctions []string `json:"found_suspicious_functions"`
	InterestingStrings  []string `json:"found_interesting_strings"`
	Commands            []string `json:"found_commands"`
	Domains             []string `json:"found_domains"`
	IPs                 []string `json:"found_ip"`
	URLs                []string `json:"found_url"`
	Paths               []string `json:"found_path"`
	RegistryKeys        []string `json:"found_registry_keys"`
	DLLs                []string `json:"found_dll"`
	Functions           []string `json:"found_functions"`
	Network             []string `json:"found_network_indicators"`
	FileOperations      []string `json:"found_file_operations"`
	Emails              []string `json:"found_emails"`
	ErrorMessages       []string `json:"found_error_messages"`
}

func parseStatic(raw json.RawMessage) []Finding {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil
	}
	var findings []Finding

	if yaraRaw, ok := top["yara"]; ok {
		var report struct {
			Matches []yaraMatch `json:"matches"`
			Status  string      `json:"status"`
			Errors  any         `json:"errors"`
		}
		if json.Unmarshal(yaraRaw, &report) == nil {
			for _, match := range report.Matches {
				severity, detail := yaraMeta(match)
				if len(match.Strings) == 0 {
					findings = append(findings, Finding{Tool: "yara", Severity: severity, Rule: match.Rule, Indicator: match.Rule, Detail: detail})
					continue
				}
				for _, item := range match.Strings {
					for _, text := range yaraStrings(item) {
						findings = append(findings, Finding{Tool: "yara", Severity: severity, Rule: match.Rule, Indicator: text, Detail: detail})
					}
				}
			}
		}
	}

	if elfRaw, ok := top["elf"]; ok {
		var report struct {
			Findings []struct {
				Severity  string `json:"severity"`
				Rule      string `json:"rule"`
				Indicator string `json:"indicator"`
				Detail    string `json:"detail"`
			} `json:"findings"`
		}
		if json.Unmarshal(elfRaw, &report) == nil {
			for _, item := range report.Findings {
				findings = append(findings, Finding{
					Tool: "elf", Severity: item.Severity, Rule: item.Rule,
					Indicator: firstNonEmpty(item.Indicator, item.Rule), Detail: item.Detail,
				})
			}
		}
	}

	if stringsRaw, ok := top["stringnalyzer"]; ok {
		var report struct {
			Findings stringAnalyzerFindings `json:"findings"`
		}
		if json.Unmarshal(stringsRaw, &report) == nil {
			for _, group := range []struct {
				items    []string
				severity string
			}{
				{report.Findings.SuspiciousStrings, "high"},
				{report.Findings.SuspiciousFunctions, "medium"},
				{report.Findings.Commands, "medium"},
				{report.Findings.Network, "medium"},
				{report.Findings.Domains, "low"},
				{report.Findings.URLs, "low"},
				{report.Findings.IPs, "low"},
				{report.Findings.Paths, "low"},
				{report.Findings.RegistryKeys, "medium"},
				{report.Findings.DLLs, "low"},
				{report.Findings.Functions, "low"},
				{report.Findings.FileOperations, "low"},
				{report.Findings.InterestingStrings, "low"},
				{report.Findings.Emails, "low"},
				{report.Findings.ErrorMessages, "low"},
			} {
				for i, item := range group.items {
					if i >= maxStringAnalyzerItems {
						break
					}
					findings = append(findings, Finding{Tool: "stringnalyzer", Severity: group.severity, Indicator: item})
				}
			}
		}
	}

	if checkRaw, ok := top["checkplz"]; ok {
		findings = append(findings, parseCheckPlz(checkRaw)...)
	}
	for i := range findings {
		if findings[i].Stage == "" {
			findings[i].Stage = StageStatic
		}
	}
	return findings
}

// parseCheckPlz turns the AV scanner's verdict into findings. A positive
// initial_threat or final_threat_detection is a detection, not static hygiene:
// the endpoint engine flagged the file as malware, so the class must not be
// hygiene or the loop would keep a detected build as clean.
func parseCheckPlz(raw json.RawMessage) []Finding {
	var report struct {
		Findings map[string]any `json:"findings"`
	}
	if json.Unmarshal(raw, &report) != nil {
		return nil
	}
	var findings []Finding
	for _, key := range []string{"initial_threat", "final_threat_detection"} {
		threat, ok := checkPlzThreat(report.Findings[key])
		if !ok {
			continue
		}
		findings = append(findings, Finding{
			Stage: StageEDR, Tool: "checkplz", Severity: "critical", Rule: key,
			Indicator: threat,
		})
	}
	return findings
}

// checkPlzThreat reports whether a scan value names a threat. The scanner
// reports a clean file as false, null, or an empty/"clean" string.
func checkPlzThreat(value any) (string, bool) {
	switch typed := value.(type) {
	case nil:
		return "", false
	case bool:
		if !typed {
			return "", false
		}
		return "flagged", true
	case string:
		text := strings.TrimSpace(typed)
		switch strings.ToLower(text) {
		case "", "clean", "none", "false", "null", "n/a", "no", "0":
			return "", false
		}
		return text, true
	case float64:
		if typed == 0 {
			return "", false
		}
	case map[string]any:
		if len(typed) == 0 {
			return "", false
		}
	case []any:
		if len(typed) == 0 {
			return "", false
		}
	}
	text := strings.TrimSpace(fmt.Sprintf("%v", value))
	if text == "" {
		return "", false
	}
	return text, true
}

func yaraMeta(match yaraMatch) (string, string) {
	severity := "medium"
	for _, meta := range []map[string]any{match.Meta, match.Metadata} {
		if meta == nil {
			continue
		}
		if value, ok := meta["severity"]; ok {
			severity = normalizeSeverity(fmt.Sprintf("%v", value))
		}
	}
	var details []string
	for _, meta := range []map[string]any{match.Meta, match.Metadata} {
		for _, key := range []string{"description", "author", "reference"} {
			if value, ok := meta[key]; ok {
				details = append(details, fmt.Sprintf("%s=%v", key, value))
			}
		}
	}
	return severity, strings.Join(details, "; ")
}

// yaraStrings extracts the matched text from a YARA string entry.
func yaraStrings(item any) []string {
	entry, ok := item.(map[string]any)
	if !ok {
		return nil
	}
	var out []string
	for _, key := range []string{"data", "match", "value"} {
		value, ok := entry[key]
		if !ok {
			continue
		}
		switch v := value.(type) {
		case string:
			out = append(out, decodeMaybeBase64(v))
		case []any:
			for _, element := range v {
				if text, ok := element.(string); ok {
					out = append(out, decodeMaybeBase64(text))
				}
			}
		}
	}
	return out
}

func decodeMaybeBase64(text string) string {
	text = strings.TrimSpace(text)
	if len(text) < 8 || len(text)%4 != 0 {
		return text
	}
	decoded, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		return text
	}
	printable := 0
	for _, r := range string(decoded) {
		if unicode.IsPrint(r) || r == '\n' || r == '\t' || r == '\r' {
			printable++
		}
	}
	if printable < len(decoded)*9/10 {
		return text
	}
	return string(decoded)
}

// parseInfo extracts static hygiene findings from the uploaded file metadata.
// The source is target-controlled, so every string is bounded and sanitized by
// addFinding before it reaches the model or the database.
func parseInfo(raw json.RawMessage) []Finding {
	if len(raw) == 0 {
		return nil
	}
	var top map[string]any
	if json.Unmarshal(raw, &top) != nil {
		return nil
	}
	pe, _ := top["pe_info"].(map[string]any)
	if pe == nil {
		return nil
	}
	collector := feedbackParseInfoCollector{
		findings: make([]Finding, 0, 8),
		seen:     map[string]struct{}{},
	}
	collector.addChecksum(pe)
	collector.addDetectionNotes(pe)
	collector.addImports(pe)
	collector.addSections(pe)
	return collector.findings
}

type feedbackParseInfoCollector struct {
	findings []Finding
	seen     map[string]struct{}
}

func (c *feedbackParseInfoCollector) add(finding Finding) {
	finding.Tool = "pe-info"
	finding.Stage = StageStatic
	key := strings.ToLower(strings.TrimSpace(finding.Rule)) + "|" + strings.ToLower(strings.TrimSpace(finding.Indicator))
	if _, ok := c.seen[key]; ok {
		return
	}
	c.seen[key] = struct{}{}
	c.findings = append(c.findings, finding)
}

func (c *feedbackParseInfoCollector) checksumFinding(detail string) Finding {
	return Finding{
		Severity:   "medium",
		Rule:       "pe/checksum",
		Indicator:  "PE checksum",
		Detail:     clipUTF8(sanitizeLine(clipUTF8(detail, 1024)), 300),
		SourceHint: "OUTPUT_ABS",
	}
}

func isGoOrRustBuild(pe map[string]any) bool {
	exempt := model.ActiveRuleSet().Analyzers.PEHygiene.ChecksumExemptToolchains
	if len(exempt) == 0 {
		exempt = []string{"go", "rust"}
	}
	matches := func(raw string) bool {
		bw := strings.ToLower(strings.TrimSpace(raw))
		if bw == "" {
			return false
		}
		for _, tc := range exempt {
			if strings.EqualFold(strings.TrimSpace(tc), bw) {
				return true
			}
		}
		return false
	}
	if matches(jsonString(pe["build_with"])) {
		return true
	}
	if checksum, ok := pe["checksum_info"].(map[string]any); ok {
		if matches(jsonString(checksum["build_with"])) {
			return true
		}
	}
	return false
}

func checksumValuesDiffer(stored, calculated string) bool {
	if stored == "" || calculated == "" {
		return false
	}
	sVal, sErr := strconv.ParseUint(stored, 0, 64)
	cVal, cErr := strconv.ParseUint(calculated, 0, 64)
	if sErr == nil && cErr == nil {
		return sVal != cVal
	}
	return !strings.EqualFold(stored, calculated)
}

func (c *feedbackParseInfoCollector) addChecksum(pe map[string]any) {
	checksum, ok := pe["checksum_info"].(map[string]any)
	if !ok {
		return
	}
	if isGoOrRustBuild(pe) {
		return
	}
	valid, hasValid := checksum["is_valid"].(bool)
	needsUpdate, _ := checksum["needs_update"].(bool)
	stored := clipUTF8(sanitizeLine(clipUTF8(jsonString(checksum["stored_checksum"]), 128)), 32)
	calculated := clipUTF8(sanitizeLine(clipUTF8(jsonString(checksum["calculated_checksum"]), 128)), 32)
	mismatch := (hasValid && !valid) || needsUpdate || (!hasValid && checksumValuesDiffer(stored, calculated))
	if mismatch {
		detail := "PE checksum is missing or invalid"
		if stored != "" || calculated != "" {
			detail = fmt.Sprintf("stored checksum %s, calculated %s",
				firstNonEmpty(stored, "unknown"), firstNonEmpty(calculated, "unknown"))
		}
		c.add(c.checksumFinding(detail))
	}
}

func (c *feedbackParseInfoCollector) addDetectionNotes(pe map[string]any) {
	skipChecksum := isGoOrRustBuild(pe)
	for i, item := range anySlice(pe["detection_notes"]) {
		if i >= maxInfoDetectionNotes {
			break
		}
		note, ok := item.(string)
		if !ok || strings.TrimSpace(note) == "" {
			continue
		}
		note = clipUTF8(note, 4096)
		lower := strings.ToLower(note)
		switch {
		case strings.Contains(lower, "checksum") &&
			(strings.Contains(lower, "invalid") || strings.Contains(lower, "mismatch") || strings.Contains(lower, "missing")):
			if !skipChecksum {
				c.add(c.checksumFinding(note))
			}
		case strings.Contains(lower, "non-standard pe section") || strings.Contains(lower, "nonstandard pe section"):
			c.add(Finding{
				Severity:   "medium",
				Rule:       "pe/sections",
				Indicator:  "Non-standard PE sections",
				Detail:     clipUTF8(sanitizeLine(note), 300),
				SourceHint: ".section",
			})
		case strings.Contains(lower, "process injection"):
			c.add(Finding{
				Severity:   "medium",
				Rule:       "pe/injection",
				Indicator:  "Process injection capabilities",
				Detail:     clipUTF8(sanitizeLine(note), 300),
				SourceHint: "VirtualAllocEx",
			})
		}
	}
}

func (c *feedbackParseInfoCollector) addImports(pe map[string]any) {
	for i, entry := range anySlice(pe["suspicious_imports"]) {
		if i >= maxInfoImports {
			break
		}
		imp, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		if isRuntime, _ := imp["is_runtime_import"].(bool); isRuntime {
			continue
		}
		fn, _ := imp["function"].(string)
		dll, _ := imp["dll"].(string)
		fn = clipUTF8(sanitizeLine(clipUTF8(fn, 512)), 200)
		dll = clipUTF8(sanitizeLine(clipUTF8(dll, 512)), 200)
		if fn == "" {
			continue
		}
		c.add(Finding{
			Severity:   "low",
			Rule:       "pe/import",
			Indicator:  fn,
			Detail:     "suspicious import from " + dll,
			SourceHint: fn,
		})
	}
}

func (c *feedbackParseInfoCollector) addSections(pe map[string]any) {
	entropyHigh := model.ActiveRuleSet().Analyzers.PEHygiene.EntropyHigh
	if entropyHigh <= 0 {
		entropyHigh = 7.5
	}
	for i, section := range anySlice(pe["sections"]) {
		if i >= maxInfoSections {
			break
		}
		sec, ok := section.(map[string]any)
		if !ok {
			continue
		}
		name, _ := sec["name"].(string)
		name = clipUTF8(sanitizeLine(clipUTF8(name, 256)), 64)
		entropy, ok := numberValue(sec["entropy"])
		if !ok || entropy < entropyHigh || name == "" {
			continue
		}
		c.add(Finding{
			Severity:   "medium",
			Rule:       "pe/entropy",
			Indicator:  name,
			Detail:     fmt.Sprintf("section entropy %.2f", entropy),
			SourceHint: name,
		})
	}
}

// parseRiskFactors turns the sandbox's aggregate risk factors into the same
// first-class findings as the detailed analyzer output. The strings are
// target-controlled, so only known patterns are promoted and every detail is
// bounded.
func parseRiskFactors(factors []string) []Finding {
	findings := make([]Finding, 0, 4)
	seen := map[string]struct{}{}
	add := func(finding Finding) {
		key := strings.ToLower(strings.TrimSpace(finding.Rule)) + "|" + strings.ToLower(strings.TrimSpace(finding.Indicator))
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		findings = append(findings, finding)
	}
	for i, factor := range factors {
		if i >= maxInfoRiskFactors {
			break
		}
		factor = strings.TrimSpace(sanitizeLine(clipUTF8(factor, 4096)))
		if factor == "" {
			continue
		}
		lower := strings.ToLower(factor)
		switch {
		case strings.Contains(lower, "checksum") &&
			(strings.Contains(lower, "mismatch") || strings.Contains(lower, "invalid") || strings.Contains(lower, "missing")):
			add(Finding{
				Stage: StageStatic, Tool: "pe-info", Severity: "medium",
				Rule: "pe/checksum", Indicator: "PE checksum",
				Detail: clipUTF8(factor, 300), SourceHint: "OUTPUT_ABS",
			})
		case strings.Contains(lower, "non-standard pe section") || strings.Contains(lower, "nonstandard pe section"):
			add(Finding{
				Stage: StageStatic, Tool: "pe-info", Severity: "medium",
				Rule: "pe/sections", Indicator: "Non-standard PE sections",
				Detail: clipUTF8(factor, 300), SourceHint: ".section",
			})
		case strings.Contains(lower, "process injection"):
			add(Finding{
				Stage: StageStatic, Tool: "pe-info", Severity: "medium",
				Rule: "pe/injection", Indicator: "Process injection capabilities",
				Detail: clipUTF8(factor, 300), SourceHint: "VirtualAllocEx",
			})
		case strings.Contains(lower, "defender") &&
			(strings.Contains(lower, "flagged") || strings.Contains(lower, "verdict") || strings.Contains(lower, "threat")):
			add(Finding{
				Stage: StageTelemetry, Tool: "defender", Severity: "critical",
				Rule: "defender/verdict", Indicator: "Defender threat verdict",
				Detail: clipUTF8(factor, 300),
			})
		}
	}
	return findings
}

func findingDedupeKey(finding Finding) string {
	rule := strings.ToLower(strings.TrimSpace(finding.Rule))
	rule = strings.TrimPrefix(rule, "falco/")
	return rule + "|" + strings.ToLower(strings.TrimSpace(finding.Indicator))
}

func findingSupersedes(existing, incoming Finding) bool {
	if severityRank(incoming.Severity) < severityRank(existing.Severity) {
		return true
	}
	return severityRank(incoming.Severity) == severityRank(existing.Severity) &&
		existing.Stage == StageTelemetry && incoming.Stage != StageTelemetry
}

// dedupeFindings collapses a sandbox-native Falco finding and the
// telemetry-derived falco/<rule> finding for the same alert. The comparison
// strips the source prefix; no rule name is special-cased.
func dedupeFindings(findings []Finding) []Finding {
	seen := make(map[string]int, len(findings))
	out := make([]Finding, 0, len(findings))
	for _, finding := range findings {
		key := findingDedupeKey(finding)
		if index, ok := seen[key]; ok {
			if findingSupersedes(out[index], finding) {
				// Keep the stricter severity; on equal severity the analyzer's
				// own stage keeps fuller evidence than a telemetry summary row.
				out[index] = finding
			}
			continue
		}
		seen[key] = len(out)
		out = append(out, finding)
	}
	return out
}

func hasFindingRule(findings []Finding, rule string) bool {
	for _, finding := range findings {
		if strings.EqualFold(finding.Rule, rule) {
			return true
		}
	}
	return false
}

func numberValue(value any) (float64, bool) {
	switch typed := value.(type) {
	case float64:
		return typed, true
	case json.Number:
		parsed, err := typed.Float64()
		return parsed, err == nil
	case int:
		return float64(typed), true
	case int64:
		return float64(typed), true
	}
	return 0, false
}

func anySlice(value any) []any {
	if slice, ok := value.([]any); ok {
		return slice
	}
	return nil
}

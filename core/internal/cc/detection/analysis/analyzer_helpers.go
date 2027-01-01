package analysis

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

const sourceSniffBytes = 8 << 10

func clipUTF8(text string, limit int) string {
	if limit <= 0 || len(text) <= limit {
		return text
	}
	text = text[:limit]
	for !utf8.ValidString(text) && len(text) > 0 {
		text = text[:len(text)-1]
	}
	return text
}

func decodeJSON(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, err
	}
	return value, nil
}

func parsedAnalyzer(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "hsb", "moneta", "patriot", "pe_sieve", "pe-sieve", "edr/elastic", "info", "checkplz", "static/checkplz":
		return true
	}
	return false
}

// analyzerDetailFindings extracts the analyzer's own findings from its event
// payload. Without this, the findings table carries only the coverage summary
// row, and a query for the concrete rule (pe/sections, an AV threat) finds
// nothing even though the analyzer reported it.
func analyzerDetailFindings(name string, raw json.RawMessage) []Finding {
	if len(raw) == 0 {
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "info":
		return parseInfo(raw)
	case "static/checkplz", "checkplz":
		return parseCheckPlz(raw)
	}
	return nil
}

// analyzerMetadataKeys are result-block keys that carry run status rather than
// analyzer output.
var analyzerMetadataKeys = map[string]bool{
	"status":    true,
	"error":     true,
	"errors":    true,
	"message":   true,
	"timestamp": true,
	"warning":   true,
	"warnings":  true,
}

// forEachAnalyzer calls fn for every analyzer block in one static or dynamic
// result. Scalar entries (status, counts) are skipped, and a "results"
// envelope is unwrapped without hiding any sibling analyzer.
func forEachAnalyzer(raw json.RawMessage, fn func(name string, block json.RawMessage)) {
	if len(raw) == 0 {
		return
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return
	}
	names := make([]string, 0, len(top))
	for name := range top {
		if name == "results" {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if analyzerMetadataKeys[strings.ToLower(name)] {
			continue
		}
		block := bytes.TrimSpace(top[name])
		if len(block) == 0 || (block[0] != '{' && block[0] != '[') {
			continue
		}
		fn(name, top[name])
	}
	if wrapped, ok := top["results"]; ok {
		forEachAnalyzer(wrapped, fn)
	}
}

// analyzerFindingKeys are the containers an analyzer uses to report what it
// found.
var analyzerFindingKeys = map[string]bool{
	"findings":   true,
	"alerts":     true,
	"detections": true,
	"anomalies":  true,
	"suspicious": true,
	"matches":    true,
	"hits":       true,
	"threats":    true,
	"indicators": true,
	"iocs":       true,
	"signatures": true,
	"rules":      true,
}

// analyzerReport returns the strongest explicit severity in one analyzer block
// and whether the block reports anything at all. Empty collections, zero
// counters, scan statistics, and false booleans do not count, so a clean scan
// never becomes a finding.
func analyzerReport(raw json.RawMessage) (string, bool) {
	value, err := decodeJSON(raw)
	if err != nil {
		return "", false
	}
	var (
		findingSeverity string
		hintSeverity    string
		reported        bool
	)
	var walk func(node any, inFinding bool, depth int)
	walk = func(node any, inFinding bool, depth int) {
		if depth > 12 {
			return
		}
		switch typed := node.(type) {
		case map[string]any:
			for key, child := range typed {
				lower := strings.ToLower(strings.TrimSpace(key))
				// Only an explicit severity ranks a detection. A logging
				// level such as "level": "info" must not silence an
				// analyzer that reported findings, and a severity outside a
				// finding container may raise the result but not lower it:
				// analyzer output can echo the sample's own text.
				if lower == "severity" {
					if level := analyzerSeverity(child); level != "" {
						if inFinding {
							findingSeverity = strongerSeverity(findingSeverity, level)
						} else {
							hintSeverity = strongerSeverity(hintSeverity, level)
						}
					}
					continue
				}
				childInFinding := inFinding || analyzerFindingKeys[lower]
				if (childInFinding || analyzerDetectionKey(lower)) && analyzerSignal(child, lower) {
					reported = true
				}
				walk(child, childInFinding, depth+1)
			}
		case []any:
			for _, child := range typed {
				walk(child, inFinding, depth+1)
			}
		}
	}
	walk(value, false, 0)
	switch {
	case !reported:
		return "", false
	case findingSeverity != "":
		return findingSeverity, true
	case severityRank(hintSeverity) < severityRank("medium"):
		return hintSeverity, true
	default:
		return "medium", true
	}
}

// analyzerDetectionKey matches keys that name a detection or its count rather
// than a scan statistic such as scanned files, bytes, or elapsed time. A
// signature-database size is a configuration value, not a hit.
func analyzerDetectionKey(key string) bool {
	for _, token := range []string{"time", "duration", "elapsed", "bytes", "scanned", "size"} {
		if strings.Contains(key, token) {
			return false
		}
	}
	for _, token := range []string{
		"find", "threat", "susp", "malic", "detect", "anomal", "vulnerab",
		"inject", "hollow", "rwx", "hook", "ioc", "indicator", "match", "alert", "hit",
	} {
		if strings.Contains(key, token) {
			return true
		}
	}
	return false
}

// analyzerSignal reports whether one value under a finding container or a
// detection-named key is an actual detection. Negative text such as "none" or
// "clean" is not a detection, and an array of matches counts while an empty
// one does not. A string only counts under a detection-named key: analyzer
// blocks are full of descriptive strings (file paths, process names, scan
// notes), and counting those made every analyzer report a finding on every
// run, including a clean scan.
func analyzerSignal(node any, key string) bool {
	switch typed := node.(type) {
	case bool:
		return typed
	case string:
		if !analyzerDetectionKey(key) {
			return false
		}
		return analyzerMeaningfulString(typed)
	case json.Number:
		if !analyzerDetectionKey(key) {
			return false
		}
		value, err := typed.Float64()
		return err == nil && value > 0
	case []any:
		return len(typed) > 0
	case map[string]any:
		for childKey, child := range typed {
			if analyzerSignal(child, strings.ToLower(strings.TrimSpace(childKey))) {
				return true
			}
		}
	}
	return false
}

// analyzerMeaningfulString reports whether a text value asserts a detection
// rather than naming its absence.
func analyzerMeaningfulString(text string) bool {
	text = strings.ToLower(strings.TrimSpace(text))
	switch text {
	case "", "-", "0", "no", "none", "false", "nil", "null", "n/a", "na",
		"clean", "ok", "nothing", "benign", "not found", "not detected",
		"no findings", "no threats", "no detections", "no anomalies":
		return false
	}
	if value, err := strconv.ParseFloat(text, 64); err == nil && value <= 0 {
		return false
	}
	return true
}

// analyzerSeverity reads an explicit severity from an analyzer block, ignoring
// labels that are not severities.
func analyzerSeverity(value any) string {
	text := ""
	switch typed := value.(type) {
	case string:
		text = typed
	case json.Number:
		text = typed.String()
	}
	text = strings.ToLower(strings.TrimSpace(text))
	switch text {
	case "critical", "high", "medium", "low", "info":
		return text
	case "100", "80", "50", "20", "5":
		return normalizeSeverity(text)
	}
	return ""
}

func strongerSeverity(current, candidate string) string {
	if current == "" || severityRank(candidate) < severityRank(current) {
		return candidate
	}
	return current
}

func ParsedAnalyzer(name string) bool { return parsedAnalyzer(name) }
func AnalyzerDetailFindings(name string, raw json.RawMessage) []Finding {
	return analyzerDetailFindings(name, raw)
}

func ForEachAnalyzer(raw json.RawMessage, fn func(string, json.RawMessage)) {
	forEachAnalyzer(raw, fn)
}
func AnalyzerReport(raw json.RawMessage) (string, bool) { return analyzerReport(raw) }

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func FirstNonEmpty(values ...string) string { return firstNonEmpty(values...) }

func jsonString(value any) string {
	switch typed := value.(type) {
	case string:
		return typed
	case json.Number:
		return typed.String()
	case float64:
		return fmt.Sprintf("%v", typed)
	default:
		return ""
	}
}

func JSONString(value any) string { return jsonString(value) }

func SkipSourceDir(name string) bool { return model.SkipSourceDir(name) }

func ReadBoundedSource(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%s is a directory", filepath.Base(path))
	}
	head := make([]byte, sourceSniffBytes)
	n, err := io.ReadFull(file, head)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil, err
	}
	head = head[:n]
	if bytes.IndexByte(head, 0) >= 0 {
		return nil, fmt.Errorf("%s is a binary file", filepath.Base(path))
	}
	rest, err := io.ReadAll(io.LimitReader(file, maxSourceFileBytes+1-int64(n)))
	if err != nil {
		return nil, err
	}
	data := append(head, rest...)
	if len(data) > maxSourceFileBytes {
		return nil, fmt.Errorf("%s exceeds the read bound", filepath.Base(path))
	}
	return data, nil
}

func ActionableFinding(finding Finding) bool {
	if finding.Signal == "noise" || finding.Signal == "baseline" {
		return false
	}
	if finding.Rule == "defender/verdict" || isEDRDetection(finding) {
		return true
	}
	if finding.Owner != "" && actionableSeverity(finding.Severity) {
		return true
	}
	if finding.Stage == StageTelemetry && ActionableTelemetryRule(finding.Rule) && actionableSeverity(finding.Severity) {
		return true
	}
	if len(finding.Sources) == 0 {
		return false
	}
	return finding.Severity == "high" || finding.Severity == "critical" ||
		(finding.Stage == StageTelemetry && finding.Severity == "medium")
}

func ActionableTelemetryRule(rule string) bool {
	norm := strings.ToLower(strings.TrimSpace(rule))
	if norm == "" {
		return false
	}
	if strings.HasPrefix(norm, "falco/") {
		return true
	}
	rs := model.ActiveRuleSet()
	if rs != nil {
		for _, r := range rs.Rules {
			if strings.EqualFold(strings.TrimSpace(r.ID), norm) {
				if r.Actionable != nil {
					return *r.Actionable
				}
				sig := strings.ToLower(strings.TrimSpace(r.Signal))
				if sig == "noise" || sig == "baseline" {
					return false
				}
				return rs.Scoring.IsActionableWeight(rs.Scoring.SeverityWeight(r.Severity))
			}
		}
		for _, c := range rs.Correlations {
			if strings.EqualFold(strings.TrimSpace(c.ID), norm) {
				return rs.Scoring.IsActionableWeight(rs.Scoring.SeverityWeight(c.Severity))
			}
		}
	}
	// Fallback for built-in/custom telemetry/* rules not yet declared in YAML.
	switch norm {
	case "telemetry/cross-process-write",
		"telemetry/cross-process-protect",
		"telemetry/cross-process-alloc",
		"telemetry/self-protect",
		"telemetry/thread-suspend",
		"telemetry/remote-thread",
		"telemetry/child-process",
		"telemetry/process-access",
		"telemetry/thread-access",
		"telemetry/map-view",
		"telemetry/file-write",
		"telemetry/network",
		"telemetry/hook",
		"telemetry/memfd",
		"telemetry/ptrace",
		"telemetry/process-vm",
		"telemetry/exec-memory",
		"telemetry/kernel-module",
		"telemetry/namespace",
		"telemetry/writable-exec":
		return true
	}
	return false
}

func actionableFinding(finding Finding) bool { return ActionableFinding(finding) }
func actionableTelemetryRule(rule string) bool {
	return ActionableTelemetryRule(rule)
}
func skipSourceDir(name string) bool                { return SkipSourceDir(name) }
func readBoundedSource(path string) ([]byte, error) { return ReadBoundedSource(path) }

// Actionable helpers exported for the loop engine facade.
var (
	ActionableSeverity        = actionableSeverity
	AnalyzerRule              = analyzerRule
	BlockProfile              = blockProfile
	AppendUnique              = appendUnique
	CheckPlzThreat            = checkPlzThreat
	ClassifyFinding           = classifyFinding
	Clip                      = clip
	DedupeFindings            = dedupeFindings
	EDRBlockedExecution       = edrBlockedExecution
	EDRDetection              = edrDetection
	EDRMalwareVerdict         = edrMalwareVerdict
	ElasticExecStatusFinding  = elasticExecStatusFinding
	ElasticRiskScore          = elasticRiskScore
	ElasticSeverity           = elasticSeverity
	FindingPriority           = findingPriority
	NewLocator                = newLocator
	NewSourceIndex            = newSourceIndex
	NormalizeSeverity         = normalizeSeverity
	NumberValue               = numberValue
	ParseDynamicResults       = parseDynamicResults
	ParseEDRResults           = parseEDRResults
	ParseGeneric              = parseGeneric
	ParseHexRegion            = parseHexRegion
	ParseInfo                 = parseInfo
	ParseStatic               = parseStatic
	PriorityBrief             = priorityBrief
	SanitizeFindingText       = sanitizeFindingText
	SanitizeLine              = sanitizeLine
	SanitizeMultiline         = sanitizeMultiline
	SanitizePayloadChange     = sanitizePayloadChange
	SanitizeStrings           = sanitizeStrings
	SanitizeTelemetryCoverage = sanitizeTelemetryCoverage
	SeverityRank              = severityRank
	SlugRule                  = slugRule
	SortFindings              = sortFindings
	StringField               = stringField
	TelemetrySourceHint       = telemetrySourceHint
)

func (l *locator) Locate(indicator string) []SourceLocation {
	return l.locate(indicator)
}

const MaxSourceFileBytes = maxSourceFileBytes

// FindingCounts is the comparable finding count breakdown.
type FindingCounts struct {
	High            int
	Medium          int
	Static          int
	Total           int
	Verdicts        int
	DetectionHigh   int
	DetectionMedium int
	HygieneHigh     int
	HygieneMedium   int
	MemoryHigh      int
	MemoryMedium    int
	HygieneStatic   int
	StableTotal     int
	Keys            map[string]struct{}
}

func CountFindings(findings []model.Finding) FindingCounts {
	counts := FindingCounts{Total: len(findings)}
	for _, finding := range findings {
		severity := strings.ToLower(strings.TrimSpace(finding.Severity))
		class := ClassifyFinding(finding)
		switch severity {
		case "critical", "high":
			counts.High++
			switch class {
			case FindingDetection:
				counts.DetectionHigh++
			case FindingHygiene:
				counts.HygieneHigh++
			case FindingMemory:
				counts.MemoryHigh++
			}
		case "medium":
			counts.Medium++
			switch class {
			case FindingDetection:
				counts.DetectionMedium++
			case FindingHygiene:
				counts.HygieneMedium++
			case FindingMemory:
				counts.MemoryMedium++
			}
		}
		if finding.Stage == model.StageStatic {
			counts.Static++
		}
		if class == FindingHygiene {
			counts.HygieneStatic++
		}
		if class != FindingContext {
			counts.StableTotal++
		}
		if (class == FindingDetection || class == FindingMemory) && finding.Owner != "" && finding.RegionSize > 0 {
			if counts.Keys == nil {
				counts.Keys = make(map[string]struct{})
			}
			counts.Keys[model.FindingKey(finding)] = struct{}{}
		}
	}
	return counts
}

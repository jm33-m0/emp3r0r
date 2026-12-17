package detection

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

const (
	maxFeedbackFindings    = 100
	maxSourceFiles         = 5000
	maxSourceFileBytes     = 2 << 20
	maxSourceTotalBytes    = 16 << 20
	maxSourceLocations     = 3
	maxGenericNodes        = 20000
	maxGenericFindings     = 200
	maxStringAnalyzerItems = 8
	maxInfoDetectionNotes  = 32
	maxInfoImports         = 64
	maxInfoSections        = 64
	maxInfoRiskFactors     = 32
)

// SourceLocation is one place in the module source a detection maps to.
type SourceLocation struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Column  int    `json:"column"`
	Excerpt string `json:"excerpt"`
}

// Finding is one detection indicator with the source it maps to.
type Finding struct {
	Stage     StageKind        `json:"stage"`
	Tool      string           `json:"tool"`
	Severity  string           `json:"severity"`
	Rule      string           `json:"rule,omitempty"`
	Indicator string           `json:"indicator"`
	Signal    string           `json:"signal,omitempty"`
	Detail    string           `json:"detail,omitempty"`
	Executes  bool             `json:"executes"`
	Sources   []SourceLocation `json:"sources,omitempty"`
	// RegionBase and RegionSize carry a memory analyzer's own region evidence.
	// They are set only from the analyzer result, never inferred from text a
	// later stage rewrote.
	RegionBase string `json:"region_base,omitempty"`
	RegionSize int64  `json:"region_size,omitempty"`
	// Owner names the payload component responsible for an attributed region:
	// the payload module's outer PICO or the producer's inner PICO. It is host
	// attribution of analyzer evidence, not a new finding.
	Owner string `json:"owner,omitempty"`
	// Source is the capture that reported the finding: "rededr" for an event,
	// "litterbox" for an analyzer result. Every finding has one; the harness
	// does not create findings of its own.
	Source string `json:"source,omitempty"`
	// SeveritySource records who chose the severity: "analyzer" when the
	// analyzer stated a level, "host" when it reported a detection without
	// one. A host default is not the analyzer's judgement.
	SeveritySource string `json:"severity_source,omitempty"`
	// Provenance names the exact result the finding came from, so a reviewer
	// can reproduce it: capture, analyzer, and trace or run id.
	Provenance string `json:"provenance,omitempty"`
	// SourceHint is an internal search string for build-level findings whose
	// indicator does not appear verbatim in the module source, such as a PE
	// checksum. It is never serialized.
	SourceHint string `json:"-"`
}

type findingClass int

const (
	findingDetection findingClass = iota
	findingHygiene
	findingContext
)

// classifyFinding separates a real detection from static hygiene and from
// build-random context. The regression gate and top-finding view use this
// split; the raw high/medium totals remain available for reporting.
func classifyFinding(finding Finding) findingClass {
	if finding.Signal == "noise" || finding.Signal == "baseline" {
		return findingContext
	}
	switch finding.Stage {
	case StageDynamic, StageEDR:
		return findingDetection
	case StageStatic:
		if strings.EqualFold(finding.Tool, "stringnalyzer") {
			return findingContext
		}
		return findingHygiene
	case StageTelemetry:
		rule := strings.ToLower(strings.TrimSpace(finding.Rule))
		switch {
		case rule == "defender/verdict":
			return findingDetection
		case rule == "defender/scan",
			rule == "telemetry/coverage",
			rule == "telemetry/attribution":
			return findingContext
		case strings.HasPrefix(rule, "pe/"):
			return findingHygiene
		case strings.HasPrefix(rule, "analyzer/"):
			// The analyzer summary only says the analyzer ran and what
			// severity it reported. The analyzer's own findings, parsed from
			// its result block, carry the rule and evidence; counting the
			// summary as a detection made a permanent, unremovable finding.
			return findingContext
		}
		return findingDetection
	}
	return findingDetection
}

// SourceEdit is an actionable pointer for a module source change.
type SourceEdit struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Column  int    `json:"column"`
	Excerpt string `json:"excerpt"`
	Reason  string `json:"reason"`
	Action  string `json:"action"`
}

// PendingStage records a stage whose result is missing from the feedback.
type PendingStage struct {
	Kind   StageKind `json:"kind"`
	Tool   string    `json:"tool"`
	Status string    `json:"status"`
	Reason string    `json:"reason,omitempty"`
}

// Feedback is the source-edit view of one detection run.
type Feedback struct {
	RunID       string          `json:"run_id"`
	Module      string          `json:"module"`
	ModuleDir   string          `json:"module_dir,omitempty"`
	Artifact    Artifact        `json:"artifact"`
	Score       float64         `json:"score"`
	Level       string          `json:"level,omitempty"`
	RiskFactors []string        `json:"risk_factors,omitempty"`
	Findings    []Finding       `json:"findings"`
	SourceEdits []SourceEdit    `json:"source_edits"`
	Unmatched   int             `json:"unmatched"`
	Pending     []PendingStage  `json:"pending,omitempty"`
	Telemetry   *TelemetryRun   `json:"telemetry,omitempty"`
	Notes       []string        `json:"notes,omitempty"`
	Analysis    json.RawMessage `json:"analysis,omitempty"`
}

// BuildFeedback parses a run's sandbox output and maps every indicator back to
// the module source.
func BuildFeedback(run Run) Feedback {
	fb := feedbackBuildBase(run)
	index := newSourceIndex(run.Plan.ModuleDir)
	if dir := strings.TrimSpace(run.Plan.AgentSourceDir); dir != "" && dir != run.Plan.ModuleDir {
		index.addRoot(filepath.Base(dir), dir)
	}
	locator := newLocator(index)

	feedbackBuildTelemetryFindings(&fb, run, locator.locate)
	for _, stage := range run.Stages {
		feedbackBuildStageFindings(&fb, run, stage, locator.locate)
	}
	feedbackBuildInfoFindings(&fb, run, locator.locate)
	feedbackBuildRiskFactorFindings(&fb, run, locator.locate)
	feedbackBuildFinalize(&fb, run)
	return fb
}

func feedbackBuildBase(run Run) Feedback {
	fb := Feedback{
		RunID:       run.ID,
		Module:      run.Module,
		ModuleDir:   run.Plan.ModuleDir,
		Artifact:    run.Plan.Artifact,
		Score:       run.Risk.Score,
		Level:       run.Risk.Level,
		RiskFactors: append([]string(nil), run.Risk.Factors...),
		Telemetry:   run.Telemetry,
	}
	if run.Error != "" {
		fb.Notes = append(fb.Notes, "run error: "+run.Error)
	}
	if run.Risk.Level == "" {
		fb.Notes = append(fb.Notes, "the sandbox did not return a risk assessment")
	}
	return fb
}

func feedbackBuildTelemetryFindings(fb *Feedback, run Run, locate func(string) []SourceLocation) {
	if run.Telemetry == nil {
		return
	}
	for _, finding := range run.Telemetry.Findings {
		if finding.Signal == "noise" || finding.Signal == "baseline" {
			continue
		}
		if finding.Stage == "" {
			finding.Stage = StageTelemetry
		}
		if finding.Tool == "" {
			finding.Tool = "telemetry"
		}
		finding.Provenance = provenanceOf(finding, run)
		finding.Executes = true
		addFinding(fb, finding, locate)
	}
}

func feedbackBuildStageFindings(fb *Feedback, run Run, stage StageResult, locate func(string) []SourceLocation) {
	switch stage.Status {
	case "skipped", "error":
		reason := stage.Reason
		if stage.Error != "" {
			reason = stage.Error
		}
		fb.Pending = append(fb.Pending, PendingStage{Kind: stage.Kind, Tool: stage.Tool, Status: stage.Status, Reason: reason})
		return
	case "completed":
	default:
		return
	}
	switch stage.Kind {
	case StageStatic:
		for _, finding := range parseStatic(stage.Raw) {
			finding.Executes = stage.Executes
			addFinding(fb, finding, locate)
		}
	case StageDynamic:
		for _, finding := range parseDynamicResults(stage.Raw) {
			finding.Stage = StageDynamic
			finding.Executes = true
			finding.Provenance = provenanceOf(finding, run)
			addFinding(fb, finding, locate)
		}
	case StageEDR:
		for _, finding := range parseEDRResults(stage.Tool, stage.Raw) {
			finding.Tool = stage.Tool
			finding.Executes = true
			addFinding(fb, finding, locate)
		}
	}
}

func feedbackBuildInfoFindings(fb *Feedback, run Run, locate func(string) []SourceLocation) {
	for _, finding := range parseInfo(run.Info) {
		addFinding(fb, finding, locate)
	}
}

func feedbackBuildRiskFactorFindings(fb *Feedback, run Run, locate func(string) []SourceLocation) {
	for _, finding := range parseRiskFactors(run.Risk.Factors) {
		// A real Defender event is stronger evidence than the aggregate risk
		// factor; do not report the same detection twice.
		if finding.Rule == "defender/verdict" && hasFindingRule(fb.Findings, "defender/verdict") {
			continue
		}
		addFinding(fb, finding, locate)
	}
}

func feedbackBuildFinalize(fb *Feedback, run Run) {
	if len(fb.Findings) == 0 {
		fb.Notes = append(fb.Notes, "no indicator was extracted from the completed stages")
	}
	if len(fb.Pending) > 0 {
		fb.Notes = append(fb.Notes, "feedback is partial; pending stages are listed")
	}
	fb.Findings = dedupeFindings(fb.Findings)
	for i := range fb.Findings {
		finding := &fb.Findings[i]
		if finding.Source == "" {
			finding.Source = captureSource(*finding)
		}
		if finding.Provenance == "" {
			finding.Provenance = provenanceOf(*finding, run)
		}
	}
	fb.SourceEdits = dedupeEdits(fb.SourceEdits)
	sortFindings(fb.Findings)
}

// captureSource names the capture that reported a finding. Analyzer rows come
// from the LitterBox result bundle; RedEdr behavior comes from its event
// stream. The harness never invents a capture.
func captureSource(finding Finding) string {
	if strings.HasPrefix(strings.ToLower(finding.Rule), "analyzer/") {
		return "litterbox"
	}
	if finding.Stage == StageTelemetry {
		return "rededr"
	}
	return "litterbox"
}

// provenanceOf records the capture and the exact result a finding came from.
// A finding is never authored here: the string names the source capture and
// the analyzer or event rule that reported it, plus the run and trace ids, so
// the same finding can be traced back in SQLite.
func provenanceOf(finding Finding, run Run) string {
	source := finding.Source
	if source == "" {
		source = "litterbox"
	}
	parts := []string{"source=" + source, "run=" + clip(sanitizeLine(run.ID), 80)}
	if run.Telemetry != nil && run.Telemetry.TraceID != 0 {
		parts = append(parts, fmt.Sprintf("trace=%d", run.Telemetry.TraceID))
	}
	if finding.Tool != "" {
		parts = append(parts, "analyzer="+finding.Tool)
	}
	if finding.Rule != "" {
		parts = append(parts, "rule="+finding.Rule)
	}
	return strings.Join(parts, " ")
}

// sortFindings puts the findings a cycle can act on first: severity, then
// whether the host can attribute the finding to an owner or source, then the
// stable rule and indicator. An unattributed analyzer summary never displaces
// an evidenced finding.
func sortFindings(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if pa, pb := findingPriority(a), findingPriority(b); pa != pb {
			return pa > pb
		}
		if wa, wb := severityRank(a.Severity), severityRank(b.Severity); wa != wb {
			return wa < wb
		}
		if aa, ab := actionableFinding(a), actionableFinding(b); aa != ab {
			return aa
		}
		if a.Tool != b.Tool {
			return a.Tool < b.Tool
		}
		if a.Rule != b.Rule {
			return a.Rule < b.Rule
		}
		return a.Indicator < b.Indicator
	})
}

// isEDRDetection reports whether a finding carries an endpoint detection. The
// score/verdict is the real-world result, so it outranks static hygiene and is
// actionable even without a literal source match.
func isEDRDetection(finding Finding) bool {
	if finding.Stage == StageEDR {
		return true
	}
	rule := strings.ToLower(strings.TrimSpace(finding.Rule))
	for _, prefix := range []string{"elastic/", "edr/", "telemetry/elastic/", "telemetry/edr/"} {
		if strings.HasPrefix(rule, prefix) {
			return true
		}
	}
	return false
}

// findingPriority is the host's ranking of what to work on first. It is fixed
// policy, not the model's choice: a high or critical EDR verdict outranks a
// Defender verdict, which outranks an attributed behavior, which outranks a
// source-mapped static finding, which outranks an unattributed analyzer
// summary. `priorityBrief` names the order for the planner so it can see the
// ranking the list is sorted by.
func findingPriority(finding Finding) int {
	rule := strings.ToLower(strings.TrimSpace(finding.Rule))
	switch {
	case isEDRDetection(finding) && (finding.Severity == "critical" || finding.Severity == "high" || finding.Signal == "verdict"):
		return 6
	case rule == "defender/verdict" || finding.Signal == "verdict":
		return 5
	case isEDRDetection(finding):
		return 4
	case finding.Severity == "critical" || finding.Severity == "high":
		return 4
	case finding.Owner != "":
		return 3
	case finding.Stage == StageTelemetry && actionableTelemetryRule(rule):
		return 3
	case len(finding.Sources) > 0:
		return 2
	case strings.HasPrefix(rule, "analyzer/"):
		return 0
	}
	return 1
}

// priorityBrief is the fixed ranking the finding list is sorted by. EDR is
// named only when the loop selects that stage; otherwise the ranking would
// claim a signal the sandbox never produces.
func priorityBrief(edr bool) string {
	if !edr {
		return "Finding priority (fixed, highest first): 1) a real Defender verdict; " +
			"2) a high or critical detection; 3) a medium finding the host can act on (attributed region owner, " +
			"actionable telemetry rule, or source mapping); 4) any other medium with a source location; " +
			"5) unattributed analyzer text; 0) analyzer result summaries, which only report that an analyzer ran."
	}
	return "Finding priority (fixed, highest first): 1) a high or critical EDR alert, the real-world endpoint verdict; " +
		"2) a real Defender verdict; 3) a high or critical detection; 4) a medium EDR alert or a medium finding the host can act on (attributed region owner, " +
		"actionable telemetry rule, or source mapping); 5) any other medium with a source location; " +
		"6) unattributed analyzer text; 0) analyzer result summaries, which only report that an analyzer ran. " +
		"The sandbox harness terminating and deleting its own sample is baseline cleanup, not a payload detection; do not plan for it."
}

var telemetrySourceHintRules = map[string]string{
	"telemetry/cross-process-write":   "WriteVirtualMemory",
	"telemetry/cross-process-protect": "VirtualProtect",
	"telemetry/self-protect":          "VirtualProtect",
	"telemetry/thread-suspend":        "SuspendThread",
	"telemetry/remote-thread":         "CreateRemoteThread",
	"telemetry/process-access":        "OpenProcess",
	"telemetry/thread-access":         "OpenThread",
	"telemetry/cross-process-alloc":   "VirtualAllocEx",
	"telemetry/map-view":              "MapViewOfFile",
	"telemetry/memfd":                 "memfd_create",
	"telemetry/ptrace":                "ptrace",
	"telemetry/process-vm":            "process_vm",
	"telemetry/exec-memory":           "PROT_EXEC",
	"telemetry/kernel-module":         "init_module",
	"telemetry/namespace":             "unshare",
}

// telemetrySourceHint points a RedEdr behavioral finding at the payload module
// API that produced it. The literal may not exist when the payload uses a
// direct syscall, so a missing match is not a reason to drop the finding.
func telemetrySourceHint(finding Finding) string {
	if finding.Stage != StageTelemetry {
		return ""
	}
	rule := strings.ToLower(strings.TrimSpace(finding.Rule))
	if rule == "telemetry/child-process" {
		if strings.EqualFold(finding.Indicator, "execve") {
			return "execve"
		}
		return "CreateProcess"
	}
	if hint, ok := telemetrySourceHintRules[rule]; ok {
		return hint
	}
	if strings.HasPrefix(rule, "falco/") {
		return telemetryFalcoSourceHint(finding.Indicator)
	}
	return ""
}

func telemetryFalcoSourceHint(indicator string) string {
	indicator = strings.ToLower(indicator)
	switch {
	case strings.Contains(indicator, "memfd"):
		return "memfd_create"
	case strings.Contains(indicator, "ptrace"):
		return "ptrace"
	case strings.Contains(indicator, "map") || strings.Contains(indicator, "proc"):
		return "/proc/self/maps"
	case strings.Contains(indicator, "connect") || strings.Contains(indicator, "network"):
		return "connect"
	case strings.Contains(indicator, "module"):
		return "init_module"
	case strings.Contains(indicator, "namespace") || strings.Contains(indicator, "mount"):
		return "unshare"
	case strings.Contains(indicator, "exec") || strings.Contains(indicator, "shell"):
		return "execve"
	}
	return ""
}

func addFinding(fb *Feedback, finding Finding, locate func(string) []SourceLocation) {
	if len(fb.Findings) >= maxFeedbackFindings {
		return
	}
	sanitizeFindingText(&finding)
	finding.Indicator = clipUTF8(finding.Indicator, 300)
	if finding.Indicator == "" {
		return
	}
	for _, existing := range fb.Findings {
		if existing.Indicator == finding.Indicator && existing.Rule == finding.Rule {
			return
		}
	}
	finding.Severity = normalizeSeverity(finding.Severity)
	if finding.SourceHint == "" {
		finding.SourceHint = telemetrySourceHint(finding)
	}
	if len(finding.Sources) == 0 {
		needle := finding.Indicator
		if finding.SourceHint != "" {
			needle = finding.SourceHint
		}
		finding.Sources = locate(needle)
	}
	if len(finding.Sources) == 0 {
		fb.Unmatched++
		if len(fb.Notes) < 10 {
			fb.Notes = appendUnique(fb.Notes, fmt.Sprintf("%s: %q has no literal match in the module source", finding.Tool, clip(finding.Indicator, 80)))
		}
	}
	fb.Findings = append(fb.Findings, finding)
	for _, location := range finding.Sources {
		fb.SourceEdits = append(fb.SourceEdits, SourceEdit{
			File:    location.File,
			Line:    location.Line,
			Column:  location.Column,
			Excerpt: location.Excerpt,
			Reason:  fmt.Sprintf("%s %s hit: %s", finding.Tool, finding.Severity, clip(finding.Indicator, 120)),
			Action:  suggestion(finding),
		})
	}
}

func suggestion(finding Finding) string {
	switch finding.Stage {
	case StageStatic:
		if strings.EqualFold(finding.Tool, "elf") {
			switch {
			case strings.HasPrefix(finding.Rule, "elf/executable-stack"):
				return "Remove the executable-stack request from the link step; a payload must not need an executable stack."
			case strings.HasPrefix(finding.Rule, "elf/rwx-segment"):
				return "Split the read/write/execute segment during the build; no loadable segment should be W and X at once."
			case strings.HasPrefix(finding.Rule, "elf/string"):
				return "Remove, reshape, or derive the flagged literal at runtime; confirm the static string disappears after a rebuild."
			default:
				return "Fix the ELF build or layout the analyzer reported; verify the stager still executes and the agent checks in."
			}
		}
		if strings.EqualFold(finding.Tool, "pe-info") {
			switch finding.Rule {
			case "pe/checksum":
				return "Patch the PE checksum after the link step in build.sh, then rebuild and verify the checksum is valid."
			case "pe/sections":
				return "Rename or merge the non-standard PE section, then rebuild and verify the payload module still finds its data."
			case "pe/injection":
				return "Remove the injection-capable import sequence or resolve it at runtime, then rebuild and verify execution."
			case "pe/import":
				return "Remove the unnecessary import or resolve it at runtime, then rebuild and verify execution."
			case "pe/entropy":
				return "Move the high-entropy container or change its packing; do not add padding only to dilute entropy."
			default:
				return "Remove or reshape the static indicator, then rebuild and verify the payload still executes."
			}
		}
		switch strings.ToLower(finding.Tool) {
		case "yara":
			return "Remove, reshape, or encrypt the matched literal; confirm the rule no longer matches after a rebuild."
		case "checkplz":
			return "Inspect the flagged offset and remove the signature pattern it keys on."
		default:
			return "The scanner surfaced this literal from the artifact; derive it at runtime or encrypt it."
		}
	case StageDynamic:
		return "A runtime scanner observed this; change the code path so the behavior no longer matches the scanner's heuristic."
	case StageEDR:
		return "The EDR rule fired on this behavior; adjust the sequence, the APIs used, or the parent process to avoid the rule."
	}
	return "Review the mapped source and remove the indicator."
}

func dedupeEdits(edits []SourceEdit) []SourceEdit {
	seen := make(map[string]struct{}, len(edits))
	out := make([]SourceEdit, 0, len(edits))
	for _, edit := range edits {
		key := fmt.Sprintf("%s:%d:%s", edit.File, edit.Line, edit.Reason)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, edit)
	}
	return out
}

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
			Stage: StageEDR, Tool: "checkplz", Severity: "high", Rule: key,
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

func (c *feedbackParseInfoCollector) addChecksum(pe map[string]any) {
	checksum, ok := pe["checksum_info"].(map[string]any)
	if !ok {
		return
	}
	valid, hasValid := checksum["is_valid"].(bool)
	needsUpdate, _ := checksum["needs_update"].(bool)
	stored := clipUTF8(sanitizeLine(clipUTF8(jsonString(checksum["stored_checksum"]), 128)), 32)
	calculated := clipUTF8(sanitizeLine(clipUTF8(jsonString(checksum["calculated_checksum"]), 128)), 32)
	if (hasValid && !valid) || needsUpdate {
		detail := "PE checksum is missing or invalid"
		if stored != "" || calculated != "" {
			detail = fmt.Sprintf("stored checksum %s, calculated %s",
				firstNonEmpty(stored, "unknown"), firstNonEmpty(calculated, "unknown"))
		}
		c.add(c.checksumFinding(detail))
	}
}

func (c *feedbackParseInfoCollector) addDetectionNotes(pe map[string]any) {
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
			c.add(c.checksumFinding(note))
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
		fn, _ := imp["function"].(string)
		dll, _ := imp["dll"].(string)
		fn = clipUTF8(sanitizeLine(clipUTF8(fn, 512)), 200)
		dll = clipUTF8(sanitizeLine(clipUTF8(dll, 512)), 200)
		if fn == "" {
			continue
		}
		c.add(Finding{
			Severity:   "medium",
			Rule:       "pe/import",
			Indicator:  fn,
			Detail:     "suspicious import from " + dll,
			SourceHint: fn,
		})
	}
}

func (c *feedbackParseInfoCollector) addSections(pe map[string]any) {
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
		if !ok || entropy < 7.5 || name == "" {
			continue
		}
		c.add(Finding{
			Severity:   "high",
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

// dedupeFindings collapses a sandbox-native Falco finding and the
// telemetry-derived falco/<rule> finding for the same alert. The comparison
// strips the source prefix; no rule name is special-cased.
func dedupeFindings(findings []Finding) []Finding {
	seen := make(map[string]int, len(findings))
	out := make([]Finding, 0, len(findings))
	for _, finding := range findings {
		rule := strings.ToLower(strings.TrimSpace(finding.Rule))
		rule = strings.TrimPrefix(rule, "falco/")
		key := rule + "|" + strings.ToLower(strings.TrimSpace(finding.Indicator))
		if index, ok := seen[key]; ok {
			if severityRank(finding.Severity) < severityRank(out[index].Severity) {
				out[index] = finding
			} else if severityRank(finding.Severity) == severityRank(out[index].Severity) &&
				out[index].Stage == StageTelemetry && finding.Stage != StageTelemetry {
				// The telemetry store repeats an analyzer finding as a
				// summary row. On equal severity the analyzer's own stage
				// keeps its fuller evidence.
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

// --- dynamic and EDR parsing ----------------------------------------------

var indicatorKeys = map[string]bool{
	"message": true, "description": true, "title": true, "rule": true,
	"rule_name": true, "technique": true, "technique_id": true,
	"detection": true, "indicator": true, "signature": true, "anomaly": true,
	"suspicious": true, "reason": true, "detail": true, "details": true, "notes": true,
}

var collectionKeys = map[string]bool{
	"findings": true, "alerts": true, "events": true, "detections": true,
	"anomalies": true, "suspicious": true, "matches": true, "hits": true,
}

func parseGeneric(raw json.RawMessage, kind StageKind) []Finding {
	var value any
	if json.Unmarshal(raw, &value) != nil {
		return nil
	}
	collector := &genericCollector{max: maxGenericFindings, seen: map[string]struct{}{}}
	collector.walk(value, "", "", "", 0)
	out := make([]Finding, 0, len(collector.findings))
	for _, finding := range collector.findings {
		finding.Stage = kind
		out = append(out, finding)
	}
	return out
}

type genericCollector struct {
	findings []Finding
	seen     map[string]struct{}
	nodes    int
	max      int
}

func (c *genericCollector) walk(value any, severity, rule, tool string, depth int) {
	if depth > 8 || c.nodes > maxGenericNodes || len(c.findings) >= c.max {
		return
	}
	c.nodes++
	switch v := value.(type) {
	case map[string]any:
		if text, ok := v["severity"].(string); ok {
			severity = normalizeSeverity(text)
		}
		if text, ok := v["level"].(string); ok && text != "" {
			severity = normalizeSeverity(text)
		}
		for _, key := range []string{"rule", "rule_name", "name", "title", "technique"} {
			if text, ok := v[key].(string); ok && text != "" {
				rule = text
				break
			}
		}
		if text, ok := v["tool"].(string); ok && text != "" {
			tool = text
		}
		for key, child := range v {
			lower := strings.ToLower(key)
			if lower == "timeline" || lower == "loaded_images" || lower == "modules" {
				// Process/module timelines are context, not detections.
				continue
			}
			if collectionKeys[lower] || indicatorKeys[lower] {
				c.collectStrings(child, severity, rule, tool, depth+1)
			}
			c.walk(child, severity, rule, tool, depth+1)
		}
	case []any:
		for _, child := range v {
			c.walk(child, severity, rule, tool, depth+1)
		}
	}
}

func (c *genericCollector) collectStrings(value any, severity, rule, tool string, depth int) {
	if depth > 8 || len(c.findings) >= c.max {
		return
	}
	switch v := value.(type) {
	case string:
		c.add(v, severity, rule, tool)
	case []any:
		for _, element := range v {
			if text, ok := element.(string); ok {
				c.add(text, severity, rule, tool)
			}
		}
	case map[string]any:
		for _, key := range []string{"message", "description", "title", "name", "text", "value"} {
			if text, ok := v[key].(string); ok {
				c.add(text, severity, rule, tool)
			}
		}
	}
}

func (c *genericCollector) add(text, severity, rule, tool string) {
	text = strings.TrimSpace(text)
	if len(text) < 4 {
		return
	}
	for _, prefix := range []string{"Loaded image:", "Process started:", "Process stopped:", "Thread started:", "Thread stopped:"} {
		if strings.HasPrefix(text, prefix) {
			return
		}
	}
	key := strings.ToLower(text)
	if _, ok := c.seen[key]; ok {
		return
	}
	c.seen[key] = struct{}{}
	c.findings = append(c.findings, Finding{
		Severity: severity, Rule: rule, Indicator: text, Detail: rule, Tool: tool,
	})
}

// --- source index ---------------------------------------------------------

type sourceFile struct {
	rel   string
	lines []string
}

type sourceIndex struct {
	files []sourceFile
}

func newSourceIndex(dir string) *sourceIndex {
	index := &sourceIndex{}
	index.addRoot("", dir)
	return index
}

// addRoot walks one source tree into the shared index. A non-empty prefix
// names the source root so a feedback location from the C agent tree is
// distinguishable from the stager module path.
func (idx *sourceIndex) addRoot(prefix, dir string) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return
	}
	total := 0
	_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		name := info.Name()
		if info.IsDir() {
			if skipSourceDir(name) {
				return filepath.SkipDir
			}
			return nil
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		if info.Size() > maxSourceFileBytes || len(idx.files) >= maxSourceFiles || total > maxSourceTotalBytes {
			return nil
		}
		data, err := readBoundedSource(path)
		if err != nil {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			rel = name
		}
		rel = filepath.ToSlash(filepath.Join(prefix, rel))
		total += len(data)
		idx.files = append(idx.files, sourceFile{
			rel:   rel,
			lines: strings.Split(string(data), "\n"),
		})
		return nil
	})
	sort.Slice(idx.files, func(i, j int) bool { return idx.files[i].rel < idx.files[j].rel })
}

// locator bounds how much source text one feedback pass inspects and caches
// repeated indicators, so a large module cannot turn feedback into a scan of
// the whole tree per finding.
type locator struct {
	index  *sourceIndex
	budget int
	cache  map[string][]SourceLocation
}

func newLocator(index *sourceIndex) *locator {
	return &locator{index: index, budget: 500000, cache: map[string][]SourceLocation{}}
}

func (l *locator) locate(indicator string) []SourceLocation {
	if cached, ok := l.cache[indicator]; ok {
		return cached
	}
	locations := l.index.locate(indicator, &l.budget)
	l.cache[indicator] = locations
	return locations
}

func (idx *sourceIndex) locate(indicator string, budget *int) []SourceLocation {
	candidates := sourceCandidates(indicator)
	if len(candidates) == 0 {
		return nil
	}
	out := idx.scan(candidates, budget, false)
	if len(out) == 0 {
		out = idx.scan(candidates, budget, true)
	}
	return out
}

func (idx *sourceIndex) scan(candidates []string, budget *int, fold bool) []SourceLocation {
	var out []SourceLocation
	seen := map[string]struct{}{}
	for _, candidate := range candidates {
		// Folded matching is for API names the sandbox lowercases. Short
		// lowercase words would match prose, so only long identifiers qualify.
		if fold && len(candidate) < 8 {
			continue
		}
		needle := candidate
		if fold {
			needle = strings.ToLower(candidate)
		}
		for _, file := range idx.files {
			for lineNo, line := range file.lines {
				(*budget)--
				if *budget <= 0 {
					return out
				}
				haystack := line
				if fold {
					haystack = strings.ToLower(line)
				}
				column := strings.Index(haystack, needle)
				if column < 0 {
					continue
				}
				key := fmt.Sprintf("%s:%d", file.rel, lineNo+1)
				if _, ok := seen[key]; ok {
					continue
				}
				seen[key] = struct{}{}
				out = append(out, SourceLocation{
					File:    file.rel,
					Line:    lineNo + 1,
					Column:  column + 1,
					Excerpt: clip(strings.TrimSpace(line), 200),
				})
				if len(out) >= maxSourceLocations {
					return out
				}
			}
		}
	}
	return out
}

var identifierLike = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{5,}$`)

// genericSourceToken filters build metadata and platform names that occur in
// almost every source tree; treating them as source locations sends the
// operator to unrelated lines.
func genericSourceToken(token string) bool {
	switch strings.ToLower(strings.Trim(token, "_.-")) {
	case "amd64", "arm64", "x86_64", "x86", "i386", "i686",
		"win32", "win64", "windows", "linux", "mingw32", "mingw64":
		return true
	}
	return false
}

// codeShaped reports whether a token is likely to appear in source: it has an
// underscore, a digit, an inner capital, or a path separator.
func codeShaped(token string) bool {
	if strings.ContainsAny(token, "_0123456789./\\:") {
		return true
	}
	for _, r := range token[1:] {
		if unicode.IsUpper(r) {
			return true
		}
	}
	return false
}

func sourceCandidates(indicator string) []string {
	indicator = strings.TrimSpace(indicator)
	if indicator == "" {
		return nil
	}
	var out []string
	seen := map[string]struct{}{}
	add := func(value string) {
		value = strings.TrimSpace(value)
		value = strings.Trim(value, "\"'`,;()[]{}")
		if len(value) < 5 || len(value) > 240 {
			return
		}
		if !strings.ContainsFunc(value, func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }) {
			return
		}
		if _, ok := seen[value]; ok {
			return
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	add(indicator)
	add(decodeMaybeBase64(indicator))
	multiWord := strings.ContainsAny(indicator, " \t")
	for _, token := range strings.FieldsFunc(indicator, func(r rune) bool {
		return unicode.IsSpace(r) || r == ',' || r == ';' || r == '=' || r == '(' || r == ')' || r == '"' || r == '\'' || r == '<' || r == '>' || r == '/'
	}) {
		if !identifierLike.MatchString(token) || genericSourceToken(token) {
			continue
		}
		// In a sentence, only code-shaped tokens are worth searching for.
		// Plain lowercase words match comments and dilute the feedback.
		if multiWord && !codeShaped(token) {
			continue
		}
		add(token)
	}
	if len(out) > 4 {
		out = out[:4]
	}
	return out
}

func normalizeSeverity(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical", "high", "medium", "low", "info":
		return strings.ToLower(strings.TrimSpace(value))
	case "100":
		return "critical"
	case "80":
		return "high"
	case "50":
		return "medium"
	case "20":
		return "low"
	case "5":
		return "info"
	}
	return "medium"
}

// actionableSeverity reports the critical, high, and medium rows: the
// severities the loop treats as reducible. Unknown values are not actionable.
func actionableSeverity(value string) bool {
	return severityRank(value) <= severityRank("medium")
}

func severityRank(value string) int {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	case "info":
		return 4
	}
	return 5
}

func clip(text string, limit int) string {
	if limit <= 0 || len(text) <= limit {
		return text
	}
	return text[:limit]
}

func appendUnique(list []string, value string) []string {
	for _, existing := range list {
		if existing == value {
			return list
		}
	}
	return append(list, value)
}

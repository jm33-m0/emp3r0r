package analysis

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

const (
	maxFeedbackFindings    = 100
	maxCollectedFindings   = 2000
	maxFeedbackSourceEdits = 200
	maxSourceFiles         = 5000
	maxSourceFileBytes     = model.MaxSourceFileBytes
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

type findingClass int

const (
	findingDetection findingClass = iota
	findingHygiene
	findingMemory
	findingContext
)

func isMemoryScannerTool(tool string) bool {
	return model.ActiveRuleSet().IsMemoryScannerTool(tool)
}

func isMemoryScannerRule(rule string) bool {
	prefix, _, ok := strings.Cut(strings.ToLower(strings.TrimSpace(rule)), "/")
	if !ok {
		return false
	}
	return isMemoryScannerTool(prefix)
}

// classifyFinding separates a real-world detection from deep memory forensics,
// static hygiene, and build-random context. The regression gate, scoring
// tracks, and top-finding view use this split; raw totals remain available for
// reporting.
func classifyFinding(finding Finding) findingClass {
	if finding.Signal == "noise" || finding.Signal == "baseline" {
		return findingContext
	}
	switch finding.Stage {
	case StageEDR:
		return findingDetection
	case StageDynamic:
		if isMemoryScannerTool(finding.Tool) || isMemoryScannerRule(finding.Rule) {
			return findingMemory
		}
		return findingDetection
	case StageStatic:
		if model.ActiveRuleSet().IsContextTool(finding.Tool) {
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
		case isMemoryScannerTool(finding.Tool) || isMemoryScannerRule(rule):
			return findingMemory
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

// DisplayFindings returns a presentation-bounded slice of findings without
// truncating fb.Findings used by scoring and comparisons.
func (fb Feedback) DisplayFindings(limit int) []Finding {
	if limit <= 0 {
		limit = maxFeedbackFindings
	}
	if len(fb.Findings) <= limit {
		return fb.Findings
	}
	return fb.Findings[:limit]
}

// BuildFeedback parses a run's sandbox output and maps every indicator back to
// the module source.
func BuildFeedback(run Run) Feedback {
	fb := feedbackBuildBase(run)
	index := newSourceIndex(run.Plan.ModuleDir)
	if dir := strings.TrimSpace(run.Plan.AgentSourceDir); dir != "" && dir != run.Plan.ModuleDir {
		index.addRoot(filepath.Base(dir), dir)
	}
	collector := &feedbackCollector{
		fb:     &fb,
		seen:   map[string]int{},
		locate: newLocator(index).locate,
	}

	feedbackBuildTelemetryFindings(collector, run)
	for _, stage := range run.Stages {
		feedbackBuildStageFindings(collector, run, stage)
	}
	feedbackBuildInfoFindings(collector, run)
	feedbackBuildRiskFactorFindings(collector, run)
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

func feedbackBuildTelemetryFindings(collector *feedbackCollector, run Run) {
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
		collector.add(finding)
	}
}

func feedbackBuildStageFindings(collector *feedbackCollector, run Run, stage StageResult) {
	switch stage.Status {
	case "skipped", "error":
		reason := stage.Reason
		if stage.Error != "" {
			reason = stage.Error
		}
		collector.fb.Pending = append(collector.fb.Pending, PendingStage{Kind: stage.Kind, Tool: stage.Tool, Status: stage.Status, Reason: reason})
		return
	case "completed":
	default:
		return
	}
	switch stage.Kind {
	case StageStatic:
		for _, finding := range parseStatic(stage.Raw) {
			finding.Executes = stage.Executes
			collector.add(finding)
		}
	case StageDynamic:
		for _, finding := range parseDynamicResults(stage.Raw) {
			finding.Stage = StageDynamic
			finding.Executes = true
			finding.Provenance = provenanceOf(finding, run)
			collector.add(finding)
		}
	case StageEDR:
		for _, finding := range parseEDRResults(stage.Tool, stage.Raw) {
			finding.Tool = stage.Tool
			finding.Executes = true
			collector.add(finding)
		}
	}
}

func feedbackBuildInfoFindings(collector *feedbackCollector, run Run) {
	for _, finding := range parseInfo(run.Info) {
		collector.add(finding)
	}
}

func feedbackBuildRiskFactorFindings(collector *feedbackCollector, run Run) {
	for _, finding := range parseRiskFactors(run.Risk.Factors) {
		// A real Defender event is stronger evidence than the aggregate risk
		// factor; do not report the same detection twice.
		if finding.Rule == "defender/verdict" && hasFindingRule(collector.fb.Findings, "defender/verdict") {
			continue
		}
		collector.add(finding)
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
			finding.Source = captureSource(*finding, run)
		}
		if finding.Provenance == "" {
			finding.Provenance = provenanceOf(*finding, run)
		}
	}
	fb.SourceEdits = dedupeEdits(fb.SourceEdits)
	sortFindings(fb.Findings)
}

// captureSource names the capture that reported a finding. Analyzer rows come
// from the sandbox result bundle (LitterBox on Windows, PenguinBox on Linux);
// telemetry findings inherit the trace source when recorded.
func captureSource(finding Finding, run Run) string {
	sandboxName := "litterbox"
	if strings.EqualFold(strings.TrimSpace(run.Plan.Platform), "linux") {
		sandboxName = "penguinbox"
	}
	if strings.HasPrefix(strings.ToLower(finding.Rule), "analyzer/") {
		return sandboxName
	}
	if finding.Stage == StageTelemetry {
		if run.Telemetry != nil && strings.TrimSpace(run.Telemetry.Source) != "" {
			return strings.TrimSpace(run.Telemetry.Source)
		}
		if sandboxName == "penguinbox" {
			return "penguinbox"
		}
		return "rededr"
	}
	return sandboxName
}

// provenanceOf records the capture and the exact result a finding came from.
// A finding is never authored here: the string names the source capture and
// the analyzer or event rule that reported it, plus the run and trace ids, so
// the same finding can be traced back in SQLite.
func provenanceOf(finding Finding, run Run) string {
	source := finding.Source
	if source == "" {
		source = captureSource(finding, run)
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
	class := classifyFinding(finding)
	switch {
	case isEDRDetection(finding) && (finding.Severity == "critical" || finding.Severity == "high" || finding.Signal == "verdict"):
		return 6
	case rule == "defender/verdict" || finding.Signal == "verdict":
		return 5
	case isEDRDetection(finding):
		return 4
	case class == findingDetection && (finding.Severity == "critical" || finding.Severity == "high"):
		return 4
	case finding.Owner != "":
		return 3
	case finding.Stage == StageTelemetry && actionableTelemetryRule(rule):
		return 3
	case class == findingMemory && (finding.Severity == "critical" || finding.Severity == "high"):
		return 2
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

type feedbackCollector struct {
	fb     *Feedback
	seen   map[string]int
	locate func(string) []SourceLocation
}

func (c *feedbackCollector) add(finding Finding) {
	sanitizeFindingText(&finding)
	finding.Indicator = clipUTF8(finding.Indicator, 300)
	if finding.Indicator == "" {
		return
	}
	finding.Severity = normalizeSeverity(finding.Severity)
	key := findingDedupeKey(finding)
	if idx, ok := c.seen[key]; ok {
		if !findingSupersedes(c.fb.Findings[idx], finding) {
			return
		}
		c.enrich(&finding)
		c.fb.Findings[idx] = finding
		return
	}
	if len(c.fb.Findings) >= maxCollectedFindings {
		return
	}
	c.enrich(&finding)
	c.seen[key] = len(c.fb.Findings)
	c.fb.Findings = append(c.fb.Findings, finding)
}

func (c *feedbackCollector) enrich(finding *Finding) {
	if finding.SourceHint == "" {
		finding.SourceHint = telemetrySourceHint(*finding)
	}
	if len(finding.Sources) == 0 {
		needle := finding.Indicator
		if finding.SourceHint != "" {
			needle = finding.SourceHint
		}
		finding.Sources = c.locate(needle)
	}
	if len(finding.Sources) == 0 {
		c.fb.Unmatched++
		if len(c.fb.Notes) < 10 {
			c.fb.Notes = appendUnique(c.fb.Notes, fmt.Sprintf("%s: %q has no literal match in the module source", finding.Tool, clip(finding.Indicator, 80)))
		}
	}
	for _, location := range finding.Sources {
		if len(c.fb.SourceEdits) >= maxFeedbackSourceEdits {
			break
		}
		c.fb.SourceEdits = append(c.fb.SourceEdits, SourceEdit{
			File:    location.File,
			Line:    location.Line,
			Column:  location.Column,
			Excerpt: location.Excerpt,
			Reason:  fmt.Sprintf("%s %s hit: %s", finding.Tool, finding.Severity, clip(finding.Indicator, 120)),
			Action:  suggestion(*finding),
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
			if lower == "timeline" || lower == "loaded_images" || lower == "modules" || lower == "per_process" {
				// Process/module timelines and per-PID duplicates are context, not detections.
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

type SourceFile struct {
	Rel   string
	Lines []string
}

type sourceIndex struct {
	Files []SourceFile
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
		if info.Size() > maxSourceFileBytes || len(idx.Files) >= maxSourceFiles || total > maxSourceTotalBytes {
			return nil
		}
		data, err := readBoundedSource(path)
		if err != nil {
			return nil
		}
		Rel, err := filepath.Rel(dir, path)
		if err != nil {
			Rel = name
		}
		Rel = filepath.ToSlash(filepath.Join(prefix, Rel))
		total += len(data)
		idx.Files = append(idx.Files, SourceFile{
			Rel:   Rel,
			Lines: strings.Split(string(data), "\n"),
		})
		return nil
	})
	sort.Slice(idx.Files, func(i, j int) bool { return idx.Files[i].Rel < idx.Files[j].Rel })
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
		for _, file := range idx.Files {
			for lineNo, line := range file.Lines {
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
				key := fmt.Sprintf("%s:%d", file.Rel, lineNo+1)
				if _, ok := seen[key]; ok {
					continue
				}
				seen[key] = struct{}{}
				out = append(out, SourceLocation{
					File:    file.Rel,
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
// operator to unrelated Lines.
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
	case "20", "5":
		return "low"
	}
	return "medium"
}

// actionableSeverity reports severities marked actionable by the active
// YAML scoring profile (default: critical, high, medium).
func actionableSeverity(value string) bool {
	weight := findingSeverityWeight(value)
	if weight <= 0 {
		return false
	}
	return model.ActiveRuleSet().Scoring.IsActionableWeight(weight)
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

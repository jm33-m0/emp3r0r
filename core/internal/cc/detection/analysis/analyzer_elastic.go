package analysis

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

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
		ExecStatus string            `json:"exec_status"`
		Message    string            `json:"message"`
		PID        elasticInt        `json:"pid"`
		ExitCode   *elasticSignedInt `json:"exit_code"`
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

// elasticSignedInt decodes an exit code (including signed negative Windows
// NTSTATUS values like -1073741819 / 0xC0000005) without clamping to zero.
type elasticSignedInt int64

func (value *elasticSignedInt) UnmarshalJSON(data []byte) error {
	text := strings.TrimSpace(strings.Trim(string(data), `"`))
	if text == "" || strings.EqualFold(text, "null") {
		return nil
	}
	if parsed, err := strconv.ParseInt(text, 0, 64); err == nil {
		*value = elasticSignedInt(parsed)
		return nil
	}
	if parsed, err := strconv.ParseUint(text, 0, 64); err == nil {
		if parsed > math.MaxInt64 {
			*value = elasticSignedInt(math.MaxInt64)
		} else {
			*value = elasticSignedInt(int64(parsed))
		}
		return nil
	}
	if parsed, err := strconv.ParseFloat(text, 64); err == nil && !math.IsNaN(parsed) && !math.IsInf(parsed, 0) {
		switch {
		case parsed >= math.MaxInt64:
			*value = elasticSignedInt(math.MaxInt64)
		case parsed <= math.MinInt64:
			*value = elasticSignedInt(math.MinInt64)
		default:
			*value = elasticSignedInt(int64(parsed))
		}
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

// parseEDRResults converts one EDR profile result into findings. Structured
// ECS/Elastic-shaped alert bundles are parsed regardless of profile name;
// other profiles fall back to the generic walker.
func parseEDRResults(profile string, raw json.RawMessage) []Finding {
	if findings, ok := parseElasticFindings(raw); ok {
		return findings
	}
	return parseGeneric(raw, StageEDR)
}

// elasticHarnessCleanupFinding is the rule name analyzerRule assigns to
// Elastic's process-end-plus-file-deletion correlation.
const elasticHarnessCleanupFinding = "elastic/process-termination-followed-by-deletion"

func isElasticHarnessCleanup(alert elasticAlert) bool {
	title := strings.ToLower(strings.TrimSpace(firstNonEmpty(alert.Title, alert.Details.Reason, alert.Details.RuleDescription)))
	if !model.ActiveRuleSet().IsSuppressedEDRRule(title) {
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

// dynamicTreeExitSlackSeconds tolerates the sandbox poll interval when the
// process tree dies at the end of the configured execution window.
const dynamicTreeExitSlackSeconds = 2

// RunPrematureExit reports whether a dynamic or EDR sandbox stage recorded
// that the payload process tree crashed or exited before the execution window
// ended (excluding EDR-blocked/prevented executions, which are detections).
func RunPrematureExit(stages []StageResult, edrDetected bool) (bool, string) {
	for _, stage := range stages {
		if stage.Status != "completed" || len(stage.Raw) == 0 {
			continue
		}
		switch stage.Kind {
		case StageDynamic:
			if exited, reason := dynamicStagePrematureExit(stage.Raw); exited {
				return true, reason
			}
		case StageEDR:
			if edrDetected {
				continue
			}
			var block elasticBlock
			if json.Unmarshal(stage.Raw, &block) != nil {
				continue
			}
			status := strings.ToLower(strings.TrimSpace(block.Execution.ExecStatus))
			switch status {
			case "", "killed", "timeout", "running", "blocked_by_av", "virus":
				continue
			}
			if block.Execution.ExitCode == nil || int64(*block.Execution.ExitCode) == 0 {
				continue
			}
			code := int64(*block.Execution.ExitCode)
			return true, fmt.Sprintf("edr/%s: process exited before sandbox timeout (exec_status=%s, exit_code=%d / 0x%x)",
				blockProfile(block), status, code, uint32(code))
		}
	}
	return false, ""
}

func dynamicStagePrematureExit(raw json.RawMessage) (bool, string) {
	type dynamicMeta struct {
		EarlyTermination bool    `json:"early_termination"`
		ExecutionWindow  float64 `json:"execution_window"`
		ActualExecTime   float64 `json:"actual_execution_time"`
	}
	type dynamicError struct {
		TerminationTime string `json:"termination_time"`
	}
	type penguinRun struct {
		TimedOut *bool             `json:"timed_out"`
		ExitCode *elasticSignedInt `json:"exit_code"`
	}
	type dynamicEnvelope struct {
		Status           string          `json:"status"`
		AnalysisMetadata *dynamicMeta    `json:"analysis_metadata"`
		Error            *dynamicError   `json:"error"`
		Run              *penguinRun     `json:"run"`
		Results          json.RawMessage `json:"results"`
	}
	var env dynamicEnvelope
	if json.Unmarshal(raw, &env) != nil {
		return false, ""
	}
	if len(env.Results) > 0 && env.AnalysisMetadata == nil && env.Run == nil && env.Status == "" {
		if exited, reason := dynamicStagePrematureExit(env.Results); exited {
			return true, reason
		}
	}
	terminatedAfter := func() string {
		if env.Error != nil && strings.TrimSpace(env.Error.TerminationTime) != "" {
			return " (terminated after " + strings.TrimSpace(env.Error.TerminationTime) + "s)"
		}
		return ""
	}
	if strings.EqualFold(strings.TrimSpace(env.Status), "early_termination") {
		return true, "dynamic: early_termination before init window" + terminatedAfter()
	}
	if meta := env.AnalysisMetadata; meta != nil {
		if meta.EarlyTermination {
			return true, "dynamic: early_termination before init window" + terminatedAfter()
		}
		if meta.ExecutionWindow > 0 && meta.ActualExecTime > 0 &&
			meta.ActualExecTime+dynamicTreeExitSlackSeconds < meta.ExecutionWindow {
			return true, fmt.Sprintf("dynamic: process tree exited after %.1fs of %.0fs execution window",
				meta.ActualExecTime, meta.ExecutionWindow)
		}
	}
	if pr := env.Run; pr != nil && pr.TimedOut != nil && !*pr.TimedOut {
		reason := "penguinbox: process exited before sandbox timeout"
		if pr.ExitCode != nil {
			v := int64(*pr.ExitCode)
			reason += fmt.Sprintf(" (exit_code=%d / 0x%x)", v, uint32(v))
		}
		return true, reason
	}
	return false, ""
}

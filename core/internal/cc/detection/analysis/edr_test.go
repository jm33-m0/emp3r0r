package analysis

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

const elasticAlertFixture = `{
  "profile": "elastic",
  "hostname": "LITTERB-AT109DE",
  "status": "blocked_by_av",
  "agent_info": {"agent_version": "0.1.0", "os_version": "Windows 10.0.19045"},
  "execution": {
    "exec_status": "virus",
    "message": "Antivirus blocked spawn: Operation did not complete successfully because the file contains a virus or potentially unwanted software. (os error 225)"
  },
  "summary": {"total_alerts": 1, "high_severity_alerts": 1, "blocked_by_av": true},
  "alerts": [{
    "detected_at": "2026-12-08T22:20:19.449893Z",
    "severity": "high",
    "title": "Malware Prevention Alert",
    "rule_id": "rule-abc",
    "rule_uuid": "uuid-abc",
    "details": {
      "event_action": "execution",
      "event_code": "malicious_file",
      "event_outcome": "success",
      "reason": "Malware Prevention Alert",
      "risk_score": 73,
      "file": {
        "name": "4215ad16ba62329702b416fdad577484_sc-adb706-8.exe",
        "path": "C:\\Whiskers\\samples\\4215ad16ba62329702b416fdad577484_sc-adb706-8.exe",
        "sha256": "111e726dd0e3da3b6c36e4e899bc128ad58714038a8234ae83310e18ef24ce9d",
        "size": 12604928,
        "pe": {"architecture": "x64"}
      },
      "process": {
        "name": "4215ad16ba62329702b416fdad577484_sc-adb706-8.exe",
        "pid": 6792,
        "command_line": "\"C:\\Whiskers\\samples\\4215ad16ba62329702b416fdad577484_sc-adb706-8.exe\"",
        "executable": "C:\\Whiskers\\samples\\4215ad16ba62329702b416fdad577484_sc-adb706-8.exe",
        "entity_id": "4Gqd/gb69A61Au4/gonZbg",
        "integrity_level": "high",
        "sha256": "111e726dd0e3da3b6c36e4e899bc128ad58714038a8234ae83310e18ef24ce9d"
      },
      "parent": {
        "name": "Whiskers.exe",
        "pid": 4576,
        "command_line": "C:\\Whiskers\\Whiskers.exe"
      },
      "user": {"name": "litterbox", "domain": "LITTERB-AT109DE"}
    },
    "raw": {
      "file": {
        "Ext": {
          "malware_classification": {
            "identifier": "endpointpe-v4-model",
            "score": 0.9792921543121338,
            "threshold": 0.58,
            "version": "4.0.73000"
          },
          "quarantine_message": "Not found"
        }
      }
    }
  }]
}`

func TestEDRMalwareVerdict(t *testing.T) {
	modelName, score, threshold := edrMalwareVerdict([]StageResult{{
		Kind: model.StageEDR, Tool: "elastic", Status: "completed",
		Raw: json.RawMessage(elasticAlertFixture),
	}})
	if modelName != "endpointpe-v4-model@4.0.73000" {
		t.Fatalf("model = %q, want endpointpe-v4-model@4.0.73000", modelName)
	}
	if score != 0.9792921543121338 || threshold != 0.58 {
		t.Fatalf("score/threshold = %v/%v", score, threshold)
	}
	if modelName, _, _ := edrMalwareVerdict([]StageResult{{Kind: model.StageEDR, Status: "error", Raw: json.RawMessage(elasticAlertFixture)}}); modelName != "" {
		t.Fatalf("an errored EDR stage produced a verdict: %q", modelName)
	}
}

func TestEDRBlockedExecution(t *testing.T) {
	blocked, reason := edrBlockedExecution([]StageResult{{
		Kind: model.StageEDR, Tool: "elastic", Status: "completed",
		Raw: json.RawMessage(elasticAlertFixture),
	}})
	if !blocked || !strings.Contains(reason, "Antivirus blocked spawn") {
		t.Fatalf("blocked=%v reason=%q", blocked, reason)
	}

	unblocked := json.RawMessage(`{"profile":"elastic","status":"completed","execution":{"exec_status":"ok"},"summary":{"blocked_by_av":false}}`)
	if blocked, _ := edrBlockedExecution([]StageResult{{Kind: model.StageEDR, Tool: "elastic", Status: "completed", Raw: unblocked}}); blocked {
		t.Fatal("a completed run was reported as blocked")
	}
	crashed := json.RawMessage(`{"profile":"elastic","status":"completed","execution":{"exec_status":"killed_by_edr","exit_code":-1073741819},"summary":{"blocked_by_av":false,"high_severity_alerts":0,"total_alerts":2},"alerts":[{"severity":"medium","title":"Process Termination followed by Deletion","details":{"event_action":"deletion","risk_score":47}}]}`)
	crashStages := []StageResult{{Kind: model.StageEDR, Tool: "elastic", Status: "completed", Raw: crashed}}
	if blocked, reason := edrBlockedExecution(crashStages); blocked {
		t.Fatalf("a killed_by_edr crash without a detection was reported as blocked: %q", reason)
	}
	if detected, reason := edrDetection(crashStages); detected {
		t.Fatalf("a medium cleanup alert was reported as a detection: %q", reason)
	}
	var crashBlock elasticBlock
	if err := json.Unmarshal([]byte(`{"profile":"elastic","execution":{"exec_status":"killed_by_edr","exit_code":-1073741819,"message":"process exited"},"summary":{"blocked_by_av":false}}`), &crashBlock); err != nil {
		t.Fatal(err)
	}
	if finding, ok := elasticExecStatusFinding(crashBlock, "elastic"); ok {
		t.Fatalf("killed_by_edr produced a finding: %+v", finding)
	}
	if blocked, _ := edrBlockedExecution([]StageResult{{Kind: model.StageEDR, Tool: "elastic", Status: "error", Raw: json.RawMessage(elasticAlertFixture)}}); blocked {
		t.Fatal("an EDR stage error was reported as a block")
	}
}

func TestEDRDetectionFromHighAlert(t *testing.T) {
	raw := json.RawMessage(`{
  "profile": "elastic",
  "status": "completed",
  "execution": {"exec_status": "ok"},
  "summary": {"total_alerts": 1, "high_severity_alerts": 1, "blocked_by_av": false},
  "alerts": [{
    "severity": "high",
    "title": "Malware Prevention Alert",
    "details": {"event_code": "malicious_file", "risk_score": 95, "reason": "Malware Prevention Alert"}
  }]
}`)
	stages := []StageResult{{Kind: model.StageEDR, Tool: "elastic", Status: "completed", Raw: raw}}
	if blocked, _ := edrBlockedExecution(stages); blocked {
		t.Fatal("an alert-only result was reported as a harness-blocked spawn")
	}
	detected, reason := edrDetection(stages)
	if !detected || !strings.Contains(reason, "Malware Prevention Alert") {
		t.Fatalf("detected=%v reason=%q", detected, reason)
	}
	if detected, _ := edrDetection([]StageResult{{Kind: model.StageEDR, Tool: "elastic", Status: "error", Raw: raw}}); detected {
		t.Fatal("an errored EDR stage produced a detection")
	}
}

func TestElasticAlertsKeepTheirOwnEvidence(t *testing.T) {
	findings := parseEDRResults("elastic", json.RawMessage(elasticAlertFixture))
	if len(findings) != 2 {
		t.Fatalf("findings = %+v, want the alert and the denied spawn", findings)
	}
	byRule := map[string]Finding{}
	for _, finding := range findings {
		byRule[finding.Rule] = finding
	}
	alert, ok := byRule["elastic/malware-prevention-alert"]
	if !ok {
		t.Fatalf("missing alert rule in %v", byRule)
	}
	if alert.Severity != "high" || alert.SeveritySource != "analyzer" {
		t.Fatalf("alert severity = %q source = %q", alert.Severity, alert.SeveritySource)
	}
	if alert.Indicator != "Malware Prevention Alert" {
		t.Fatalf("indicator = %q", alert.Indicator)
	}
	for _, want := range []string{
		"risk=73",
		"sha256=111e726dd0e3da3b6c36e4e899bc128ad58714038a8234ae83310e18ef24ce9d",
		"pid=6792",
		"process=4215ad16ba62329702b416fdad577484_sc-adb706-8.exe",
		"parent=Whiskers.exe",
		"host=LITTERB-AT109DE",
		"ml=endpointpe-v4-model score=0.979 threshold=0.580",
	} {
		if !strings.Contains(alert.Detail, want) {
			t.Fatalf("detail %q misses %q", alert.Detail, want)
		}
	}
	spawn, ok := byRule["elastic/execution-virus"]
	if !ok {
		t.Fatalf("missing denied-spawn finding in %v", byRule)
	}
	if !strings.Contains(spawn.Indicator, "Antivirus blocked spawn") {
		t.Fatalf("spawn indicator = %q", spawn.Indicator)
	}
}

func TestElasticRuleUsesBlockProfile(t *testing.T) {
	raw := json.RawMessage(`{"profile":"sentinel","alerts":[{"title":"Odd","severity":"low"}]}`)
	findings := parseEDRResults("elastic", raw)
	if len(findings) != 1 || findings[0].Rule != "sentinel/odd" {
		t.Fatalf("findings = %+v", findings)
	}
}

func TestElasticDetailIsBounded(t *testing.T) {
	long := strings.Repeat("A", 2000)
	raw := json.RawMessage(`{"profile":"elastic","alerts":[{"title":"Long","severity":"high",
		"details":{"process":{"command_line":"` + long + `"}}}]}`)
	findings := parseEDRResults("elastic", raw)
	if len(findings) != 1 {
		t.Fatalf("findings = %+v", findings)
	}
	if len(findings[0].Detail) > 1000 {
		t.Fatalf("detail length = %d", len(findings[0].Detail))
	}
}

func TestDedupeKeepsAnalyzerStageEvidence(t *testing.T) {
	findings := []Finding{
		{Stage: model.StageTelemetry, Severity: "high", Rule: "elastic/alert", Indicator: "alert"},
		{Stage: model.StageEDR, Severity: "high", Rule: "elastic/alert", Indicator: "alert"},
	}
	out := dedupeFindings(findings)
	if len(out) != 1 || out[0].Stage != model.StageEDR {
		t.Fatalf("dedupe kept %+v", out)
	}
}

func TestElasticHugeIntegersStillParse(t *testing.T) {
	raw := json.RawMessage(`{"profile":"elastic","alerts":[{"title":"Huge Ids","severity":"high",
		"details":{"process":{"pid":1e300},"parent":{"pid":1e300},
		"file":{"size":1e300,"path":"C:\\Temp\\x.bin"}}}]}`)
	findings := parseEDRResults("elastic", raw)
	if len(findings) != 1 {
		t.Fatalf("findings = %+v", findings)
	}
	for _, want := range []string{
		"pid=9223372036854775807", "parent_pid=9223372036854775807",
		"size=9223372036854775807",
	} {
		if !strings.Contains(findings[0].Detail, want) {
			t.Fatalf("detail %q misses %q", findings[0].Detail, want)
		}
	}
}

func TestParseGenericSkipsPerProcessDuplicates(t *testing.T) {
	raw := json.RawMessage(`{
		"findings": [
			{"severity": "high", "rule": "top/rule", "message": "Top level suspicious injection"}
		],
		"per_process": {
			"1234": {
				"findings": [
					{"severity": "high", "rule": "dup/rule", "message": "Per-PID duplicate injection"}
				]
			}
		}
	}`)
	findings := parseGeneric(raw, StageDynamic)
	sawTop := false
	for _, f := range findings {
		if strings.Contains(f.Indicator, "Per-PID duplicate injection") || strings.Contains(f.Rule, "dup/rule") || strings.Contains(f.Indicator, "dup/rule") {
			t.Fatalf("parseGeneric leaked per_process duplicate: %+v", f)
		}
		if strings.Contains(f.Indicator, "Top level suspicious injection") {
			sawTop = true
		}
	}
	if !sawTop {
		t.Fatalf("parseGeneric missed top-level finding: %+v", findings)
	}
}

func TestElasticExecStatusNoDuplicateCriticalWhenCriticalAlertPresent(t *testing.T) {
	// Critical alert + blocked_by_av keeps execution-virus at medium so one AV
	// block is not double-counted as two criticals in the elastic bucket.
	withCrit := json.RawMessage(`{
		"profile": "elastic",
		"summary": {"blocked_by_av": true},
		"execution": {"exec_status": "virus", "message": "Antivirus blocked spawn"},
		"alerts": [{"title": "Malware Prevention Alert", "severity": "critical"}]
	}`)
	critFindings := parseEDRResults("elastic", withCrit)
	byRule := map[string]Finding{}
	for _, f := range critFindings {
		byRule[f.Rule] = f
	}
	if byRule["elastic/malware-prevention-alert"].Severity != "critical" {
		t.Fatalf("alert = %+v, want critical", byRule["elastic/malware-prevention-alert"])
	}
	if byRule["elastic/execution-virus"].Severity != "medium" {
		t.Fatalf("execution-virus = %+v, want medium when critical alert already present", byRule["elastic/execution-virus"])
	}

	// Non-critical alert + blocked_by_av promotes execution-virus to critical.
	withHigh := json.RawMessage(`{
		"profile": "elastic",
		"summary": {"blocked_by_av": true},
		"execution": {"exec_status": "virus", "message": "Antivirus blocked spawn"},
		"alerts": [{"title": "Malware Prevention Alert", "severity": "high"}]
	}`)
	highFindings := parseEDRResults("elastic", withHigh)
	byRule = map[string]Finding{}
	for _, f := range highFindings {
		byRule[f.Rule] = f
	}
	if byRule["elastic/execution-virus"].Severity != "critical" {
		t.Fatalf("execution-virus = %+v, want critical when alerts are non-critical", byRule["elastic/execution-virus"])
	}

	// Empty alerts + blocked_by_av emits blocked-by-av at critical.
	noAlerts := json.RawMessage(`{
		"profile": "elastic",
		"summary": {"blocked_by_av": true},
		"execution": {"exec_status": "virus", "message": "Antivirus blocked spawn"},
		"alerts": []
	}`)
	emptyFindings := parseEDRResults("elastic", noAlerts)
	if len(emptyFindings) != 1 || emptyFindings[0].Rule != "elastic/blocked-by-av" || emptyFindings[0].Severity != "critical" {
		t.Fatalf("empty alerts findings = %+v, want single critical elastic/blocked-by-av", emptyFindings)
	}
}

func TestRunPrematureExitDetectsDynamicEDRAndPenguinBoxCrashes(t *testing.T) {
	cases := []struct {
		name        string
		stages      []StageResult
		edrDetected bool
		wantExit    bool
	}{
		{
			name: "litterbox early_termination status",
			stages: []StageResult{{
				Kind: StageDynamic, Status: "completed",
				Raw: json.RawMessage(`{"status":"early_termination","error":{"termination_time":"5.2"},"analysis_metadata":{"early_termination":true,"analysis_started":false}}`),
			}},
			wantExit: true,
		},
		{
			name: "litterbox crash after init exits before window",
			stages: []StageResult{{
				Kind: StageDynamic, Status: "completed",
				Raw: json.RawMessage(`{"analysis_metadata":{"early_termination":false,"analysis_started":true,"root_exited_early":false,"execution_window":120.0,"actual_execution_time":19.02},"process_output":{"had_output":false}}`),
			}},
			wantExit: true,
		},
		{
			name: "litterbox healthy survived window",
			stages: []StageResult{{
				Kind: StageDynamic, Status: "completed",
				Raw: json.RawMessage(`{"analysis_metadata":{"early_termination":false,"analysis_started":true,"root_exited_early":false,"execution_window":120.0,"actual_execution_time":120.02},"process_output":{"had_output":false,"note":"Process tree terminated after execution window"}}`),
			}},
			wantExit: false,
		},
		{
			name: "litterbox default zero window is not an early exit",
			stages: []StageResult{{
				Kind: StageDynamic, Status: "completed",
				Raw: json.RawMessage(`{"analysis_metadata":{"early_termination":false,"analysis_started":true,"root_exited_early":true,"execution_window":0,"actual_execution_time":10.53}}`),
			}},
			wantExit: false,
		},
		{
			name: "edr exited early without EDR detection",
			stages: []StageResult{{
				Kind: StageEDR, Status: "completed",
				Raw: json.RawMessage(`{"profile":"elastic","status":"completed","execution":{"exec_status":"exited","exit_code":-1073741819},"summary":{"blocked_by_av":false}}`),
			}},
			edrDetected: false,
			wantExit:    true,
		},
		{
			name: "edr healthy sandbox timeout kill",
			stages: []StageResult{{
				Kind: StageEDR, Status: "completed",
				Raw: json.RawMessage(`{"profile":"elastic","status":"completed","execution":{"exec_status":"killed","exit_code":-1},"summary":{"blocked_by_av":false}}`),
			}},
			edrDetected: false,
			wantExit:    false,
		},
		{
			name: "edr real detection does not mislabel as non-edr crash",
			stages: []StageResult{{
				Kind: StageEDR, Status: "completed",
				Raw: json.RawMessage(`{"profile":"elastic","status":"completed","execution":{"exec_status":"killed_by_edr","exit_code":-1073741819},"summary":{"blocked_by_av":true}}`),
			}},
			edrDetected: true,
			wantExit:    false,
		},
		{
			name: "penguinbox exited before timeout",
			stages: []StageResult{{
				Kind: StageDynamic, Status: "completed",
				Raw: json.RawMessage(`{"run":{"timed_out":false,"exit_code":139}}`),
			}},
			wantExit: true,
		},
		{
			name: "penguinbox healthy timed_out",
			stages: []StageResult{{
				Kind: StageDynamic, Status: "completed",
				Raw: json.RawMessage(`{"run":{"timed_out":true,"exit_code":137}}`),
			}},
			wantExit: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, reason := RunPrematureExit(tc.stages, tc.edrDetected)
			if got != tc.wantExit {
				t.Fatalf("RunPrematureExit = (%v, %q), want %v", got, reason, tc.wantExit)
			}
		})
	}
}

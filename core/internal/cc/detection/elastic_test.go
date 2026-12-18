package detection

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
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
	model, score, threshold := edrMalwareVerdict([]StageResult{{
		Kind: StageEDR, Tool: "elastic", Status: "completed",
		Raw: json.RawMessage(elasticAlertFixture),
	}})
	if model != "endpointpe-v4-model@4.0.73000" {
		t.Fatalf("model = %q, want endpointpe-v4-model@4.0.73000", model)
	}
	if score != 0.9792921543121338 || threshold != 0.58 {
		t.Fatalf("score/threshold = %v/%v", score, threshold)
	}
	if model, _, _ := edrMalwareVerdict([]StageResult{{Kind: StageEDR, Status: "error", Raw: json.RawMessage(elasticAlertFixture)}}); model != "" {
		t.Fatalf("an errored EDR stage produced a verdict: %q", model)
	}
}

func TestEDRBlockedExecution(t *testing.T) {
	blocked, reason := edrBlockedExecution([]StageResult{{
		Kind: StageEDR, Tool: "elastic", Status: "completed",
		Raw: json.RawMessage(elasticAlertFixture),
	}})
	if !blocked || !strings.Contains(reason, "Antivirus blocked spawn") {
		t.Fatalf("blocked=%v reason=%q", blocked, reason)
	}

	unblocked := json.RawMessage(`{"profile":"elastic","status":"completed","execution":{"exec_status":"ok"},"summary":{"blocked_by_av":false}}`)
	if blocked, _ := edrBlockedExecution([]StageResult{{Kind: StageEDR, Tool: "elastic", Status: "completed", Raw: unblocked}}); blocked {
		t.Fatal("a completed run was reported as blocked")
	}
	crashed := json.RawMessage(`{"profile":"elastic","status":"completed","execution":{"exec_status":"killed_by_edr","exit_code":-1073741819},"summary":{"blocked_by_av":false,"high_severity_alerts":0,"total_alerts":2},"alerts":[{"severity":"medium","title":"Process Termination followed by Deletion","details":{"event_action":"deletion","risk_score":47}}]}`)
	crashStages := []StageResult{{Kind: StageEDR, Tool: "elastic", Status: "completed", Raw: crashed}}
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
	if blocked, _ := edrBlockedExecution([]StageResult{{Kind: StageEDR, Tool: "elastic", Status: "error", Raw: json.RawMessage(elasticAlertFixture)}}); blocked {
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
	stages := []StageResult{{Kind: StageEDR, Tool: "elastic", Status: "completed", Raw: raw}}
	if blocked, _ := edrBlockedExecution(stages); blocked {
		t.Fatal("an alert-only result was reported as a harness-blocked spawn")
	}
	detected, reason := edrDetection(stages)
	if !detected || !strings.Contains(reason, "Malware Prevention Alert") {
		t.Fatalf("detected=%v reason=%q", detected, reason)
	}
	if detected, _ := edrDetection([]StageResult{{Kind: StageEDR, Tool: "elastic", Status: "error", Raw: raw}}); detected {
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

func TestSandboxImportKeepsElasticAlertsQueryable(t *testing.T) {
	db := openTestTelemetry(t)
	sha := "111e726dd0e3da3b6c36e4e899bc128ad58714038a8234ae83310e18ef24ce9d"
	results := SandboxResults{
		Info: json.RawMessage(`{"original_name":"sample.exe"}`),
		EDR:  map[string]json.RawMessage{"elastic": json.RawMessage(elasticAlertFixture)},
	}
	trace, err := db.ImportSandbox(context.Background(), results, ImportOptions{
		RunID: "loader_windows-elastic", Module: "loader_windows", ArtifactSHA256: sha,
	})
	if err != nil {
		t.Fatal(err)
	}
	alerts, err := db.rows(context.Background(), `SELECT event, provider, severity, pid, path, payload_role, signal
		FROM events WHERE trace_pk = ? AND category = 'alert'`, trace.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 {
		t.Fatalf("alert events = %+v", alerts)
	}
	alert := alerts[0]
	if alert.string("event") != "Malware Prevention Alert" || alert.string("provider") != "elastic" {
		t.Fatalf("alert event = %+v", alert)
	}
	if alert.string("severity") != "high" || alert.int("pid") != 6792 {
		t.Fatalf("alert severity/pid = %+v", alert)
	}
	if alert.string("payload_role") != "payload" || alert.string("signal") != "signal" {
		t.Fatalf("alert role/signal = %+v", alert)
	}
	if !strings.Contains(alert.string("path"), "sc-adb706-8.exe") {
		t.Fatalf("alert path = %q", alert.string("path"))
	}
	findings, err := db.Findings(context.Background(), trace.ID)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, finding := range findings {
		if finding.Rule != "elastic/malware-prevention-alert" {
			continue
		}
		found = true
		if finding.Severity != "high" || !strings.Contains(finding.Detail, "risk=73") ||
			!strings.Contains(finding.Detail, "sha256="+sha) {
			t.Fatalf("alert finding = %+v", finding)
		}
	}
	if !found {
		t.Fatalf("alert finding missing from %+v", findings)
	}
}

func TestElasticAlertWithoutSeverityStaysVisible(t *testing.T) {
	raw := json.RawMessage(`{"profile":"elastic","alerts":[{"title":"Suspicious Process",
		"details":{"event_action":"execution","process":{"name":"sample.exe","pid":4242}}}]}`)
	findings := parseEDRResults("elastic", raw)
	if len(findings) != 1 {
		t.Fatalf("findings = %+v", findings)
	}
	if findings[0].Rule != "elastic/suspicious-process" ||
		findings[0].Severity != "medium" || findings[0].SeveritySource != "host" {
		t.Fatalf("finding = %+v", findings[0])
	}
	db := openTestTelemetry(t)
	trace, err := db.ImportSandbox(context.Background(), SandboxResults{
		Info: json.RawMessage(`{"original_name":"sample.exe"}`),
		EDR:  map[string]json.RawMessage{"elastic": raw},
	}, ImportOptions{RunID: "loader_windows-no-severity", Module: "loader_windows", ArtifactSHA256: "deadbeef"})
	if err != nil {
		t.Fatal(err)
	}
	alerts, err := db.rows(context.Background(), `SELECT event, severity FROM events
		WHERE trace_pk = ? AND category = 'alert'`, trace.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 || alerts[0].string("event") != "Suspicious Process" ||
		alerts[0].string("severity") != "medium" {
		t.Fatalf("alert events = %+v", alerts)
	}
}

func TestElasticProcessHashAttributesPayload(t *testing.T) {
	sha := "111e726dd0e3da3b6c36e4e899bc128ad58714038a8234ae83310e18ef24ce9d"
	raw := json.RawMessage(`{"profile":"elastic","alerts":[{"title":"Dropped File","severity":"high",
		"details":{"file":{"path":"C:\\Temp\\staged.bin","sha256":"other-file"},
		"process":{"name":"sample.exe","pid":77,"sha256":"` + sha + `"}}}]}`)
	db := openTestTelemetry(t)
	trace, err := db.ImportSandbox(context.Background(), SandboxResults{
		Info: json.RawMessage(`{"original_name":"sample.exe"}`),
		EDR:  map[string]json.RawMessage{"elastic": raw},
	}, ImportOptions{RunID: "loader_windows-process-hash", Module: "loader_windows", ArtifactSHA256: sha})
	if err != nil {
		t.Fatal(err)
	}
	alerts, err := db.rows(context.Background(), `SELECT payload_role, signal FROM events
		WHERE trace_pk = ? AND category = 'alert'`, trace.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 || alerts[0].string("payload_role") != "payload" ||
		alerts[0].string("signal") != "signal" {
		t.Fatalf("alert attribution = %+v", alerts)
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
		{Stage: StageTelemetry, Severity: "high", Rule: "elastic/alert", Indicator: "alert"},
		{Stage: StageEDR, Severity: "high", Rule: "elastic/alert", Indicator: "alert"},
	}
	out := dedupeFindings(findings)
	if len(out) != 1 || out[0].Stage != StageEDR {
		t.Fatalf("dedupe kept %+v", out)
	}
}

func TestElasticRiskScoreDoesNotOverflow(t *testing.T) {
	sha := "111e726dd0e3da3b6c36e4e899bc128ad58714038a8234ae83310e18ef24ce9d"
	raw := json.RawMessage(`{"profile":"elastic","alerts":[{"title":"Huge Risk","severity":"high",
		"details":{"risk_score":1e300,"process":{"pid":9,"sha256":"` + sha + `"}}}]}`)
	findings := parseEDRResults("elastic", raw)
	if len(findings) != 1 {
		t.Fatalf("findings = %+v", findings)
	}
	if !strings.Contains(findings[0].Detail, "risk=100") ||
		strings.Contains(findings[0].Detail, "-9223372036854775808") {
		t.Fatalf("detail = %q", findings[0].Detail)
	}
	db := openTestTelemetry(t)
	trace, err := db.ImportSandbox(context.Background(), SandboxResults{
		Info: json.RawMessage(`{"original_name":"sample.exe"}`),
		EDR:  map[string]json.RawMessage{"elastic": raw},
	}, ImportOptions{RunID: "loader_windows-huge-risk", Module: "loader_windows", ArtifactSHA256: sha})
	if err != nil {
		t.Fatal(err)
	}
	telemetryFindings, err := db.Findings(context.Background(), trace.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, finding := range telemetryFindings {
		if finding.Rule != "elastic/huge-risk" {
			continue
		}
		if !strings.Contains(finding.Detail, "risk=100") {
			t.Fatalf("telemetry detail = %q", finding.Detail)
		}
		return
	}
	t.Fatalf("alert finding missing from %+v", telemetryFindings)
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

func TestElasticHarnessCleanupIsBaseline(t *testing.T) {
	raw := json.RawMessage(`{
  "profile": "elastic",
  "status": "completed",
  "execution": {"exec_status": "killed"},
  "summary": {"total_alerts": 1, "high_severity_alerts": 0, "blocked_by_av": false},
  "alerts": [{
    "severity": "medium",
    "title": "Process Termination followed by Deletion",
    "details": {
      "event_action": ["deletion"],
      "event_category": ["file"],
      "risk_score": 47,
      "process": {"name": "Whiskers.exe", "pid": 4648},
      "parent": {"name": "svchost.exe", "pid": 1172},
      "file": {"name": "sample.exe", "path": "C:\\Whiskers\\samples\\sample.exe"}
    }
  }]
}`)
	findings := parseEDRResults("elastic", raw)
	if len(findings) != 1 {
		t.Fatalf("findings = %+v, want the cleanup alert", findings)
	}
	cleanup := findings[0]
	if cleanup.Rule != "elastic/process-termination-followed-by-deletion" {
		t.Fatalf("rule = %q", cleanup.Rule)
	}
	if cleanup.Signal != "baseline" {
		t.Fatalf("signal = %q, want baseline", cleanup.Signal)
	}
	if class := classifyFinding(cleanup); class != findingContext {
		t.Fatalf("class = %v, want context", class)
	}
	if actionableFinding(cleanup) {
		t.Fatal("harness cleanup must not be actionable")
	}
}

package detection

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

func TestDebuggerRejectsEDRKillWithoutPreventionEvidence(t *testing.T) {
	accessViolation := debugDiagnosis{
		Cause:            "payload started (PID 11376) but was killed at runtime by Elastic Defend with STATUS_ACCESS_VIOLATION before the agent could check in",
		EditorBrief:      "Elastic Defend terminates it at runtime with 0xC0000005; fix the selfload staging path",
		Evidence:         []string{"execution exit_code=-1073741819 (0xC0000005), exec_status=killed_by_edr; only a medium Process Termination followed by Deletion alert"},
		DebuggerEvidence: &debuggerEvidence{Kind: "edr_prevention", Tool: "powershell", Command: "Get-MpThreatDetection"},
	}
	err := validatePreventionDiagnosis(accessViolation, false)
	if err == nil || !strings.Contains(err.Error(), "prevention finding") {
		t.Fatalf("EDR attribution without prevention evidence = %v, want rejection", err)
	}

	crash := debugDiagnosis{
		Cause:            "payload started and crashed with STATUS_ACCESS_VIOLATION (0xC0000005); no EDR prevention alert",
		EditorBrief:      "fix the selfload staging crash",
		Evidence:         []string{"exit_code=-1073741819, only medium post-termination cleanup alert"},
		DebuggerEvidence: &debuggerEvidence{Kind: "crash_analysis", Tool: "cdb"},
	}
	if err := validatePreventionDiagnosis(crash, false); err != nil {
		t.Fatalf("crash diagnosis was rejected: %v", err)
	}

	if err := validatePreventionDiagnosis(accessViolation, true); err != nil {
		t.Fatalf("EDR attribution with prevention evidence was rejected: %v", err)
	}
}

func TestNarrativeRejectsUnobservedElasticRule(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	e := &evolver{db: db}
	ctx := t.Context()
	if err := e.validateNarrativeRuleClaims(ctx, "Elastic behavior rule 8fcf2b81 explains the RW to RX transition"); err == nil || !strings.Contains(err.Error(), "8fcf2b81") {
		t.Fatalf("catalog-only rule citation = %v, want rejection", err)
	}
	if _, err := db.db.ExecContext(ctx, `
		INSERT INTO payloads (id, payload_key, sha256, module, label, artifact_path, table_name)
		VALUES (1, 'sha256:abc', 'abc', 'loader_windows', 'test', '', 'payload_1');
		INSERT INTO traces (id, payload_id, run_id, source, artifact_sha256, captured_at)
		VALUES (1, 1, 'run', 'rededr', 'abc', 1);
		INSERT INTO findings (trace_pk, payload_id, stage, tool, severity, rule, indicator, detail, signal)
		VALUES (1, 1, 'edr', 'elastic', 'high', 'elastic/malware-prevention-alert', 'Malware Prevention Alert',
			'rule_id=behavior:8fcf2b81-8322-423b-a1b4-6bba722f599a risk=73', 'signal')`); err != nil {
		t.Fatal(err)
	}
	if err := e.validateNarrativeRuleClaims(ctx, "Elastic behavior rule 8fcf2b81 explains the RW to RX transition"); err != nil {
		t.Fatalf("observed rule citation was rejected: %v", err)
	}
}

func TestDebuggerRejectsSpeculativeCrashConclusion(t *testing.T) {
	command := `cdb -z C:\LitterBox\dump.dmp -c ".ecxr; !analyze -v; kb; lm; q"`
	diag := debugDiagnosis{
		Cause:             "payload started and crashed with STATUS_ACCESS_VIOLATION (0xC0000005)",
		Evidence:          []string{"edr_elastic_results.json reports exit_code -1073741819"},
		SourceFixRequired: true,
		EditorBrief:       "fix the selfload staging crash",
		DebuggerEvidence: &debuggerEvidence{
			Kind: "crash_analysis", Tool: "cdb", Command: command,
			DumpPath: `C:\LitterBox\dump.dmp`, ExceptionCode: "0xC0000005",
			FaultingModule: "ntdll.dll", Stack: []string{"ntdll!RtlUserThreadStart"},
		},
	}
	metadataOnly := []debuggerGuestExchange{{
		Command: `Get-Content C:\LitterBox\Results\run\edr_elastic_results.json`,
		Output:  `{"execution":{"exec_status":"killed_by_edr","exit_code":-1073741819}}`,
	}}
	if err := validateDebuggerEvidence(diag, metadataOnly, false); err == nil {
		t.Fatal("crash diagnosis without recorded cdb analysis was accepted")
	}
	noExec := debugDiagnosis{
		Cause:             "process never started",
		SourceFixRequired: true,
		DebuggerEvidence:  &debuggerEvidence{Kind: "no_process", Tool: "powershell", Command: "Start-Process candidate.exe -PassThru"},
	}
	if err := validateDebuggerEvidence(noExec, nil, false); err == nil {
		t.Fatal("source fix without any GuestSSH exec evidence was accepted")
	}
	analyzed := []debuggerGuestExchange{{
		Command: command,
		Output:  "ExceptionCode: c0000005\r\nFAULTING_IP:\r\nntdll!RtlUserThreadStart\r\nSTACK_TEXT:\r\nntdll!RtlUserThreadStart+0x21",
	}}
	if err := validateDebuggerEvidence(diag, analyzed, false); err != nil {
		t.Fatalf("structured crash diagnosis with cdb analysis was rejected: %v", err)
	}
	analysisOnlyCommand := `cdb -cf C:\LitterBox\emp-debug\cdbcmd3.txt C:\LitterBox\emp-debug\candidate.exe`
	analysisOnly := debugDiagnosis{
		Cause: "payload crashed with STATUS_ACCESS_VIOLATION", SourceFixRequired: true,
		DebuggerEvidence: &debuggerEvidence{
			Kind: "crash_analysis", Tool: "cdb", Command: analysisOnlyCommand,
			DumpPath: `C:\LitterBox\dump.dmp`, ExceptionCode: "0xC0000005",
			FaultingModule: "ntdll.dll", Stack: []string{"ntdll!RtlUserThreadStart"},
		},
	}
	withEarlierDump := []debuggerGuestExchange{
		{Command: `cdb -cf C:\LitterBox\emp-debug\dumpcmd.txt`, Output: `Dump written to C:\LitterBox\dump.dmp`},
		{Command: analysisOnlyCommand, Output: "ExceptionCode: c0000005\r\nFAULTING_IP:\r\nntdll!RtlUserThreadStart"},
	}
	if err := validateDebuggerEvidence(analysisOnly, withEarlierDump, false); err != nil {
		t.Fatalf("dump_path captured in an earlier exchange was rejected: %v", err)
	}
	if err := validateDebuggerEvidence(debugDiagnosis{
		Cause: "the payload was killed by EDR", DebuggerEvidence: &debuggerEvidence{
			Kind: "edr_prevention", Tool: "powershell", Command: "Get-MpThreatDetection",
		},
	}, []debuggerGuestExchange{{Command: "Get-MpThreatDetection", Output: "{}"}}, false); err == nil {
		t.Fatal("edr_prevention diagnosis without observed prevention finding was accepted")
	}
}

func TestParseDebugDiagnosisStructuredEvidence(t *testing.T) {
	diag, err := parseDebugDiagnosis(`{"cause":"payload crashed","debugger_evidence":{"kind":"crash_analysis","tool":"cdb","command":"cdb -z C:\\dump.dmp -c \".ecxr; !analyze -v\"","dump_path":"C:\\dump.dmp","exception_code":"0xC0000005","faulting_module":"ntdll.dll","stack":["ntdll!RtlUserThreadStart"]},"source_fix_required":true}`)
	if err != nil {
		t.Fatal(err)
	}
	if diag.DebuggerEvidence == nil || diag.DebuggerEvidence.Kind != "crash_analysis" ||
		diag.DebuggerEvidence.ExceptionCode != "0xC0000005" ||
		diag.DebuggerEvidence.FaultingModule != "ntdll.dll" ||
		len(diag.DebuggerEvidence.Stack) != 1 {
		t.Fatalf("debugger_evidence = %+v", diag.DebuggerEvidence)
	}
}

func TestDebuggerHookRecordsGuestExecEvidence(t *testing.T) {
	e := &evolver{logf: func(logging.Class, string, ...any) {}}
	hooks := e.hooksFor(roleDebugger)
	hooks.PostToolUse(t.Context(), toolGuestSSH,
		[]byte(`{"action":"exec","command":"cdb -z C:\\LitterBox\\dump.dmp -c \".ecxr; !analyze -v\""}`),
		[]byte(`{"exit_code":0,"stdout":"ExceptionCode: c0000005\r\nFAULTING_IP:\r\ntest!main"}`), false)
	evidence := e.debuggerGuestEvidenceSnapshot()
	if len(evidence) != 1 || !strings.Contains(evidence[0].Command, "cdb -z") || !strings.Contains(evidence[0].Output, "c0000005") {
		t.Fatalf("recorded debugger evidence = %+v", evidence)
	}
}

func TestDebuggerRejectsUnobservedCatalogRule(t *testing.T) {
	cleanup := Finding{
		Stage: StageEDR, Severity: "medium", Signal: "baseline",
		Rule:   "elastic/process-termination-followed-by-deletion",
		Detail: "rule_id=some-other-rule",
	}
	catalogOnly := debugDiagnosis{
		Cause:    "process crashed with STATUS_ACCESS_VIOLATION",
		Evidence: []string{"Elastic rule behavior:8fcf2b81 explains the RW to RX transition"},
	}
	err := validateDiagnosisRuleCitations(catalogOnly, []Finding{cleanup})
	if err == nil || !strings.Contains(err.Error(), "8fcf2b81") {
		t.Fatalf("unobserved catalog rule = %v, want rejection", err)
	}

	observed := cleanup
	observed.Detail = "rule_id=behavior:8fcf2b81-8322-423b-a1b4-6bba722f599a risk=73"
	if err := validateDiagnosisRuleCitations(catalogOnly, []Finding{observed}); err != nil {
		t.Fatalf("observed rule was rejected: %v", err)
	}
}

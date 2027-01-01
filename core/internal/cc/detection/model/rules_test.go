package model

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDefaultRuleSetCalibration(t *testing.T) {
	rs := DefaultRuleSet()
	if rs.Version != 1 || len(rs.Rules) == 0 || len(rs.Correlations) == 0 {
		t.Fatalf("unexpected default ruleset: version=%d rules=%d correlations=%d",
			rs.Version, len(rs.Rules), len(rs.Correlations))
	}

	// Self-process RWX vs RX vs RW memory classification.
	rwx, ok := rs.MatchCategory("memory", TelemetryEventView{
		Operation: "allocate", ActorPID: 100, TargetPID: 100, Protection: "64",
	})
	if !ok || rwx.ID != "telemetry/self-rwx" || rwx.Severity != "high" {
		t.Fatalf("self-rwx = (%+v, %v), want high telemetry/self-rwx", rwx, ok)
	}
	rx, ok := rs.MatchCategory("memory", TelemetryEventView{
		Operation: "protect", ActorPID: 100, TargetPID: 100, Protection: "PAGE_EXECUTE_READ",
	})
	if !ok || rx.ID != "telemetry/self-exec-protect" || rx.Severity != "medium" {
		t.Fatalf("self-rx = (%+v, %v), want medium telemetry/self-exec-protect", rx, ok)
	}
	rw, ok := rs.MatchCategory("memory", TelemetryEventView{
		Operation: "allocate", ActorPID: 100, TargetPID: 100, Protection: "PAGE_READWRITE",
	})
	if !ok || rw.ID != "telemetry/self-alloc" || rw.Severity != "low" {
		t.Fatalf("self-rw = (%+v, %v), want low telemetry/self-alloc", rw, ok)
	}

	// Audit: PROCESS_VM_READ on lsass.exe is high; same mask on notepad.exe is low.
	lsass, ok := rs.MatchCategory("audit", TelemetryEventView{
		EventID: 5, ActorPID: 100, TargetPID: 600, TargetImage: `C:\Windows\System32\lsass.exe`, Access: 0x0010,
	})
	if !ok || lsass.ID != "telemetry/lsass-access" || lsass.Severity != "high" {
		t.Fatalf("lsass audit = (%+v, %v), want high telemetry/lsass-access", lsass, ok)
	}
	notepad, ok := rs.MatchCategory("audit", TelemetryEventView{
		EventID: 5, ActorPID: 100, TargetPID: 700, TargetImage: `C:\Windows\System32\notepad.exe`, Access: 0x0010,
	})
	if !ok || notepad.ID != "telemetry/process-query" || notepad.Severity != "low" {
		t.Fatalf("notepad audit = (%+v, %v), want low telemetry/process-query", notepad, ok)
	}

	// Remote thread upgraded to high.
	rthread, ok := rs.MatchCategory("thread", TelemetryEventView{
		Operation: "start", ActorPID: 100, TargetPID: 200,
	})
	if !ok || rthread.ID != "telemetry/remote-thread" || rthread.Severity != "high" {
		t.Fatalf("remote-thread = (%+v, %v), want high telemetry/remote-thread", rthread, ok)
	}

	// ntdll hook gating: benign RW alloc is low; RX/RWX protect is high.
	hookRW, ok := rs.MatchCategory("hook", TelemetryEventView{
		Event: "NtAllocateVirtualMemory", Protection: "PAGE_READWRITE",
	})
	if !ok || hookRW.Severity != "low" {
		t.Fatalf("hook RW alloc = (%+v, %v), want low", hookRW, ok)
	}
	hookRX, ok := rs.MatchCategory("hook", TelemetryEventView{
		Event: "NtProtectVirtualMemory", Protection: "PAGE_EXECUTE_READ",
	})
	if !ok || hookRX.Severity != "high" {
		t.Fatalf("hook RX protect = (%+v, %v), want high", hookRX, ok)
	}

	// Child processes: LOLBin high vs generic child medium.
	lolbin, ok := rs.MatchCategory("process", TelemetryEventView{
		Operation: "create", Image: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
	})
	if !ok || lolbin.ID != "telemetry/lolbin-child" || lolbin.Severity != "high" {
		t.Fatalf("lolbin = (%+v, %v), want high telemetry/lolbin-child", lolbin, ok)
	}
	child, ok := rs.MatchCategory("process", TelemetryEventView{
		Operation: "create", Image: `C:\Users\alice\helper.exe`,
	})
	if !ok || child.ID != "telemetry/child-process" || child.Severity != "medium" {
		t.Fatalf("child = (%+v, %v), want medium telemetry/child-process", child, ok)
	}

	// Network: unbacked stack is high, backed stack is low.
	netUnbacked, ok := rs.MatchCategory("network", TelemetryEventView{
		Stack: "0x7ff912340000 (ws2_32.dll), 0x1a2b0000",
	})
	if !ok || netUnbacked.ID != "telemetry/network-unbacked" || netUnbacked.Severity != "high" {
		t.Fatalf("unbacked network = (%+v, %v), want high telemetry/network-unbacked", netUnbacked, ok)
	}
	netBacked, ok := rs.MatchCategory("network", TelemetryEventView{
		Stack: "0x7ff912340000 (ws2_32.dll), 0x7ff600001234 (agent.exe)",
	})
	if !ok || netBacked.ID != "telemetry/network" || netBacked.Severity != "low" {
		t.Fatalf("backed network = (%+v, %v), want low telemetry/network", netBacked, ok)
	}

	// Behavioral correlations.
	corrs := rs.MatchCorrelations(map[string]bool{
		"telemetry/cross-process-write": true,
		"telemetry/remote-thread":       true,
	})
	if len(corrs) != 1 || corrs[0].ID != "telemetry/injection-chain" {
		t.Fatalf("injection correlation = %+v, want telemetry/injection-chain", corrs)
	}
	selfCorrs := rs.MatchCorrelations(map[string]bool{
		"telemetry/self-rwx": true,
		"telemetry/network":  true,
	})
	if len(selfCorrs) != 1 || selfCorrs[0].ID != "telemetry/self-loader-chain" {
		t.Fatalf("self-loader correlation = %+v, want telemetry/self-loader-chain", selfCorrs)
	}
}

func TestCustomYAMLRuleOverrideAndValidation(t *testing.T) {
	t.Cleanup(ResetActiveRuleSet)

	tmp := t.TempDir()
	customPath := filepath.Join(tmp, "custom_rules.yaml")
	customYAML := `
version: 1
scoring:
  extra_weight_scale: 4.0
  weights:
    critical: 12.0
    high: 5.0
    medium: 2.0
    low: 0.5
  bands:
    critical: { anchor: 0.92, ceiling: 0.99 }
    high: { anchor: 0.60, ceiling: 0.85 }
    medium: { anchor: 0.25, ceiling: 0.55 }
    low: { anchor: 0.05, ceiling: 0.20 }
rules:
  - id: telemetry/custom-net
    category: network
    severity: critical
    indicator: CustomC2
    match: {}
`
	if err := os.WriteFile(customPath, []byte(customYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	rs, isLocal, err := LoadAndActivateRules(tmp, customPath)
	if err != nil || !isLocal {
		t.Fatalf("LoadAndActivateRules = (%v, %v, %v)", rs, isLocal, err)
	}
	if ActiveRuleSet().SHA256 != rs.SHA256 {
		t.Fatalf("active ruleset not updated")
	}
	anchor, ceiling := ActiveRuleSet().Scoring.BandForMaxWeight(5.0)
	if anchor != 0.60 || ceiling != 0.85 {
		t.Fatalf("custom high band = (%v, %v), want (0.60, 0.85)", anchor, ceiling)
	}
	rule, ok := ActiveRuleSet().MatchCategory("network", TelemetryEventView{})
	if !ok || rule.ID != "telemetry/custom-net" || rule.Severity != "critical" {
		t.Fatalf("custom network rule = (%+v, %v)", rule, ok)
	}

	if _, err := ParseRuleSet([]byte("version: 99\nrules: []\n"), "bad"); err == nil {
		t.Fatal("expected error for unsupported version")
	}
}

func TestSizePredicatesAndShortProtectionAndHotReload(t *testing.T) {
	t.Cleanup(ResetActiveRuleSet)
	rs := DefaultRuleSet()

	// Tiny 4 KB self-RWX allocation is filtered by min_size: 16384 and falls
	// through to low telemetry/self-alloc; 64 KB self-RWX stays high.
	smallRWX, ok := rs.MatchCategory("memory", TelemetryEventView{
		Operation: "allocate", ActorPID: 100, TargetPID: 100, Protection: "64", Size: 4096,
	})
	if !ok || smallRWX.ID != "telemetry/self-alloc" || smallRWX.Severity != "low" {
		t.Fatalf("4KB self-rwx = (%+v, %v), want low telemetry/self-alloc", smallRWX, ok)
	}
	largeRWX, ok := rs.MatchCategory("memory", TelemetryEventView{
		Operation: "allocate", ActorPID: 100, TargetPID: 100, Protection: "64", Size: 65536,
	})
	if !ok || largeRWX.ID != "telemetry/self-rwx" || largeRWX.Severity != "high" {
		t.Fatalf("64KB self-rwx = (%+v, %v), want high telemetry/self-rwx", largeRWX, ok)
	}

	// Compact RedEdr protection string "r-x" matches telemetry/self-exec-protect.
	rxShort, ok := rs.MatchCategory("memory", TelemetryEventView{
		Operation: "protect", ActorPID: 100, TargetPID: 100, Protection: "r-x", Size: 65536,
	})
	if !ok || rxShort.ID != "telemetry/self-exec-protect" || rxShort.Severity != "medium" {
		t.Fatalf("short r-x protect = (%+v, %v), want medium telemetry/self-exec-protect", rxShort, ok)
	}

	// On-the-fly hot-reload when watched YAML file is modified on disk.
	tmp := t.TempDir()
	path := filepath.Join(tmp, "live_rules.yaml")
	v1 := "version: 1\nrules:\n  - id: telemetry/v1\n    category: network\n    severity: low\n    indicator: v1\n    match: {}\n"
	if err := os.WriteFile(path, []byte(v1), 0o600); err != nil {
		t.Fatal(err)
	}
	r1, err := WatchRulesFile(path)
	if err != nil || r1.Rules[0].ID != "telemetry/v1" {
		t.Fatalf("WatchRulesFile v1 = (%v, %v)", r1, err)
	}
	v2 := "version: 1\nrules:\n  - id: telemetry/v2-hot\n    category: network\n    severity: high\n    indicator: v2\n    match: {}\n"
	if err := os.WriteFile(path, []byte(v2), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(path, future, future)

	r2 := ActiveRuleSet()
	if r2.SHA256 == r1.SHA256 || len(r2.Rules) != 1 || r2.Rules[0].ID != "telemetry/v2-hot" {
		t.Fatalf("ActiveRuleSet did not hot-reload on disk change: %+v", r2.Rules)
	}
}

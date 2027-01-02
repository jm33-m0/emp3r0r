package sandbox

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRemotePathStaysInsideStageDir(t *testing.T) {
	path, err := RemotePath(`C:\LitterBox\emp-debug`, StagedName("C:\\work\\sample.exe", "0123456789abcdef", PlatformWindows), PlatformWindows)
	if err != nil {
		t.Fatal(err)
	}
	if path != `C:\LitterBox\emp-debug\sample-0123456789ab.exe` {
		t.Fatalf("Windows path = %q", path)
	}
	path, err = RemotePath("/tmp/emp-debug", "sample-0123456789ab.so", PlatformLinux)
	if err != nil {
		t.Fatal(err)
	}
	if path != "/tmp/emp-debug/sample-0123456789ab.so" {
		t.Fatalf("Linux path = %q", path)
	}
	for _, bad := range []struct {
		stage    string
		name     string
		platform string
	}{
		{`C:\LitterBox\emp-debug`, `..\evil.exe`, PlatformWindows},
		{"/tmp/emp-debug", "evil/name", PlatformLinux},
		{`C:\LitterBox\..\Windows`, "sample.exe", PlatformWindows},
		{"/tmp/emp-debug/../etc", "sample", PlatformLinux},
		{"/", "sample", PlatformLinux},
		{`C:\`, "sample.exe", PlatformWindows},
		{`C:\LitterBox\"bad`, "sample.exe", PlatformWindows},
		{"relative", "sample.exe", PlatformWindows},
		{"relative", "sample", PlatformLinux},
	} {
		if _, err := RemotePath(bad.stage, bad.name, bad.platform); err == nil {
			t.Fatalf("RemotePath(%q, %q, %q) was accepted", bad.stage, bad.name, bad.platform)
		}
	}
}

func TestRunScriptsAndParsers(t *testing.T) {
	script := WindowsRunScript(`C:\Program Files\staging\sample.dll`, `C:\Program Files\staging`)
	if !strings.Contains(script, "WaitForExit(") || !strings.Contains(script, "rundll32.exe") {
		t.Fatalf("Windows run script = %s", script)
	}
	if !strings.Contains(script, `('"' + $p + '",Run')`) {
		t.Fatalf("Windows DLL rundll32 invocation not space-safe: %s", script)
	}
	if strings.Contains(script, "-ArgumentList 'Run'") {
		t.Fatalf("Windows non-DLL branch must not pass literal Run: %s", script)
	}
	state, err := ParseWindowsRun("noise\n{\"started\":true,\"exited\":false,\"exit_code\":0,\"pid\":7}\n")
	if err != nil || !state.Started || state.Exited || state.PID != 7 {
		t.Fatalf("Windows run state = %+v err=%v", state, err)
	}
	linux := LinuxRunCommand("/tmp/staging/sample", "/tmp/staging")
	if !strings.Contains(linux, "timeout 5s") {
		t.Fatalf("Linux run command = %s", linux)
	}
	if strings.Contains(linux, " Run ") || strings.Contains(linux, "/tmp/guest-debug-run.out") {
		t.Fatalf("Linux run command should not pass literal Run or use hardcoded /tmp/guest-debug-run.out: %s", linux)
	}
	if !strings.Contains(linux, "mktemp") || !strings.Contains(linux, "trap") {
		t.Fatalf("Linux run command should allocate and clean up a temp file: %s", linux)
	}
	state, err = ParseLinuxRun("EXIT=0\nlaunched\n")
	if err != nil || !state.Started || !state.Exited || state.ExitCode != 0 || state.Output != "launched" {
		t.Fatalf("Linux run state = %+v err=%v", state, err)
	}
	state, err = ParseLinuxRun("EXIT=124\n")
	if err != nil || !state.Started || state.Exited {
		t.Fatalf("timed-out Linux run should count as running: %+v err=%v", state, err)
	}
	state, err = ParseLinuxRun("EXIT=127\n")
	if err != nil || state.Started || !state.Exited {
		t.Fatalf("failed Linux launch should not count as started: %+v err=%v", state, err)
	}
}

func TestLinuxRunExecution(t *testing.T) {
	dir := t.TempDir()
	sample := filepath.Join(dir, "sample-run")
	if err := os.WriteFile(sample, []byte("#!/bin/sh\necho ok-$#\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	runOut, err := exec.Command("bash", "-lc", LinuxRunCommand(sample, dir)).CombinedOutput()
	if err != nil {
		t.Fatalf("run failed: %v: %s", err, runOut)
	}
	state, err := ParseLinuxRun(string(runOut))
	if err != nil || !state.Started || !state.Exited || state.ExitCode != 0 || strings.TrimSpace(state.Output) != "ok-0" {
		t.Fatalf("unexpected Linux run state=%+v err=%v raw=%q", state, err, string(runOut))
	}
}

func TestTraceScriptsAndCleanStage(t *testing.T) {
	winTrace := WindowsTraceScript(`C:\LitterBox\emp-debug\sample-abc123.exe`, `C:\LitterBox\emp-debug`, DefaultWindowsTraceCommands, 0)
	for _, want := range []string{"cdb.exe", "-cf", "WaitForExit(30000)", "Stop-Process", "FileShare]::ReadWrite", "Remove-Item"} {
		if !strings.Contains(winTrace, want) {
			t.Fatalf("WindowsTraceScript missing %q: %s", want, winTrace)
		}
	}
	parsed, err := ParseWindowsRun(`{"started":true,"exited":true,"exit_code":0,"pid":42,"output":"0xC0000005 payload!entry+0x10"}`)
	if err != nil || !parsed.Started || parsed.PID != 42 || !strings.Contains(parsed.Output, "0xC0000005") {
		t.Fatalf("ParseWindowsRun trace output = %+v err=%v", parsed, err)
	}

	linTrace := LinuxTraceCommand("/tmp/emp-debug/sample-abc123", "/tmp/emp-debug", DefaultLinuxTraceCommands, 0)
	for _, want := range []string{"timeout 30s", "gdb -batch -x", "base64 -d", "trap"} {
		if !strings.Contains(linTrace, want) {
			t.Fatalf("LinuxTraceCommand missing %q: %s", want, linTrace)
		}
	}

	winCleanKeep := WindowsCleanStageScript(`C:\LitterBox\emp-debug`, []int{101, 202}, false)
	if !strings.Contains(winCleanKeep, "$pids=@(101,202)") || !strings.Contains(winCleanKeep, "sample-*") {
		t.Fatalf("WindowsCleanStageScript(keep) = %s", winCleanKeep)
	}
	if strings.Contains(winCleanKeep, "Remove-Item") {
		t.Fatalf("WindowsCleanStageScript(removeArtifacts=false) should not remove files: %s", winCleanKeep)
	}
	winCleanRemove := WindowsCleanStageScript(`C:\LitterBox\emp-debug`, []int{101}, true)
	if !strings.Contains(winCleanRemove, "Remove-Item") {
		t.Fatalf("WindowsCleanStageScript(removeArtifacts=true) should remove stale binaries: %s", winCleanRemove)
	}

	linCleanRemove := LinuxCleanStageCommand("/tmp/emp-debug", []int{77}, true)
	for _, want := range []string{"kill -9 77", "pkill -9 -f 'sample-'", "find '/tmp/emp-debug'"} {
		if !strings.Contains(linCleanRemove, want) {
			t.Fatalf("LinuxCleanStageCommand missing %q: %s", want, linCleanRemove)
		}
	}

	winDump := WindowsDumpAnalyzeScript(`C:\LitterBox\emp-debug\crash.dmp`, `C:\LitterBox\emp-debug`, DefaultWindowsDumpCommands, 0)
	for _, want := range []string{"cdb.exe", "'-z'", "crash.dmp", "WaitForExit(30000)"} {
		if !strings.Contains(winDump, want) {
			t.Fatalf("WindowsDumpAnalyzeScript missing %q: %s", want, winDump)
		}
	}
	linDump := LinuxDumpAnalyzeCommand("/tmp/emp-debug/core.123", "/tmp/emp-debug", DefaultLinuxDumpCommands, 0)
	for _, want := range []string{"gdb -batch -c '/tmp/emp-debug/core.123'", "timeout 30s"} {
		if !strings.Contains(linDump, want) {
			t.Fatalf("LinuxDumpAnalyzeCommand missing %q: %s", want, linDump)
		}
	}
	conn := WindowsConnectivityScript("host.containers.internal", 32796)
	for _, want := range []string{"Resolve-DnsName", "SslStream", "32796"} {
		if !strings.Contains(conn, want) {
			t.Fatalf("WindowsConnectivityScript missing %q: %s", want, conn)
		}
	}
	proc := WindowsProcessInspectScript(42, 32796)
	for _, want := range []string{"$pidTarget=42", "Get-NetTCPConnection"} {
		if !strings.Contains(proc, want) {
			t.Fatalf("WindowsProcessInspectScript missing %q: %s", want, proc)
		}
	}
	events := WindowsEventsInspectScript()
	for _, want := range []string{"Get-WinEvent", "Get-MpThreatDetection"} {
		if !strings.Contains(events, want) {
			t.Fatalf("WindowsEventsInspectScript missing %q: %s", want, events)
		}
	}
	dumps := WindowsDumpsInspectScript(`C:\LitterBox\emp-debug`)
	if !strings.Contains(dumps, "CrashDumps") || !strings.Contains(dumps, "*.dmp") {
		t.Fatalf("WindowsDumpsInspectScript = %s", dumps)
	}
}

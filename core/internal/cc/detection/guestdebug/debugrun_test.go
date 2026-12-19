package guestdebug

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

func TestUploadScriptSetsExecutableOnLinux(t *testing.T) {
	script, err := UploadScript("/tmp/emp-debug/sample-abc", PlatformLinux)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(script, "chmod 0700 '/tmp/emp-debug/sample-abc'") {
		t.Fatalf("Linux UploadScript missing chmod 0700: %s", script)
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

func TestLinuxUploadAndRunExecution(t *testing.T) {
	dir := t.TempDir()
	sample := filepath.Join(dir, "sample-run")
	// Upload a short script via UploadScript and execute it with LinuxRunCommand.
	uploadCmd, err := UploadScript(sample, PlatformLinux)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "-lc", uploadCmd)
	cmd.Stdin = strings.NewReader("IyEvYmluL3NoCmVjaG8gb2stJCMK") // #!/bin/sh\necho ok-$#\n
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("upload failed: %v: %s", err, out)
	}
	info, err := os.Stat(sample)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o100 == 0 {
		t.Fatalf("uploaded Linux sample is not executable: mode=%o", info.Mode().Perm())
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

package telemetry

import (
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

func TestAmbientImageClassification(t *testing.T) {
	cases := []struct {
		name   string
		image  string
		role   string
		stack  string
		expect bool
	}{
		{name: "rededr dll", image: "RedEdrDll.dll", expect: true},
		{name: "rededr path", image: `C:\RedEdr\RedEdrDll.dll`, expect: true},
		{name: "scanner path", image: `C:\LitterBox\Scanners\Moneta.exe`, expect: true},
		{name: "msvc runtime", image: "MSVCP140.dll", expect: true},
		{name: "vcruntime", image: "VCRUNTIME140.dll", expect: true},
		{name: "apphelp", image: "apphelp.dll", expect: true},
		{name: "rededr stack", image: "unknown.dll", stack: "RedEdrDll!Hook", expect: true},
		{name: "ambient role", image: "payload-child.dll", role: "ambient", expect: true},
		{name: "payload image", image: `C:\Users\test\AppData\Local\Temp\loader.dll`, expect: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isAmbientImage(tc.image, tc.role, tc.stack); got != tc.expect {
				t.Fatalf("isAmbientImage(%q, %q, %q) = %v, want %v", tc.image, tc.role, tc.stack, got, tc.expect)
			}
		})
	}
}

func TestIdentifyPayloadDLLHostRunnerAndRootPIDFallback(t *testing.T) {
	t.Run("rundll32 PEB command referencing Uploads DLL is attributed as peb-host", func(t *testing.T) {
		events := []telemetryEvent{
			{
				Type:    "process_query",
				Event:   "peb",
				PID:     4242,
				Image:   `C:\Windows\System32\rundll32.exe`,
				Command: `rundll32.exe C:\LitterBox\Uploads\abc123_sample.dll,Run`,
			},
			{
				Category:  "memory",
				Operation: "protect",
				PID:       4242,
				ActorPID:  4242,
				TargetPID: 9999,
			},
		}
		pid, img, attr := identifyPayload(events, "rededr", map[string]any{
			"info": map[string]any{"original_name": "sample.dll", "md5": "abc123"},
		})
		if pid != 4242 || attr != "peb-host" || img != `C:\Windows\System32\rundll32.exe` {
			t.Fatalf("identifyPayload = (%d, %q, %q), want (4242, rundll32.exe, peb-host)", pid, img, attr)
		}
	})

	t.Run("Utils dll_runner.exe is attributed directly via PEB without looksLikeScanner collision", func(t *testing.T) {
		events := []telemetryEvent{
			{
				Type:    "process_query",
				Event:   "peb",
				PID:     5150,
				Image:   `C:\LitterBox\Utils\dll_runner\dll_runner.exe`,
				Command: `C:\LitterBox\Utils\dll_runner\dll_runner.exe C:\LitterBox\Uploads\abc123_sample.dll Run`,
			},
		}
		pid, img, attr := identifyPayload(events, "rededr", nil)
		if pid != 5150 || attr != "peb" || img != `C:\LitterBox\Utils\dll_runner\dll_runner.exe` {
			t.Fatalf("identifyPayload = (%d, %q, %q), want (5150, dll_runner.exe, peb)", pid, img, attr)
		}
	})

	t.Run("analysis_metadata root_pid fallback attributes when PEB is absent", func(t *testing.T) {
		events := []telemetryEvent{
			{
				Category: "analysis",
				Event:    "dynamic/analysis_metadata",
				Attrs:    `{"root_pid": 7777, "analysis_started": true}`,
			},
			{
				Category: "process",
				PID:      7777,
				Process:  `C:\LitterBox\Utils\dll_runner\dll_runner.exe`,
			},
		}
		pid, img, attr := identifyPayload(events, "rededr", nil)
		if pid != 7777 || attr != "metadata-root-pid" || img != `C:\LitterBox\Utils\dll_runner\dll_runner.exe` {
			t.Fatalf("identifyPayload = (%d, %q, %q), want (7777, dll_runner.exe, metadata-root-pid)", pid, img, attr)
		}
	})

	t.Run("ambient rundll32 with bare system DLL is not attributed as peb-host", func(t *testing.T) {
		events := []telemetryEvent{
			{
				Type:    "process_query",
				Event:   "peb",
				PID:     8888,
				Image:   `C:\Windows\System32\rundll32.exe`,
				Command: `C:\Windows\System32\rundll32.exe shell32.dll,Control_RunDLL`,
			},
		}
		pid, _, attr := identifyPayload(events, "rededr", nil)
		if pid != 0 || attr != "unknown" {
			t.Fatalf("ambient rundll32 attributed as (%d, %q), want (0, unknown)", pid, attr)
		}
	})

	t.Run("rundll32 loading unrelated DLL does not match when payload metadata names another DLL", func(t *testing.T) {
		events := []telemetryEvent{
			{
				Type:    "process_query",
				Event:   "peb",
				PID:     8899,
				Image:   `C:\Windows\System32\rundll32.exe`,
				Command: `C:\Windows\System32\rundll32.exe C:\Temp\other.dll,Run`,
			},
		}
		pid, _, attr := identifyPayload(events, "rededr", map[string]any{
			"info": map[string]any{"original_name": "sample.dll", "md5": "abc123"},
		})
		if pid != 0 || attr != "unknown" {
			t.Fatalf("unrelated rundll32 attributed as (%d, %q), want (0, unknown)", pid, attr)
		}
	})

	t.Run("rundll32 with qualified non-system DLL path matches when metadata is absent", func(t *testing.T) {
		events := []telemetryEvent{
			{
				Type:    "process_query",
				Event:   "peb",
				PID:     8900,
				Image:   `C:\Windows\System32\rundll32.exe`,
				Command: `C:\Windows\System32\rundll32.exe "C:\Temp\payload.dll",Run`,
			},
		}
		pid, _, attr := identifyPayload(events, "rededr", nil)
		if pid != 8900 || attr != "peb-host" {
			t.Fatalf("qualified DLL rundll32 attributed as (%d, %q), want (8900, peb-host)", pid, attr)
		}
	})
}

func TestLinuxTelemetryRulesRoutedThroughYAML(t *testing.T) {
	t.Cleanup(model.ResetActiveRuleSet)
	rs := model.ActiveRuleSet()

	ptrace, ok := rs.MatchCategory("memory", model.TelemetryEventView{
		Platform: "linux", Category: "memory", Event: "ptrace", Operation: "ptrace",
	})
	if !ok || ptrace.ID != "telemetry/ptrace" || ptrace.Severity != "high" {
		t.Fatalf("linux ptrace = (%+v, %v), want high telemetry/ptrace", ptrace, ok)
	}
	memfd, ok := rs.MatchCategory("memory", model.TelemetryEventView{
		Platform: "linux", Category: "memory", Event: "memfd_create", Operation: "memfd_create",
	})
	if !ok || memfd.ID != "telemetry/memfd" || memfd.Severity != "high" {
		t.Fatalf("linux memfd = (%+v, %v), want high telemetry/memfd", memfd, ok)
	}
	if !writableExecPath("/tmp/implant") || writableExecPath("/usr/bin/ls") {
		t.Fatal("writableExecPath did not classify /tmp/implant vs /usr/bin/ls from YAML filters")
	}
	writable, ok := rs.MatchCategory("process", model.TelemetryEventView{
		Platform: "linux", Category: "process", Operation: "create", Path: "/tmp/implant",
		IsWritableExecPath: writableExecPath("/tmp/implant"),
	})
	if !ok || writable.ID != "telemetry/writable-exec" || writable.Severity != "high" {
		t.Fatalf("linux writable-exec = (%+v, %v), want high telemetry/writable-exec", writable, ok)
	}
}

package workspace

import (
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"os"
	"path/filepath"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/builder"
)

func writeGoBeaconTree(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"go.mod", "build.py"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func writeCBeaconTree(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "Makefile"), []byte("all:\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestLabBeaconTimingFitsCaptureWindow(t *testing.T) {
	interval, jitter, err := labBeaconTiming(model.AgentBuildOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if interval != labPollInterval || jitter != labPollJitter {
		t.Fatalf("default timing = %d/%d, want %d/%d", interval, jitter, labPollInterval, labPollJitter)
	}
	if interval != 1 {
		t.Fatalf("default lab poll interval = %ds, want the minimal 1s", interval)
	}
	if initial := interval * jitter / 100; initial > labMaxInitialDelay {
		t.Fatalf("default initial delay = %ds, want <= %ds", initial, labMaxInitialDelay)
	}

	interval, jitter, err = labBeaconTiming(model.AgentBuildOptions{PollInterval: 5, Jitter: 20})
	if err != nil {
		t.Fatal(err)
	}
	if interval != 5 || jitter != 20 {
		t.Fatalf("override timing = %d/%d, want 5/20", interval, jitter)
	}
	if _, _, err := labBeaconTiming(model.AgentBuildOptions{PollInterval: 60, Jitter: 50}); err == nil {
		t.Fatal("a fleet timing profile was accepted for a lab build")
	}
	if _, _, err := labBeaconTiming(model.AgentBuildOptions{Jitter: 200}); err == nil {
		t.Fatal("an out-of-range jitter was accepted")
	}
}

func TestResolveBeaconDetectsRuntimeAndKind(t *testing.T) {
	cTree := writeCBeaconTree(t)
	plan, err := ResolveBeacon("windows", "", "", cTree, "")
	if err != nil {
		t.Fatal(err)
	}
	if plan.Runtime != "c" || plan.Kind != "dll" || plan.AgentType() != "windows_dll" {
		t.Fatalf("plan = %+v", plan)
	}

	goTree := writeGoBeaconTree(t)
	plan, err = ResolveBeacon("linux", "", "so", goTree, "")
	if err != nil {
		t.Fatal(err)
	}
	if plan.Runtime != "go" || plan.Kind != "so" || plan.AgentType() != "linux_so" {
		t.Fatalf("plan = %+v", plan)
	}

	plan, err = ResolveBeacon("windows", "go", "exe", goTree, "")
	if err != nil {
		t.Fatal(err)
	}
	if plan.Kind != "exe" || plan.AgentType() != "windows_executable" {
		t.Fatalf("plan = %+v", plan)
	}
}

func TestResolveBeaconPICO(t *testing.T) {
	cTree := writeCBeaconTree(t)
	plan, err := ResolveBeacon("windows", "", builder.BeaconKindPICO, cTree, "")
	if err != nil {
		t.Fatal(err)
	}
	if plan.Runtime != "c" || plan.Kind != builder.BeaconKindPICO || plan.AgentType() != builder.PayloadTypeWindowsPICO {
		t.Fatalf("plan = %+v", plan)
	}
	if _, err := ResolveBeacon("linux", "c", builder.BeaconKindPICO, cTree, ""); err == nil {
		t.Fatal("a Linux PICO was accepted")
	}
	goTree := writeGoBeaconTree(t)
	if _, err := ResolveBeacon("windows", "go", builder.BeaconKindPICO, goTree, ""); err == nil {
		t.Fatal("a Go PICO was accepted")
	}
}

func TestResolveBeaconRejectsMismatchedRuntime(t *testing.T) {
	cTree := writeCBeaconTree(t)
	if _, err := ResolveBeacon("windows", "go", "", cTree, ""); err == nil {
		t.Fatal("a C tree was accepted for a Go build")
	}
}

func TestResolveBeaconRejectsPlatformKindMismatch(t *testing.T) {
	goTree := writeGoBeaconTree(t)
	if _, err := ResolveBeacon("windows", "go", "so", goTree, ""); err == nil {
		t.Fatal("windows/so was accepted")
	}
	if _, err := ResolveBeacon("linux", "c", "dll", writeCBeaconTree(t), ""); err == nil {
		t.Fatal("linux/dll was accepted")
	}
}

func TestResolveBeaconRejectsUnknownAgentType(t *testing.T) {
	cTree := writeCBeaconTree(t)
	if _, err := ResolveBeacon("windows", "c", "windows_pic", cTree, ""); err == nil {
		t.Fatal("unknown beacon type windows_pic was accepted")
	}
	if _, err := ResolveLoopBeacon("windows", "auto", "bogus", cTree, "", false, false); err == nil {
		t.Fatal("unknown loop beacon type bogus was accepted")
	}
}

func TestResolveLoopBeaconAutoPICOForWindowsCAgent(t *testing.T) {
	cTree := writeCBeaconTree(t)
	goTree := writeGoBeaconTree(t)

	plan, err := ResolveLoopBeacon("windows", "auto", "auto", cTree, "", false, false)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Runtime != "c" || plan.Kind != builder.BeaconKindPICO || plan.AgentType() != builder.PayloadTypeWindowsPICO {
		t.Fatalf("C auto plan = %+v, want windows_pico", plan)
	}

	plan, err = ResolveLoopBeacon("windows", "auto", "auto", goTree, "", false, false)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Runtime != "go" || plan.Kind != builder.BeaconKindDLL || plan.AgentType() != builder.PayloadTypeWindowsDLL {
		t.Fatalf("Go auto plan = %+v, want windows_dll", plan)
	}

	plan, err = ResolveLoopBeacon("windows", "auto", "auto", cTree, "", true, false)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Kind != builder.BeaconKindDLL {
		t.Fatalf("C auto with producers = %+v, want dll", plan)
	}

	plan, err = ResolveLoopBeacon("windows", "auto", "auto", cTree, "", false, true)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Kind != builder.BeaconKindDLL {
		t.Fatalf("C auto with operator shellcode = %+v, want dll", plan)
	}
}

func TestEffectiveAgentResolverUsesSystemForInternalC2Host(t *testing.T) {
	tests := []struct {
		cc      string
		runtime string
		request string
		want    string
	}{
		{"host.containers.internal", "c", "", "system"},
		{"https://host.containers.internal:32796", "c", "", "system"},
		{"https://host.containers.internal:32796", "c", "doh", "doh"},
		{"https://host.containers.internal:32796", "c", "SYSTEM", "system"},
		{"c2.example.com", "c", "", ""},
		{"c2.example.com", "c", "doh", "doh"},
		{"c2.example.com", "c", "system", "system"},
		{"c2.example.com", "go", "", ""},
		{"10.0.0.5:8080", "c", "", "system"},
		{"100.64.0.10:8443", "c", "", "system"},
		{"fe80::1%eth0", "c", "", "system"},
		{"[::1]:8443", "c", "", "system"},
		{"2001:4860:4860::8888", "c", "", ""},
		{"1.2.3.4:443", "c", "", ""},
		{"c2", "c", "", "system"},
		{":8080", "c", "", ""},
		{"https://", "c", "", ""},
	}
	for _, tc := range tests {
		got := EffectiveAgentResolver(tc.cc, tc.runtime, tc.request)
		if got != tc.want {
			t.Errorf("EffectiveAgentResolver(%q, %q, %q) = %q, want %q", tc.cc, tc.runtime, tc.request, got, tc.want)
		}
	}
}

func TestValidateAgentResolver(t *testing.T) {
	if got, err := ValidateAgentResolver("", "go"); err != nil || got != "" {
		t.Fatalf("empty on go = (%q, %v), want empty/nil", got, err)
	}
	if got, err := ValidateAgentResolver(" SYSTEM ", "c"); err != nil || got != "system" {
		t.Fatalf("SYSTEM on c = (%q, %v), want system/nil", got, err)
	}
	if got, err := ValidateAgentResolver("doh", "c"); err != nil || got != "doh" {
		t.Fatalf("doh on c = (%q, %v), want doh/nil", got, err)
	}
	if _, err := ValidateAgentResolver("system", "go"); err == nil {
		t.Fatal("expected error for resolver on go runtime")
	}
	if _, err := ValidateAgentResolver("custom", "c"); err == nil {
		t.Fatal("expected error for unknown resolver")
	}
}

func TestBuildBeaconArtifactForwardsResolverToCAgentBuilder(t *testing.T) {
	cTree := writeCBeaconTree(t)
	_, err := BuildBeaconArtifact("127.0.0.1", model.AgentBuildOptions{
		Platform:  "windows",
		Runtime:   "c",
		Kind:      builder.BeaconKindPICO,
		SourceDir: cTree,
		Resolver:  "bad/value",
	}, nil)
	if err == nil {
		t.Fatal("invalid resolver was accepted; model.AgentBuildOptions.Resolver was not forwarded")
	}
}

//go:build linux

package operator

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/builder"
	"github.com/spf13/pflag"
)

func TestGenerateCmdDoesNotOfferCAgent(t *testing.T) {
	cmd := gen_agent_cmd()
	for _, name := range []string{"libc", "crypto", "format", "gzip", "transport", "dynload", "glibc-version", "bof"} {
		if cmd.Flags().Lookup(name) != nil {
			t.Errorf("generate should not define C agent flag --%s", name)
		}
	}
	if slices.Contains(builder.PayloadTypeList, "aquila") || slices.Contains(builder.PayloadTypeList, "c_linux") {
		t.Errorf("C agent must not be a Go generate payload type: %v", builder.PayloadTypeList)
	}
}

func TestGenerateCAgentCmdHasFlags(t *testing.T) {
	cmd := gen_c_cmd()
	for _, name := range []string{"type", "arch", "cc", "cc-http-port", "doh", "resolver", "transport-option", "crypto", "format", "gzip", "transport", "spec", "glibc-version", "bof", "rvvm", "interval", "jitter", "poll-window", "offline-grace", "kill-date"} {
		if cmd.Flags().Lookup(name) == nil {
			t.Errorf("generate_c: missing flag --%s", name)
		}
	}
	for _, retired := range []string{"platform", "libc", "dynload", "c2-channel-mode", "allow-custom-transport"} {
		if cmd.Flags().Lookup(retired) != nil {
			t.Errorf("generate_c: redundant flag --%s still exists", retired)
		}
	}
	if got := cmd.Flags().Lookup("type").DefValue; got != builder.CAgentTargets[0] {
		t.Errorf("--type default = %q, want target %q", got, builder.CAgentTargets[0])
	}
	if got := cmd.Flags().Lookup("arch").DefValue; got != builder.CAgentArches[0] {
		t.Errorf("--arch default = %q, want %q", got, builder.CAgentArches[0])
	}
	if got := cmd.Flags().Lookup("interval").DefValue; got != "60" {
		t.Errorf("--interval default = %q, want 60", got)
	}
	if got := cmd.Flags().Lookup("jitter").DefValue; got != "50" {
		t.Errorf("--jitter default = %q, want 50", got)
	}
	if got := cmd.Flags().Lookup("bof").DefValue; got != "false" {
		t.Errorf("--bof default = %q, want false (opt-in on Linux)", got)
	}
	if got := cmd.Flags().Lookup("rvvm").DefValue; got != "true" {
		t.Errorf("--rvvm default = %q, want true", got)
	}
}

func TestValidateCAgentPollTiming(t *testing.T) {
	for _, tc := range []struct {
		interval, jitter int
		ok               bool
	}{
		{60, 50, true},
		{30, 0, true},
		{120, 100, true},
		{0, 20, false},
		{-1, 20, false},
		{60, -1, false},
		{60, 101, false},
	} {
		err := builder.ValidateCAgentPollTiming(tc.interval, tc.jitter)
		if (err == nil) != tc.ok {
			t.Errorf("builder.ValidateCAgentPollTiming(%d, %d) error = %v, want ok=%v",
				tc.interval, tc.jitter, err, tc.ok)
		}
	}
}

func TestCAgentStagerMode(t *testing.T) {
	if !builder.CAgentStagerMode("shellcode") {
		t.Error("shellcode is the local stager payload and must enable stager mode")
	}
	for _, format := range []string{"exe", "dll", "so", ""} {
		if builder.CAgentStagerMode(format) {
			t.Errorf("%q is not a stager-embedded artifact", format)
		}
	}
}

func TestCAgentDynloadForLibc(t *testing.T) {
	// An unset dynload choice must follow the chosen libc, not the glibc default.
	if got := builder.CAgentDynloadForLibc("musl", "libc_dl", false); got != "public" {
		t.Errorf("musl with default dynload = %q, want public", got)
	}
	// An explicit choice is preserved (and validated later).
	if got := builder.CAgentDynloadForLibc("musl", "public", true); got != "public" {
		t.Errorf("explicit musl dynload changed: %q", got)
	}
	if got := builder.CAgentDynloadForLibc("glibc", "libc_dl", false); got != "libc_dl" {
		t.Errorf("glibc default dynload changed: %q", got)
	}
}

func TestGenerateCAgentHelpGroupsEveryFlag(t *testing.T) {
	cmd := gen_c_cmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	if err := cmd.Help(); err != nil {
		t.Fatalf("help: %v", err)
	}
	help := out.String()

	for _, group := range []string{
		"Target Options:",
		"Build Options:",
		"Linux Options:",
		"C2 Options:",
		"Beaconing Options:",
	} {
		if !strings.Contains(help, group) {
			t.Errorf("generate_c help is missing %q:\n%s", group, help)
		}
	}
	for _, flag := range []string{"type", "format", "crypto", "transport", "spec", "cc", "interval", "poll-window"} {
		if !strings.Contains(help, "--"+flag) {
			t.Errorf("generate_c help is missing --%s", flag)
		}
	}
	if !strings.Contains(help, "winhttp") {
		t.Errorf("generate_c help omits the Windows WinHTTP transport:\n%s", help)
	}

	// Grouping must not hide a flag from help.
	cmd.Flags().VisitAll(func(f *pflag.Flag) {
		if !strings.Contains(help, "--"+f.Name) {
			t.Errorf("generate_c help omits flag --%s", f.Name)
		}
	})
}

func TestGenerateCAgentHelpSeparatesPlatforms(t *testing.T) {
	cmd := gen_c_cmd()
	var linux bytes.Buffer
	cmd.SetOut(&linux)
	if err := cmd.Help(); err != nil {
		t.Fatalf("linux help: %v", err)
	}
	if !strings.Contains(linux.String(), "Linux Options:") ||
		!strings.Contains(linux.String(), "--glibc-version") {
		t.Fatalf("linux help lost Linux-only flags:\n%s", linux.String())
	}

	if err := cmd.Flags().Set("type", "windows_gnu"); err != nil {
		t.Fatal(err)
	}
	var windows bytes.Buffer
	cmd.SetOut(&windows)
	if err := cmd.Help(); err != nil {
		t.Fatalf("windows help: %v", err)
	}
	help := windows.String()
	for _, hidden := range []string{"Linux Options:", "--glibc-version", "--rvvm"} {
		if strings.Contains(help, hidden) {
			t.Errorf("windows help still shows %q:\n%s", hidden, help)
		}
	}
	if !strings.Contains(help, "--type") || !strings.Contains(help, "--format") {
		t.Errorf("windows help lost common flags:\n%s", help)
	}
}

func TestGenerateCAgentHelpHidesGlibcFlagForMusl(t *testing.T) {
	cmd := gen_c_cmd()
	if err := cmd.Flags().Set("type", "linux_musl"); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	cmd.SetOut(&out)
	if err := cmd.Help(); err != nil {
		t.Fatalf("musl help: %v", err)
	}
	help := out.String()
	if strings.Contains(help, "--glibc-version") {
		t.Errorf("musl help still shows --glibc-version:\n%s", help)
	}
	if !strings.Contains(help, "--rvvm") {
		t.Errorf("musl help lost --rvvm:\n%s", help)
	}
}

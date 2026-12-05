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
	for _, name := range []string{"platform", "type", "arch", "cc", "cc-http-port", "doh", "c2-channel-mode", "allow-custom-transport", "transport-option", "crypto", "format", "gzip", "transport", "dynload", "glibc-version", "bof", "interval", "jitter", "poll-window", "offline-grace"} {
		if cmd.Flags().Lookup(name) == nil {
			t.Errorf("generate_c: missing flag --%s", name)
		}
	}
	if got := cmd.Flags().Lookup("type").DefValue; got != builder.CAgentLibcs[0] {
		t.Errorf("--type default = %q, want libc %q", got, builder.CAgentLibcs[0])
	}
	if got := cmd.Flags().Lookup("platform").DefValue; got != builder.CAgentPlatforms[0] {
		t.Errorf("--platform default = %q, want %q", got, builder.CAgentPlatforms[0])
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
	if got := cmd.Flags().Lookup("c2-channel-mode").DefValue; got != "http_poll" {
		t.Errorf("--c2-channel-mode default = %q, want http_poll", got)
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
	// An unset --dynload must follow the chosen libc, not the glibc default.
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
		"C2 Connectivity Options:",
		"Beaconing Options:",
	} {
		if !strings.Contains(help, group) {
			t.Errorf("generate_c help is missing %q:\n%s", group, help)
		}
	}
	for _, flag := range []string{"platform", "format", "crypto", "transport", "cc", "interval", "poll-window"} {
		if !strings.Contains(help, "--"+flag) {
			t.Errorf("generate_c help is missing --%s", flag)
		}
	}

	// Grouping must not hide a flag from help.
	cmd.Flags().VisitAll(func(f *pflag.Flag) {
		if !strings.Contains(help, "--"+f.Name) {
			t.Errorf("generate_c help omits flag --%s", f.Name)
		}
	})
}

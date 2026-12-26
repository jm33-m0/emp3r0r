//go:build linux

package operator

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/builder"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/internal/live"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
	"github.com/reeflective/console"
	"github.com/spf13/cobra"
)

func TestMsgTunDecoding(t *testing.T) {
	// 1. Prepare a sample message
	originalMsg := &def.OperatorMsg{
		Tag:      "test-agent",
		JobID:    "cmd-123",
		CmdSlice: []string{"ls", "-la"},
		Response: []byte("file1\nfile2"),
	}

	// 2. Encode it to CBOR (simulating the server)
	var buf bytes.Buffer
	encoder := cbor.NewEncoder(&buf)
	err := encoder.Encode(originalMsg)
	if err != nil {
		t.Fatalf("Failed to encode message: %v", err)
	}

	// 3. Decode it using CBOR decoder (simulating the operator)
	decoder := cbor.NewDecoder(&buf)
	decodedMsg := new(def.OperatorMsg)
	err = decoder.Decode(decodedMsg)
	if err != nil {
		t.Fatalf("Failed to decode message: %v", err)
	}

	// 4. Verify the content
	if decodedMsg.Tag != originalMsg.Tag {
		t.Errorf("Tag mismatch: got %s, want %s", decodedMsg.Tag, originalMsg.Tag)
	}
	if decodedMsg.JobID != originalMsg.JobID {
		t.Errorf("JobID mismatch: got %s, want %s", decodedMsg.JobID, originalMsg.JobID)
	}
	if len(decodedMsg.CmdSlice) != len(originalMsg.CmdSlice) {
		t.Errorf("CmdSlice length mismatch")
	} else {
		for i, v := range decodedMsg.CmdSlice {
			if v != originalMsg.CmdSlice[i] {
				t.Errorf("CmdSlice[%d] mismatch: got %s, want %s", i, v, originalMsg.CmdSlice[i])
			}
		}
	}
	if string(decodedMsg.Response) != string(originalMsg.Response) {
		t.Errorf("Response mismatch: got %s, want %s", decodedMsg.Response, originalMsg.Response)
	}
}

func TestConsoleMenuMismatchFix(t *testing.T) {
	c := console.New("test-app")
	// Retrieve active menu to register commands
	mainMenu := c.ActiveMenu()

	executed := false
	cmd := &cobra.Command{
		Use: "test",
		Run: func(cmd *cobra.Command, args []string) {
			executed = true
		},
	}
	mainMenu.SetCommands(func() *cobra.Command {
		root := &cobra.Command{}
		root.AddCommand(cmd)
		return root
	})

	// Retrieve active menu, which console runs with
	activeMenu := c.ActiveMenu()
	// Trigger command execution via the public API (this internally calls resetPreRun and executes)
	err := activeMenu.RunCommandLine(context.Background(), "test")
	if err != nil {
		t.Fatalf("Failed to run command line: %v", err)
	}

	if !executed {
		t.Error("Test command was not executed; the active menu did not resolve the commands")
	}
}

func TestGenerateCommandsDocumentTransportPorts(t *testing.T) {
	generate := gen_agent_cmd()
	for _, want := range []string{
		"http_poll", "h2conn", "quic",
		"CCHTTPPort", "CCH2Port",
		"https://front.example.com",
		"--cc-http-port",
	} {
		if !strings.Contains(generate.Long, want) {
			t.Errorf("generate help does not mention %q", want)
		}
	}

	generateC := gen_c_cmd()
	for _, want := range []string{"http_poll", "--cc-http-port", "https://", "libssl", "libcurl", "tor", "linux_glibc", "windows_gnu", "mbedtls", "doh", "--resolver", "ignored with a warning"} {
		if !strings.Contains(generateC.Long, want) {
			t.Errorf("generate_c help does not mention %q", want)
		}
	}
}

func TestGenerateCAgentRejectsUnsupportedConsoleTransport(t *testing.T) {
	t.Cleanup(func() { logging.SetOutput(io.Discard) })
	for _, mode := range []string{"h2conn", "quic"} {
		var logBuf syncBuffer
		logging.SetOutput(&logBuf)
		cmd := gen_c_cmd()
		cmd.SetArgs([]string{"--cc", "c2.example.com", "--transport", mode})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("generate_c --transport %s: %v", mode, err)
		}
		waitForSubstring(t, &logBuf, "is a C2 channel mode")
	}
}

func TestCAgentEndpointPreservesTLSURL(t *testing.T) {
	if got := builder.CAgentEndpoint("https://front.example.com:8443/", "8080", def.C2ChannelModePlainHTTP); got != "https://front.example.com:8443" {
		t.Fatalf("builder.CAgentEndpoint(TLS URL) = %q", got)
	}
	if got := builder.CAgentEndpoint("c2.example.com", "8080", def.C2ChannelModePlainHTTP); got != "http://c2.example.com:8080" {
		t.Fatalf("builder.CAgentEndpoint(host) = %q", got)
	}
	if got := builder.CAgentEndpoint("example.onion:80", "8080", "tor"); got != "example.onion:80" {
		t.Fatalf("builder.CAgentEndpoint(custom) = %q", got)
	}
}

func TestC2AddressAndPortCompletions(t *testing.T) {
	previous := live.GetRuntimeConfig()
	live.SetRuntimeConfig(&def.Config{
		CCAddress:  "c2.example.com",
		CCHTTPPort: "8080",
		CCH2Port:   "8443",
	})
	t.Cleanup(func() { live.SetRuntimeConfig(previous) })

	addresses := c2AddressCompletions()
	for _, want := range []string{
		"c2.example.com",
		"https://c2.example.com",
		"http://c2.example.com",
		"https://c2.example.com:8443",
		"http://c2.example.com:8080",
	} {
		if !slices.Contains(addresses, want) {
			t.Errorf("c2AddressCompletions() missing %q: %v", want, addresses)
		}
	}

	ports := c2PortCompletions()
	for _, want := range []string{"8080", "8443", "443"} {
		if !slices.Contains(ports, want) {
			t.Errorf("c2PortCompletions() missing %q: %v", want, ports)
		}
	}

	live.GetRuntimeConfig().CCAddress = "https://front.example.com"
	if got := c2AddressCompletions(); !slices.Contains(got, "https://front.example.com") {
		t.Errorf("c2AddressCompletions() did not preserve explicit URL: %v", got)
	}
}

// TestModuleCommandTreeDoesNotCacheFlags locks in that a module invocation's
// flag values live for one command tree only. The console builds a fresh tree
// per run; --riscv set on one tree must not leak into the next, and the
// module's option default must stay pristine.
func TestModuleCommandTreeDoesNotCacheFlags(t *testing.T) {
	const name = "flag_cache_probe"
	previous, existed := def.Modules.Load(name)
	def.Modules.Store(name, &def.ModuleConfig{
		Name: name,
		Options: def.ModOptions{
			"riscv": &def.ModOption{Name: "riscv", Desc: "probe", Val: "0", Type: "bool"},
		},
	})
	t.Cleanup(func() {
		if existed {
			def.Modules.Store(name, previous)
			return
		}
		def.Modules.Delete(name)
	})

	build := func() *cobra.Command {
		root := &cobra.Command{}
		addModuleCommands(root)
		return root
	}
	riscvFlag := func(root *cobra.Command) bool {
		cmd, _, err := root.Find([]string{name})
		if err != nil {
			t.Fatalf("find %s: %v", name, err)
		}
		value, err := cmd.Flags().GetBool("riscv")
		if err != nil {
			t.Fatalf("read riscv flag: %v", err)
		}
		return value
	}

	root := build()
	cmd, _, err := root.Find([]string{name})
	if err != nil {
		t.Fatalf("find %s: %v", name, err)
	}
	if err := cmd.Flags().Set("riscv", "true"); err != nil {
		t.Fatalf("set riscv: %v", err)
	}
	if !riscvFlag(root) {
		t.Fatal("--riscv did not take effect on the first tree")
	}

	if riscvFlag(build()) {
		t.Fatal("--riscv leaked into a fresh command tree")
	}
	mod, ok := def.GetModule(name)
	if !ok || mod.Options["riscv"] == nil || mod.Options["riscv"].Val != "0" {
		t.Fatalf("module option default was changed: %+v", mod)
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func waitForSubstring(t *testing.T, buf *syncBuffer, want string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(buf.String(), want) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %q in %q", want, buf.String())
}

func TestConsoleCommandsRouteOutputAndErrorsToLogging(t *testing.T) {
	var logBuf syncBuffer
	logging.SetOutput(&logBuf)
	t.Cleanup(func() { logging.SetOutput(io.Discard) })

	app := console.New(AppName)
	root := Emp3r0rCommands(app)()
	if root.OutOrStdout() == os.Stdout || root.ErrOrStderr() == os.Stderr {
		t.Fatalf("console root command still writes to process stdio")
	}

	// generate --list-agent-tags uses cmd.OutOrStdout().
	root.SetArgs([]string{"generate", "--list-agent-tags"})
	if err := root.Execute(); err != nil {
		t.Fatalf("generate --list-agent-tags: %v", err)
	}
	if !strings.Contains(logBuf.String(), "with_mesh") {
		t.Fatalf("generate --list-agent-tags missed logging sink: %q", logBuf.String())
	}

	// detect_loop list --json uses cmd.Println().
	id := "loop-20261212-080000"
	_, _ = fakeDetectRun(t, id)
	root2 := Emp3r0rCommands(app)()
	root2.SetArgs([]string{"detect_loop", "list", "--json"})
	if err := root2.Execute(); err != nil {
		t.Fatalf("detect_loop list --json: %v", err)
	}
	if !strings.Contains(logBuf.String(), id) {
		t.Fatalf("detect_loop list missed logging sink: %q", logBuf.String())
	}

	// groupedFlagHelp writes to cmd.OutOrStdout().
	root3 := Emp3r0rCommands(app)()
	root3.SetArgs([]string{"generate", "--help"})
	if err := root3.Execute(); err != nil {
		t.Fatalf("generate --help: %v", err)
	}
	if !strings.Contains(logBuf.String(), "Payload & Target Options:") {
		t.Fatalf("generate --help missed logging sink: %q", logBuf.String())
	}

	// consoleErrorHandler routes console errors to logging instead of os.Stderr.
	if err := consoleErrorHandler(errors.New("console-routing-sentinel")); err != nil {
		t.Fatalf("consoleErrorHandler returned %v, want nil", err)
	}
	waitForSubstring(t, &logBuf, "console-routing-sentinel")
}

func TestGenerateCAgentRejectsInvalidShellcodeTargetsSynchronously(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{
			name: "musl shellcode",
			args: []string{"generate_c", "--type", "linux_musl", "--format", "shellcode", "--cc", "c2.example.com"},
			want: "glibc-only",
		},
		{
			name: "arm64 shellcode",
			args: []string{"generate_c", "--type", "linux_glibc", "--arch", "arm64", "--format", "shellcode", "--cc", "c2.example.com"},
			want: "amd64-only",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var logBuf syncBuffer
			logging.SetOutput(&logBuf)
			t.Cleanup(func() { logging.SetOutput(io.Discard) })

			app := console.New(AppName)
			root := Emp3r0rCommands(app)()
			root.SetArgs(tc.args)
			if err := root.Execute(); err != nil {
				t.Fatalf("execute %v: %v", tc.args, err)
			}
			out := logBuf.String()
			if !strings.Contains(out, tc.want) {
				t.Fatalf("output = %q, want %q", out, tc.want)
			}
			if strings.Contains(out, "Generating C agent in the background") {
				t.Fatalf("invalid shellcode target started background build: %q", out)
			}
		})
	}
}

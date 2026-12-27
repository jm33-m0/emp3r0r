package controllers

import (
	"bytes"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	c2context "github.com/jm33-m0/emp3r0r/core/internal/cc/context"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

type syncLogBuffer struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	written chan struct{}
}

func newSyncLogBuffer() *syncLogBuffer {
	return &syncLogBuffer{written: make(chan struct{}, 1)}
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	n, err := b.buf.Write(p)
	b.mu.Unlock()
	select {
	case b.written <- struct{}{}:
	default:
	}
	return n, err
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *syncLogBuffer) waitContains(substr string, timeout time.Duration) bool {
	deadline := time.After(timeout)
	for {
		if strings.Contains(b.String(), substr) {
			return true
		}
		select {
		case <-b.written:
		case <-deadline:
			return strings.Contains(b.String(), substr)
		}
	}
}

func TestExecuteRawCommandRejectsCAgents(t *testing.T) {
	origExec := execRawCommand
	t.Cleanup(func() {
		execRawCommand = origExec
		logging.SetOutput(os.Stdout)
	})

	cases := []struct {
		name  string
		agent *def.Emp3r0rAgent
	}{
		{"linux amd64", &def.Emp3r0rAgent{Tag: "c-linux-amd64", GOOS: "linux", GOArch: "amd64", AgentImpl: "c"}},
		{"linux 386", &def.Emp3r0rAgent{Tag: "c-linux-386", GOOS: "linux", GOArch: "386", AgentImpl: "c"}},
		{"linux arm", &def.Emp3r0rAgent{Tag: "c-linux-arm", GOOS: "linux", GOArch: "arm", AgentImpl: "c"}},
		{"linux arm64", &def.Emp3r0rAgent{Tag: "c-linux-arm64", GOOS: "linux", GOArch: "arm64", AgentImpl: "c"}},
		{"linux riscv64", &def.Emp3r0rAgent{Tag: "c-linux-riscv64", GOOS: "linux", GOArch: "riscv64", AgentImpl: "C"}},
		{"windows amd64", &def.Emp3r0rAgent{Tag: "c-win-amd64", GOOS: "windows", GOArch: "amd64", AgentImpl: "c"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			execRawCommand = func(_, _, _ string) error {
				called = true
				return nil
			}
			logBuf := newSyncLogBuffer()
			logging.SetOutput(logBuf)

			ctx := &c2context.C2Context{
				Target: tc.agent,
				Flags:  map[string]string{"cmd_to_exec": "exec --cmd id"},
			}
			ExecuteRawCommand(ctx)

			if called {
				t.Fatalf("%s: ExecuteRawCommand unexpectedly dispatched command to C agent", tc.name)
			}
			if !logBuf.waitContains("zero process creation", 2*time.Second) {
				t.Fatalf("%s: log = %q, want zero process creation refusal", tc.name, logBuf.String())
			}
		})
	}
}

func TestExecuteRawCommandAllowsGoAgents(t *testing.T) {
	origExec := execRawCommand
	t.Cleanup(func() { execRawCommand = origExec })

	var gotCmd, gotTag string
	execRawCommand = func(cmd, _, tag string) error {
		gotCmd, gotTag = cmd, tag
		return nil
	}

	goAgent := &def.Emp3r0rAgent{Tag: "go-linux-amd64", GOOS: "linux", GOArch: "amd64", AgentImpl: "go"}
	ctx := &c2context.C2Context{
		Target: goAgent,
		Flags:  map[string]string{"cmd_to_exec": "exec --cmd id"},
	}
	ExecuteRawCommand(ctx)

	if gotCmd != "exec --cmd id" || gotTag != goAgent.Tag {
		t.Fatalf("dispatched (%q, %q), want (%q, %q)", gotCmd, gotTag, "exec --cmd id", goAgent.Tag)
	}
}

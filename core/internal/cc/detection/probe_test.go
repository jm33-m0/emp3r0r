package detection

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/base/agents"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/internal/live"
)

func TestRunRejectsInvalidCommandInputs(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name string
		kind string
		arg  *def.Emp3r0rAgent
		want string
	}{
		{name: "unknown kind", kind: "shell", want: "unknown verification command kind"},
		{name: "nil agent", kind: model.RuntimeCheckBuiltin, want: "no agent"},
		{
			name: "missing target tag",
			kind: model.RuntimeCheckModule,
			arg:  &def.Emp3r0rAgent{UUID: "00000000-0000-4000-8000-000000000001"},
			want: "has no target tag",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := RunRuntimeProbe(ctx, tc.arg, tc.kind, "pwd", nil, time.Second)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Run error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestBuiltinCommandLineRejectsInvalidOptions(t *testing.T) {
	tests := []struct {
		name  string
		flags map[string]string
		want  string
	}{
		{name: "unknown option", flags: map[string]string{"path": "/tmp"}, want: "does not take option"},
		{name: "missing destination", flags: nil, want: "requires option"},
		{name: "unknown command", flags: nil, want: "unsupported built-in"},
	}
	commands := []string{"pwd", "cat", "whoami"}
	for idx, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := builtinCommandLine(commands[idx], tc.flags); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("builtinCommandLine error = %v, want %q", err, tc.want)
			}
		})
	}
	command, err := builtinCommandLine("ls", map[string]string{"dst": "C:\\Windows"})
	if err != nil || !strings.Contains(command, `ls --dst "C:\\Windows"`) {
		t.Fatalf("ls command = %q err = %v", command, err)
	}
}

func TestWaitOutputReturnsRawCachedBytes(t *testing.T) {
	const jobID = "wait-output-raw-cache"
	raw := string([]byte{0x85, 0xa6, 0x01, 0x02, 0x00, 0xff})
	live.CmdResults.Store(jobID, raw)
	t.Cleanup(func() { live.CmdResults.Delete(jobID) })
	got, err := waitOutput(context.Background(), jobID, "ls", time.Second)
	if err != nil {
		t.Fatalf("waitOutput: %v", err)
	}
	if got != raw {
		t.Fatalf("waitOutput returned corrupted bytes: %x, want %x", got, raw)
	}
}

func TestCacheOperatorAgentRegistersTarget(t *testing.T) {
	agent := &def.Emp3r0rAgent{UUID: "00000000-0000-4000-8000-000000000002", Tag: "probe-tag"}
	t.Cleanup(func() { live.ForgetAgent(agent.UUID) })
	cacheOperatorAgent(agent)
	got := agents.GetAgentByTag("probe-tag")
	if got == nil || got.UUID != agent.UUID {
		t.Fatalf("GetAgentByTag = %+v, want %s", got, agent.UUID)
	}
}

func TestWaitOutputHonorsDeadline(t *testing.T) {
	const jobID = "wait-output-missing"
	live.CmdResults.Delete(jobID)
	start := time.Now()
	if _, err := waitOutput(context.Background(), jobID, "ls", 20*time.Millisecond); err == nil {
		t.Fatal("waitOutput succeeded without a cached response")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("waitOutput ignored its deadline: %s", elapsed)
	}
}

// Package runtimeprobe runs one built-in command or payload module on a C2
// agent and returns its job output. The detection loop's scoped VerifyOps
// implementation wraps these helpers so the loop never targets another agent.
package detection

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/controllers"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/modules"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/internal/live"
	"github.com/jm33-m0/emp3r0r/core/lib/util"
)

const (
	jobPollInterval = 500 * time.Millisecond
	defaultWait     = 30 * time.Second
)

// Run dispatches one built-in or module probe with the same target and
// timeout handling.
func RunRuntimeProbe(ctx context.Context, agent *def.Emp3r0rAgent, kind, name string, flags map[string]string, timeout time.Duration) (output, jobID string, err error) {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case model.RuntimeCheckBuiltin:
		return runBuiltin(ctx, agent, name, flags, timeout)
	case model.RuntimeCheckModule:
		return runModule(ctx, agent, name, flags, timeout)
	default:
		return "", "", fmt.Errorf("unknown verification command kind %q", kind)
	}
}

func validAgentTag(agent *def.Emp3r0rAgent) (string, error) {
	if agent == nil {
		return "", errors.New("no agent")
	}
	tag := strings.TrimSpace(agent.Tag)
	if tag == "" {
		return "", fmt.Errorf("agent %s has no target tag", util.AgentRef(agent.UUID))
	}
	return tag, nil
}

func probeTimeout(timeout time.Duration) time.Duration {
	if timeout <= 0 {
		return defaultWait
	}
	return timeout
}

// runModule dispatches one payload module with flags and waits for its output.
func runModule(ctx context.Context, agent *def.Emp3r0rAgent, module string, flags map[string]string, timeout time.Duration) (output, jobID string, err error) {
	if _, err = validAgentTag(agent); err != nil {
		return "", "", err
	}
	cacheOperatorAgent(agent)
	module = strings.TrimSpace(module)
	if module == "" {
		return "", "", errors.New("module is required")
	}
	jobID, err = modules.DispatchModule(agent, module, flags)
	if err != nil {
		return "", "", err
	}
	output, err = waitOutput(ctx, jobID, module, timeout)
	return output, jobID, err
}

// runBuiltin dispatches one built-in command. Filesystem commands run
// through the fs BOF collection on a C agent and the native handler on a Go
// agent.
func runBuiltin(ctx context.Context, agent *def.Emp3r0rAgent, builtin string, flags map[string]string, timeout time.Duration) (output, jobID string, err error) {
	tag, err := validAgentTag(agent)
	if err != nil {
		return "", "", err
	}
	cacheOperatorAgent(agent)
	name := strings.ToLower(strings.TrimSpace(builtin))
	if name == "" {
		return "", "", errors.New("builtin is required")
	}
	if modules.CanRunFsBOF(agent) {
		if _, fsErr := modules.FsModuleName(name, agent.GOOS); fsErr == nil {
			jobID, err = modules.DispatchFs(agent, name, flags)
			if err != nil {
				return "", jobID, err
			}
			output, err = waitOutput(ctx, jobID, name, timeout)
			return output, jobID, err
		}
	}
	if strings.EqualFold(strings.TrimSpace(agent.AgentImpl), "c") {
		if name == "ps" && strings.EqualFold(strings.TrimSpace(agent.GOOS), "windows") {
			for flag := range flags {
				return "", "", fmt.Errorf("built-in %s does not take option %q", name, flag)
			}
			jobID, err = modules.DispatchModule(agent, "tasklist", map[string]string{"resource": `\\.\root\cimv2`})
			if err != nil {
				return "", jobID, err
			}
			output, err = waitOutput(ctx, jobID, name, timeout)
			return output, jobID, err
		}
		return "", "", fmt.Errorf("a C agent does not run built-in command %q; use a module", name)
	}
	command, err := builtinCommandLine(name, flags)
	if err != nil {
		return "", "", err
	}
	jobID, err = controllers.ExecuteCommandWithJob(command, "", tag)
	if err != nil {
		return "", jobID, err
	}
	output, err = waitOutput(ctx, jobID, name, timeout)
	return output, jobID, err
}

func builtinCommandLine(name string, flags map[string]string) (string, error) {
	allowFlags := func(allowed ...string) error {
		for flag := range flags {
			found := false
			for _, ok := range allowed {
				if flag == ok {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("built-in %s does not take option %q", name, flag)
			}
		}
		return nil
	}
	flagValue := func(key string, required bool) (string, error) {
		value := strings.TrimSpace(flags[key])
		if value == "" && required {
			return "", fmt.Errorf("built-in %s requires option %q", name, key)
		}
		return value, nil
	}
	switch name {
	case "pwd":
		if err := allowFlags(); err != nil {
			return "", err
		}
		return controllers.BuildPwdCommand(), nil
	case "ls":
		if err := allowFlags("dst"); err != nil {
			return "", err
		}
		dst, err := flagValue("dst", false)
		if err != nil {
			return "", err
		}
		if dst == "" {
			dst = "."
		}
		return controllers.BuildLsCommand(dst), nil
	case "cat":
		if err := allowFlags("dst"); err != nil {
			return "", err
		}
		dst, err := flagValue("dst", true)
		if err != nil {
			return "", err
		}
		return controllers.BuildCatCommand(dst), nil
	case "mkdir":
		if err := allowFlags("dst"); err != nil {
			return "", err
		}
		dst, err := flagValue("dst", true)
		if err != nil {
			return "", err
		}
		return controllers.BuildMkdirCommand(dst), nil
	case "rm":
		if err := allowFlags("dst"); err != nil {
			return "", err
		}
		dst, err := flagValue("dst", true)
		if err != nil {
			return "", err
		}
		return controllers.BuildRmCommand(dst), nil
	case "cp":
		if err := allowFlags("src", "dst"); err != nil {
			return "", err
		}
		src, err := flagValue("src", true)
		if err != nil {
			return "", err
		}
		dst, err := flagValue("dst", true)
		if err != nil {
			return "", err
		}
		return controllers.BuildCpCommand(src, dst), nil
	case "mv":
		if err := allowFlags("src", "dst"); err != nil {
			return "", err
		}
		src, err := flagValue("src", true)
		if err != nil {
			return "", err
		}
		dst, err := flagValue("dst", true)
		if err != nil {
			return "", err
		}
		return controllers.BuildMvCommand(src, dst), nil
	case "ps":
		if err := allowFlags(); err != nil {
			return "", err
		}
		return controllers.BuildPsCommand(0, "", "", ""), nil
	default:
		return "", fmt.Errorf("unsupported built-in command %q", name)
	}
}

// cacheOperatorAgent refreshes the local operator registry before a probe
// dispatch. Agent responses are correlated by tag; without this entry a
// response that arrives before the periodic list refresh is dropped and its
// raw output never reaches the operator result cache.
func cacheOperatorAgent(agent *def.Emp3r0rAgent) {
	if agent == nil || agent.UUID == "" {
		return
	}
	if existing, ok := live.LookupAgent(agent.UUID); ok && existing != nil {
		updated := *existing
		updated.Agent = agent
		live.PublishAgent(&updated)
		return
	}
	live.PublishAgent(&live.AgentRecord{Agent: agent})
}

func waitOutput(ctx context.Context, jobID, label string, timeout time.Duration) (string, error) {
	deadline := time.Now().Add(probeTimeout(timeout))
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		// The operator keeps the raw agent response in memory; the persisted
		// server copy is sanitized for display and corrupts CBOR outputs such
		// as ls and ps.
		if out, ok := live.CmdResultString(jobID); ok {
			return out, nil
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("%s produced no output before the deadline", label)
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(jobPollInterval):
		}
	}
}

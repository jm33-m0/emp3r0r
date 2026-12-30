package detection

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/api/client"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/internal/transport"
)

// ResolveLoopModule normalizes an explicit module name, infers it from the
// module directory or the sole installed detection module, and verifies that
// the resolved module is covered by the detection loop.
func ResolveLoopModule(module, moduleDir string) (string, error) {
	module = strings.ToLower(strings.TrimSpace(module))
	if module == "" && strings.TrimSpace(moduleDir) != "" {
		module = ModuleNameForDir(moduleDir)
	}
	if module == "" {
		if modules := DetectionModules(); len(modules) == 1 {
			module = modules[0]
		}
	}
	if module == "" {
		return "", fmt.Errorf("module is required: pass module or a module directory whose manifest declares a detection module")
	}
	if !ModuleCovered(module, moduleDir) {
		return "", fmt.Errorf("module %q has no detection loop; detection modules: %s",
			module, strings.Join(DetectionModules(), ", "))
	}
	return module, nil
}

// ValidateLoopBuildOptions checks loader build options (format, inject, smw,
// process) against the module manifest and platform guardrails. formatLabel
// and picoHint tailor the error message to CLI flags or MCP argument names.
func ValidateLoopBuildOptions(moduleDir, module, platform string, values map[string]string, formatLabel, picoHint string) error {
	cleaned := make(map[string]string, len(values))
	for k, v := range values {
		if v = strings.TrimSpace(v); v != "" {
			cleaned[k] = v
		}
	}
	if len(cleaned) == 0 {
		return nil
	}
	platform = strings.ToLower(strings.TrimSpace(platform))
	if platform == "" {
		platform = PlatformForModuleDir(module, moduleDir)
	}
	if platform == "linux" {
		if format, ok := cleaned["format"]; ok && !strings.EqualFold(format, "executable") {
			return fmt.Errorf("%s always builds format=executable; omit %s", module, formatLabel)
		}
	}
	if err := ValidateModuleOptions(moduleDir, module, cleaned); err != nil {
		if platform == "windows" && strings.EqualFold(cleaned["format"], "pico") {
			return fmt.Errorf("%s selects the loader host container, not the agent format; use %s for a direct PICO agent: %w",
				formatLabel, picoHint, err)
		}
		return err
	}
	return nil
}

// C2VerifyOps implements VerifyOps against the live C2 operator API. When
// Scoped is true, every operation requires Allowed(uuid) to return true
// (fail-closed when Allowed is nil).
type C2VerifyOps struct {
	Scoped  bool
	Allowed func(string) bool
	Forget  func(string) error
}

func (v C2VerifyOps) checkScope(uuid string) error {
	if !v.Scoped {
		return nil
	}
	if v.Allowed == nil || !v.Allowed(uuid) {
		return fmt.Errorf("agent %s is outside this loop", uuid)
	}
	return nil
}

func liveAgentByUUID(uuid string) (*def.Emp3r0rAgent, error) {
	agents, err := client.GetAgentList()
	if err != nil {
		return nil, err
	}
	return FindAgentByUUID(agents, uuid), nil
}

func (v C2VerifyOps) AgentStatus(_ context.Context, uuid string) (*VerifyAgentStatus, error) {
	if err := v.checkScope(uuid); err != nil {
		return nil, err
	}
	agent, err := liveAgentByUUID(uuid)
	if err != nil {
		return nil, err
	}
	return &VerifyAgentStatus{
		ExpectedAgent: uuid,
		Online:        agent != nil,
		Agent:         AgentSummary(agent),
	}, nil
}

func (v C2VerifyOps) RunVerifyCommand(ctx context.Context, uuid string, command VerifyCommand) (*VerifyResult, error) {
	if err := v.checkScope(uuid); err != nil {
		return nil, err
	}
	agent, err := liveAgentByUUID(uuid)
	if err != nil {
		return nil, err
	}
	if agent == nil {
		return nil, fmt.Errorf("agent %s is not online; payload is not running", uuid)
	}
	output, jobID, runErr := RunRuntimeProbe(ctx, agent, command.Kind, command.Name, command.Flags, RuntimeProbeTimeout)
	result := &VerifyResult{
		Agent: AgentSummary(agent), Kind: command.Kind, Name: command.Name,
		Flags: command.Flags, JobID: jobID, Output: output,
	}
	if runErr != nil {
		result.Message = runErr.Error()
		return result, runErr
	}
	return result, nil
}

func (v C2VerifyOps) ForgetAgent(_ context.Context, uuid string) error {
	if err := v.checkScope(uuid); err != nil {
		return err
	}
	if v.Forget != nil {
		return v.Forget(uuid)
	}
	_, err := client.SendCBORRequest(transport.OperatorForgetAgent, def.Operation{
		AgentTag: uuid,
		Action:   "forget_agent",
	})
	return err
}

// WaitForAgentOnline polls C2 until the expected agent checks in or timeout
// expires. The sandbox terminates the beacon at the capture boundary, so a live
// C2 entry is the shared health signal for both CLI and MCP loops.
func WaitForAgentOnline(ctx context.Context, uuid string, timeout time.Duration) (string, error) {
	if timeout <= 0 {
		timeout = PayloadVerifyTimeout
	}
	deadline := time.Now().Add(timeout)
	for {
		agent, err := liveAgentByUUID(uuid)
		if err != nil {
			return "", err
		}
		if agent != nil {
			return fmt.Sprintf("agent %s is online", uuid), nil
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("agent %s did not come online within %s", uuid, timeout)
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

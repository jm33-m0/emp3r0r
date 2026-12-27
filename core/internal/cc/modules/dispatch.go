package modules

import (
	"fmt"
	"path/filepath"
	"strings"
	"sync"

	c2context "github.com/jm33-m0/emp3r0r/core/internal/cc/context"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/jobs"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/internal/live"
	"github.com/jm33-m0/emp3r0r/core/lib/modconfig"
	"github.com/jm33-m0/emp3r0r/core/lib/util"
)

// dispatchMu serializes module selection around dispatch: the module runner
// reads live.ActiveModule, which the console also owns.
var dispatchMu sync.Mutex

// BuildLocalModule builds one C2-local module with the given flag values and
// returns its build log. Local modules do not produce an agent job; the
// artifact stays on the host running the module runner.
func BuildLocalModule(moduleName string, flags map[string]string) (string, error) {
	moduleName = strings.TrimSpace(moduleName)
	mod, ok := def.GetModule(moduleName)
	if !ok || mod == nil {
		return "", fmt.Errorf("module %q is not installed", moduleName)
	}
	return buildLocalModule(mod, flags)
}

// BuildLocalModuleAt builds a local module from an explicit source directory
// instead of the installed module registry. The autonomous detection loop uses
// it so the repository copy it edits is the copy it builds.
func BuildLocalModuleAt(moduleDir string, moduleName string, flags map[string]string) (string, error) {
	moduleDir = strings.TrimSpace(moduleDir)
	if moduleDir == "" {
		return "", fmt.Errorf("module directory is required")
	}
	configs, err := modconfig.ReadConfigs(filepath.Join(moduleDir, "config.json"))
	if err != nil {
		return "", fmt.Errorf("read module config: %w", err)
	}
	var mod *def.ModuleConfig
	for _, candidate := range configs {
		if candidate != nil && strings.EqualFold(candidate.Name, moduleName) {
			mod = candidate
			break
		}
	}
	if mod == nil {
		return "", fmt.Errorf("module %q is not defined in %s", moduleName, moduleDir)
	}
	mod.Path = moduleDir
	return buildLocalModule(mod, flags)
}

func buildLocalModule(mod *def.ModuleConfig, flags map[string]string) (string, error) {
	if !mod.IsLocal {
		return "", fmt.Errorf("module %q is not a local C2 module", mod.Name)
	}
	if mod.Build == "" {
		return "", fmt.Errorf("module %q has no build step", mod.Name)
	}
	for name, value := range flags {
		opt, ok := mod.Options[name]
		if !ok || opt == nil {
			return "", fmt.Errorf("unknown option --%s for %s", name, mod.Name)
		}
		if opt.Internal {
			return "", fmt.Errorf("--%s is filled in by the C2", name)
		}
		if err := modconfig.ValidateOption(opt, value); err != nil {
			return "", err
		}
	}
	dispatchMu.Lock()
	defer dispatchMu.Unlock()
	out, err := build_module(mod, flags)
	if err != nil {
		return string(out), err
	}
	logGeneratedPayloads(out)
	return string(out), nil
}

// DispatchModule dispatches one custom payload module on target with the given
// flag values and returns the job carrying its output. Only payload modules
// that return a job result are accepted: built-in Go modules, local C2 modules
// and shared-library dependencies are rejected.
//
// The console module command and the MCP run_module tool both use it.
//
// The caller is responsible for the target: the server enforces the operator
// lock when the command reaches it.
func DispatchModule(target *def.Emp3r0rAgent, moduleName string, flags map[string]string) (string, error) {
	return dispatchModuleJob(target, moduleName, moduleName, flags, false)
}

// isCAgent reports whether target is a C agent.
func isCAgent(target *def.Emp3r0rAgent) bool {
	return target != nil && strings.EqualFold(target.AgentImpl, "c")
}

// ValidateModuleTarget rejects payload modules the target implementation
// cannot execute before a job is created.
func ValidateModuleTarget(target *def.Emp3r0rAgent, mod *def.ModuleConfig) error {
	if mod == nil || !isCAgent(target) {
		return nil
	}
	effective := mod.ForAgent(target.AgentImpl)
	if strings.EqualFold(strings.TrimSpace(effective.AgentConfig.Type), "coff") {
		return nil
	}
	return fmt.Errorf("module %q uses type %q; C agents only run coff BOF modules", effective.Name, effective.AgentConfig.Type)
}

// dispatchModuleJob is DispatchModule with a caller-chosen job name and the
// optional RV32 fallback. The job name is what the console and the job-output
// readers use to recognise the command, so a filesystem command dispatched as
// a BOF still renders exactly like its built-in counterpart.
func dispatchModuleJob(target *def.Emp3r0rAgent, moduleName, jobName string, flags map[string]string, riscv bool) (string, error) {
	moduleName = strings.TrimSpace(moduleName)
	mod, ok := def.GetModule(moduleName)
	if !ok || mod == nil {
		return "", fmt.Errorf("module %q is not installed", moduleName)
	}
	if target == nil {
		return "", fmt.Errorf("no active target")
	}
	if mod.IsLocal {
		return "", fmt.Errorf("module %q runs on the C2 and has no target output", moduleName)
	}
	mod = mod.ForAgent(target.AgentImpl)
	if err := ValidateModuleTarget(target, mod); err != nil {
		return "", err
	}
	switch strings.ToLower(strings.TrimSpace(mod.AgentConfig.Type)) {
	case "coff", "starlark", "dll":
	default:
		return "", fmt.Errorf("module %q is not a runnable payload module", moduleName)
	}

	if riscv || flagEnabled(flags["riscv"]) {
		if !strings.EqualFold(strings.TrimSpace(mod.AgentConfig.Type), "coff") {
			return "", fmt.Errorf("--riscv is only supported for coff modules")
		}
		if agentOS := target.GOOS; (agentOS != "" && !strings.EqualFold(agentOS, "linux")) ||
			(agentOS == "" && def.IsWindowsPlatform(mod.Platform)) {
			return "", fmt.Errorf("--riscv requires a Linux agent")
		}
		if !isCAgent(target) {
			return "", fmt.Errorf("--riscv requires a C agent")
		}
	}

	for name, value := range flags {
		opt, ok := mod.Options[name]
		if !ok || opt == nil {
			return "", fmt.Errorf("unknown option --%s for %s", name, moduleName)
		}
		if opt.Internal {
			return "", fmt.Errorf("--%s is filled in by the C2", name)
		}
		if err := modconfig.ValidateOption(opt, value); err != nil {
			return "", err
		}
	}
	for name, opt := range mod.Options {
		if opt == nil || opt.Internal || !opt.Required {
			continue
		}
		value, ok := flags[name]
		if !ok {
			value = opt.Val
		}
		if strings.TrimSpace(value) == "" {
			return "", fmt.Errorf("required option --%s is missing", name)
		}
	}

	dispatchMu.Lock()
	defer dispatchMu.Unlock()

	prev := live.ActiveModule
	SetActiveModule(moduleName)
	defer func() { live.ActiveModule = prev }()
	if live.ActiveModule == nil || !strings.EqualFold(live.ActiveModule.Name, moduleName) {
		return "", fmt.Errorf("module %q is not available", moduleName)
	}

	dispatchFlags := flags
	if riscv {
		dispatchFlags = make(map[string]string, len(flags)+2)
		for name, value := range flags {
			dispatchFlags[name] = value
		}
		dispatchFlags["riscv"] = "1"
		dispatchFlags["skip_rv_build"] = "1"
	}

	job := jobs.CreateJob(jobName, moduleName, target.Tag)
	if job == nil {
		return "", fmt.Errorf("cannot create a job for %s", util.AgentRef(target.UUID))
	}
	ctx := &c2context.C2Context{Target: target, Flags: dispatchFlags}
	jobID := moduleCustomWithJobID(ctx, job.ID)
	if jobID != job.ID {
		return "", fmt.Errorf("dispatching %s", moduleName)
	}
	return job.ID, nil
}

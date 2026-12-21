package report

import (
	"fmt"
	"math"
	"os"
	"strings"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/builder"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/internal/live"

	buildkit "github.com/jm33-m0/emp3r0r/core/internal/cc/detection/buildkit"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/sandbox"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/usage"
)

func NormalizeEvolveConfig(cfg *evolvecore.EvolveConfig) error {
	manifest, err := normalizeEvolveModule(cfg)
	if err != nil {
		return err
	}
	platform, err := normalizeEvolvePlatform(cfg, manifest)
	if err != nil {
		return err
	}
	if err := normalizeEvolveInputs(cfg, platform); err != nil {
		return err
	}
	if err := normalizeEvolveAgentStage(cfg, platform); err != nil {
		return err
	}
	normalizeEvolveBuildPolicy(cfg, platform)
	normalizeEvolveLoopID(cfg)
	if err := normalizeEvolveReadRoots(cfg); err != nil {
		return err
	}
	if err := normalizeEvolveStages(cfg); err != nil {
		return err
	}
	normalizeEvolveLimits(cfg)
	if err := validateEvolvePricing(cfg.Pricing); err != nil {
		return err
	}
	policy, err := normalizeEvolveDebuggerPolicy(cfg.DebuggerPolicy)
	if err != nil {
		return err
	}
	cfg.DebuggerPolicy = policy
	return nil
}

func normalizeEvolveModule(cfg *evolvecore.EvolveConfig) (*def.ModuleConfig, error) {
	cfg.Module = strings.ToLower(strings.TrimSpace(cfg.Module))
	if cfg.Module == "" {
		cfg.Module = evolvecore.ModuleNameForDir(cfg.ModuleDir)
	}
	if cfg.Module == "" {
		return nil, fmt.Errorf("module is required: pass --module or a module directory whose manifest declares a detection module")
	}
	cfg.ModuleDir = strings.TrimSpace(cfg.ModuleDir)
	if cfg.ModuleDir == "" {
		return nil, fmt.Errorf("module source directory is required")
	}
	if info, err := os.Stat(cfg.ModuleDir); err != nil || !info.IsDir() {
		return nil, fmt.Errorf("module source directory %q is not readable", cfg.ModuleDir)
	}
	manifest, _ := evolvecore.ReadModuleConfig(cfg.ModuleDir, cfg.Module)
	if manifest == nil || !manifest.Detection {
		if !sandbox.Covered(cfg.Module) {
			return nil, fmt.Errorf("module %q is not covered by the detection loop", cfg.Module)
		}
	}
	return manifest, nil
}

func normalizeEvolvePlatform(cfg *evolvecore.EvolveConfig, manifest *def.ModuleConfig) (string, error) {
	platform := strings.ToLower(strings.TrimSpace(cfg.Platform))
	if platform == "" && manifest != nil {
		platform = model.PlatformForManifest(manifest)
	}
	if platform == "" {
		platform = model.PlatformForModule(cfg.Module)
	}
	if platform != model.PlatformWindows && platform != model.PlatformLinux {
		return "", fmt.Errorf("module %q has no windows or linux platform in its manifest", cfg.Module)
	}
	if manifest != nil {
		if declared := model.PlatformForManifest(manifest); declared != "" && declared != platform {
			return "", fmt.Errorf("module %q is a %s payload", cfg.Module, declared)
		}
	}
	cfg.Platform = platform
	return platform, nil
}

func normalizeEvolveInputs(cfg *evolvecore.EvolveConfig, platform string) error {
	cfg.Shellcode = strings.TrimSpace(cfg.Shellcode)
	requiresShellcode := evolvecore.ModuleRequiresShellcode(cfg.Module, cfg.ModuleDir, platform)
	if cfg.Shellcode == "" {
		if requiresShellcode {
			return fmt.Errorf("shellcode path is required")
		}
	} else if info, err := os.Stat(cfg.Shellcode); err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("shellcode %q is not readable", cfg.Shellcode)
	}
	if cfg.StoreRoot == "" {
		return fmt.Errorf("detection store root is required")
	}
	if err := normalizeEvolveGuestConfig(cfg, platform); err != nil {
		return err
	}
	return normalizeEvolveAgentTags(cfg)
}

func normalizeEvolveGuestConfig(cfg *evolvecore.EvolveConfig, platform string) error {
	if cfg.Guest == nil {
		return nil
	}
	cfg.Guest.Platform = platform
	if err := cfg.Guest.Normalize(cfg.StoreRoot); err != nil {
		return fmt.Errorf("guest SSH: %w", err)
	}
	return nil
}

func normalizeEvolveAgentTags(cfg *evolvecore.EvolveConfig) error {
	if cfg.AgentTags == nil {
		return nil
	}
	tags, err := builder.NormalizeAgentTags(cfg.AgentTags)
	if err != nil {
		return err
	}
	if err := builder.ValidateAgentTagsForConfig(tags, live.RuntimeConfig); err != nil {
		return err
	}
	cfg.AgentTags = tags
	return nil
}

func normalizeEvolveAgentStage(cfg *evolvecore.EvolveConfig, platform string) error {
	plan, err := buildkit.ResolveBeacon(platform, cfg.AgentRuntime,
		buildkit.BeaconKindFromType(cfg.AgentType), cfg.AgentSourceDir, cfg.ModuleDir)
	if err != nil {
		return err
	}
	if cfg.AgentArch != "" && !strings.EqualFold(cfg.AgentArch, "amd64") {
		return fmt.Errorf("this payload is built for amd64; use arch amd64")
	}
	if platform == model.PlatformLinux && plan.Kind != builder.BeaconKindSO {
		return fmt.Errorf("the Linux payload module embeds a linux_so beacon; use agent type linux_so")
	}
	cfg.AgentRuntime = plan.Runtime
	cfg.AgentKind = plan.Kind
	cfg.AgentSourceDir = plan.SourceDir
	cfg.AgentType = plan.AgentType()
	cfg.AgentArch = plan.Arch
	if err := normalizeEvolveProducers(cfg, platform, plan); err != nil {
		return err
	}
	return nil
}

// normalizeEvolveProducers avoids advertising a producer stage the loop never
// runs. A PICO or operator-supplied shellcode is already the payload, so
// prompts and source roots must not mention a default producer.
func normalizeEvolveProducers(cfg *evolvecore.EvolveConfig, platform string, plan buildkit.BeaconPlan) error {
	if len(cfg.ProducerDirs) != 0 || evolvecore.ProducerStageExpected(*cfg, plan) {
		producers, err := buildkit.ResolveProducerDirs(platform, cfg.ModuleDir, cfg.ProducerDirs)
		if err != nil {
			return err
		}
		cfg.ProducerDirs = producers
		return nil
	}
	cfg.ProducerDirs = nil
	return nil
}

func normalizeEvolveBuildPolicy(cfg *evolvecore.EvolveConfig, platform string) {
	if platform == model.PlatformLinux {
		cfg.Format = "executable"
		cfg.SMW = ""
		cfg.Process = ""
		cfg.Inject = ""
		return
	}
	if cfg.Format == "" {
		cfg.Format = "exe"
	}
	// An empty inject or process flag means "use the module's own default", so
	// a source edit to that default is testable without the harness overriding
	// it on every build.
	if cfg.SMW == "" {
		cfg.SMW = "on"
	}
}

func normalizeEvolveLoopID(cfg *evolvecore.EvolveConfig) {
	if cfg.LoopID == "" {
		cfg.LoopID = "loop-" + time.Now().UTC().Format("20060102-150405")
	}
}

func normalizeEvolveReadRoots(cfg *evolvecore.EvolveConfig) error {
	roots := make([]string, 0, len(cfg.ReadRoots))
	for _, dir := range cfg.ReadRoots {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			continue
		}
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			return fmt.Errorf("read root %q is not a directory", dir)
		}
		roots = append(roots, dir)
	}
	cfg.ReadRoots = roots
	return nil
}

func normalizeEvolveStages(cfg *evolvecore.EvolveConfig) error {
	if len(cfg.Stages) == 0 {
		cfg.Stages = []string{"static", "dynamic"}
	}
	return evolvecore.ValidateStages(cfg.Stages)
}

func normalizeEvolveLimits(cfg *evolvecore.EvolveConfig) {
	normalizeEvolveRoundLimits(cfg)
	normalizeEvolveTimeoutLimits(cfg)
	normalizeEvolveBudgetLimits(cfg)
}

func normalizeEvolveRoundLimits(cfg *evolvecore.EvolveConfig) {
	if cfg.Iterations <= 0 {
		cfg.Iterations = evolvecore.DefaultEvolveIterations
	}
	cfg.Iterations = min(cfg.Iterations, evolvecore.MaxEvolveIterations)
	if cfg.Turns <= 0 {
		cfg.Turns = evolvecore.DefaultEvolveTurns
	}
	cfg.Turns = min(cfg.Turns, evolvecore.MaxWorkerTurns)
	cfg.PlannerTurns = min(max(cfg.PlannerTurns, 0), evolvecore.MaxWorkerTurns)
	cfg.EditorTurns = min(max(cfg.EditorTurns, 0), evolvecore.MaxWorkerTurns)
	cfg.DebuggerTurns = min(max(cfg.DebuggerTurns, 0), evolvecore.MaxWorkerTurns)
}

func normalizeEvolveTimeoutLimits(cfg *evolvecore.EvolveConfig) {
	if cfg.PlannerTimeout <= 0 {
		cfg.PlannerTimeout = evolvecore.DefaultPlannerTimeout
	}
	if cfg.EditorTimeout <= 0 {
		cfg.EditorTimeout = evolvecore.DefaultEditorTimeout
	}
	cfg.PlannerTimeout = min(cfg.PlannerTimeout, evolvecore.MaxLoopTimeout)
	cfg.EditorTimeout = min(cfg.EditorTimeout, evolvecore.MaxLoopTimeout)
	cfg.DebuggerTimeout = min(max(cfg.DebuggerTimeout, 0), evolvecore.MaxLoopTimeout)
	cfg.SessionTimeout = min(max(cfg.SessionTimeout, 0), evolvecore.MaxLoopTimeout)
	cfg.ToolIdleTimeout = min(max(cfg.ToolIdleTimeout, 0), evolvecore.MaxLoopTimeout)
}

func normalizeEvolveBudgetLimits(cfg *evolvecore.EvolveConfig) {
	cfg.PlannerReadBudget = min(cfg.PlannerReadBudget, evolvecore.MaxToolBudget)
	cfg.EditorReadBudget = min(cfg.EditorReadBudget, evolvecore.MaxToolBudget)
	cfg.DebuggerToolBudget = min(max(cfg.DebuggerToolBudget, 0), evolvecore.MaxToolBudget)
	if cfg.PlannerReadBudget == 0 {
		cfg.PlannerReadBudget = evolvecore.PlannerReadBudget
	}
	if cfg.EditorReadBudget == 0 {
		cfg.EditorReadBudget = evolvecore.EditorReadBudget
	}
}

func validateEvolvePricing(pricing usage.Pricing) error {
	for name, price := range map[string]float64{
		"input":       pricing.InputPerMillion,
		"output":      pricing.OutputPerMillion,
		"cache read":  pricing.CacheReadPerMillion,
		"cache write": pricing.CacheWritePerMillion,
	} {
		if price < 0 || math.IsNaN(price) || math.IsInf(price, 0) {
			return fmt.Errorf("%s token price must be finite and non-negative", name)
		}
	}
	return nil
}

func normalizeEvolveDebuggerPolicy(policy string) (string, error) {
	normalized := strings.ToLower(strings.TrimSpace(policy))
	switch normalized {
	case "":
		return evolvecore.DefaultDebuggerPolicy, nil
	case evolvecore.DebuggerPolicyCandidate, evolvecore.DebuggerPolicyFinal, evolvecore.DebuggerPolicyOff:
		return normalized, nil
	default:
		return "", fmt.Errorf("unknown debugger policy %q; use final, candidate, or off", policy)
	}
}

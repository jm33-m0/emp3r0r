package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/api/client"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/builder"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/operator"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/internal/live"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
)

// resolveMCPModuleDir binds the loop to the installed module path. The model
// must not turn detection_loop into a reader or writer for an arbitrary host
// tree.
func resolveMCPModuleDir(module, requested string) (string, error) {
	installed, ok := def.GetModule(module)
	if !ok || installed == nil || strings.TrimSpace(installed.Path) == "" {
		return "", fmt.Errorf("module %s is not installed", module)
	}
	if strings.TrimSpace(requested) == "" {
		return installed.Path, nil
	}
	if !sameSourcePath(requested, installed.Path) {
		return "", fmt.Errorf("module_dir must be the installed path for %s", module)
	}
	return installed.Path, nil
}

func sameSourcePath(a, b string) bool {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == "" || b == "" {
		return false
	}
	aa, err := filepath.Abs(a)
	if err != nil {
		return false
	}
	bb, err := filepath.Abs(b)
	if err != nil {
		return false
	}
	ra, err := filepath.EvalSymlinks(aa)
	if err != nil {
		return false
	}
	rb, err := filepath.EvalSymlinks(bb)
	if err != nil {
		return false
	}
	return strings.EqualFold(filepath.Clean(ra), filepath.Clean(rb))
}

// resolveDetectionBeacon resolves the editable beacon plan and verifies any
// requested agent_src path stays pinned to the default source tree.
func resolveDetectionBeacon(args detectionArgs, moduleDir, platform string) (detection.BeaconPlan, error) {
	requested := strings.TrimSpace(args.AgentSrc)
	plan, err := detection.ResolveLoopBeacon(platform, args.AgentRuntime,
		args.AgentType, "", moduleDir, len(args.Producers) > 0, strings.TrimSpace(args.Shellcode) != "")
	if err != nil {
		return detection.BeaconPlan{}, err
	}
	if requested != "" {
		if len(requested) > maxDetectionArtifactPath {
			return detection.BeaconPlan{}, fmt.Errorf("agent_src is too long")
		}
		requested = detection.ExpandHomePath(requested)
		if !sameSourcePath(requested, plan.SourceDir) {
			return detection.BeaconPlan{}, fmt.Errorf("agent_src must be the default %s beacon source", platform)
		}
	}
	return plan, nil
}

// resolveDetectionAgentSourceDir selects the editable beacon source tree. The
// runtime comes from the source tree (or an explicit operator setting); the
// platform no longer picks it.
func resolveDetectionAgentSourceDir(args detectionArgs, moduleDir, platform string) (string, error) {
	plan, err := resolveDetectionBeacon(args, moduleDir, platform)
	if err != nil {
		return "", err
	}
	return plan.SourceDir, nil
}

func validateMCPDetectionBuildOptions(args detectionArgs, moduleDir, module, platform string) error {
	return detection.ValidateLoopBuildOptions(moduleDir, module, platform, map[string]string{
		"format":  args.Format,
		"inject":  args.Inject,
		"smw":     args.SMW,
		"process": args.Process,
	}, "format", "agent_type=windows_pico")
}

// resolveTelemetryImportPath confines file imports to the detection store. The
// model can name a file, but must not turn the import tool into a reader for
// arbitrary operator files.
func (a *Actions) resolveTelemetryImportPath(path string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", nil
	}
	if a.Detection == nil || a.Detection.Store == nil || strings.TrimSpace(a.Detection.Store.Root) == "" {
		return "", fmt.Errorf("detection store is not configured")
	}
	root, err := filepath.Abs(a.Detection.Store.Root)
	if err != nil {
		return "", fmt.Errorf("resolve detection store: %w", err)
	}
	candidate, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return "", fmt.Errorf("resolve telemetry path: %w", err)
	}
	info, err := os.Lstat(candidate)
	if err != nil {
		return "", fmt.Errorf("telemetry path: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", fmt.Errorf("telemetry path must be a regular file under the detection store")
	}
	realCandidate, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", fmt.Errorf("resolve telemetry path: %w", err)
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", fmt.Errorf("resolve detection store: %w", err)
	}
	rel, err := filepath.Rel(realRoot, realCandidate)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("telemetry path must be under %s", root)
	}
	return realCandidate, nil
}

// resolveMCPShellcodePath confines the MCP loop to operator payload files. The
// model may choose a generated artifact, but not read an arbitrary host file
// through the loader or sandbox.
func (a *Actions) resolveMCPShellcodePath(path string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", fmt.Errorf("shellcode path is required")
	}
	if a.Detection == nil || a.Detection.Store == nil {
		return "", fmt.Errorf("detection store is not configured")
	}
	abs, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return "", fmt.Errorf("resolve shellcode path: %w", err)
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return "", fmt.Errorf("shellcode path: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", fmt.Errorf("shellcode path must be a regular file")
	}
	switch strings.ToLower(filepath.Ext(abs)) {
	case ".bin", ".so", ".dll", ".exe":
	default:
		return "", fmt.Errorf("shellcode path must be a .bin, .so, .dll, or .exe payload")
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("resolve shellcode path: %w", err)
	}
	for _, root := range []string{a.Detection.Store.Root, live.EmpWorkSpace} {
		if strings.TrimSpace(root) == "" {
			continue
		}
		realRoot, err := filepath.EvalSymlinks(root)
		if err != nil {
			continue
		}
		rel, err := filepath.Rel(realRoot, real)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return real, nil
		}
	}
	return "", fmt.Errorf("shellcode path must be under the detection store or operator workspace")
}

func (a *Actions) detectionLoop(ctx context.Context, raw json.RawMessage) (any, error) {
	var args detectionArgs
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, fmt.Errorf("parse arguments: %w", err)
	}
	if a.Detection == nil || a.Detection.Telemetry == nil {
		return nil, fmt.Errorf("detection loop is not configured")
	}
	if !args.ApproveExecution {
		return nil, fmt.Errorf("detection_loop detonates the payload and edits source; pass approve_execution=true")
	}
	moduleDir := strings.TrimSpace(args.ModuleDir)
	if len(moduleDir) > maxDetectionArtifactPath {
		return nil, fmt.Errorf("module_dir is too long")
	}
	module, err := detection.ResolveLoopModule(args.Module, moduleDir)
	if err != nil {
		return nil, err
	}
	moduleDir, err = resolveMCPModuleDir(module, moduleDir)
	if err != nil {
		return nil, err
	}
	platform := detection.PlatformForModule(module)
	shellcode := strings.TrimSpace(args.Shellcode)
	requiresShellcode := detection.ModuleRequiresShellcode(module, moduleDir, platform)
	if shellcode == "" && requiresShellcode {
		return nil, fmt.Errorf("shellcode path is required for module %s", module)
	}
	if shellcode != "" {
		if len(shellcode) > maxDetectionArtifactPath {
			return nil, fmt.Errorf("shellcode path is too long")
		}
		resolvedShellcode, err := a.resolveMCPShellcodePath(shellcode)
		if err != nil {
			return nil, err
		}
		shellcode = resolvedShellcode
	}
	if err := validateMCPDetectionBuildOptions(args, moduleDir, module, platform); err != nil {
		return nil, err
	}
	beaconPlan, err := resolveDetectionBeacon(args, moduleDir, platform)
	if err != nil {
		return nil, err
	}
	agentSourceDir := beaconPlan.SourceDir
	command := "detection_loop " + sanitize.SanitizeOneLine(module)
	if shellcode != "" {
		command += " " + sanitize.SanitizeOneLine(shellcode)
	}
	review := def.OpsecReview{
		Noise:      "high",
		Reversible: true,
		Rules:      []string{"process-creation", "local-code-edit", "destructive"},
		Reasons: []string{
			"detonates the payload in LitterBox and edits module source",
			"source edits are tracked in the loop's shadow repository and non-executing cycles restore the last executing source",
		},
		Artifacts: []string{"sandbox detonation", "operator-host source change"},
	}
	decision, auditErr := a.screenWithFlags("detection_loop", module, command, nil, nil, review)
	if !decision.Allowed {
		return actionBlocked("detection_loop", command, module, nil, review, decision, auditErr), nil
	}
	timeout, err := resolveDetectionLoopTimeout(args.TimeoutMinutes)
	if err != nil {
		return nil, err
	}
	loopCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var producers map[string]string
	if platform == "linux" {
		if len(args.Producers) > 0 {
			return nil, fmt.Errorf("the Linux producer is installed, not selected; remove producers")
		}
		producer, producerDir := detection.SoleProducer(platform)
		if producerDir == "" {
			return nil, fmt.Errorf("no Linux shellcode producer is installed")
		}
		producers = map[string]string{producer: producerDir}
	} else {
		for _, entry := range args.Producers {
			if strings.Contains(entry, "=") {
				return nil, fmt.Errorf("producer paths are operator configuration; use an installed producer name")
			}
		}
		producers, err = detection.ParseProducerDirs(args.Producers)
		if err != nil {
			return nil, err
		}
		// A raw shellcode or PICO artifact is already the payload; do not add
		// producer defaults that the loop would never run.
		if len(producers) == 0 && requiresShellcode && strings.TrimSpace(args.Shellcode) == "" &&
			beaconPlan.Kind != builder.BeaconKindPICO {
			producers = detection.DefaultProducerDirs(platform)
		}
	}
	if len(args.ReadRoots) > 0 {
		return nil, fmt.Errorf("read_roots are operator configuration and cannot be set by the tool")
	}
	readRoots := detection.DefaultReadRoots(moduleDir)
	guest, err := mcpGuestConfig(args, a.Detection.LabFor(platform), platform)
	if err != nil {
		return nil, err
	}
	var verify detection.VerifyOps
	if agentUUID := strings.TrimSpace(args.AgentUUID); agentUUID != "" {
		if !a.loopOwnsAgent(agentUUID) {
			return nil, fmt.Errorf("agent_uuid must be a UUID generated by this MCP session")
		}
		verify = mcpVerifyOps{allowed: a.loopOwnsAgent}
	}
	agentType := beaconPlan.AgentType()
	arch := strings.TrimSpace(args.Arch)
	if arch == "" {
		arch = "amd64"
	}
	initialAgentArtifact := ""
	if platform == "linux" {
		candidate := strings.TrimSuffix(shellcode, ".bin") + ".so"
		if info, statErr := os.Lstat(candidate); statErr == nil && info.Mode()&os.ModeSymlink == 0 && info.Mode().IsRegular() {
			initialAgentArtifact = candidate
		}
	}
	var agentTags []string
	if args.AgentTags != nil {
		agentTags = *args.AgentTags
	}
	agentResolver, err := detection.ValidateAgentResolver(args.AgentResolver, beaconPlan.Runtime)
	if err != nil {
		return nil, err
	}
	cfg := detection.EvolveConfig{
		Module: module, ModuleDir: moduleDir, Shellcode: shellcode,
		InitialAgentArtifact: initialAgentArtifact,
		Platform:             platform, AgentSourceDir: agentSourceDir,
		SandboxURL: a.Detection.ClientFor(platform).URL(), StoreRoot: a.Detection.Store.Root,
		Process: args.Process, Format: args.Format, Inject: args.Inject, SMW: args.SMW,
		ProducerDirs: producers, ReadRoots: readRoots,
		Stages: args.Stages, Iterations: args.Iterations, Turns: args.Turns,
		ExpectedAgentUUID: strings.TrimSpace(args.AgentUUID),
		AgentType:         agentType, AgentRuntime: beaconPlan.Runtime,
		AgentKind: beaconPlan.Kind,
		AgentArch: arch, AgentCC: strings.TrimSpace(a.DefaultCC),
		AgentGlibc: args.AgentGlibc, AgentDynload: args.AgentDynload, AgentLibc: args.AgentLibc,
		AgentResolver: agentResolver,
		AgentTags:     agentTags,
		Guest:         guest, Verify: verify, DebuggerPolicy: args.DebuggerPolicy,
		Pricing: detection.TokenPricing{
			InputPerMillion: args.InputPrice, OutputPerMillion: args.OutputPrice,
			CacheReadPerMillion: args.CacheReadPrice, CacheWritePerMillion: args.CacheWritePrice,
		},
		BuildAgent: func(opts detection.AgentBuildOptions) (*detection.AgentBuildResult, error) {
			return a.buildDetectionAgent(opts)
		},
		Logf: nil,
		Audit: func(action, target, detail string) {
			if a.Audit == nil {
				return
			}
			_ = a.Audit.Log(AuditRecord{
				Operator: a.Operator,
				Tool:     "detection_loop:" + sanitize.SanitizeOneLine(action),
				Target:   sanitize.SanitizeOneLine(target),
				Reason:   detail,
				Allowed:  !strings.HasSuffix(action, "_denied"),
				Phase:    "evolve",
			})
		},
	}
	logPath := filepath.Join(a.Detection.Store.Root, "detect-loop-"+time.Now().UTC().Format("20060102-150405")+".log")
	if logFile, logErr := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); logErr == nil {
		defer logFile.Close()
		var logMu sync.Mutex
		cfg.Logf = func(class logging.Class, format string, args ...any) {
			logMu.Lock()
			defer logMu.Unlock()
			logging.ClassfToPlain(logFile, class, format, args...)
		}
	}
	if args.PlannerTimeout > 0 {
		cfg.PlannerTimeout = secondsTimeout(args.PlannerTimeout)
	}
	if args.EditorTimeout > 0 {
		cfg.EditorTimeout = secondsTimeout(args.EditorTimeout)
	}
	if args.DebuggerTimeout > 0 {
		cfg.DebuggerTimeout = secondsTimeout(args.DebuggerTimeout)
	}
	if args.PlannerReadBudget != 0 {
		cfg.PlannerReadBudget = args.PlannerReadBudget
	}
	if args.EditorReadBudget != 0 {
		cfg.EditorReadBudget = args.EditorReadBudget
	}
	if verify != nil {
		cfg.FinalVerify = func(ctx context.Context, uuid string) (string, error) {
			return mcpFinalVerify(ctx, uuid, detection.DefaultVerifyModule)
		}
	}
	result, err := detection.RunEvolve(loopCtx, cfg)
	if err != nil {
		return a.actionResultWithFlags("detection_loop", command, module, nil, nil, review, decision, auditErr, "", err, true), nil
	}
	var answer any
	_ = json.Unmarshal(result.Answer, &answer)
	return map[string]any{
		"loop_id": result.LoopID, "answer": answer, "report": result.Report,
		"rounds": result.GlobalCycles, "executed": true, "log_path": logPath,
		"note": "full feedback and per-payload telemetry are in SQLite; use detection_payloads, detection_compare, or detection_query",
	}, nil
}

func resolveDetectionLoopTimeout(minutes int) (time.Duration, error) {
	if minutes < 0 {
		return 0, fmt.Errorf("timeout_minutes must not be negative")
	}
	if minutes == 0 {
		return defaultDetectionLoopTimeout, nil
	}
	maxMinutes := int64(maxDetectionLoopTimeout / time.Minute)
	if int64(minutes) > maxMinutes {
		return 0, fmt.Errorf("timeout_minutes is too large; maximum is %d", maxMinutes)
	}
	return time.Duration(minutes) * time.Minute, nil
}

// mcpVerifyOps performs the loop's scoped C2 checks over the same operator
// client the console uses. It never lists another agent as the loop's target.
type mcpVerifyOps struct {
	allowed func(string) bool
}

func (v mcpVerifyOps) ops() detection.C2VerifyOps {
	return detection.C2VerifyOps{
		Scoped:  true,
		Allowed: v.allowed,
		Forget: func(uuid string) error {
			_, err := operator.ForgetAgent(uuid)
			return err
		},
	}
}

func (v mcpVerifyOps) AgentStatus(ctx context.Context, uuid string) (*detection.VerifyAgentStatus, error) {
	return v.ops().AgentStatus(ctx, uuid)
}

func (v mcpVerifyOps) RunVerifyCommand(ctx context.Context, uuid string, command detection.VerifyCommand) (*detection.VerifyResult, error) {
	return v.ops().RunVerifyCommand(ctx, uuid, command)
}

func (v mcpVerifyOps) ForgetAgent(ctx context.Context, uuid string) error {
	return v.ops().ForgetAgent(ctx, uuid)
}

func mcpFinalVerify(ctx context.Context, uuid, _ string) (string, error) {
	return detection.WaitForAgentOnline(ctx, uuid, detection.PayloadVerifyTimeout)
}

// buildDetectionAgent is the loop's rotation builder. The beacon stage
// decides the runtime and kind; the platform does not.
func (a *Actions) buildDetectionAgent(opts detection.AgentBuildOptions) (*detection.AgentBuildResult, error) {
	a.generateMu.Lock()
	defer a.generateMu.Unlock()
	built, err := detection.BuildBeaconArtifact(a.DefaultCC, opts, client.SignAgent)
	if err != nil {
		return nil, err
	}
	a.rememberLoopAgent(built.AgentUUID)
	return built, nil
}

// mcpGuestConfig resolves the debugger endpoint from operator configuration.
// The guest is the sandbox VM; tool arguments must not redirect the SSH key.
func mcpGuestConfig(args detectionArgs, lab detection.LabConfig, platform string) (*detection.GuestSSHConfig, error) {
	if strings.TrimSpace(args.GuestSSH) != "" || strings.TrimSpace(args.GuestSSHKey) != "" ||
		strings.TrimSpace(args.GuestSSHExclude) != "" {
		return nil, fmt.Errorf("guest SSH is operator configuration; set it in the %s lab entry in labs.json", platform)
	}
	guest, err := lab.GuestConfig(platform)
	if err != nil {
		return nil, err
	}
	if guest == nil {
		return nil, nil
	}
	if info, err := os.Stat(guest.KeyPath); err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("guest SSH key %q is not readable", guest.KeyPath)
	}
	if guest.Timeout <= 0 {
		guest.Timeout = 60 * time.Second
	}
	return guest, nil
}

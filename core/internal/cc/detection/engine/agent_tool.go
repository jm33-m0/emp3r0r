package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/builder"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

// buildBeaconTool rebuilds the beacon stage without wrapping it. The runtime
// (Go or C) and the artefact kind (exe, dll, so) are independent choices; the
// host fills the C2 address, UUID, signing, and output path, so the model only
// names the implementation and the shape.
func (e *evolver) buildBeaconTool() tool.CoreTool {
	platform := e.platform()
	kinds := beaconToolKinds(platform)
	defaultKind, defaultRuntime := e.beaconToolDefaults(platform, kinds)
	description := "Build a fresh beacon from the editable agent source root, without wrapping it in shellcode or running a producer. " +
		"The host fills the C2 address, a new UUID, the signature, and the output path. " +
		"kind selects the artefact: dll, exe, pico (Windows), or so (Linux); runtime selects go or c. " +
		"pico requires the C runtime and is already PIC shellcode, so no BuildShellcode call follows. " +
		"Every dynamic cycle needs a fresh UUID: the C2 rejects a repeated UUID with a new key as a TOFU key rotation. " +
		"The previous test agent is forgotten automatically."
	prompt := "Build a fresh beacon (dll/exe/pico/so) from the editable agent source."
	return tool.Build(tool.Spec{
		Name:        model.ToolBuildBeacon,
		Description: description,
		Prompt:      prompt,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"runtime": map[string]any{
					"type":        "string",
					"enum":        builder.BeaconRuntimes,
					"description": "go builds the Go agent; c builds the C agent. Defaults to the loop's configured beacon runtime.",
				},
				"kind": map[string]any{
					"type":        "string",
					"enum":        kinds,
					"description": "Artefact kind for this platform. Defaults to " + defaultKind + ".",
				},
				"arch": map[string]any{
					"type":        "string",
					"enum":        []string{"amd64"},
					"description": "Beacon architecture; this loop is amd64-only.",
				},
				"glibc_version": map[string]any{
					"type":        "string",
					"enum":        builder.CAgentGlibcVersions,
					"description": "Linux C beacon oldest glibc ABI. Defaults to the loop value.",
				},
				"dynload": map[string]any{
					"type":        "string",
					"enum":        builder.CAgentDynloadModes,
					"description": "Linux C beacon dynload mode. Defaults to the loop value.",
				},
				"libc": map[string]any{
					"type":        "string",
					"enum":        builder.CAgentLibcs,
					"description": "Linux C beacon libc. Defaults to the loop value.",
				},
				"resolver": map[string]any{
					"type":        "string",
					"enum":        builder.CAgentResolverProviders,
					"description": "C beacon DNS resolver provider (doh or system). Use system for internal/container C2 hostnames. Defaults to the loop value.",
				},
				"tags": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string", "enum": builder.AllAgentTags()},
					"description": "Exact Go agent feature-tag set. Omit to keep the loop's derived set; [] builds the slim agent.",
				},
				"note": map[string]any{"type": "string", "description": "What this beacon change is testing."},
			},
			"required": []string{},
		},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var args beaconToolArgs
			if err := json.Unmarshal(raw, &args); err != nil {
				return tool.Errorf("invalid arguments"), nil
			}
			plan, err := e.beaconToolPlan(args, platform, kinds, defaultKind, defaultRuntime)
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			result, err := e.beaconToolBuild(plan)
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			artifact, inspect, err := e.beaconToolArtifact(plan, result)
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			picoShellcode, err := e.beaconToolPicoShellcode(plan, result, artifact)
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			e.beaconToolApply(ctx, plan, result, artifact, picoShellcode)
			return tool.Text(e.beaconToolResult(plan, result, artifact, inspect)), nil
		},
	})
}

type beaconToolArgs struct {
	Runtime      string    `json:"runtime"`
	Kind         string    `json:"kind"`
	Arch         string    `json:"arch"`
	GlibcVersion string    `json:"glibc_version"`
	Dynload      string    `json:"dynload"`
	Libc         string    `json:"libc"`
	Resolver     string    `json:"resolver"`
	Tags         *[]string `json:"tags"`
	Note         string    `json:"note"`
}

type beaconBuildPlan struct {
	Runtime      string
	Kind         string
	Arch         string
	PayloadType  string
	Platform     string
	Glibc        string
	Dynload      string
	Libc         string
	Resolver     string
	BuildTags    []string
	TagsProvided bool
}

func beaconToolKinds(platform string) []string {
	if platform == platformLinux {
		return []string{builder.BeaconKindSO, builder.BeaconKindEXE}
	}
	return []string{builder.BeaconKindDLL, builder.BeaconKindEXE, builder.BeaconKindPICO}
}

func (e *evolver) beaconToolDefaults(platform string, kinds []string) (defaultKind, defaultRuntime string) {
	defaultKind = strings.TrimSpace(e.cfg.AgentKind)
	if defaultKind == "" {
		defaultKind = kinds[0]
	}
	defaultRuntime = strings.TrimSpace(e.cfg.AgentRuntime)
	if defaultRuntime == "" {
		if platform == platformLinux {
			return defaultKind, "c"
		}
		return defaultKind, "go"
	}
	return defaultKind, defaultRuntime
}

func (e *evolver) beaconToolPlan(args beaconToolArgs, platform string, kinds []string, defaultKind, defaultRuntime string) (beaconBuildPlan, error) {
	plan := beaconBuildPlan{Platform: platform}
	plan.Runtime = strings.ToLower(strings.TrimSpace(args.Runtime))
	if plan.Runtime == "" {
		plan.Runtime = strings.ToLower(strings.TrimSpace(e.cfg.AgentRuntime))
	}
	if plan.Runtime == "" {
		plan.Runtime = defaultRuntime
	}
	plan.Kind = strings.ToLower(strings.TrimSpace(args.Kind))
	if plan.Kind == "" {
		plan.Kind = strings.ToLower(strings.TrimSpace(e.cfg.AgentKind))
	}
	if plan.Kind == "" {
		plan.Kind = defaultKind
	}
	if !slices.Contains(builder.BeaconRuntimes, plan.Runtime) {
		return plan, fmt.Errorf("runtime must be go or c")
	}
	if !slices.Contains(kinds, plan.Kind) {
		return plan, fmt.Errorf("kind must be one of %s on this platform", strings.Join(kinds, ", "))
	}
	if plan.Kind == builder.BeaconKindPICO && plan.Runtime != "c" {
		return plan, fmt.Errorf("kind=pico requires runtime=c")
	}
	payloadType, err := builder.BeaconPayloadType(platform, plan.Kind)
	if err != nil {
		return plan, err
	}
	plan.PayloadType = payloadType
	plan.Arch = strings.ToLower(strings.TrimSpace(args.Arch))
	if plan.Arch == "" {
		plan.Arch = strings.ToLower(strings.TrimSpace(e.cfg.AgentArch))
	}
	if plan.Arch == "" {
		plan.Arch = "amd64"
	}
	if plan.Arch != "amd64" {
		return plan, fmt.Errorf("this loop is amd64-only; arch must be amd64")
	}
	if e.cfg.BuildAgent == nil {
		return plan, fmt.Errorf("beacon generation is not configured for this loop")
	}
	plan.Glibc = strings.TrimSpace(args.GlibcVersion)
	plan.Dynload = strings.TrimSpace(args.Dynload)
	plan.Libc = strings.TrimSpace(args.Libc)
	plan.Resolver = strings.ToLower(strings.TrimSpace(args.Resolver))
	if plan.Resolver != "" {
		if plan.Runtime != "c" {
			return plan, fmt.Errorf("resolver applies to the C beacon only")
		}
		if !slices.Contains(builder.CAgentResolverProviders, plan.Resolver) {
			return plan, fmt.Errorf("resolver must be one of %s", strings.Join(builder.CAgentResolverProviders, ", "))
		}
	} else if plan.Runtime == "c" {
		plan.Resolver = e.activeAgentResolver()
	}
	if platform == platformLinux {
		if err := e.beaconToolLinuxPlan(&plan); err != nil {
			return plan, err
		}
	}
	plan.BuildTags = e.cfg.AgentTags
	if args.Tags != nil {
		if plan.Runtime != "go" {
			return plan, fmt.Errorf("tags apply to the Go beacon only")
		}
		normalized, err := builder.NormalizeAgentTags(*args.Tags)
		if err != nil {
			return plan, err
		}
		plan.BuildTags = normalized
		plan.TagsProvided = true
	}
	return plan, nil
}

func (e *evolver) beaconToolLinuxPlan(plan *beaconBuildPlan) error {
	if plan.Glibc == "" {
		plan.Glibc = e.agentGlibc
	}
	if plan.Dynload == "" {
		plan.Dynload = e.agentDynload
	}
	if plan.Libc == "" {
		plan.Libc = e.agentLibc
	}
	if plan.Glibc == "" {
		plan.Glibc = builder.CAgentGlibcVersions[0]
	}
	if plan.Dynload == "" {
		plan.Dynload = builder.CAgentDynloadModes[0]
	}
	if plan.Libc == "" {
		plan.Libc = builder.CAgentLibcs[0]
	}
	plan.Dynload = builder.CAgentDynloadForLibc(plan.Libc, plan.Dynload, false)
	if !slices.Contains(builder.CAgentGlibcVersions, plan.Glibc) ||
		!slices.Contains(builder.CAgentDynloadModes, plan.Dynload) ||
		!slices.Contains(builder.CAgentLibcs, plan.Libc) {
		return fmt.Errorf("invalid glibc_version, dynload, or libc")
	}
	return nil
}

func (e *evolver) beaconToolBuild(plan beaconBuildPlan) (*model.AgentBuildResult, error) {
	e.logClass(logging.ClassBuild, "BuildBeacon: %s %s/%s", plan.Runtime, plan.Platform, plan.Kind)
	result, err := e.cfg.BuildAgent(model.AgentBuildOptions{
		Type: plan.PayloadType, Runtime: plan.Runtime, Kind: plan.Kind, Arch: plan.Arch, Platform: plan.Platform,
		SourceDir: e.cfg.AgentSourceDir, Glibc: plan.Glibc, Dynload: plan.Dynload, Libc: plan.Libc,
		Resolver: plan.Resolver, BuildTags: plan.BuildTags, Spoof: e.agentSpoofProviderFor(plan.Platform, plan.Arch),
	})
	if err != nil {
		return nil, fmt.Errorf("build beacon: %w", err)
	}
	if result == nil {
		return nil, fmt.Errorf("beacon build returned no result")
	}
	return result, nil
}

func (e *evolver) beaconToolArtifact(plan beaconBuildPlan, result *model.AgentBuildResult) (string, model.Artifact, error) {
	artifact, err := filepath.Abs(result.ArtifactPath)
	if err != nil {
		return "", model.Artifact{}, fmt.Errorf("resolve beacon artifact: %w", err)
	}
	info, err := os.Stat(artifact)
	if err != nil || !info.Mode().IsRegular() {
		return "", model.Artifact{}, fmt.Errorf("beacon artifact %q is not a regular file", artifact)
	}
	if info.Size() < minAgentShellcodeBytes {
		return "", model.Artifact{}, fmt.Errorf("beacon artifact is only %d bytes; the agent payload is missing", info.Size())
	}
	if plan.Kind == builder.BeaconKindPICO && info.Size() > maxProducerShellcodeBytes {
		return "", model.Artifact{}, fmt.Errorf("beacon artifact is %d bytes; limit is %d", info.Size(), maxProducerShellcodeBytes)
	}
	if err := model.EnsureWithin(e.payloadDir(), artifact); err != nil {
		return "", model.Artifact{}, fmt.Errorf("beacon artifact is outside the active payload directory")
	}
	inspect, err := model.InspectArtifact(artifact)
	if err != nil {
		return "", model.Artifact{}, fmt.Errorf("inspect beacon artifact: %w", err)
	}
	return artifact, inspect, nil
}

// beaconToolPicoShellcode validates the PICO shellcode completely before any
// evolver state is mutated.
func (e *evolver) beaconToolPicoShellcode(plan beaconBuildPlan, result *model.AgentBuildResult, artifact string) (string, error) {
	if plan.Kind != builder.BeaconKindPICO {
		return "", nil
	}
	picoShellcode := strings.TrimSpace(result.ShellcodePath)
	if picoShellcode == "" {
		picoShellcode = artifact
	}
	picoShellcode, err := filepath.Abs(picoShellcode)
	if err != nil {
		return "", fmt.Errorf("resolve PICO shellcode: %w", err)
	}
	shellInfo, statErr := os.Stat(picoShellcode)
	if statErr != nil || !shellInfo.Mode().IsRegular() {
		return "", fmt.Errorf("PICO shellcode %q is not a regular file", picoShellcode)
	}
	if shellInfo.Size() < minAgentShellcodeBytes {
		return "", fmt.Errorf("PICO shellcode is only %d bytes; the agent payload is missing", shellInfo.Size())
	}
	if shellInfo.Size() > maxProducerShellcodeBytes {
		return "", fmt.Errorf("PICO shellcode is %d bytes; limit is %d", shellInfo.Size(), maxProducerShellcodeBytes)
	}
	if err := model.EnsureWithin(e.payloadDir(), picoShellcode); err != nil {
		return "", fmt.Errorf("PICO shellcode is outside the active payload directory")
	}
	return picoShellcode, nil
}

func (e *evolver) beaconToolApply(ctx context.Context, plan beaconBuildPlan, result *model.AgentBuildResult, artifact, picoShellcode string) {
	oldArtifact := e.agentArtifact
	oldShellcode := e.shellcode
	e.agentArtifact = artifact
	e.cfg.AgentType = plan.PayloadType
	e.cfg.AgentRuntime = plan.Runtime
	e.cfg.AgentKind = plan.Kind
	e.cfg.AgentArch = plan.Arch
	if plan.TagsProvided {
		e.cfg.AgentTags = plan.BuildTags
	}
	e.agentSourceDirty.Store(false)
	e.recordBuiltAgentTreeHash()
	e.setActiveAgentSpoof(e.agentSpoofProviderFor(plan.Platform, plan.Arch))
	e.sessionPayloadUpdated.Store(true)
	e.setDebugBuiltArtifact(artifact)
	if plan.Kind == builder.BeaconKindPICO {
		// A PICO is already position-independent shellcode: it becomes
		// the active payload without a producer or a wrap step.
		e.shellcode = picoShellcode
		e.shellcodeGenerated = true
		e.activeProducer = ""
		e.agentNeedsWrap.Store(false)
		e.cleanupShellcode(oldShellcode)
	} else {
		e.agentNeedsWrap.Store(true)
	}
	if plan.Platform == platformLinux {
		e.agentGlibc, e.agentDynload, e.agentLibc = plan.Glibc, plan.Dynload, plan.Libc
		e.cfg.AgentGlibc, e.cfg.AgentDynload, e.cfg.AgentLibc = plan.Glibc, plan.Dynload, plan.Libc
	}
	if plan.Runtime == "c" && plan.Resolver != "" {
		e.agentResolver = plan.Resolver
		e.cfg.AgentResolver = plan.Resolver
	}
	// A repeated UUID with a new runtime key is rejected by TOFU. Forget
	// the previous test agent before switching the loop to this build.
	if old := e.expectedAgentUUID; old != "" && old != result.AgentUUID {
		if forgetErr := e.forgetAgent(ctx, old); forgetErr != nil {
			e.logClass(logging.ClassWarning, "forget previous agent %s: %v", old, forgetErr)
		} else {
			e.audit("cleanup_agent", old, "agent rotation")
		}
	}
	e.cleanupAgentArtifact(oldArtifact)
	if result.AgentUUID != "" {
		if old := strings.TrimSpace(e.expectedAgentUUID); old != "" && !strings.EqualFold(old, result.AgentUUID) {
			e.payloadSeenOnline.Store(false)
		}
		e.expectedAgentUUID = result.AgentUUID
	}
	e.audit("generate_agent", result.AgentUUID,
		fmt.Sprintf("runtime=%s kind=%s arch=%s tags=%s artifact=%s", plan.Runtime, plan.Kind, plan.Arch, strings.Join(e.cfg.AgentTags, " "), artifact))
}

func (e *evolver) beaconToolResult(plan beaconBuildPlan, result *model.AgentBuildResult, artifact string, inspect model.Artifact) string {
	out := map[string]any{
		"runtime":       plan.Runtime,
		"kind":          plan.Kind,
		"agent_type":    plan.PayloadType,
		"arch":          plan.Arch,
		"build_tags":    e.cfg.AgentTags,
		"agent_uuid":    result.AgentUUID,
		"artifact_path": artifact,
		"sha256":        inspect.SHA256,
		"size":          inspect.Size,
		"message":       "the beacon is built but not wrapped; call BuildShellcode without an input argument. The new shellcode becomes active.",
		"next":          map[string]any{"tool": model.ToolBuildShellcode, "reason": "wrap the active beacon"},
	}
	if plan.Resolver != "" {
		out["resolver"] = plan.Resolver
	}
	if plan.Kind == builder.BeaconKindPICO {
		out["shellcode_path"] = e.shellcode
		out["message"] = "the PICO is already PIC shellcode and is active; no producer runs. Build the carrier or call RoundEvaluate (with traits for your edits, or with no traits for a single external-source candidate)."
		out["next"] = map[string]any{"tool": model.ToolBuildPayload, "reason": "build the carrier with the active PICO"}
	}
	data, _ := json.Marshal(out)
	return string(data)
}

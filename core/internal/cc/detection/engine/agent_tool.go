package engine

import (
	"context"
	"encoding/json"

	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/builder"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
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
		Name:        evolvecore.ToolBuildBeacon,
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

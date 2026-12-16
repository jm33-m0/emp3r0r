package detection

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
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

// buildBeaconTool rebuilds the beacon stage without wrapping it. The runtime
// (Go or C) and the artefact kind (exe, dll, so) are independent choices; the
// host fills the C2 address, UUID, signing, and output path, so the model only
// names the implementation and the shape.
func (e *evolver) buildBeaconTool() tool.CoreTool {
	platform := e.platform()
	kinds := []string{builder.BeaconKindDLL, builder.BeaconKindEXE, builder.BeaconKindPICO}
	if platform == platformLinux {
		kinds = []string{builder.BeaconKindSO, builder.BeaconKindEXE}
	}
	defaultKind := strings.TrimSpace(e.cfg.AgentKind)
	if defaultKind == "" {
		defaultKind = kinds[0]
	}
	defaultRuntime := strings.TrimSpace(e.cfg.AgentRuntime)
	if defaultRuntime == "" {
		if platform == platformLinux {
			defaultRuntime = "c"
		} else {
			defaultRuntime = "go"
		}
	}
	description := "Build a fresh beacon from the editable agent source root, without wrapping it in shellcode or running a producer. " +
		"The host fills the C2 address, a new UUID, the signature, and the output path. " +
		"kind selects the artefact: dll, exe, pico (Windows), or so (Linux); runtime selects go or c. " +
		"pico requires the C runtime and is already PIC shellcode, so no BuildShellcode call follows. " +
		"Every dynamic cycle needs a fresh UUID: the C2 rejects a repeated UUID with a new key as a TOFU key rotation. " +
		"The previous test agent is forgotten automatically."
	prompt := "Build a fresh beacon (dll/exe/pico/so) from the editable agent source."
	return tool.Build(tool.Spec{
		Name:        toolBuildBeacon,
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
			var args struct {
				Runtime      string    `json:"runtime"`
				Kind         string    `json:"kind"`
				Arch         string    `json:"arch"`
				GlibcVersion string    `json:"glibc_version"`
				Dynload      string    `json:"dynload"`
				Libc         string    `json:"libc"`
				Tags         *[]string `json:"tags"`
				Note         string    `json:"note"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return tool.Errorf("invalid arguments"), nil
			}
			runtime := strings.ToLower(strings.TrimSpace(args.Runtime))
			if runtime == "" {
				runtime = strings.ToLower(strings.TrimSpace(e.cfg.AgentRuntime))
			}
			if runtime == "" {
				runtime = defaultRuntime
			}
			kind := strings.ToLower(strings.TrimSpace(args.Kind))
			if kind == "" {
				kind = strings.ToLower(strings.TrimSpace(e.cfg.AgentKind))
			}
			if kind == "" {
				kind = defaultKind
			}
			if !slices.Contains(builder.BeaconRuntimes, runtime) {
				return tool.Errorf("runtime must be go or c"), nil
			}
			if !slices.Contains(kinds, kind) {
				return tool.Errorf(fmt.Sprintf("kind must be one of %s on this platform", strings.Join(kinds, ", "))), nil
			}
			if kind == builder.BeaconKindPICO && runtime != "c" {
				return tool.Errorf("kind=pico requires runtime=c"), nil
			}
			payloadType, err := builder.BeaconPayloadType(platform, kind)
			if err != nil {
				return tool.Errorf(fmt.Sprintf("%v", err)), nil
			}
			arch := strings.ToLower(strings.TrimSpace(args.Arch))
			if arch == "" {
				arch = strings.ToLower(strings.TrimSpace(e.cfg.AgentArch))
			}
			if arch == "" {
				arch = "amd64"
			}
			if arch != "amd64" {
				return tool.Errorf("this loop is amd64-only; arch must be amd64"), nil
			}
			if e.cfg.BuildAgent == nil {
				return tool.Errorf("beacon generation is not configured for this loop"), nil
			}

			glibc := strings.TrimSpace(args.GlibcVersion)
			dynload := strings.TrimSpace(args.Dynload)
			libc := strings.TrimSpace(args.Libc)
			if platform == platformLinux {
				if glibc == "" {
					glibc = e.agentGlibc
				}
				if dynload == "" {
					dynload = e.agentDynload
				}
				if libc == "" {
					libc = e.agentLibc
				}
				if glibc == "" {
					glibc = builder.CAgentGlibcVersions[0]
				}
				if dynload == "" {
					dynload = builder.CAgentDynloadModes[0]
				}
				if libc == "" {
					libc = builder.CAgentLibcs[0]
				}
				dynload = builder.CAgentDynloadForLibc(libc, dynload, false)
				if !slices.Contains(builder.CAgentGlibcVersions, glibc) ||
					!slices.Contains(builder.CAgentDynloadModes, dynload) ||
					!slices.Contains(builder.CAgentLibcs, libc) {
					return tool.Errorf("invalid glibc_version, dynload, or libc"), nil
				}
			}

			buildTags := e.cfg.AgentTags
			if args.Tags != nil {
				if runtime != "go" {
					return tool.Errorf("tags apply to the Go beacon only"), nil
				}
				normalized, err := builder.NormalizeAgentTags(*args.Tags)
				if err != nil {
					return tool.Errorf(fmt.Sprintf("%v", err)), nil
				}
				buildTags = normalized
			}
			e.logClass(logging.ClassBuild, "BuildBeacon: %s %s/%s", runtime, platform, kind)
			result, err := e.cfg.BuildAgent(AgentBuildOptions{
				Type: payloadType, Runtime: runtime, Kind: kind, Arch: arch, Platform: platform,
				SourceDir: e.cfg.AgentSourceDir, Glibc: glibc, Dynload: dynload, Libc: libc,
				BuildTags: buildTags,
			})
			if err != nil {
				return tool.Errorf(fmt.Sprintf("build beacon: %v", err)), nil
			}
			if result == nil {
				return tool.Errorf("beacon build returned no result"), nil
			}
			artifact, err := filepath.Abs(result.ArtifactPath)
			if err != nil {
				return tool.Errorf(fmt.Sprintf("resolve beacon artifact: %v", err)), nil
			}
			info, err := os.Stat(artifact)
			if err != nil || !info.Mode().IsRegular() {
				return tool.Errorf(fmt.Sprintf("beacon artifact %q is not a regular file", artifact)), nil
			}
			if info.Size() < minAgentShellcodeBytes {
				return tool.Errorf(fmt.Sprintf("beacon artifact is only %d bytes; the agent payload is missing", info.Size())), nil
			}
			if kind == builder.BeaconKindPICO && info.Size() > maxProducerShellcodeBytes {
				return tool.Errorf(fmt.Sprintf("beacon artifact is %d bytes; limit is %d", info.Size(), maxProducerShellcodeBytes)), nil
			}
			if err := ensureWithin(e.payloadDir(), artifact); err != nil {
				return tool.Errorf("beacon artifact is outside the active payload directory"), nil
			}
			inspect, err := InspectArtifact(artifact)
			if err != nil {
				return tool.Errorf(fmt.Sprintf("inspect beacon artifact: %v", err)), nil
			}
			picoShellcode := ""
			if kind == builder.BeaconKindPICO {
				// Validate the PICO shellcode completely before mutating any
				// evolver state.
				picoShellcode = strings.TrimSpace(result.ShellcodePath)
				if picoShellcode == "" {
					picoShellcode = artifact
				}
				picoShellcode, err = filepath.Abs(picoShellcode)
				if err != nil {
					return tool.Errorf(fmt.Sprintf("resolve PICO shellcode: %v", err)), nil
				}
				shellInfo, statErr := os.Stat(picoShellcode)
				if statErr != nil || !shellInfo.Mode().IsRegular() {
					return tool.Errorf(fmt.Sprintf("PICO shellcode %q is not a regular file", picoShellcode)), nil
				}
				if shellInfo.Size() < minAgentShellcodeBytes {
					return tool.Errorf(fmt.Sprintf("PICO shellcode is only %d bytes; the agent payload is missing", shellInfo.Size())), nil
				}
				if shellInfo.Size() > maxProducerShellcodeBytes {
					return tool.Errorf(fmt.Sprintf("PICO shellcode is %d bytes; limit is %d", shellInfo.Size(), maxProducerShellcodeBytes)), nil
				}
				if err := ensureWithin(e.payloadDir(), picoShellcode); err != nil {
					return tool.Errorf("PICO shellcode is outside the active payload directory"), nil
				}
			}
			oldArtifact := e.agentArtifact
			oldShellcode := e.shellcode
			e.agentArtifact = artifact
			e.cfg.AgentType = payloadType
			e.cfg.AgentRuntime = runtime
			e.cfg.AgentKind = kind
			e.cfg.AgentArch = arch
			if args.Tags != nil {
				e.cfg.AgentTags = buildTags
			}
			e.agentSourceDirty.Store(false)
			if kind == builder.BeaconKindPICO {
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
			if platform == platformLinux {
				e.agentGlibc, e.agentDynload, e.agentLibc = glibc, dynload, libc
				e.cfg.AgentGlibc, e.cfg.AgentDynload, e.cfg.AgentLibc = glibc, dynload, libc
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
				fmt.Sprintf("runtime=%s kind=%s arch=%s tags=%s artifact=%s", runtime, kind, arch, strings.Join(e.cfg.AgentTags, " "), artifact))
			out := map[string]any{
				"runtime":       runtime,
				"kind":          kind,
				"agent_type":    payloadType,
				"arch":          arch,
				"build_tags":    e.cfg.AgentTags,
				"agent_uuid":    result.AgentUUID,
				"artifact_path": artifact,
				"sha256":        inspect.SHA256,
				"size":          inspect.Size,
				"message":       "the beacon is built but not wrapped; call BuildShellcode without an input argument. The new shellcode becomes active.",
				"next":          map[string]any{"tool": toolBuildShellcode, "reason": "wrap the active beacon"},
			}
			if kind == builder.BeaconKindPICO {
				out["shellcode_path"] = e.shellcode
				out["message"] = "the PICO is already PIC shellcode and is active; no producer runs. Build the carrier or measure the round."
				out["next"] = map[string]any{"tool": toolBuildPayload, "reason": "build the carrier with the active PICO"}
			}
			data, _ := json.Marshal(out)
			return tool.Text(string(data)), nil
		},
	})
}

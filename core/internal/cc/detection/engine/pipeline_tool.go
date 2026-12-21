package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/modules"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/artifacts"
	buildkit "github.com/jm33-m0/emp3r0r/core/internal/cc/detection/buildkit"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/pe"
)

// pipelineTool reports the resolved beacon, producer, payload module, carrier,
// and the exact next call. The model never has to infer a default or an
// argument the host can fill.
func (e *evolver) pipelineTool() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        evolvecore.ToolPipeline,
		Description: "Report the resolved payload pipeline: the current run objective, configured stages, beacon runtime/kind/source, the active producer and the input kind it accepts, the payload module, the carrier that will be detonated, which stages are editable, and the next legal tool call. Call this before building; do not guess defaults.",
		Prompt:      "Show the resolved payload pipeline and the next call.",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{}},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(context.Context, json.RawMessage, *tool.ToolContext) (tool.Result, error) {
			kind := e.cfg.AgentKind
			if kind == "" {
				kind = buildkit.BeaconKindFromType(e.cfg.AgentType)
			}
			beacon := map[string]any{
				"runtime":    e.cfg.AgentRuntime,
				"kind":       kind,
				"agent_type": e.cfg.AgentType,
				"arch":       e.cfg.AgentArch,
				"source":     e.cfg.AgentSourceDir,
				"artifact":   e.agentArtifact,
				"uuid":       e.expectedAgentUUID,
				"editable":   e.cfg.BuildAgent != nil,
			}
			producer := map[string]any{"active": e.activeProducer, "configured": e.producerNames()}
			if e.activeProducer != "" {
				producer["input_kind"] = e.producerAgentType(e.activeProducer)
				producer["options"] = e.activeProducerOptions()
			}
			shellcode := e.activeShellcode()
			requiresShellcode := e.moduleRequiresShellcode()
			payloadModule := map[string]any{
				"module": e.cfg.Module, "editable": true, "carrier": e.cfg.Module,
			}
			next := map[string]any{"tool": evolvecore.ToolRoundEvaluate, "reason": "the pipeline is ready; RoundEvaluate measures the round's candidates"}
			switch {
			case e.cfg.BuildAgent != nil && (strings.TrimSpace(e.agentArtifact) == "" || e.agentSourceDirty.Load()):
				next = map[string]any{"tool": evolvecore.ToolBuildBeacon, "reason": "build the beacon from the editable source"}
			case requiresShellcode && e.cfg.BuildAgent != nil && (strings.TrimSpace(shellcode) == "" || e.agentNeedsWrap.Load()):
				next = map[string]any{"tool": evolvecore.ToolBuildShellcode, "reason": "wrap the active beacon"}
			}
			out := map[string]any{
				"objective":      e.roundObjective(),
				"stages":         e.cfg.Stages,
				"platform":       e.platform(),
				"beacon":         beacon,
				"producer":       producer,
				"shellcode":      shellcode,
				"payload_module": payloadModule,
				"carrier":        map[string]any{"name": e.cfg.Module, "runnable": true},
				"editable":       e.editableStages(),
				"next":           next,
			}
			if requiresShellcode && strings.TrimSpace(shellcode) == "" {
				out["carrier"] = map[string]any{"name": e.cfg.Module, "runnable": false, "reason": "no active shellcode"}
			}
			data, _ := json.Marshal(out)
			return tool.Text(string(data)), nil
		},
	})
}

func (e *evolver) editableStages() []string {
	stages := make([]string, 0, 3)
	if e.cfg.BuildAgent != nil {
		stages = append(stages, "beacon")
	}
	if len(e.cfg.ProducerDirs) > 0 {
		stages = append(stages, "producer")
	}
	if strings.TrimSpace(e.cfg.ModuleDir) != "" {
		stages = append(stages, "payload")
	}
	return stages
}

// buildPayloadTool rebuilds the payload module with the active shellcode and
// returns the carrier without detonating. RoundEvaluate builds and detonates the
// round's candidates; this tool is the deterministic preview that catches a
// payload-side build failure.
func (e *evolver) buildPayloadTool() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        evolvecore.ToolBuildPayload,
		Description: "Rebuild the payload module with the active shellcode and return the carrier artifact without detonating it. Use it to check a payload-side source or build-option change before RoundEvaluate. The host fills only the options the module declares; build options are set with BuildOptions.",
		Prompt:      "Build the payload module with the active shellcode.",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{}},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, _ json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			out, err := e.buildPayload(ctx)
			if err != nil {
				if ctx.Err() == nil && e.abortEditorBuild(ctx, err) {
					return tool.Errorf(fmt.Sprintf("%v; the host restored the live source from the champion and ended this editor session", err)), nil
				}
				return tool.Errorf(err.Error()), nil
			}
			data, _ := json.Marshal(out)
			return tool.Text(string(data)), nil
		},
	})
}

func (e *evolver) buildPayload(ctx context.Context) (map[string]any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if e.cfg.Build == nil && strings.TrimSpace(e.cfg.ModuleDir) == "" {
		return nil, fmt.Errorf("payload build is not configured for this loop")
	}
	shellcode := e.activeShellcode()
	requiresShellcode := e.moduleRequiresShellcode()
	if requiresShellcode && strings.TrimSpace(shellcode) == "" {
		return nil, fmt.Errorf("no active shellcode; call BuildShellcode first")
	}
	build := e.cfg.Build
	if build == nil {
		build = func(dir string, values map[string]string) (string, error) {
			return modules.BuildLocalModuleAt(dir, e.cfg.Module, values)
		}
	}
	buildLog, err := build(e.cfg.ModuleDir, e.payloadBuildFlags(shellcode, e.iteration()+1))
	if len(buildLog) > maxEvolveBuildLog {
		buildLog = model.ClipUTF8(buildLog, maxEvolveBuildLog) + "\n[build log truncated]\n"
	}
	e.logClass(logging.ClassBuild, "%s", buildLog)
	if err != nil {
		return nil, fmt.Errorf("build payload: %w\n%s", err, model.ClipUTF8(strings.Join(lastLines(buildLog, 20), "\n"), 8000))
	}
	payloads := artifacts.ParseGeneratedPayloads(buildLog)
	if len(payloads) == 0 {
		return nil, fmt.Errorf("payload build did not report a generated payload")
	}
	artifact, err := artifacts.InspectArtifact(payloads[len(payloads)-1].Path)
	if err != nil {
		return nil, fmt.Errorf("inspect carrier: %w", err)
	}
	if requiresShellcode || strings.TrimSpace(shellcode) != "" {
		if err := evolvecore.EnsurePayloadPreserved(shellcode, artifact); err != nil {
			return nil, err
		}
	}
	var peIssues []pe.PEIssue
	if artifact.Kind == "pe" {
		validation, validateErr := pe.ValidatePEWithPolicy(artifact.Path, e.peValidationPolicy())
		if validateErr != nil {
			return nil, fmt.Errorf("validate PE: %w", validateErr)
		}
		if validation.Fatal() {
			return nil, fmt.Errorf("PE preflight failed; fix the artifact before detonation:\n%s", validation.String())
		}
		peIssues = validation.Issues
	}
	e.setDebugBuiltArtifact(artifact.Path)
	out := map[string]any{
		"payload_module": e.cfg.Module,
		"carrier":        artifact.Path,
		"sha256":         artifact.SHA256,
		"size":           artifact.Size,
		"runnable":       true,
		"message":        "the payload module is built; RoundEvaluate measures the round's candidates",
		"next":           map[string]any{"tool": evolvecore.ToolRoundEvaluate, "reason": "measure the round's candidates"},
	}
	if len(peIssues) > 0 {
		out["pe_issues"] = peIssues
	}
	return out, nil
}

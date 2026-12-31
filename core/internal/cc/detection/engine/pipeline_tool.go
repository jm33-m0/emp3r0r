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

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/telemetry"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/workspace"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
)

// pipelineTool reports the resolved beacon, producer, payload module, carrier,
// and the exact next call. The model never has to infer a default or an
// argument the host can fill.
func (e *evolver) pipelineTool() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        model.ToolPipeline,
		Description: "Report the resolved payload pipeline: the current run objective, configured stages, beacon runtime/kind/source, the active producer and the input kind it accepts, the payload module, the carrier that will be detonated, which stages are editable, and the next legal tool call. Call this before building; do not guess defaults.",
		Prompt:      "Show the resolved payload pipeline and the next call.",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{}},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(context.Context, json.RawMessage, *tool.ToolContext) (tool.Result, error) {
			kind := e.cfg.AgentKind
			if kind == "" {
				kind = workspace.BeaconKindFromType(e.cfg.AgentType)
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
			next := map[string]any{"tool": model.ToolRoundEvaluate, "reason": "the pipeline is ready; RoundEvaluate measures the round's candidates"}
			switch {
			case e.cfg.BuildAgent != nil && (strings.TrimSpace(e.agentArtifact) == "" || e.agentSourceDirty.Load()):
				next = map[string]any{"tool": model.ToolBuildBeacon, "reason": "build the beacon from the editable source"}
			case requiresShellcode && e.cfg.BuildAgent != nil && (strings.TrimSpace(shellcode) == "" || e.agentNeedsWrap.Load()):
				next = map[string]any{"tool": model.ToolBuildShellcode, "reason": "wrap the active beacon"}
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
		Name:        model.ToolBuildPayload,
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
	payloads := model.ParseGeneratedPayloads(buildLog)
	if len(payloads) == 0 {
		return nil, fmt.Errorf("payload build did not report a generated payload")
	}
	artifact, err := model.InspectArtifact(payloads[len(payloads)-1].Path)
	if err != nil {
		return nil, fmt.Errorf("inspect carrier: %w", err)
	}
	if requiresShellcode || strings.TrimSpace(shellcode) != "" {
		if err := model.EnsurePayloadPreserved(shellcode, artifact); err != nil {
			return nil, err
		}
	}
	var peIssues []analysis.PEIssue
	if artifact.Kind == "pe" {
		validation, validateErr := analysis.ValidatePEWithPolicy(artifact.Path, e.peValidationPolicy())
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
		"next":           map[string]any{"tool": model.ToolRoundEvaluate, "reason": "measure the round's candidates"},
	}
	if len(peIssues) > 0 {
		out["pe_issues"] = peIssues
	}
	return out, nil
}

// --- Norma agent -----------------------------------------------------------

func (e *evolver) verifyEnabled() bool {
	return e.cfg.Verify != nil
}

func (e *evolver) inspectFeedbackTool() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: model.ToolInspectFeedback,
		Description: "Return the stored feedback for a payload or run: high/static finding counts, top findings " +
			"with source locations, pending stages, telemetry trace, and edits that produced it. The sandbox score is informational. Full feedback stays in SQLite.",
		Prompt: "Inspect stored detection feedback.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"run_id":      map[string]any{"type": "string"},
				"payload_key": map[string]any{"type": "string", "description": "Payload key, artifact SHA-256, git commit SHA, candidate ID, or candidate name."},
			},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var args struct {
				RunID      string `json:"run_id"`
				PayloadKey string `json:"payload_key"`
			}
			_ = json.Unmarshal(raw, &args)
			resolvedKey := strings.TrimSpace(args.PayloadKey)
			if resolvedKey != "" {
				if p, err := e.db.ResolvePayload(ctx, e.roundLoopID(), resolvedKey); err == nil {
					resolvedKey = p.Key
				}
			}
			if body, runID, payloadKey, err := e.loadFeedback(ctx, args.RunID, resolvedKey); err == nil {
				var feedback analysis.Feedback
				if err := json.Unmarshal(body, &feedback); err != nil {
					return tool.Errorf("decode feedback"), nil
				}
				edits, _ := e.db.EditsForPayload(ctx, payloadKey)
				out := feedbackSummary(feedback, runID, payloadKey, edits)
				data, _ := json.Marshal(out)
				return tool.Text(string(data)), nil
			}
			roundFB, err := e.db.RoundFeedbackSummary(ctx, e.roundLoopID(), args.RunID, args.PayloadKey)
			if err != nil {
				return tool.Errorf(fmt.Sprintf("%v", err)), nil
			}
			feedback := analysis.Feedback{
				RunID:     roundFB.RunID,
				Score:     roundFB.Score,
				Level:     roundFB.Level,
				Findings:  roundFB.Findings,
				Telemetry: roundFB.Telemetry,
			}
			edits, _ := e.db.EditsForPayload(ctx, roundFB.Payload.Key)
			out := feedbackSummary(feedback, roundFB.RunID, roundFB.Payload.Key, edits)
			if roundFB.Execution != "" {
				out["execution"] = roundFB.Execution
			}
			if roundFB.MLModel != "" {
				out["ml_model"] = roundFB.MLModel
			}
			if roundFB.Threshold > 0 {
				out["ml_threshold"] = roundFB.Threshold
			}
			data, _ := json.Marshal(out)
			return tool.Text(string(data)), nil
		},
	})
}

func (e *evolver) payloadsTool() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        model.ToolPayloads,
		Description: "List recent payloads with their per-payload SQLite view name, artifact hash, high/static finding counts, verdict count, parent payload, and the sandbox score for reference.",
		Prompt:      "List payloads.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"limit": map[string]any{"type": "integer", "description": "Maximum rows, at most 100."},
			},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var args struct {
				Limit int `json:"limit"`
			}
			_ = json.Unmarshal(raw, &args)
			payloads, err := e.db.ListPayloads(ctx, args.Limit)
			if err != nil {
				return tool.Errorf(fmt.Sprintf("%v", err)), nil
			}
			data, _ := json.Marshal(payloads)
			return tool.Text(string(data)), nil
		},
	})
}

func (e *evolver) comparePayloadsTool() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: model.ToolComparePayloads,
		Description: "Diff two payloads' per-payload telemetry views. Returns the largest added and removed " +
			"event signatures, which shows what the source edit changed. Omit from/to to compare the current payload with its parent.",
		Prompt: "Compare payload telemetry.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"from": map[string]any{"type": "string", "description": "Previous payload key, commit SHA, candidate ID, or candidate name."},
				"to":   map[string]any{"type": "string", "description": "Current payload key, commit SHA, candidate ID, or candidate name."},
			},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var args struct {
				From string `json:"from"`
				To   string `json:"to"`
			}
			_ = json.Unmarshal(raw, &args)
			from, to := strings.TrimSpace(args.From), strings.TrimSpace(args.To)
			if to != "" {
				p, err := e.db.ResolvePayload(ctx, e.roundLoopID(), to)
				if err != nil {
					return tool.Errorf(fmt.Sprintf("%v", err)), nil
				}
				to = p.Key
			}
			if from != "" {
				p, err := e.db.ResolvePayload(ctx, e.roundLoopID(), from)
				if err != nil {
					return tool.Errorf(fmt.Sprintf("%v", err)), nil
				}
				from = p.Key
			}
			if to == "" {
				payloads, err := e.db.ListPayloads(ctx, 1)
				if err == nil && len(payloads) == 1 {
					to = payloads[0].Key
				}
			}
			if from == "" && to != "" {
				if payload, err := e.db.PayloadByKey(ctx, to); err == nil && payload.ParentID != 0 {
					payloads, _ := e.db.ListPayloads(ctx, 100)
					for _, parent := range payloads {
						if parent.ID == payload.ParentID {
							from = parent.Key
							break
						}
					}
				}
			}
			if from == "" || to == "" {
				return tool.Errorf("from and to payload keys are required"), nil
			}
			diff, err := e.db.ComparePayloads(ctx, from, to)
			if err != nil {
				return tool.Errorf(fmt.Sprintf("%v", err)), nil
			}
			data, _ := json.Marshal(diff)
			return tool.Text(string(data)), nil
		},
	})
}

// --- feedback helpers ------------------------------------------------------

func (e *evolver) loadFeedback(ctx context.Context, runID, payloadKey string) (json.RawMessage, string, string, error) {
	var (
		body      string
		foundRun  string
		payloadID int64
	)
	query := `SELECT body, run_id, payload_id FROM loop_feedback`
	var args []any
	switch {
	case runID != "":
		query += ` WHERE run_id = ? ORDER BY id DESC LIMIT 1`
		args = append(args, runID)
	case payloadKey != "":
		id, err := telemetry.PayloadIDByKey(ctx, e.db.SQL(), payloadKey)
		if err != nil {
			return nil, "", "", err
		}
		query += ` WHERE payload_id = ? ORDER BY id DESC LIMIT 1`
		args = append(args, id)
	default:
		query += ` ORDER BY id DESC LIMIT 1`
	}
	if err := e.db.SQL().QueryRowContext(ctx, query, args...).Scan(&body, &foundRun, &payloadID); err != nil {
		return nil, "", "", fmt.Errorf("feedback not found: %w", err)
	}
	payload, err := e.db.PayloadByKey(ctx, payloadKey)
	if payloadKey == "" && err == nil {
		payloadKey = payload.Key
	}
	return json.RawMessage(body), foundRun, payloadKey, nil
}

func feedbackSummary(feedback analysis.Feedback, runID, payloadKey string, edits []model.EditRecord) map[string]any {
	analysis.SanitizeFeedback(&feedback)
	counts := analysis.CountFindings(feedback.Findings)
	out := map[string]any{
		"run_id": runID, "payload_key": payloadKey,
		"findings": len(feedback.Findings), "high_findings": counts.High,
		"medium_findings": counts.Medium, "static_findings": counts.Static,
		"detection_high": counts.DetectionHigh, "detection_medium": counts.DetectionMedium,
		"hygiene_high": counts.HygieneHigh, "hygiene_medium": counts.HygieneMedium,
		"hygiene_static": counts.HygieneStatic,
		"source_edits":   len(feedback.SourceEdits),
		"score":          feedback.Score, "level": feedback.Level,
	}
	if counts.HygieneStatic > 0 {
		out["hygiene"] = hygieneSummary(feedback.Findings)
	}
	if feedback.Telemetry != nil {
		telemetry := map[string]any{
			"trace_id": feedback.Telemetry.TraceID, "events": feedback.Telemetry.Events,
			"payload_table": feedback.Telemetry.PayloadTable,
			"payload_pid":   feedback.Telemetry.PayloadPID,
			"attribution":   feedback.Telemetry.Attribution,
			"coverage":      feedback.Telemetry.Coverage,
		}
		if feedback.Telemetry.Stats != nil {
			telemetry["stats"] = feedback.Telemetry.Stats
		}
		out["telemetry"] = telemetry
	}
	var findings []map[string]any
	for _, finding := range feedback.Findings {
		if len(findings) >= 15 {
			break
		}
		row := map[string]any{
			"severity":  sanitize.SanitizeOneLine(finding.Severity),
			"tool":      sanitize.SanitizeOneLine(finding.Tool),
			"rule":      sanitize.SanitizeOneLine(finding.Rule),
			"indicator": sanitize.SanitizeOneLine(finding.Indicator),
		}
		if finding.Owner != "" {
			row["owner"] = finding.Owner
		}
		if finding.RegionSize > 0 {
			row["region"] = fmt.Sprintf("0x%s+0x%x", finding.RegionBase, finding.RegionSize)
		}
		if finding.Detail != "" {
			row["detail"] = model.ClipUTF8(sanitize.SanitizeOneLine(finding.Detail), 300)
		}
		if len(finding.Sources) > 0 {
			row["sources"] = finding.Sources
		}
		findings = append(findings, row)
	}
	out["top_findings"] = findings
	if len(feedback.SourceEdits) > 10 {
		out["source_edit_list"] = feedback.SourceEdits[:10]
	} else {
		out["source_edit_list"] = feedback.SourceEdits
	}
	out["pending"] = feedback.Pending
	if len(edits) > 10 {
		edits = edits[:10]
	}
	out["edits"] = edits
	return out
}

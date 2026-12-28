package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/sandbox"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/store"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/telemetry"
)

const dllRunEntry = "Run"

const (
	// maxStageResultBytes bounds one persisted sandbox result.
	maxStageResultBytes = evolvecore.MaxStageResultBytes
	// defaultStageTimeout bounds one waited static or dynamic analysis.
	defaultStageTimeout = 10 * time.Minute
	// defaultEDRTimeout bounds EDR alert correlation. A detection-rule cycle
	// can take several minutes: the reference Elastic profile waits 420s for
	// alerts before it reports a clean result, and the analyzer result fetch
	// has to complete after that wait, so a shorter budget turns a completed
	// detonation into a discarded round.
	defaultEDRTimeout = 10 * time.Minute
)

// DefaultRunOptions runs every passive stage.
func DefaultRunOptions() evolvecore.RunOptions {
	return evolvecore.RunOptions{Static: true}
}

func runOptionsAnySelected(o evolvecore.RunOptions) bool { return o.Static || o.Dynamic || o.EDR }

// RunPlan executes the selected stages of a plan. Passive stages run by
// default; an executing stage is skipped unless ApproveExecution is set.
func (l *Loop) RunPlan(ctx context.Context, plan model.Plan, opts evolvecore.RunOptions) (model.Run, error) {
	opts, err := runPlanNormalizeOptions(opts)
	if err != nil {
		return model.Run{}, err
	}
	opts = runOptionsWithDLLArgs(opts, plan.Artifact)
	client := l.ClientFor(plan.Platform)
	run := model.Run{
		ID:        store.NewRunID(plan.Module, plan.Artifact.SHA256),
		Module:    plan.Module,
		Plan:      plan,
		StartedAt: time.Now().UTC(),
	}
	fail := func(err error) (model.Run, error) {
		run.Error = err.Error()
		run.FinishedAt = time.Now().UTC()
		saved, saveErr := l.Store.Save(run)
		if saveErr != nil {
			return saved, fmt.Errorf("%w; save run: %v", err, saveErr)
		}
		return saved, err
	}

	selected := runPlanSelectStages(plan, opts, &run)
	if len(selected) == 0 {
		run.Notes = append(run.Notes, "no runnable stage was selected")
		run.FinishedAt = time.Now().UTC()
		return l.Store.Save(run)
	}

	uploadTimeout := time.Duration(0)
	if opts.Dynamic || opts.EDR {
		uploadTimeout = opts.SandboxExecTimeout
	}
	upload, err := client.UploadWithTimeout(ctx, plan.Artifact.Path, uploadTimeout)
	if err != nil {
		return fail(fmt.Errorf("upload artifact: %w", err))
	}
	run.Upload = &upload

	var cache runPlanAnalysisCache
	if err := runPlanExecuteStages(ctx, client, upload.MD5, selected, opts, &run, &cache); err != nil {
		return fail(err)
	}
	runPlanFetchMetadata(ctx, client, upload.MD5, &run)
	l.runPlanImportTelemetry(ctx, client, upload.MD5, opts, plan, &run, cache)
	sort.SliceStable(run.Stages, func(i, j int) bool {
		if run.Stages[i].Kind == run.Stages[j].Kind {
			return run.Stages[i].Tool < run.Stages[j].Tool
		}
		return run.Stages[i].Kind < run.Stages[j].Kind
	})
	run.FinishedAt = time.Now().UTC()
	return l.Store.Save(run)
}

// withDLLArgs supplies the loader_windows DLL entry point when a dynamic or
// EDR run targets a DLL and the caller did not specify arguments explicitly.
func runOptionsWithDLLArgs(o evolvecore.RunOptions, artifact model.Artifact) evolvecore.RunOptions {
	if !o.Dynamic && !o.EDR || len(o.Args) > 0 {
		return o
	}
	for _, name := range []string{artifact.Path, artifact.Name} {
		if strings.EqualFold(filepath.Ext(name), ".dll") {
			o.Args = []string{dllRunEntry}
			return o
		}
	}
	return o
}

func runPlanNormalizeOptions(opts evolvecore.RunOptions) (evolvecore.RunOptions, error) {
	if !runOptionsAnySelected(opts) {
		opts.Static = true
	}
	if opts.Dynamic && opts.EDR {
		return evolvecore.RunOptions{}, evolvecore.ErrStageConflict
	}
	if opts.SandboxExecTimeout < 0 {
		opts.SandboxExecTimeout = 0
	}
	if opts.SandboxExecTimeout > sandbox.MaxAnalysisExecTimeout {
		opts.SandboxExecTimeout = sandbox.MaxAnalysisExecTimeout
	}
	if opts.Timeout <= 0 {
		opts.Timeout = defaultStageTimeout
	}
	if opts.EDRTimeout <= 0 {
		opts.EDRTimeout = defaultEDRTimeout
	}
	// Stage deadlines must outlast the requested sample execution window plus
	// scanner teardown and EDR alert correlation.
	if opts.SandboxExecTimeout > 0 {
		if minStage := opts.SandboxExecTimeout + 5*time.Minute; opts.Timeout < minStage {
			opts.Timeout = minStage
		}
		if minEDR := opts.SandboxExecTimeout + 9*time.Minute; opts.EDRTimeout < minEDR {
			opts.EDRTimeout = minEDR
		}
	}
	return opts, nil
}

func runPlanSelectStages(plan model.Plan, opts evolvecore.RunOptions, run *model.Run) []model.Stage {
	selected := make([]model.Stage, 0, len(plan.Stages))
	for _, stage := range plan.Stages {
		if !stageSelected(stage, opts) {
			run.Stages = append(run.Stages, model.StageResult{
				Kind: stage.Kind, Tool: stage.Tool, Executes: stage.Executes,
				Status: "skipped", Reason: "stage not selected",
			})
			continue
		}
		if !stage.Runnable {
			reason := stage.Reason
			if reason == "" {
				reason = "stage is not available"
			}
			run.Stages = append(run.Stages, model.StageResult{
				Kind: stage.Kind, Tool: stage.Tool, Executes: stage.Executes,
				Status: "skipped", Reason: reason,
			})
			continue
		}
		if stage.Executes && !opts.ApproveExecution {
			run.Stages = append(run.Stages, model.StageResult{
				Kind: stage.Kind, Tool: stage.Tool, Executes: true,
				Status: "skipped", Reason: "execution requires approve_execution",
			})
			continue
		}
		selected = append(selected, stage)
	}
	return selected
}

// runPlanAnalysisCache shares one static or dynamic analysis across every
// stage in that group, so feedback never parses the same findings twice.
type runPlanAnalysisCache struct {
	staticRaw, dynamicRaw   json.RawMessage
	staticErr, dynamicErr   error
	staticDone, dynamicDone bool
}

func runPlanExecuteStages(ctx context.Context, client *sandbox.Client, md5 string, selected []model.Stage, opts evolvecore.RunOptions, run *model.Run, cache *runPlanAnalysisCache) error {
	for _, stage := range selected {
		if err := ctx.Err(); err != nil {
			return err
		}
		result := model.StageResult{Kind: stage.Kind, Tool: stage.Tool, Executes: stage.Executes}
		raw, stageErr := cache.analyzeStage(ctx, client, md5, stage, opts)
		if stageErr != nil {
			result.Status = "error"
			result.Error = stageErr.Error()
			run.Stages = append(run.Stages, result)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if sandbox.IsSandboxInfrastructureError(stageErr) {
				return fmt.Errorf("sandbox %s stage %s: %w", stage.Kind, stage.Tool, stageErr)
			}
			continue
		}
		result.Status = "completed"
		result.Raw = evolvecore.TrimRaw(raw)
		if stage.Kind == model.StageDynamic || stage.Kind == model.StageEDR {
			run.Executed = true
		}
		run.Stages = append(run.Stages, result)
	}
	return nil
}

func (c *runPlanAnalysisCache) analyzeStage(ctx context.Context, client *sandbox.Client, md5 string, stage model.Stage, opts evolvecore.RunOptions) (json.RawMessage, error) {
	switch stage.Kind {
	case model.StageStatic:
		if !c.staticDone {
			stageCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
			c.staticRaw, c.staticErr = client.Analyze(stageCtx, md5, model.StageStatic, true, nil)
			cancel()
			c.staticDone = true
		}
		return c.staticRaw, c.staticErr
	case model.StageDynamic:
		if !c.dynamicDone {
			stageCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
			c.dynamicRaw, c.dynamicErr = client.AnalyzeWithTimeout(stageCtx, md5, model.StageDynamic, true, opts.Args, opts.SandboxExecTimeout)
			cancel()
			c.dynamicDone = true
		}
		return c.dynamicRaw, c.dynamicErr
	case model.StageEDR:
		stageCtx, cancel := context.WithTimeout(ctx, opts.EDRTimeout+30*time.Second)
		raw, err := client.AnalyzeEDRWithTimeout(stageCtx, stage.Tool, md5, opts.EDRTimeout, opts.Args, opts.SandboxExecTimeout)
		cancel()
		return raw, err
	default:
		return nil, fmt.Errorf("unknown stage %q", stage.Kind)
	}
}

func runPlanFetchMetadata(ctx context.Context, client *sandbox.Client, md5 string, run *model.Run) {
	if info, err := client.Info(ctx, md5); err == nil {
		run.Info = evolvecore.TrimRaw(info)
	}
	if risk, err := client.Risk(ctx, md5); err == nil {
		run.Risk = risk
	}
}

func (l *Loop) runPlanImportTelemetry(ctx context.Context, client *sandbox.Client, md5 string, opts evolvecore.RunOptions, plan model.Plan, run *model.Run, cache runPlanAnalysisCache) {
	if l.Telemetry == nil {
		return
	}
	results := client.FetchResults(ctx, md5, cache.staticRaw, cache.dynamicRaw)
	runPlanFilterTelemetryResults(&results, opts, cache)
	for _, warning := range results.Warnings {
		run.Notes = append(run.Notes, "sandbox: "+warning)
	}
	if results.Empty() {
		run.Notes = append(run.Notes, "telemetry: sandbox returned no saved results")
		return
	}
	trace, importErr := l.Telemetry.ImportSandbox(ctx, results, telemetry.ImportOptions{
		RunID:          run.ID,
		Module:         plan.Module,
		ArtifactSHA256: plan.Artifact.SHA256,
		Platform:       plan.Platform,
		Source:         "sandbox",
		ParentKey:      opts.ParentKey,
	})
	if importErr != nil {
		run.Notes = append(run.Notes, "telemetry: "+importErr.Error())
		return
	}
	l.runPlanAttachTelemetry(ctx, run, plan, trace)
}

func runPlanFilterTelemetryResults(results *sandbox.SandboxResults, opts evolvecore.RunOptions, cache runPlanAnalysisCache) {
	if !opts.Dynamic || !cache.dynamicDone || cache.dynamicErr != nil {
		results.Dynamic = nil
	}
	if !opts.Static || !cache.staticDone || cache.staticErr != nil {
		results.Static = nil
	}
	if !opts.EDR {
		results.EDR = nil
	} else if profile := strings.TrimSpace(opts.EDRProfile); profile != "" {
		for name := range results.EDR {
			if !strings.EqualFold(name, profile) {
				delete(results.EDR, name)
			}
		}
	}
}

func (l *Loop) runPlanAttachTelemetry(ctx context.Context, run *model.Run, plan model.Plan, trace model.TelemetryTrace) {
	run.Telemetry = &model.TelemetryRun{
		TraceID: trace.ID, PayloadID: trace.PayloadID,
		PayloadKey: trace.PayloadKey, PayloadTable: trace.PayloadTable,
		Platform: trace.Platform, Source: trace.Source, Events: trace.Events,
		First: trace.First, Last: trace.Last,
		PayloadPID: trace.PayloadPID, PayloadImage: trace.PayloadImage,
		Attribution: trace.Attribution, Coverage: trace.Coverage,
	}
	if findings, findErr := l.Telemetry.Findings(ctx, trace.ID); findErr != nil {
		run.Notes = append(run.Notes, "telemetry findings: "+findErr.Error())
	} else {
		run.Telemetry.Findings = findings
	}
	if stats, statErr := l.Telemetry.Stats(ctx, trace.ID); statErr != nil {
		run.Notes = append(run.Notes, "telemetry stats: "+statErr.Error())
	} else {
		run.Telemetry.Stats = &stats
	}
	if trace.Attribution == "unknown" {
		if plan.Platform == "linux" {
			run.Notes = append(run.Notes, "telemetry: no payload process was identified; the trace cannot be attributed to the sample")
		} else {
			run.Notes = append(run.Notes, "telemetry: no payload PEB was captured; the trace cannot be attributed to the sample")
		}
	}
	if len(trace.Coverage.Missing) > 0 {
		run.Notes = append(run.Notes, "telemetry coverage missing: "+strings.Join(trace.Coverage.Missing, ", "))
	}
}

func stageSelected(stage model.Stage, opts evolvecore.RunOptions) bool {
	switch stage.Kind {
	case model.StageStatic:
		return opts.Static
	case model.StageDynamic:
		return opts.Dynamic
	case model.StageEDR:
		if !opts.EDR {
			return false
		}
		profile := strings.TrimSpace(opts.EDRProfile)
		return profile == "" || strings.EqualFold(profile, stage.Tool)
	}
	return false
}

func telemetryTraceID(run *model.TelemetryRun) int64 {
	if run == nil {
		return 0
	}
	return run.TraceID
}

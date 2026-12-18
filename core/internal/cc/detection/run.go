package detection

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const dllRunEntry = "Run"

const (
	// maxStageResultBytes bounds one persisted sandbox result.
	maxStageResultBytes = 2 << 20
	// defaultStageTimeout bounds one waited static or dynamic analysis.
	defaultStageTimeout = 10 * time.Minute
	// defaultEDRTimeout bounds EDR alert correlation. A detection-rule cycle
	// can take several minutes: the reference Elastic profile waits 420s for
	// alerts before it reports a clean result, and the analyzer result fetch
	// has to complete after that wait, so a shorter budget turns a completed
	// detonation into a discarded round.
	defaultEDRTimeout = 10 * time.Minute
)

// RunOptions selects stages and gates execution.
type RunOptions struct {
	Static           bool
	Dynamic          bool
	EDR              bool
	EDRProfile       string
	ApproveExecution bool
	Timeout          time.Duration
	EDRTimeout       time.Duration
	// ParentKey links the artifact's telemetry payload to the payload it
	// replaced, so per-payload diffs show the effect of the edit.
	ParentKey string
	// Args are command-line arguments passed to the sandbox payload. DLL
	// payloads need the exported entry point as the first argument.
	Args []string
}

// DefaultRunOptions runs every passive stage.
func DefaultRunOptions() RunOptions {
	return RunOptions{Static: true}
}

func (o RunOptions) anySelected() bool { return o.Static || o.Dynamic || o.EDR }

// StageResult is the persisted outcome of one planned test.
type StageResult struct {
	Kind     StageKind       `json:"kind"`
	Tool     string          `json:"tool"`
	Status   string          `json:"status"` // completed, skipped, error
	Executes bool            `json:"executes"`
	Reason   string          `json:"reason,omitempty"`
	Raw      json.RawMessage `json:"raw,omitempty"`
	Error    string          `json:"error,omitempty"`
}

// Run is one detection test execution.
type Run struct {
	ID         string          `json:"id"`
	Module     string          `json:"module"`
	Plan       Plan            `json:"plan"`
	StartedAt  time.Time       `json:"started_at"`
	FinishedAt time.Time       `json:"finished_at"`
	Upload     *Upload         `json:"upload,omitempty"`
	Stages     []StageResult   `json:"stages,omitempty"`
	Risk       Risk            `json:"risk,omitempty"`
	Info       json.RawMessage `json:"info,omitempty"`
	Executed   bool            `json:"executed"`
	Telemetry  *TelemetryRun   `json:"telemetry,omitempty"`
	Notes      []string        `json:"notes,omitempty"`
	Error      string          `json:"error,omitempty"`
}

// RunSummary is one row of the run index.
type RunSummary struct {
	ID         string    `json:"id"`
	Module     string    `json:"module"`
	Artifact   string    `json:"artifact,omitempty"`
	SHA256     string    `json:"sha256,omitempty"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	Executed   bool      `json:"executed"`
	Telemetry  int64     `json:"telemetry_trace,omitempty"`
	Payload    string    `json:"payload_key,omitempty"`
	Table      string    `json:"payload_table,omitempty"`
	Events     int       `json:"telemetry_events,omitempty"`
	Error      string    `json:"error,omitempty"`
}

// Summary reduces a run for listing.
func (r Run) Summary() RunSummary {
	return RunSummary{
		ID:         r.ID,
		Module:     r.Module,
		Artifact:   r.Plan.Artifact.Name,
		SHA256:     r.Plan.Artifact.SHA256,
		StartedAt:  r.StartedAt,
		FinishedAt: r.FinishedAt,
		Executed:   r.Executed,
		Telemetry:  telemetryTraceID(r.Telemetry),
		Payload:    telemetryPayloadKey(r.Telemetry),
		Table:      telemetryPayloadTable(r.Telemetry),
		Events:     telemetryEventCount(r.Telemetry),
		Error:      r.Error,
	}
}

// RunPlan executes the selected stages of a plan. Passive stages run by
// default; an executing stage is skipped unless ApproveExecution is set.
func (l *Loop) RunPlan(ctx context.Context, plan Plan, opts RunOptions) (Run, error) {
	opts, err := runPlanNormalizeOptions(opts)
	if err != nil {
		return Run{}, err
	}
	opts = opts.withDLLArgs(plan.Artifact)
	client := l.ClientFor(plan.Platform)
	run := Run{
		ID:        newRunID(plan.Module, plan.Artifact.SHA256),
		Module:    plan.Module,
		Plan:      plan,
		StartedAt: time.Now().UTC(),
	}
	fail := func(err error) (Run, error) {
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

	upload, err := client.Upload(ctx, plan.Artifact.Path)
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
func (o RunOptions) withDLLArgs(artifact Artifact) RunOptions {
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

func runPlanNormalizeOptions(opts RunOptions) (RunOptions, error) {
	if !opts.anySelected() {
		opts.Static = true
	}
	if opts.Dynamic && opts.EDR {
		return RunOptions{}, errStageConflict
	}
	if opts.Timeout <= 0 {
		opts.Timeout = defaultStageTimeout
	}
	if opts.EDRTimeout <= 0 {
		opts.EDRTimeout = defaultEDRTimeout
	}
	return opts, nil
}

func runPlanSelectStages(plan Plan, opts RunOptions, run *Run) []Stage {
	selected := make([]Stage, 0, len(plan.Stages))
	for _, stage := range plan.Stages {
		if !stageSelected(stage, opts) {
			run.Stages = append(run.Stages, StageResult{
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
			run.Stages = append(run.Stages, StageResult{
				Kind: stage.Kind, Tool: stage.Tool, Executes: stage.Executes,
				Status: "skipped", Reason: reason,
			})
			continue
		}
		if stage.Executes && !opts.ApproveExecution {
			run.Stages = append(run.Stages, StageResult{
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

func runPlanExecuteStages(ctx context.Context, client *Client, md5 string, selected []Stage, opts RunOptions, run *Run, cache *runPlanAnalysisCache) error {
	for _, stage := range selected {
		if err := ctx.Err(); err != nil {
			return err
		}
		result := StageResult{Kind: stage.Kind, Tool: stage.Tool, Executes: stage.Executes}
		raw, stageErr := cache.analyzeStage(ctx, client, md5, stage, opts)
		if stageErr != nil {
			result.Status = "error"
			result.Error = stageErr.Error()
			run.Stages = append(run.Stages, result)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if isSandboxInfrastructureError(stageErr) {
				return fmt.Errorf("sandbox %s stage %s: %w", stage.Kind, stage.Tool, stageErr)
			}
			continue
		}
		result.Status = "completed"
		result.Raw = trimRaw(raw)
		if stage.Kind == StageDynamic || stage.Kind == StageEDR {
			run.Executed = true
		}
		run.Stages = append(run.Stages, result)
	}
	return nil
}

func (c *runPlanAnalysisCache) analyzeStage(ctx context.Context, client *Client, md5 string, stage Stage, opts RunOptions) (json.RawMessage, error) {
	switch stage.Kind {
	case StageStatic:
		if !c.staticDone {
			stageCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
			c.staticRaw, c.staticErr = client.Analyze(stageCtx, md5, StageStatic, true, nil)
			cancel()
			c.staticDone = true
		}
		return c.staticRaw, c.staticErr
	case StageDynamic:
		if !c.dynamicDone {
			stageCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
			c.dynamicRaw, c.dynamicErr = client.Analyze(stageCtx, md5, StageDynamic, true, opts.Args)
			cancel()
			c.dynamicDone = true
		}
		return c.dynamicRaw, c.dynamicErr
	case StageEDR:
		stageCtx, cancel := context.WithTimeout(ctx, opts.EDRTimeout+30*time.Second)
		raw, err := client.AnalyzeEDR(stageCtx, stage.Tool, md5, opts.EDRTimeout, opts.Args)
		cancel()
		return raw, err
	default:
		return nil, fmt.Errorf("unknown stage %q", stage.Kind)
	}
}

func runPlanFetchMetadata(ctx context.Context, client *Client, md5 string, run *Run) {
	if info, err := client.Info(ctx, md5); err == nil {
		run.Info = trimRaw(info)
	}
	if risk, err := client.Risk(ctx, md5); err == nil {
		run.Risk = risk
	}
}

func (l *Loop) runPlanImportTelemetry(ctx context.Context, client *Client, md5 string, opts RunOptions, plan Plan, run *Run, cache runPlanAnalysisCache) {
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
	trace, importErr := l.Telemetry.ImportSandbox(ctx, results, ImportOptions{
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

func runPlanFilterTelemetryResults(results *SandboxResults, opts RunOptions, cache runPlanAnalysisCache) {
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

func (l *Loop) runPlanAttachTelemetry(ctx context.Context, run *Run, plan Plan, trace TelemetryTrace) {
	run.Telemetry = &TelemetryRun{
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

func stageSelected(stage Stage, opts RunOptions) bool {
	switch stage.Kind {
	case StageStatic:
		return opts.Static
	case StageDynamic:
		return opts.Dynamic
	case StageEDR:
		if !opts.EDR {
			return false
		}
		profile := strings.TrimSpace(opts.EDRProfile)
		return profile == "" || strings.EqualFold(profile, stage.Tool)
	}
	return false
}

// rawLimits bounds one tightening pass over an oversized sandbox result.
type rawLimits struct {
	maxString int
	maxArray  int
	maxDepth  int
}

// trimRaw bounds a sandbox result before it is persisted. A document over the
// bound is walked and its oversized strings and lists are shortened, so the
// analyzer blocks keep their shape and their findings still parse back. Only a
// document that stays oversized under the tightest limits is replaced with a
// note: replacing every oversized document with a note discarded the findings
// of every noisy cycle, and the planner then planned against an empty result.
func trimRaw(raw json.RawMessage) json.RawMessage {
	if len(raw) <= maxStageResultBytes {
		return raw
	}
	var decoded any
	if json.Unmarshal(raw, &decoded) != nil {
		return truncatedRawNote(len(raw))
	}
	for _, limits := range []rawLimits{
		{maxString: 1024, maxArray: 256, maxDepth: 24},
		{maxString: 256, maxArray: 64, maxDepth: 16},
		{maxString: 64, maxArray: 16, maxDepth: 8},
	} {
		shrunk, err := json.Marshal(shrinkJSON(decoded, limits, 0))
		if err == nil && len(shrunk) <= maxStageResultBytes {
			return shrunk
		}
	}
	return truncatedRawNote(len(raw))
}

// rawTruncationMarker stands in for a subtree a shrink pass cut off.
const rawTruncationMarker = "[truncated]"

// shrinkJSON rebuilds a decoded sandbox result with every string and list
// bounded. It never mutates the decoded original, so each tightening pass
// starts from the complete document.
func shrinkJSON(value any, limits rawLimits, depth int) any {
	switch typed := value.(type) {
	case map[string]any:
		if depth >= limits.maxDepth {
			// Keep the key with a marker instead of dropping the whole
			// subtree: an analyzer block that exists but is marked truncated
			// is still evidence that the analyzer ran.
			return rawTruncationMarker
		}
		out := make(map[string]any, len(typed))
		for key, child := range typed {
			out[key] = shrinkJSON(child, limits, depth+1)
		}
		return out
	case []any:
		if len(typed) > limits.maxArray {
			typed = typed[:limits.maxArray]
		}
		out := make([]any, len(typed))
		for i, child := range typed {
			out[i] = shrinkJSON(child, limits, depth+1)
		}
		return out
	case string:
		return clipUTF8(typed, limits.maxString)
	}
	return value
}

func truncatedRawNote(size int) json.RawMessage {
	replacement, _ := json.Marshal(map[string]any{
		"truncated":      true,
		"original_bytes": size,
		"note":           "sandbox result exceeded the persistence bound",
	})
	return replacement
}

func telemetryTraceID(run *TelemetryRun) int64 {
	if run == nil {
		return 0
	}
	return run.TraceID
}

func telemetryPayloadKey(run *TelemetryRun) string {
	if run == nil {
		return ""
	}
	return run.PayloadKey
}

func telemetryPayloadTable(run *TelemetryRun) string {
	if run == nil {
		return ""
	}
	return run.PayloadTable
}

func telemetryEventCount(run *TelemetryRun) int {
	if run == nil {
		return 0
	}
	return run.Events
}

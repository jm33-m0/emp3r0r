package model

import (
	"encoding/json"
	"time"
)

// Artifact is one built payload.
type Artifact struct {
	Path   string `json:"path"`
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	MD5    string `json:"md5,omitempty"`
	Kind   string `json:"kind"`
}

// Stage is one planned sandbox test.
type Stage struct {
	Kind             StageKind `json:"kind"`
	Tool             string    `json:"tool"`
	Executes         bool      `json:"executes"`
	RequiresApproval bool      `json:"requires_approval"`
	Runnable         bool      `json:"runnable"`
	Reason           string    `json:"reason,omitempty"`
}

// SandboxPlan is the capability snapshot a plan was built from.
type SandboxPlan struct {
	URL          string   `json:"url"`
	Available    bool     `json:"available"`
	StaticTools  []string `json:"static_tools,omitempty"`
	DynamicTools []string `json:"dynamic_tools,omitempty"`
	EDRProfiles  []string `json:"edr_profiles,omitempty"`
	Issues       []string `json:"issues,omitempty"`
}

// Plan is the detection test plan for one artifact.
type Plan struct {
	Version        int         `json:"version"`
	Module         string      `json:"module"`
	ModuleDir      string      `json:"module_dir,omitempty"`
	AgentSourceDir string      `json:"agent_source_dir,omitempty"`
	Platform       string      `json:"platform"`
	Artifact       Artifact    `json:"artifact"`
	CreatedAt      time.Time   `json:"created_at"`
	Sandbox        SandboxPlan `json:"sandbox"`
	Stages         []Stage     `json:"stages"`
	SourceTargets  []string    `json:"source_targets,omitempty"`
	Notes          []string    `json:"notes,omitempty"`
}

func (p Plan) StageRunnable(kind StageKind) bool {
	for _, stage := range p.Stages {
		if stage.Kind == kind && stage.Runnable {
			return true
		}
	}
	return false
}

func (p Plan) HasRunnableStage() bool {
	return p.StageRunnable(StageStatic) || p.StageRunnable(StageDynamic) || p.StageRunnable(StageEDR)
}

func (p Plan) StagesRunnable(static, dynamic, edr bool) bool {
	if dynamic && !p.StageRunnable(StageDynamic) {
		return false
	}
	if edr && !p.StageRunnable(StageEDR) {
		return false
	}
	if static && !dynamic && !edr && !p.StageRunnable(StageStatic) {
		return false
	}
	return p.HasRunnableStage()
}

// Upload is one accepted artifact on the sandbox.
type Upload struct {
	MD5          string `json:"md5"`
	SHA256       string `json:"sha256"`
	Name         string `json:"name"`
	Size         int64  `json:"size"`
	DetectedType string `json:"detected_type,omitempty"`
}

// Risk is the sandbox's aggregate detection assessment.
type Risk struct {
	Score   float64  `json:"risk_score"`
	Level   string   `json:"risk_level"`
	Factors []string `json:"risk_factors,omitempty"`
}

// ImportOptions associates one trace with a detection run and artifact.
type ImportOptions struct {
	RunID          string
	Module         string
	ArtifactSHA256 string
	Platform       string
	Source         string
	Path           string
	ParentKey      string
}

// TelemetryCoverage records which telemetry sources produced events.
type TelemetryCoverage struct {
	Delivered  []string          `json:"delivered,omitempty"`
	Expected   []string          `json:"expected,omitempty"`
	Missing    []string          `json:"missing,omitempty"`
	Analyzers  map[string]string `json:"analyzers,omitempty"`
	Providers  map[string]int    `json:"providers,omitempty"`
	Categories map[string]int    `json:"categories,omitempty"`
	Roles      map[string]int    `json:"roles,omitempty"`
	Signals    map[string]int    `json:"signals,omitempty"`
}

// TelemetryStats is the bounded per-trace summary attached to a run.
type TelemetryStats struct {
	TraceID            int64             `json:"trace_id"`
	Events             int               `json:"events"`
	PayloadEvents      int               `json:"payload_events"`
	SignalEvents       int               `json:"signal_events"`
	UnattributedEvents int               `json:"unattributed_events"`
	ETWTIUnattributed  int               `json:"etwti_unattributed_events"`
	Findings           int               `json:"findings"`
	ByCategory         map[string]int    `json:"by_category,omitempty"`
	ByRule             map[string]int    `json:"by_rule,omitempty"`
	BySeverity         map[string]int    `json:"by_severity,omitempty"`
	Coverage           TelemetryCoverage `json:"coverage"`
}

// TelemetryTrace is one persisted telemetry trace.
type TelemetryTrace struct {
	ID           int64             `json:"id"`
	PayloadID    int64             `json:"payload_id"`
	PayloadKey   string            `json:"payload_key,omitempty"`
	PayloadTable string            `json:"payload_table,omitempty"`
	Platform     string            `json:"platform,omitempty"`
	Source       string            `json:"source"`
	ExternalID   string            `json:"external_id,omitempty"`
	Events       int               `json:"events"`
	First        time.Time         `json:"first,omitempty"`
	Last         time.Time         `json:"last,omitempty"`
	PayloadPID   int64             `json:"payload_pid,omitempty"`
	PayloadImage string            `json:"payload_image,omitempty"`
	Attribution  string            `json:"attribution,omitempty"`
	Coverage     TelemetryCoverage `json:"coverage,omitempty"`
	Meta         map[string]any    `json:"meta,omitempty"`
}

// TelemetryRun is the telemetry summary attached to a detection run.
type TelemetryRun struct {
	TraceID      int64             `json:"trace_id"`
	PayloadID    int64             `json:"payload_id,omitempty"`
	PayloadKey   string            `json:"payload_key,omitempty"`
	PayloadTable string            `json:"payload_table,omitempty"`
	Platform     string            `json:"platform,omitempty"`
	Source       string            `json:"source"`
	Events       int               `json:"events"`
	First        time.Time         `json:"first,omitempty"`
	Last         time.Time         `json:"last,omitempty"`
	PayloadPID   int64             `json:"payload_pid,omitempty"`
	PayloadImage string            `json:"payload_image,omitempty"`
	Attribution  string            `json:"attribution,omitempty"`
	Coverage     TelemetryCoverage `json:"coverage,omitempty"`
	Stats        *TelemetryStats   `json:"stats,omitempty"`
	Findings     []Finding         `json:"findings,omitempty"`
}

// QueryResult is the bounded result of one model-issued SELECT.
type QueryResult struct {
	Columns   []string `json:"columns"`
	Rows      [][]any  `json:"rows"`
	Truncated bool     `json:"truncated,omitempty"`
	ElapsedMS int64    `json:"elapsed_ms"`
}

// StageResult is the persisted outcome of one planned test.
type StageResult struct {
	Kind     StageKind       `json:"kind"`
	Tool     string          `json:"tool"`
	Status   string          `json:"status"`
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

func (r Run) Summary() RunSummary {
	summary := RunSummary{
		ID: r.ID, Module: r.Module, Artifact: r.Plan.Artifact.Name, SHA256: r.Plan.Artifact.SHA256,
		StartedAt: r.StartedAt, FinishedAt: r.FinishedAt, Executed: r.Executed, Error: r.Error,
	}
	if r.Telemetry != nil {
		summary.Telemetry = r.Telemetry.TraceID
		summary.Payload = r.Telemetry.PayloadKey
		summary.Table = r.Telemetry.PayloadTable
		summary.Events = r.Telemetry.Events
	}
	return summary
}

// PayloadChange is one normalized event signature whose count differs between
// two payloads.
type PayloadChange struct {
	Category    string `json:"category"`
	Event       string `json:"event"`
	Operation   string `json:"operation,omitempty"`
	Path        string `json:"path,omitempty"`
	Image       string `json:"image,omitempty"`
	TargetImage string `json:"target_image,omitempty"`
	PID         int64  `json:"pid,omitempty"`
	ActorPID    int64  `json:"actor_pid,omitempty"`
	TargetPID   int64  `json:"target_pid,omitempty"`
	Proto       string `json:"proto,omitempty"`
	SrcAddr     string `json:"src_addr,omitempty"`
	DstAddr     string `json:"dst_addr,omitempty"`
	Count       int64  `json:"count"`
}

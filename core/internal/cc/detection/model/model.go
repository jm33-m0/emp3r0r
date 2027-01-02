package model

import (
	"fmt"
	"strings"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/builder"
)

// SourceRoot is one directory the detection agent may read or edit.
type SourceRoot struct {
	Name     string
	Dir      string
	Writable bool
}

const (
	PlatformWindows = "windows"
	PlatformLinux   = "linux"
)

// StageKind is one class of sandbox test.
type StageKind string

const (
	StageStatic    StageKind = "static"
	StageDynamic   StageKind = "dynamic"
	StageEDR       StageKind = "edr"
	StageTelemetry StageKind = "telemetry"
)

// SourceLocation is one place in the module source a detection maps to.
type SourceLocation struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Column  int    `json:"column"`
	Excerpt string `json:"excerpt"`
}

// Finding is one detection indicator with the source it maps to.
type Finding struct {
	Stage          StageKind        `json:"stage"`
	Tool           string           `json:"tool"`
	Severity       string           `json:"severity"`
	Rule           string           `json:"rule,omitempty"`
	Indicator      string           `json:"indicator"`
	Signal         string           `json:"signal,omitempty"`
	Detail         string           `json:"detail,omitempty"`
	Executes       bool             `json:"executes"`
	Sources        []SourceLocation `json:"sources,omitempty"`
	RegionBase     string           `json:"region_base,omitempty"`
	RegionSize     int64            `json:"region_size,omitempty"`
	Owner          string           `json:"owner,omitempty"`
	Source         string           `json:"source,omitempty"`
	SeveritySource string           `json:"severity_source,omitempty"`
	Provenance     string           `json:"provenance,omitempty"`
	SourceHint     string           `json:"-"`
}

const (
	RuntimeCheckBuiltin   = "builtin"
	RuntimeCheckModule    = "module"
	RuntimeCheckReconnect = "reconnect"
)

// RuntimeCheckResult is one built-in command or module probe run on the
// payload agent after it checks in.
type RuntimeCheckResult struct {
	Kind            string `json:"kind"`
	Name            string `json:"name"`
	OK              bool   `json:"ok"`
	InWindowFailure bool   `json:"in_window_failure,omitempty"`
	JobID           string `json:"job_id,omitempty"`
	Output          string `json:"output,omitempty"`
	Error           string `json:"error,omitempty"`
}

// RuntimeVerification is the post-check-in runtime validation gate. Every
// check must return a result for Verified to be true.
type RuntimeVerification struct {
	Verified  bool                 `json:"verified"`
	AgentDied bool                 `json:"agent_died,omitempty"`
	Checks    []RuntimeCheckResult `json:"checks"`
	Message   string               `json:"message,omitempty"`
}

// PassedChecks counts the checks that returned a usable result.
func (v *RuntimeVerification) PassedChecks() int {
	if v == nil {
		return 0
	}
	passed := 0
	for _, check := range v.Checks {
		if check.OK {
			passed++
		}
	}
	return passed
}

// LivenessFailureReason returns a non-empty reason when the runtime probes
// show the agent crashed, died mid-window, or failed core liveness (pwd or
// post-sleep reconnect/pwd during the execution window).
func (v *RuntimeVerification) LivenessFailureReason() string {
	if v == nil || len(v.Checks) == 0 {
		return "no runtime checks completed"
	}
	if v.AgentDied {
		return fmt.Sprintf("agent went offline during runtime probes (%d/%d passed)", v.PassedChecks(), len(v.Checks))
	}
	if v.PassedChecks() == 0 {
		return fmt.Sprintf("0/%d runtime checks passed: %s", len(v.Checks), strings.TrimSpace(v.Message))
	}
	for _, check := range v.Checks {
		if check.Kind == RuntimeCheckBuiltin && check.Name == "pwd" && !check.OK {
			return fmt.Sprintf("initial builtin/pwd failed: %s", strings.TrimSpace(check.Error))
		}
		if check.Kind == RuntimeCheckReconnect && !check.OK && check.InWindowFailure {
			return fmt.Sprintf("reconnect/%s failed during execution window: %s", check.Name, strings.TrimSpace(check.Error))
		}
	}
	return ""
}

// LivenessOK reports whether the runtime probes proved the agent stayed alive
// and responsive rather than checking in transiently and crashing.
func (v *RuntimeVerification) LivenessOK() bool {
	return v.LivenessFailureReason() == ""
}

// MetaString reads a string from the parsed trace metadata.
func (p ParsedTelemetry) MetaString(key string) string {
	value, _ := p.Meta[key].(string)
	return value
}

// TelemetryEvent is one normalized telemetry event from a sandbox collector.
type TelemetryEvent struct {
	TS          time.Time
	EventKey    string
	Type        string
	Source      string
	Event       string
	Provider    string
	EventID     int64
	PID         int64
	TID         int64
	ActorPID    int64
	TargetPID   int64
	TargetTID   int64
	ParentPID   int64
	Operation   string
	Process     string
	TargetImage string
	Path        string
	Image       string
	Address     int64
	Size        int64
	Protection  string
	Access      int64
	Status      string
	Command     string
	Proto       string
	SrcAddr     string
	SrcPort     int64
	DstAddr     string
	DstPort     int64
	Bytes       int64
	Stack       string
	Category    string
	Severity    string
	Signal      string
	Role        string
	Attrs       string
}

// ParsedTelemetry is a parsed trace before persistence.
type ParsedTelemetry struct {
	Source       string
	Platform     string
	ExternalID   string
	Meta         map[string]any
	Events       []TelemetryEvent
	First        time.Time
	Last         time.Time
	PayloadPID   int64
	PayloadImage string
	Attribution  string
	Coverage     TelemetryCoverage
}

// AgentBuildOptions describes one agent rebuild.
type AgentBuildOptions struct {
	Type         string
	Runtime      string
	Kind         string
	Arch         string
	Platform     string
	SourceDir    string
	BuildTags    []string
	Glibc        string
	Dynload      string
	Libc         string
	Resolver     string
	Spoof        string
	PollInterval int
	Jitter       int
}

// AgentBuildResult is the generated agent artifact and shellcode path.
type AgentBuildResult struct {
	ArtifactPath  string
	ShellcodePath string
	Type          string
	Runtime       string
	Kind          string
	Arch          string
	Platform      string
	AgentUUID     string
	SHA256        string
	Size          int64
}

type BeaconPlan struct {
	Runtime   string
	Platform  string
	Kind      string
	Arch      string
	SourceDir string
}

// AgentType is the builder payload-type name used by manifests.
func (p BeaconPlan) AgentType() string {
	payloadType, err := builder.BeaconPayloadType(p.Platform, p.Kind)
	if err != nil {
		return ""
	}
	return payloadType
}

// Tool names shared by registration, role gating, settlement, and result messages.
const (
	ToolAgent           = "Agent"
	ToolAgentStatus     = "AgentStatus"
	ToolBuildBeacon     = "BuildBeacon"
	ToolBuildPayload    = "BuildPayload"
	ToolBuildOptions    = "BuildOptions"
	ToolBuildShellcode  = "BuildShellcode"
	ToolCleanupAgent    = "CleanupAgent"
	ToolComparePayloads  = "ComparePayloads"
	ToolDebugAnalyzeDump = "DebugAnalyzeDump"
	ToolDebugRun         = "DebugRun"
	ToolEditSource       = "EditSource"
	ToolElasticRule      = "ElasticRuleSearch"
	ToolGitHistory       = "GitHistory"
	ToolGuestInspect     = "GuestInspect"
	ToolGuestSFTP        = "GuestSFTP"
	ToolInspectFeedback = "InspectFeedback"
	ToolKnowledgeList   = "KnowledgeList"
	ToolKnowledgeRead   = "KnowledgeRead"
	ToolKnowledgeSearch = "KnowledgeSearch"
	ToolKnowledgeStats  = "KnowledgeStats"
	ToolLoopMemory      = "LoopMemory"
	ToolPayloads        = "Payloads"
	ToolReplayCommit    = "ReplayCommit"
	ToolPipeline        = "Pipeline"
	ToolRevertPayload   = "RevertToPayload"
	ToolRoundDecision   = "RoundDecision"
	ToolRoundEvaluate   = "RoundEvaluate"
	ToolRunModule       = "RunModule"
	ToolSignatureDivide = "SignatureDivide"
	ToolSignatureLocate = "SignatureLocate"
	ToolSourceDelete    = "SourceDelete"
	ToolSourceList      = "SourceList"
	ToolSourceMove      = "SourceMove"
	ToolSourceMultiEdit = "SourceMultiEdit"
	ToolSourceRead      = "SourceRead"
	ToolSourceSearch    = "SourceSearch"
	ToolSourceTree      = "SourceTree"
	ToolSourceWrite     = "SourceWrite"
	ToolTelemetryQuery  = "TelemetryQuery"
)

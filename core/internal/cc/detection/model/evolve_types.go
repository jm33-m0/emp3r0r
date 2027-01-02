package model

import (
	"context"
	"encoding/json"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

const (
	EDRScoreEpsilon = 0.005

	MinAgentShellcodeBytes    = 32 << 10
	MinArtifactShellcodeRatio = 4
	MaxEvolveBuildLog         = 8 << 20

	DebuggerPolicyCandidate = "candidate"
	DebuggerPolicyFinal     = "final"
	DebuggerPolicyOff       = "off"
	DefaultDebuggerPolicy   = DebuggerPolicyCandidate
)

// EvolveConfig drives an autonomous detection -> feedback -> edit -> rebuild
// loop for one local payload module.
type EvolveConfig struct {
	LoopID                    string
	BaseLoopID                string
	Attempt                   int
	Module                    string
	ModuleDir                 string
	Shellcode                 string
	InitialAgentArtifact      string
	InitialShellcodeGenerated bool
	SandboxURL                string
	StoreRoot                 string
	Process                   string
	Format                    string
	Inject                    string
	SMW                       string
	BuildOptions              map[string]string
	Stages                    []string
	ProducerDirs              map[string]string
	InitialProducer           string
	ReadRoots                 []string
	KnowledgePath             string
	RulesFile                 string
	Prompts                   *OperatorPromptQueue
	ExpectedAgentUUID         string
	Iterations                int
	Replicates                int
	Turns                     int
	PlannerTurns              int
	PlannerTimeout            time.Duration
	EditorTimeout             time.Duration
	EditorTurns               int
	DebuggerTurns             int
	PlannerReadBudget         int
	EditorReadBudget          int
	DebuggerTimeout           time.Duration
	ContextWindow             int
	MaxWorkerTokens           int
	StreamIdleTimeout         time.Duration
	VerifyTimeout             time.Duration
	RuntimeReconnectWait      time.Duration
	WorkerModels              map[string]string
	Guest                     *GuestSSHConfig
	SandboxExecTimeout        time.Duration
	DebuggerPolicy            string
	Pricing                   Pricing
	GuestRunner               GuestRunner
	Provider                  llm.Provider
	Model                     string
	RetryBase                 time.Duration
	SessionTimeout            time.Duration
	ToolIdleTimeout           time.Duration
	Logf                      func(class logging.Class, format string, args ...any)
	Build                     func(moduleDir string, flags map[string]string) (string, error)
	BuildProducer             func(moduleDir, module string, flags map[string]string) (string, error)
	BuildAgent                func(AgentBuildOptions) (*AgentBuildResult, error)
	Verify                    VerifyOps
	FinalVerify               func(context.Context, string) (string, error)
	Audit                     func(action, target, detail string)
	Goal                      string
	AgentType                 string
	AgentRuntime              string
	AgentKind                 string
	AgentArch                 string
	AgentCC                   string
	AgentGlibc                string
	AgentDynload              string
	AgentLibc                 string
	AgentResolver             string
	AgentTags                 []string
	Platform                  string
	AgentSourceDir            string
}

// VerifyAgentStatus describes the online state of the loop's single test agent.
type VerifyAgentStatus struct {
	ExpectedAgent string         `json:"expected_agent"`
	Online        bool           `json:"online"`
	Agent         map[string]any `json:"agent,omitempty"`
}

const (
	VerifyKindBuiltin = RuntimeCheckBuiltin
	VerifyKindModule  = RuntimeCheckModule
)

// VerifyCommand is one scoped built-in command or module probe.
type VerifyCommand struct {
	Kind  string            `json:"kind"`
	Name  string            `json:"name"`
	Flags map[string]string `json:"flags,omitempty"`
}

// VerifyResult captures one scoped verification command run.
type VerifyResult struct {
	Agent   map[string]any    `json:"agent,omitempty"`
	Kind    string            `json:"kind"`
	Name    string            `json:"name"`
	Flags   map[string]string `json:"flags,omitempty"`
	JobID   string            `json:"job_id,omitempty"`
	Output  string            `json:"output"`
	Message string            `json:"message,omitempty"`
}

// VerifyOps performs scoped C2 verification actions for the loop's test agent.
type VerifyOps interface {
	AgentStatus(ctx context.Context, agentUUID string) (*VerifyAgentStatus, error)
	RunVerifyCommand(ctx context.Context, agentUUID string, command VerifyCommand) (*VerifyResult, error)
	ForgetAgent(ctx context.Context, agentUUID string) error
}

// EvolveResult is the final answer and rendered report from a detection loop.
type EvolveResult struct {
	LoopID            string          `json:"loop_id"`
	BaseLoopID        string          `json:"base_loop_id,omitempty"`
	Attempt           int             `json:"attempt,omitempty"`
	GlobalCycles      int             `json:"global_cycles,omitempty"`
	SourceTreeHash    string          `json:"source_tree_hash,omitempty"`
	Answer            json.RawMessage `json:"answer"`
	Report            string          `json:"report"`
	PayloadVerified   bool            `json:"payload_verified"`
	AgentOnlineSeen   bool            `json:"agent_online_seen,omitempty"`
	ExpectedAgentUUID string          `json:"expected_agent_uuid,omitempty"`
	TokenUsage        Usage           `json:"token_usage"`
}

// HygieneFinding is one static-hygiene item the planner can act on.
type HygieneFinding struct {
	Rule      string `json:"rule,omitempty"`
	Tool      string `json:"tool,omitempty"`
	Severity  string `json:"severity,omitempty"`
	Indicator string `json:"indicator"`
	Detail    string `json:"detail,omitempty"`
	Source    string `json:"source,omitempty"`
}

// RoundState is the retained state the round objective and stop logic read.
type RoundState struct {
	Champion       ChampionState
	HasChampion    bool
	Undecided      int
	Reducible      []string
	BaselineReason string
}

// EditResult is the response to one source edit tool call.
type EditResult struct {
	Module  string `json:"module"`
	File    string `json:"file"`
	From    string `json:"from,omitempty"`
	Line    int    `json:"line"`
	Bytes   int    `json:"bytes"`
	Created bool   `json:"created,omitempty"`
	Reason  string `json:"reason,omitempty"`
	Message string `json:"message"`
}

// SourceWrite records one atomic source replacement and the file state it replaced.
type SourceWrite struct {
	Updated  string
	Line     int
	Path     string
	Original []byte
}

// Hypothesis is the mechanism, technique, note, and falsifiable prediction.
type Hypothesis struct {
	Mechanism  string
	Technique  string
	Note       string
	Prediction string
}

// CandidateIdentity is the agent identity one detonation runs under.
type CandidateIdentity struct {
	AgentUUID    string
	ShellcodeSHA string
}

// DebugTarget names one round candidate that never checked in.
type DebugTarget struct {
	CandidateID        int64
	Name               string
	Traits             []string
	BaseCommit         string
	CompositionCommits []string
	Execution          string
	Verdict            string
	TracePK            int64
	Artifact           string
	ArtifactSHA        string
	PayloadKey         string
}

// DebugArtifactRef is the debug build artifact staged for one debugger run.
type DebugArtifactRef struct {
	Path      string
	SHA       string
	AgentUUID string
}

// DebugRunRecord is the host-tracked audit record for one DebugRun execution.
type DebugRunRecord struct {
	RunID      int    `json:"run_id"`
	Mode       string `json:"mode"`
	Artifact   string `json:"artifact"`
	GuestPath  string `json:"guest_path"`
	SHA256     string `json:"sha256"`
	AgentUUID  string `json:"agent_uuid,omitempty"`
	Built      bool   `json:"built"`
	PID        int    `json:"pid,omitempty"`
	Started    bool   `json:"started"`
	Exited     bool   `json:"exited"`
	ExitCode   int    `json:"exit_code"`
	DurationMS int64  `json:"duration_ms"`
}

// EvolveRole is one model worker role.
type EvolveRole string

const (
	RolePlanner     EvolveRole = "planner"
	RoleEditor      EvolveRole = "editor"
	RoleDebugger    EvolveRole = "debugger"
	RoleDebugEditor EvolveRole = "debug-editor"
)

// Label returns the user-facing name of a role.
func (r EvolveRole) Label() string {
	switch r {
	case RolePlanner:
		return "planner"
	case RoleEditor:
		return "editor"
	case RoleDebugger:
		return "debugger"
	case RoleDebugEditor:
		return "debug-editor"
	default:
		return string(r)
	}
}

// RunOptions selects stages and gates execution.
type RunOptions struct {
	Static             bool
	Dynamic            bool
	EDR                bool
	EDRProfile         string
	ApproveExecution   bool
	Timeout            time.Duration
	EDRTimeout         time.Duration
	SandboxExecTimeout time.Duration
	ParentKey          string
	Args               []string
}

// PlannedCandidate is one candidate a planner proposes for a round.
type PlannedCandidate struct {
	Name            string
	Traits          []string
	BuildOptions    map[string]string
	ProducerOptions map[string]string
	AgentType       string
	AgentUUID       string
	ShellcodeSHA    string
	PackKey         string
}

// RoundPlateauState is the measured plateau state of the current champion.
type RoundPlateauState struct {
	Champion                 ChampionState
	HasChampion              bool
	RoundsSincePromotion     int
	OptionRoundsOnChampion   int
	MechanismsOnChampion     map[string]int
	ConsecutiveSameMechanism int
	LastMechanism            string
	VerifiedCount            int
	ChampionThreshold        float64
	StaticMLBlocked          bool
}

// MemoryTechnique is one remembered trait outcome.
type MemoryTechnique struct {
	ID                  int64           `json:"id"`
	Mechanism           string          `json:"mechanism"`
	Name                string          `json:"name"`
	Module              string          `json:"module,omitempty"`
	ScoreModel          string          `json:"score_model,omitempty"`
	StaleModel          bool            `json:"stale_model,omitempty"`
	AlreadyInChampion   bool            `json:"already_in_champion,omitempty"`
	AlreadyInLiveSource bool            `json:"already_in_live_source,omitempty"`
	TestedOnChampion    string          `json:"tested_on_champion,omitempty"`
	Files               string          `json:"files,omitempty"`
	CommitSHA           string          `json:"commit_sha,omitempty"`
	CommitLoop          string          `json:"commit_loop,omitempty"`
	Note                string          `json:"note,omitempty"`
	Samples             int             `json:"samples"`
	Wins                int             `json:"wins"`
	Losses              int             `json:"losses"`
	Neutral             int             `json:"neutral,omitempty"`
	AvgScore            float64         `json:"avg_score"`
	BestScore           float64         `json:"best_score"`
	LastLoop            string          `json:"last_loop,omitempty"`
	LastIteration       int             `json:"last_iteration,omitempty"`
	LastExecution       string          `json:"last_execution,omitempty"`
	LastMLScore         float64         `json:"last_ml_score,omitempty"`
	BestMLScore         float64         `json:"best_ml_score,omitempty"`
	Direction           string          `json:"direction,omitempty"`
	Count               int             `json:"count,omitempty"`
	Examples            []MemoryExample `json:"examples,omitempty"`
}

// MemoryExample is one example source edit stored with a remembered technique.
type MemoryExample struct {
	File   string `json:"file"`
	Reason string `json:"reason,omitempty"`
	Old    string `json:"old,omitempty"`
	New    string `json:"new,omitempty"`
}

const (
	PlateauWarningRounds        = 3
	PlateauDeepRounds           = 6
	PlateauMechanismRepeatLimit = 3
	PlateauStaticOptionLimit    = 2
)

const (
	PlannerReadBudget     = 12
	EditorReadBudget      = 24
	DebugEditorReadBudget = 48
)

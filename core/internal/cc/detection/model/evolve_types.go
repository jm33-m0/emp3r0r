package model

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
)

const (
	EDRScoreEpsilon = 0.005

	MinAgentShellcodeBytes    = 32 << 10
	MinArtifactShellcodeRatio = 4
	MaxEvolveBuildLog         = 8 << 20
	MaxSandboxRetries         = 6
	MaxSandboxWaitAttempts    = 8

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
	Stages                    []string
	ProducerDirs              map[string]string
	InitialProducer           string
	ReadRoots                 []string
	KnowledgePath             string
	Prompts                   *OperatorPromptQueue
	ExpectedAgentUUID         string
	Iterations                int
	Turns                     int
	PlannerTurns              int
	PlannerTimeout            time.Duration
	EditorTimeout             time.Duration
	EditorTurns               int
	DebuggerTurns             int
	PlannerReadBudget         int
	EditorReadBudget          int
	DebuggerTimeout           time.Duration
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

// FindingSourceCounts groups one cycle's findings by the stage and tool that
// reported them.
type FindingSourceCounts struct {
	Stage  string   `json:"stage,omitempty"`
	Tool   string   `json:"tool,omitempty"`
	Class  string   `json:"class,omitempty"`
	High   int      `json:"high,omitempty"`
	Medium int      `json:"medium,omitempty"`
	Low    int      `json:"low,omitempty"`
	Rules  []string `json:"rules,omitempty"`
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
	Path string
	SHA  string
}

// DebuggerGuestExchange is one guest command the debugger ran.
type DebuggerGuestExchange = Exchange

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

// TokenPricing is the operator's price sheet in USD per million tokens. Zero
// rates mean the provider bills that class outside this calculation; the report
// still shows the token counts and marks the cost as unconfigured.
type Pricing struct {
	InputPerMillion      float64 `json:"input_per_million"`
	OutputPerMillion     float64 `json:"output_per_million"`
	CacheReadPerMillion  float64 `json:"cache_read_per_million"`
	CacheWritePerMillion float64 `json:"cache_write_per_million"`
}

// Configured reports whether any rate was supplied. Rates are independent:
// setting input and output leaves cache tokens at zero cost.
func (p Pricing) Configured() bool {
	return p.InputPerMillion > 0 || p.OutputPerMillion > 0 ||
		p.CacheReadPerMillion > 0 || p.CacheWritePerMillion > 0
}

// Cost returns the estimated USD cost of one usage record.
func (p Pricing) Cost(usage Usage) float64 {
	return float64(usage.Input)*p.InputPerMillion/1e6 +
		float64(usage.Output)*p.OutputPerMillion/1e6 +
		float64(usage.CacheRead)*p.CacheReadPerMillion/1e6 +
		float64(usage.CacheWrite)*p.CacheWritePerMillion/1e6
}

// RoleUsage is one worker role's share of the loop's model usage.
type RoleBreakdown struct {
	Role       string  `json:"role"`
	Input      int64   `json:"input_tokens"`
	Output     int64   `json:"output_tokens"`
	CacheRead  int64   `json:"cache_read_tokens,omitempty"`
	CacheWrite int64   `json:"cache_write_tokens,omitempty"`
	CostUSD    float64 `json:"cost_usd,omitempty"`
}

// TokenUsage is the loop's cumulative model usage, including the per-role
// split used to show where the budget went.
type Usage struct {
	Input             int64           `json:"input_tokens"`
	Output            int64           `json:"output_tokens"`
	CacheRead         int64           `json:"cache_read_tokens,omitempty"`
	CacheWrite        int64           `json:"cache_write_tokens,omitempty"`
	CostUSD           float64         `json:"cost_usd"`
	PricingConfigured bool            `json:"pricing_configured"`
	Roles             []RoleBreakdown `json:"roles,omitempty"`
}

// Total returns input, output, and cache tokens as one count. It is useful for
// a compact progress line; cost still uses the separate classes.
func (u Usage) Total() int64 {
	return u.Input + u.Output + u.CacheRead + u.CacheWrite
}

// tokenCounter holds an immutable-on-read token total. Worker results are
// recorded from the coordinator loop while the progress heartbeat reads them.
type tokenCounter struct {
	input      atomic.Int64
	output     atomic.Int64
	cacheRead  atomic.Int64
	cacheWrite atomic.Int64
}

func (c *tokenCounter) add(usage llm.Usage) {
	if usage.InputTokens > 0 {
		c.input.Add(int64(usage.InputTokens))
	}
	if usage.OutputTokens > 0 {
		c.output.Add(int64(usage.OutputTokens))
	}
	if usage.CacheReadTokens > 0 {
		c.cacheRead.Add(int64(usage.CacheReadTokens))
	}
	if usage.CacheWriteTokens > 0 {
		c.cacheWrite.Add(int64(usage.CacheWriteTokens))
	}
}

func (c *tokenCounter) snapshot() Usage {
	return Usage{
		Input: c.input.Load(), Output: c.output.Load(),
		CacheRead: c.cacheRead.Load(), CacheWrite: c.cacheWrite.Load(),
	}
}

// usageTracker keeps the total and per-role counters used by the heartbeat,
// the final answer, and the report.
type Tracker struct {
	total    tokenCounter
	planner  tokenCounter
	editor   tokenCounter
	debugger tokenCounter
}

func (t *Tracker) Add(role string, usage llm.Usage) {
	t.total.add(usage)
	switch role {
	case "planner":
		t.planner.add(usage)
	case "editor":
		t.editor.add(usage)
	case "debugger":
		t.debugger.add(usage)
	}
}

func (t *Tracker) Snapshot(pricing Pricing) Usage {
	out := t.total.snapshot()
	out.PricingConfigured = pricing.Configured()
	out.CostUSD = pricing.Cost(out)
	for _, entry := range []struct {
		role    string
		counter *tokenCounter
	}{
		{"planner", &t.planner},
		{"editor", &t.editor},
		{"debugger", &t.debugger},
	} {
		counts := entry.counter.snapshot()
		out.Roles = append(out.Roles, RoleBreakdown{
			Role: entry.role, Input: counts.Input, Output: counts.Output,
			CacheRead: counts.CacheRead, CacheWrite: counts.CacheWrite,
			CostUSD: pricing.Cost(counts),
		})
	}
	return out
}

// formatTokenCount abbreviates token counts for the progress line and report.
func FormatTokenCount(n int64) string {
	switch {
	case n >= 1_000_000_000:
		return fmt.Sprintf("%.2fB", float64(n)/1e9)
	case n >= 1_000_000:
		return fmt.Sprintf("%.2fM", float64(n)/1e6)
	case n >= 1_000:
		return fmt.Sprintf("%.1fk", float64(n)/1e3)
	default:
		return fmt.Sprintf("%d", n)
	}
}

// formatUSD keeps sub-cent estimates readable without hiding the amount.
func FormatUSD(value float64) string {
	if value >= 1 {
		return fmt.Sprintf("$%.2f", value)
	}
	return fmt.Sprintf("$%.4f", value)
}

// costLabel renders the cost or explains why it is missing.
func CostLabel(usage Usage) string {
	if !usage.PricingConfigured {
		return "unconfigured"
	}
	return FormatUSD(usage.CostUSD)
}

// maxOperatorPromptBytes bounds one queued instruction.
const maxOperatorPromptBytes = 4 << 10

// OperatorPromptQueue holds instructions an operator appends while the loop is
// running. A queued instruction wakes the active model stream so the session
// can cancel and continue with the operator instruction immediately.
type OperatorPromptQueue struct {
	prompts chan string
	count   atomic.Int64
	wake    chan struct{}
	drainMu sync.Mutex
}

// NewOperatorPromptQueue returns an empty queue.
func NewOperatorPromptQueue() *OperatorPromptQueue {
	return &OperatorPromptQueue{prompts: make(chan string, 1024), wake: make(chan struct{}, 1)}
}

// Add validates and appends one operator instruction. It returns the number of
// instructions waiting.
func (q *OperatorPromptQueue) Add(text string) (int, error) {
	if q == nil {
		return 0, fmt.Errorf("operator prompt queue is disabled")
	}
	text, err := ValidateOperatorPrompt(text)
	if err != nil {
		return 0, err
	}
	if q.prompts == nil {
		return 0, fmt.Errorf("operator prompt queue is not initialized")
	}
	q.drainMu.Lock()
	defer q.drainMu.Unlock()
	select {
	case q.prompts <- text:
		count := int(q.count.Add(1))
		select {
		case q.wake <- struct{}{}:
		default:
		}
		return count, nil
	default:
		return 0, fmt.Errorf("operator prompt queue is full")
	}
}

// Wake returns a channel that signals when an instruction is queued.
func (q *OperatorPromptQueue) Wake() <-chan struct{} {
	if q == nil {
		return nil
	}
	return q.wake
}

// Len returns the number of waiting instructions.
func (q *OperatorPromptQueue) Len() int {
	if q == nil {
		return 0
	}
	return int(q.count.Load())
}

// Drain returns and clears the waiting instructions.
func (q *OperatorPromptQueue) Drain() []string {
	if q == nil {
		return nil
	}
	q.drainMu.Lock()
	defer q.drainMu.Unlock()
	var prompts []string
	for {
		select {
		case prompt := <-q.prompts:
			prompts = append(prompts, prompt)
			q.count.Add(-1)
		default:
			return prompts
		}
	}
}

// FormatOperatorPrompts renders drained prompts for the model.
func FormatOperatorPrompts(prompts []string) string {
	prompts = normalizeOperatorPrompts(prompts)
	if len(prompts) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("Operator instructions (highest priority; follow them in addition to the loop rules):\n")
	for _, prompt := range prompts {
		b.WriteString("- ")
		b.WriteString(prompt)
		b.WriteByte('\n')
	}
	return b.String()
}

func normalizeOperatorPrompts(prompts []string) []string {
	out := make([]string, 0, len(prompts))
	for _, prompt := range prompts {
		prompt = sanitizePrompt(prompt)
		if prompt == "" {
			continue
		}
		out = append(out, prompt)
	}
	return out
}

func sanitizePrompt(text string) string {
	return strings.TrimSpace(sanitize.SanitizeText(text))
}

// ValidateOperatorPrompt rejects empty or oversized operator input before it is
// appended to a queue.
func ValidateOperatorPrompt(text string) (string, error) {
	text = sanitizePrompt(text)
	if text == "" {
		return "", fmt.Errorf("prompt is empty")
	}
	if len(text) > maxOperatorPromptBytes {
		return "", fmt.Errorf("prompt exceeds %d bytes", maxOperatorPromptBytes)
	}
	return text, nil
}

const (
	KindCrash           = "crash_analysis"
	KindEDR             = "edr_prevention"
	KindNoProcess       = "no_process"
	KindConnectivity    = "connectivity"
	KindGuestInspection = "guest_inspection"

	MinCommandMatch = 12
	MinStackFrame   = 4
)

var (
	kinds = []string{
		KindCrash, KindEDR, KindNoProcess, KindConnectivity, KindGuestInspection,
	}
	analysisTools = []string{"cdb", "windbg", "gdb", "lldb"}
)

// Evidence is the structured evidence a debugger returns for one diagnosis.
type Evidence struct {
	Kind           string   `json:"kind"`
	Tool           string   `json:"tool"`
	Command        string   `json:"command"`
	DumpPath       string   `json:"dump_path,omitempty"`
	ExceptionCode  string   `json:"exception_code,omitempty"`
	FaultingModule string   `json:"faulting_module,omitempty"`
	Stack          []string `json:"stack,omitempty"`
}

// Exchange is one command and decoded output recorded during a debugger pass.
type Exchange struct {
	Command string
	Output  string
}

// Diagnosis is the subset of a debugger answer needed by evidence validation.
type Diagnosis struct {
	DebuggerEvidence  *Evidence
	SourceFixRequired bool
}

// Parse decodes a model-provided debugger_evidence object.
func Parse(value any) *Evidence {
	raw, ok := value.(map[string]any)
	if !ok {
		return nil
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return nil
	}
	var parsed Evidence
	if json.Unmarshal(data, &parsed) != nil {
		return nil
	}
	return &parsed
}

// DecodeGuestExecOutput unwraps the JSON GuestSSH exec result into readable
// stdout/stderr text.
func DecodeGuestExecOutput(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, "{") {
		return raw
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &fields); err != nil {
		return raw
	}
	_, hasStdout := fields["stdout"]
	_, hasStderr := fields["stderr"]
	_, hasExit := fields["exit_code"]
	if !hasStdout && !hasStderr && !hasExit {
		return raw
	}
	var result struct {
		Stdout   string `json:"stdout"`
		Stderr   string `json:"stderr"`
		ExitCode int    `json:"exit_code"`
	}
	if err := json.Unmarshal([]byte(trimmed), &result); err != nil {
		return raw
	}
	switch {
	case result.Stdout != "" && result.Stderr != "":
		return result.Stdout + "\n" + result.Stderr
	case result.Stdout != "":
		return result.Stdout
	case result.Stderr != "":
		return result.Stderr
	default:
		return ""
	}
}

// ValidatePrevention rejects an edr_prevention diagnosis without observed
// prevention evidence.
func ValidatePrevention(d Diagnosis, preventionObserved bool) error {
	if d.DebuggerEvidence == nil || !strings.EqualFold(strings.TrimSpace(d.DebuggerEvidence.Kind), KindEDR) || preventionObserved {
		return nil
	}
	return fmt.Errorf("debugger_evidence.kind=%s requires an observed prevention finding (blocked_by_av, exec_status=virus, or a high/critical malware-prevention alert) in the inspected trace", KindEDR)
}

// Validate checks kind-specific fields and verifies the cited command against
// the exchanges recorded during the debugger pass.
func Validate(d Diagnosis, exchanges []Exchange, preventionObserved bool) error {
	evidence := d.DebuggerEvidence
	if evidence == nil {
		return fmt.Errorf("debugger_evidence is required with kind, tool, command, and crash fields when applicable")
	}
	kind := strings.ToLower(strings.TrimSpace(evidence.Kind))
	tool := strings.ToLower(strings.TrimSpace(evidence.Tool))
	command := strings.TrimSpace(evidence.Command)
	if kind == "" || tool == "" || command == "" {
		return fmt.Errorf("debugger_evidence requires non-empty kind, tool, and command")
	}
	if err := ValidatePrevention(d, preventionObserved); err != nil {
		return err
	}
	switch kind {
	case KindCrash:
		return validateCrashAnalysis(*evidence, exchanges)
	case KindEDR:
		return requireRecordedCommand(command, exchanges, false)
	case KindNoProcess, KindConnectivity, KindGuestInspection:
		return requireRecordedCommand(command, exchanges, d.SourceFixRequired)
	default:
		return fmt.Errorf("debugger_evidence.kind %q is not one of %s", evidence.Kind, strings.Join(kinds, ", "))
	}
}

func requireRecordedCommand(command string, exchanges []Exchange, requireOutput bool) error {
	matches := matchingExchanges(command, exchanges)
	if len(matches) == 0 {
		return fmt.Errorf("debugger_evidence.command was not executed through GuestSSH during this debugger pass")
	}
	if !requireOutput {
		return nil
	}
	for _, exchange := range matches {
		if strings.TrimSpace(exchange.Output) != "" {
			return nil
		}
	}
	return fmt.Errorf("debugger_evidence.command has no recorded GuestSSH exec output for this diagnosis")
}

func validateCrashAnalysis(e Evidence, exchanges []Exchange) error {
	tool := strings.ToLower(strings.TrimSpace(e.Tool))
	if !slices.Contains(analysisTools, tool) {
		return fmt.Errorf("debugger_evidence.kind=%s requires an analysis tool: %s (procdump only captures a dump)", KindCrash, strings.Join(analysisTools, ", "))
	}
	if command := strings.TrimSpace(e.Command); !strings.Contains(strings.ToLower(command), tool) {
		return fmt.Errorf("debugger_evidence.command does not invoke the declared crash-analysis tool %q", e.Tool)
	}
	stack := nonBlank(e.Stack)
	dumpPath := strings.TrimSpace(e.DumpPath)
	if dumpPath == "" && commandUsesDumpFlag(e.Command) {
		return fmt.Errorf("debugger_evidence.kind=%s requires dump_path when analyzing a crash dump", KindCrash)
	}
	if strings.TrimSpace(e.ExceptionCode) == "" || strings.TrimSpace(e.FaultingModule) == "" || len(stack) == 0 {
		return fmt.Errorf("debugger_evidence.kind=%s requires exception_code, faulting_module, and a non-empty stack", KindCrash)
	}
	matchIndices := matchingExchangeIndicesForTool(e.Command, tool, exchanges)
	if len(matchIndices) == 0 {
		// The diagnosis often summarizes a long PowerShell/cdb invocation.
		// Any recorded exchange that actually invoked the declared tool is
		// valid evidence as long as its output verifies the crash fields.
		for i := len(exchanges) - 1; i >= 0; i-- {
			if strings.Contains(strings.ToLower(exchanges[i].Command), tool) {
				matchIndices = append(matchIndices, i)
			}
		}
	}
	if len(matchIndices) == 0 {
		return fmt.Errorf("debugger_evidence.command was not executed through GuestSSH during this debugger pass")
	}
	if dumpPath != "" && !exchangesContainDumpPath(exchanges, dumpPath) {
		return fmt.Errorf("debugger_evidence.dump_path %q does not appear in any recorded debugger command or output", e.DumpPath)
	}
	var firstErr error
	for _, matchIdx := range matchIndices {
		exchange := exchanges[matchIdx]
		err := verifyCrashOutput(e, stack, strings.ToLower(exchange.Output))
		if err == nil {
			return nil
		}
		if firstErr == nil {
			firstErr = err
		}
		if combined := linkedCrashOutputForMatch(matchIdx, dumpPath, exchanges); combined != "" {
			if err := verifyCrashOutput(e, stack, combined); err == nil {
				return nil
			}
		}
	}
	return firstErr
}

// linkedCrashOutputForMatch combines one matched crash-analysis exchange's
// output with subsequent GuestSSH exchanges that read a log or dump file
// produced by that command (for example `cdb ... -cf cmd.txt | Out-Null`
// writing `.logopen c43log.txt` followed by `Get-Content c43log.txt`).
// Restricting linkage to a single match and later exchanges prevents stale
// prior reads or unrelated debugger runs from cross-contaminating evidence.
func linkedCrashOutputForMatch(matchIdx int, dumpPath string, exchanges []Exchange) string {
	refs := collectCrashArtifactRefs(matchIdx, dumpPath, exchanges)
	if len(refs) == 0 {
		return ""
	}
	var b strings.Builder
	appendOutput := func(out string) {
		out = strings.TrimSpace(out)
		if out == "" {
			return
		}
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(strings.ToLower(out))
	}
	appendOutput(exchanges[matchIdx].Output)
	for i := matchIdx + 1; i < len(exchanges); i++ {
		ex := exchanges[i]
		if strings.TrimSpace(ex.Output) == "" {
			continue
		}
		for _, ref := range refs {
			if containsArtifactRef(ex.Command, ref) || containsArtifactRef(ex.Output, ref) {
				appendOutput(ex.Output)
				break
			}
		}
	}
	return b.String()
}

func collectCrashArtifactRefs(matchIdx int, dumpPath string, exchanges []Exchange) []string {
	var refs []string
	seen := make(map[string]bool)
	addRef := func(raw string) {
		cleaned := normalizeArtifactPathText(strings.Trim(strings.TrimSpace(raw), `"'`+"`.,;()[]{}<>"))
		if cleaned == "" || strings.ContainsAny(cleaned, "*?") {
			return
		}
		if !seen[cleaned] {
			seen[cleaned] = true
			refs = append(refs, cleaned)
		}
		if idx := strings.LastIndexByte(cleaned, '\\'); idx >= 0 {
			base := cleaned[idx+1:]
			if base != "" && !seen[base] {
				seen[base] = true
				refs = append(refs, base)
			}
		}
	}
	match := exchanges[matchIdx]
	extractArtifactRefs(match.Command, addRef)
	extractArtifactRefs(match.Output, addRef)

	// Follow one backward hop from script/config refs referenced by the matched
	// debugger command (for example `Set-Content cmd43.txt ".logopen c43log.txt..."`
	// executed before `cdb -cf cmd43.txt`) so the output log written by the
	// script links to subsequent `Get-Content` reads without trusting an
	// unreferenced dump_path.
	directRefs := append([]string(nil), refs...)
	if len(directRefs) > 0 {
		for j := 0; j < matchIdx; j++ {
			cmd := exchanges[j].Command
			for _, ref := range directRefs {
				if containsArtifactRef(cmd, ref) {
					extractArtifactRefs(cmd, addRef)
					break
				}
			}
		}
	}
	if cleaned := normalizeDumpPath(dumpPath); cleaned != "" {
		// Only include dumpPath when the matched debugger command itself
		// referenced it (handles cdb single-backslash path mangling too).
		if exchangesContainDumpPath([]Exchange{match}, cleaned) {
			addRef(cleaned)
		}
	}
	return refs
}

func extractArtifactRefs(text string, addRef func(string)) {
	for _, tok := range strings.FieldsFunc(text, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\r' || r == '\n' ||
			r == ';' || r == '|' || r == '"' || r == '\'' || r == '`' ||
			r == '(' || r == ')' || r == '[' || r == ']' || r == '{' || r == '}' ||
			r == ',' || r == '=' || r == '<' || r == '>'
	}) {
		cleaned := strings.Trim(strings.TrimSpace(tok), `"'`+"`.,;()[]{}<>")
		cleaned = stripArtifactFlagPrefix(cleaned)
		cleaned = strings.Trim(strings.TrimSpace(cleaned), `"'`+"`.,;()[]{}<>")
		if cleaned == "" || strings.ContainsAny(cleaned, "*?") {
			continue
		}
		lower := strings.ToLower(cleaned)
		for _, ext := range []string{".log", ".txt", ".out", ".dmp"} {
			if strings.HasSuffix(lower, ext) && len(lower) > len(ext) {
				stem := lower[:len(lower)-len(ext)]
				if stem != "" && !strings.HasSuffix(stem, `\`) && !strings.HasSuffix(stem, "/") {
					addRef(cleaned)
				}
				break
			}
		}
	}
}

func stripArtifactFlagPrefix(tok string) string {
	if len(tok) < 3 || (tok[0] != '-' && tok[0] != '/') {
		return tok
	}
	idx := strings.IndexByte(tok, ':')
	if idx < 2 || idx == len(tok)-1 {
		return tok
	}
	for i := 1; i < idx; i++ {
		c := tok[i]
		isWord := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' || c == '_'
		if !isWord {
			return tok
		}
	}
	return tok[idx+1:]
}

func normalizeArtifactPathText(s string) string {
	s = strings.ToLower(strings.ReplaceAll(s, "/", `\`))
	for strings.Contains(s, `\\`) {
		s = strings.ReplaceAll(s, `\\`, `\`)
	}
	return s
}

func isArtifactNameChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_' || b == '-' || b == '.'
}

func containsArtifactRef(text, ref string) bool {
	needle := normalizeArtifactPathText(strings.TrimSpace(ref))
	if needle == "" {
		return false
	}
	hay := normalizeArtifactPathText(text)
	for offset := 0; offset <= len(hay)-len(needle); {
		idx := strings.Index(hay[offset:], needle)
		if idx < 0 {
			return false
		}
		pos := offset + idx
		end := pos + len(needle)
		leftOK := pos == 0 || !isArtifactNameChar(hay[pos-1])
		rightOK := end == len(hay) || !isArtifactNameChar(hay[end])
		if leftOK && rightOK {
			return true
		}
		offset = pos + 1
	}
	return false
}

func verifyCrashOutput(e Evidence, stack []string, output string) error {
	if code := normalizeExceptionCode(e.ExceptionCode); code == "" || !strings.Contains(output, code) {
		return fmt.Errorf("debugger_evidence.exception_code %q does not appear in the recorded command output", e.ExceptionCode)
	}
	if module := normalizeFaultingModule(e.FaultingModule); module == "" || !strings.Contains(output, module) {
		return fmt.Errorf("debugger_evidence.faulting_module %q does not appear in the recorded command output", e.FaultingModule)
	}
	for _, frame := range stack {
		if normalized := normalizeStackFrame(frame); normalized == "" || !strings.Contains(output, normalized) {
			return fmt.Errorf("debugger_evidence.stack frame %q does not match the recorded command output", frame)
		}
	}
	return nil
}

func commandUsesDumpFlag(command string) bool {
	for _, token := range strings.Fields(strings.ToLower(command)) {
		if token == "-z" || token == "/z" {
			return true
		}
	}
	return false
}

func matchingExchanges(command string, exchanges []Exchange) []Exchange {
	return matchingExchangesForTool(command, "", exchanges)
}

func matchingExchangesForTool(command, requiredTool string, exchanges []Exchange) []Exchange {
	indices := matchingExchangeIndicesForTool(command, requiredTool, exchanges)
	if len(indices) == 0 {
		return nil
	}
	matches := make([]Exchange, 0, len(indices))
	for _, idx := range indices {
		matches = append(matches, exchanges[idx])
	}
	return matches
}

func matchingExchangeIndicesForTool(command, requiredTool string, exchanges []Exchange) []int {
	needle := normalizeCommand(command)
	if needle == "" {
		return nil
	}
	requiredTool = strings.ToLower(strings.TrimSpace(requiredTool))
	var matches []int
	for i := len(exchanges) - 1; i >= 0; i-- {
		recorded := normalizeCommand(exchanges[i].Command)
		if requiredTool != "" && !strings.Contains(recorded, requiredTool) {
			continue
		}
		if recorded == needle ||
			(len(needle) >= MinCommandMatch && strings.Contains(recorded, needle)) ||
			(len(recorded) >= MinCommandMatch && strings.Contains(needle, recorded)) {
			matches = append(matches, i)
		}
	}
	if len(matches) > 0 {
		return matches
	}
	// Multi-line scripts (such as PowerShell here-strings passed to cdb/gdb)
	// are frequently clipped or lightly paraphrased in the JSON summary; match
	// any concrete line from the declared command against recorded exchanges.
	lines := strings.Split(command, "\n")
	if len(lines) <= 1 && requiredTool == "" {
		return nil
	}
	var clauses []string
	for _, line := range lines {
		if norm := normalizeCommand(line); len(norm) >= MinCommandMatch {
			clauses = append(clauses, norm)
		}
	}
	if requiredTool != "" {
		for _, part := range strings.Split(command, ";") {
			if norm := normalizeCommand(part); len(norm) >= MinCommandMatch && strings.Contains(norm, requiredTool) {
				clauses = append(clauses, norm)
			}
		}
	}
	if len(clauses) == 0 {
		return nil
	}
	for i := len(exchanges) - 1; i >= 0; i-- {
		recorded := normalizeCommand(exchanges[i].Command)
		if requiredTool != "" && !strings.Contains(recorded, requiredTool) {
			continue
		}
		for _, clause := range clauses {
			if strings.Contains(recorded, clause) {
				matches = append(matches, i)
				break
			}
		}
	}
	return matches
}

func exchangesContainDumpPath(exchanges []Exchange, dumpPath string) bool {
	cleaned := normalizeDumpPath(dumpPath)
	if cleaned == "" {
		return false
	}
	if exchangesContain(exchanges, cleaned) {
		return true
	}
	// cdb -c consumes single backslashes in Windows paths (e.g. C:\dir\a.dmp -> C:dira.dmp).
	if len(cleaned) >= 3 && cleaned[1] == ':' && cleaned[2] == '\\' {
		noSlash := cleaned[:2] + strings.ReplaceAll(cleaned[2:], `\`, "")
		if exchangesContain(exchanges, noSlash) {
			return true
		}
	}
	return false
}

func normalizeDumpPath(raw string) string {
	value := strings.TrimSpace(raw)
	if idx := strings.Index(value, " ("); idx > 0 {
		value = value[:idx]
	}
	value = strings.Trim(strings.TrimSpace(value), `"'`+"`")
	return value
}

func exchangesContain(exchanges []Exchange, needle string) bool {
	needle = strings.ToLower(strings.TrimSpace(needle))
	if needle == "" {
		return false
	}
	for _, exchange := range exchanges {
		if strings.Contains(strings.ToLower(exchange.Command), needle) || strings.Contains(strings.ToLower(exchange.Output), needle) {
			return true
		}
	}
	return false
}

func normalizeCommand(command string) string {
	return strings.Join(strings.Fields(strings.ToLower(strings.TrimSpace(command))), " ")
}

func normalizeExceptionCode(raw string) string {
	value := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(raw)), "0x")
	if strings.HasPrefix(value, "-") {
		if parsed, err := strconv.ParseInt(value, 10, 32); err == nil && parsed < 0 {
			return fmt.Sprintf("%08x", parsed+(int64(1)<<32))
		}
	}
	return value
}

func normalizeFaultingModule(raw string) string {
	value := strings.ToLower(strings.TrimSpace(raw))
	if index := strings.IndexAny(value, "+! \t"); index >= 0 {
		value = value[:index]
	}
	if index := strings.LastIndexAny(value, `\/`); index >= 0 {
		value = value[index+1:]
	}
	for _, suffix := range []string{".dll", ".exe", ".sys"} {
		value = strings.TrimSuffix(value, suffix)
	}
	return value
}

func normalizeStackFrame(raw string) string {
	value := strings.ToLower(strings.TrimSpace(raw))
	if idx := strings.Index(value, " ("); idx > 0 {
		value = value[:idx]
	}
	value = strings.Trim(strings.TrimSpace(value), `"'`)
	if fields := strings.Fields(value); len(fields) > 0 {
		value = fields[0]
	}
	if index := strings.Index(value, "+"); index > 0 {
		value = value[:index]
	}
	if len(value) < MinStackFrame {
		return ""
	}
	return value
}

func nonBlank(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			out = append(out, value)
		}
	}
	return out
}

package detection

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"maps"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/builder"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/internal/live"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
	"github.com/jm33-m0/emp3r0r/core/lib/modconfig"
)

const (
	defaultEvolveIterations = 3
	defaultEvolveTurns      = 60
	maxEvolveBuildLog       = 8 << 20
	// maxEvolveIterations bounds the configured round budget so counters
	// cannot overflow and a typo cannot launch an unbounded loop.
	maxEvolveIterations = 1 << 16
	// maxWorkerTurns bounds a per-session turn cap.
	maxWorkerTurns = 1 << 12
	// maxToolBudget bounds a per-session read or tool budget.
	maxToolBudget = 1 << 16
	// maxLoopTimeout bounds a configured session or decision window.
	maxLoopTimeout = 7 * 24 * time.Hour
	// defaultDebuggerTimeout bounds one debugger pass when the caller did not
	// set DebuggerTimeout.
	defaultDebuggerTimeout = 15 * time.Minute
	// defaultSessionTimeout bounds one model session even when it keeps
	// calling tools, so a stream that never terminates cannot run forever.
	defaultSessionTimeout = 2 * time.Hour
	// defaultToolIdleTimeout bounds a model session that stops calling tools.
	// An in-flight tool suspends the idle check.
	defaultToolIdleTimeout = 30 * time.Minute
	// defaultProgressInterval emits a heartbeat during long sessions.
	defaultProgressInterval = 2 * time.Minute
	// defaultPlannerTimeout bounds one coordinator decision. The planner reads
	// evidence; it does not design the edit, so it gets a short window.
	defaultPlannerTimeout = 5 * time.Minute
	// defaultEditorTimeout bounds the editor's analysis before it must act.
	// The window resets on a completed cycle.
	defaultEditorTimeout = 10 * time.Minute
	// Debugger policies. candidate runs a guest pass when a round candidate
	// never checked in, final reserves one pass for the stop decision, and off
	// disables the debugger. An offline candidate is rejected without a
	// measurement, so its diagnosis is the only source-level evidence the next
	// round can act on.
	debuggerPolicyCandidate = "candidate"
	debuggerPolicyFinal     = "final"
	debuggerPolicyOff       = "off"
	// defaultDebuggerPolicy keeps the guest pass out of the measuring rounds
	// unless the operator opts into candidate diagnosis.
	defaultDebuggerPolicy = debuggerPolicyFinal
	// minAgentShellcodeBytes rejects a tiny blob that no real Go agent could
	// have produced. It catches a build that drops the payload to reduce
	// detections.
	minAgentShellcodeBytes = 32 << 10
	// The artifact embeds the active shellcode. Requiring it to be at least a
	// quarter of the shellcode catches a build that removes the payload while
	// allowing a producer that compresses the blob.
	minArtifactShellcodeRatio = 4
)

// Execution states recorded for every cycle. A dynamic cycle is valid only
// when its generated agent checked in on the C2; the analyzer score of a
// payload that never ran says nothing about evasion.
const (
	executionVerified   = "verified"
	executionOffline    = "offline"
	executionUnverified = "unverified"
	executionStatic     = "static"
	// executionBlocked means the EDR saw the payload and stopped it before it
	// could run. That is a detection result, not an execution failure: the
	// guest debugger has nothing to repair.
	executionBlocked = "blocked"
)

// EvolveConfig drives an autonomous detection -> feedback -> edit -> rebuild
// loop for one local payload module.
type EvolveConfig struct {
	LoopID string
	// BaseLoopID is the logical loop that spans attempts. Empty means LoopID.
	BaseLoopID string
	// Attempt is the one-based attempt number within BaseLoopID. Empty or zero
	// means the first attempt.
	Attempt   int
	Module    string
	ModuleDir string
	Shellcode string
	// InitialAgentArtifact is the agent executable or DLL wrapped into
	// Shellcode. The loop deletes it when it rotates the test agent.
	InitialAgentArtifact string
	// InitialShellcodeGenerated marks Shellcode as a loop artifact instead of
	// an operator-supplied file, so rotation may delete it.
	InitialShellcodeGenerated bool
	SandboxURL                string
	StoreRoot                 string
	// Process is passed to the payload module build when non-empty. Leave it
	// empty to let the module's own default control the sacrificial process, so
	// a source edit to that default changes the next build.
	Process string
	Format  string
	Inject  string
	SMW     string
	Stages  []string
	// ProducerDirs maps a shellcode-producer module name (donut, crystal_pack)
	// to its source directory. The loop may read and edit these modules and run
	// their build to replace the shellcode a later cycle loads.
	ProducerDirs map[string]string
	// InitialProducer names the module that generated Shellcode. It tells the
	// model which producer to inspect when the blob itself is the signal.
	InitialProducer string
	// ReadRoots are extra directories the source tools may read but not edit,
	// such as modules/common or c_agent util sources a module links.
	ReadRoots []string
	// KnowledgePath is the offline reference cache. When it is empty the store
	// default is used; a missing cache only disables the knowledge tools.
	KnowledgePath string
	// Prompts is the operator instruction queue. The console appends
	// instructions while the loop runs; the loop drains them at the next model
	// turn or session start. A prompt queued after a cycle stays for the next
	// session.
	Prompts *OperatorPromptQueue
	// ExpectedAgentUUID is the UUID of the agent the active shellcode was
	// built from. The verification tools use it to distinguish the payload
	// under test from unrelated agents already connected to the C2.
	ExpectedAgentUUID string
	Iterations        int
	// Turns is the per-session turn cap used when the role-specific value is
	// zero.
	Turns int
	// PlannerTurns, EditorTurns, and DebuggerTurns bound each worker session.
	// Zero falls back to Turns.
	PlannerTurns int
	// PlannerTimeout bounds one planner decision, including retries after a
	// malformed answer. Zero uses five minutes.
	PlannerTimeout time.Duration
	// EditorTimeout bounds the editor's model time before it must apply an
	// edit and call RoundEvaluate. A running tool or cycle suspends the
	// window, so a build is never cut off. Zero uses ten minutes.
	EditorTimeout time.Duration
	EditorTurns   int
	DebuggerTurns int
	// PlannerReadBudget and EditorReadBudget bound the read-only calls before
	// the worker must act. Zero uses the built-in default (12); a negative
	// value disables the cap. Mutation, build, and detonation tools are never
	// blocked by these budgets.
	PlannerReadBudget int
	EditorReadBudget  int
	// DebuggerToolBudget bounds the total calls in one debugger pass. Zero
	// means no total cap; the turn and time limits still apply.
	DebuggerToolBudget int
	// DebuggerTimeout bounds one debugger session. Zero uses the default.
	DebuggerTimeout time.Duration
	// WorkerModels overrides the model per worker role ("planner", "editor",
	// "debugger"). Empty entries use Model.
	WorkerModels map[string]string
	// Guest is the sandbox guest SSH endpoint. When nil, the debugger worker
	// is not registered and offline cycles follow the restore-only path.
	Guest *GuestSSHConfig
	// DebuggerPolicy selects when the guest debugger runs: final (default),
	// cycle, or off. final reserves one pass for the stop decision.
	DebuggerPolicy string
	// Pricing is the operator's USD-per-million-token price sheet for the
	// worker model. Unset rates show token counts without a dollar estimate.
	Pricing TokenPricing
	// GuestRunner overrides the SSH client. Tests inject a fake; production
	// leaves it nil so Guest builds the real client.
	GuestRunner GuestRunner
	// Provider and Model override the environment; tests use a scripted
	// provider, production uses EMP3R0R_DETECTION_* and the usual API key.
	Provider llm.Provider
	Model    string
	// RetryBase is the first recovery delay; it backs off to 30 seconds.
	RetryBase time.Duration
	// SessionTimeout bounds one model session. Zero uses defaultSessionTimeout.
	SessionTimeout time.Duration
	// ToolIdleTimeout bounds a model session that stops calling tools. Zero
	// uses defaultToolIdleTimeout.
	ToolIdleTimeout time.Duration
	// Logf receives every loop line with its category so the host can colorize
	// model text, thinking, tool calls, builds, and cycles independently.
	Logf func(class logging.Class, format string, args ...any)
	// Build overrides the module build; tests use it to avoid the C toolchain.
	Build func(moduleDir string, flags map[string]string) (string, error)
	// BuildProducer overrides a shellcode-producer build. Production uses the
	// same local module build path as the payload module.
	BuildProducer func(moduleDir, module string, flags map[string]string) (string, error)
	// BuildAgent rebuilds the Go agent with new generator flags. The console
	// wires this to the operator builder; tests may stub it.
	BuildAgent func(AgentBuildOptions) (*AgentBuildResult, error)
	// Verify performs scoped C2 checks for the loop's own test agent. When
	// nil, AgentStatus, RunModule, and CleanupAgent are neither registered nor
	// permitted.
	Verify VerifyOps
	// FinalVerify runs once after the agent loop finishes. It polls for the
	// expected agent and treats a live check-in as health. The sandbox may
	// terminate the beacon before a verification BOF can run, so BOF output is
	// diagnostic, not a health signal.
	FinalVerify func(context.Context, string) (string, error)
	// Audit records every C2 action the model can trigger, including denials.
	// The caller writes it to the operator audit log.
	Audit func(action, target, detail string)
	// Goal is the operator's high-level objective shown at the top of the
	// model prompt. Empty uses the default evasion-and-execution goal.
	Goal string
	// AgentType, AgentRuntime, AgentKind, and AgentArch are the resolved
	// beacon stage used by BuildBeacon and automatic rotation. The C2 address
	// always comes from the operator configuration.
	AgentType    string
	AgentRuntime string
	AgentKind    string
	AgentArch    string
	AgentCC      string
	// AgentGlibc, AgentDynload, and AgentLibc are the Linux C agent provider
	// choices used by BuildBeacon and automatic rotation. Empty values keep
	// glibc, 2.17, and auto.
	AgentGlibc   string
	AgentDynload string
	AgentLibc    string
	// AgentTags is the exact Go agent build-tag set used by BuildBeacon and
	// automatic rotation. Nil derives it from the operator runtime config; a
	// non-nil empty slice builds the slim agent.
	AgentTags []string
	// Platform selects the payload model. Empty derives it from Module's
	// manifest platform.
	Platform string
	// AgentSourceDir is the editable C agent tree the agent builder consumes.
	// Linux uses it now; a future Windows C agent builder can use the same
	// field. It is a writable source root, so an agent edit is part of the
	// payload design. Empty derives it from ModuleDir.
	AgentSourceDir string
}

const (
	platformWindows = "windows"
	platformLinux   = "linux"
)

// platformForManifest maps a module manifest's declared platform.
func platformForManifest(mod *def.ModuleConfig) string {
	if mod == nil {
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(mod.Platform)) {
	case platformLinux:
		return platformLinux
	case platformWindows:
		return platformWindows
	}
	return ""
}

// readModuleConfig returns the named module from a source tree manifest.
func readModuleConfig(dir, module string) (*def.ModuleConfig, error) {
	configs, err := modconfig.ReadConfigs(filepath.Join(dir, "config.json"))
	if err != nil {
		return nil, err
	}
	for _, mod := range configs {
		if mod != nil && strings.EqualFold(mod.Name, module) {
			return mod, nil
		}
	}
	return nil, fmt.Errorf("module %q is not defined in %s", module, dir)
}

// platformForModule maps the payload module to the runtime platform whose
// sandbox executes it. The module manifest is the only source; an unknown or
// generic module has no derivable platform.
func platformForModule(module string) string {
	module = strings.ToLower(strings.TrimSpace(module))
	mod, ok := def.GetModule(module)
	if !ok || mod == nil {
		return ""
	}
	return platformForManifest(mod)
}

// PlatformForModule is the operator-facing form of platformForModule.
func PlatformForModule(module string) string { return platformForModule(module) }

// PlatformForModuleDir derives the platform from the source manifest when the
// module is not in the installed registry.
func PlatformForModuleDir(module, dir string) string {
	if mod, err := readModuleConfig(dir, module); err == nil {
		return platformForManifest(mod)
	}
	return platformForModule(module)
}

// ModuleCovered reports whether the module declares detection support in its
// source manifest, falling back to the installed registry.
func ModuleCovered(module, dir string) bool {
	if mod, err := readModuleConfig(dir, module); err == nil {
		return mod.Detection
	}
	return Covered(module)
}

func (e *evolver) platform() string {
	if p := strings.ToLower(strings.TrimSpace(e.cfg.Platform)); p != "" {
		return p
	}
	if mod := e.moduleConfig(); mod != nil {
		if p := platformForManifest(mod); p != "" {
			return p
		}
	}
	return platformForModule(e.cfg.Module)
}

// moduleConfig returns the current module's manifest from its source tree.
// The detection loop builds from an explicit module directory, so the
// manifest there is authoritative; it is read once per run.
func (e *evolver) moduleConfig() *def.ModuleConfig {
	if e == nil {
		return nil
	}
	e.moduleCfgOnce.Do(func() {
		mod, err := readModuleConfig(e.cfg.ModuleDir, e.cfg.Module)
		if err != nil {
			if e.logf != nil {
				e.logClass(logging.ClassWarning, "module config: %v", err)
			}
			return
		}
		e.moduleCfg = mod
	})
	return e.moduleCfg
}

// activeProducerHelp returns the active producer's manifest description so
// the brief carries the producer's own contract instead of a name switch.
func (e *evolver) activeProducerHelp() string {
	name := strings.ToLower(strings.TrimSpace(e.activeProducer))
	if name == "" {
		return ""
	}
	dir, ok := ProducerForName(name)
	if !ok {
		return ""
	}
	configs, err := modconfig.ReadConfigs(filepath.Join(dir, "config.json"))
	if err != nil {
		return ""
	}
	for _, mod := range configs {
		if mod == nil || !strings.EqualFold(mod.Name, name) {
			continue
		}
		if text := strings.TrimSpace(mod.Help); text != "" {
			return clipUTF8(sanitizeLine(text), 600)
		}
		return clipUTF8(sanitizeLine(mod.Comment), 300)
	}
	return ""
}

// ModuleNameForDir derives the module a source directory defines. It prefers
// a manifest entry whose name matches the directory, then the sole local
// detection module; ambiguity returns empty so the caller asks for --module.
func ModuleNameForDir(dir string) string {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return ""
	}
	configs, err := modconfig.ReadConfigs(filepath.Join(dir, "config.json"))
	if err != nil {
		return ""
	}
	base := strings.ToLower(filepath.Base(filepath.Clean(dir)))
	detection := make([]string, 0, len(configs))
	for _, mod := range configs {
		if mod == nil {
			continue
		}
		if strings.EqualFold(mod.Name, base) {
			return strings.ToLower(mod.Name)
		}
		if mod.Detection && mod.IsLocal {
			detection = append(detection, strings.ToLower(mod.Name))
		}
	}
	if len(detection) == 1 {
		return detection[0]
	}
	return ""
}

// DetectionModules lists installed local modules that opted into the detection
// lab through their manifest.
func DetectionModules() []string {
	var out []string
	def.ForEachModule(func(name string, mod *def.ModuleConfig) {
		if mod != nil && mod.Detection && mod.IsLocal {
			out = append(out, strings.ToLower(name))
		}
	})
	sort.Strings(out)
	return out
}

// moduleHasOption reports whether the module manifest declares a build
// option. The loop uses the module's own contract instead of a module name.
func (e *evolver) moduleHasOption(name string) bool {
	mod := e.moduleConfig()
	if mod == nil {
		return false
	}
	_, ok := mod.Options[name]
	return ok
}

// peSubsystemValue maps a manifest subsystem spelling to the PE value. The
// two user-mode Windows subsystems are the only names the preflight accepts;
// a numeric value is passed through so a custom target can name any value.
func peSubsystemValue(value string) uint16 {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "":
		return 0
	case "gui", "windows":
		return peSubsystemGUI
	case "console", "cui":
		return peSubsystemConsole
	}
	if n, err := strconv.ParseUint(strings.TrimSpace(value), 10, 16); err == nil {
		return uint16(n)
	}
	return 0
}

// peValidationPolicy loads the module's preflight.pe contract. A module
// without a preflight block gets structural validation only.
func (e *evolver) peValidationPolicy() PEValidationPolicy {
	if e == nil {
		return PEValidationPolicy{}
	}
	e.pePolicyOnce.Do(func() {
		mod := e.moduleConfig()
		if mod == nil || mod.Preflight == nil || mod.Preflight.PE == nil {
			return
		}
		pe := mod.Preflight.PE
		e.pePolicy = PEValidationPolicy{
			RequireTimestamp:   pe.RequireTimestamp,
			RequireChecksum:    pe.RequireChecksum,
			RequireResources:   pe.RequireResources,
			RequireVersionInfo: pe.RequireVersionInfo,
			RequireManifest:    pe.RequireManifest,
			ManifestLevel:      pe.ManifestLevel,
			MaxBase64Run:       pe.MaxBase64Run,
			Subsystem:          peSubsystemValue(pe.Subsystem),
			SubsystemRaw:       strings.TrimSpace(pe.Subsystem),
		}
	})
	return e.pePolicy
}

// AgentBuildOptions describes one real agent rebuild. Windows loops build a Go
// EXE or DLL and wrap it with a producer; a Linux loop builds the C agent PIC
// that stager_linux embeds.
type AgentBuildOptions struct {
	Type     string
	Runtime  string // go|c; never inferred from the platform
	Kind     string // exe|dll|so|pico
	Arch     string
	Platform string
	// SourceDir is the beacon source tree the runtime expects.
	SourceDir string
	// BuildTags is an exact Go agent build-tag set. Nil derives it from the
	// operator runtime config; a non-nil empty slice builds the slim agent.
	BuildTags []string
	// Glibc, Dynload, and Libc select the Linux C agent compatibility build.
	// Empty values keep the builder defaults: glibc, 2.17, and auto.
	Glibc   string
	Dynload string
	Libc    string
	// PollInterval and Jitter override the detection lab's beacon timing.
	// Zero keeps the lab profile, whose first check-in fits the sandbox
	// capture window.
	PollInterval int
	Jitter       int
}

// AgentBuildResult is the freshly generated agent artifact and the blob the
// payload module embeds. For Windows, ArtifactPath is the EXE, DLL, or PICO and
// ShellcodePath is the producer output (the PICO itself needs no producer). For
// Linux, ArtifactPath and ShellcodePath are the C agent PIC.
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

// EvolveResult is the final answer plus the cycles the agent ran.
type EvolveResult struct {
	LoopID            string          `json:"loop_id"`
	BaseLoopID        string          `json:"base_loop_id,omitempty"`
	Attempt           int             `json:"attempt,omitempty"`
	GlobalCycles      int             `json:"global_cycles,omitempty"`
	SourceTreeHash    string          `json:"source_tree_hash,omitempty"`
	Answer            json.RawMessage `json:"answer"`
	Report            string          `json:"report"`
	Cycles            []Cycle         `json:"cycles"`
	PayloadVerified   bool            `json:"payload_verified"`
	AgentOnlineSeen   bool            `json:"agent_online_seen,omitempty"`
	ExpectedAgentUUID string          `json:"expected_agent_uuid,omitempty"`
	TokenUsage        TokenUsage      `json:"token_usage"`
}

type evolver struct {
	cfg           EvolveConfig
	loop          *Loop
	db            *TelemetryDB
	logf          func(logging.Class, string, ...any)
	iter          atomic.Int64
	debugTargets  atomic.Pointer[[]debugTarget]
	last          *Cycle
	cycles        []Cycle
	roots         *sourceRoots
	shellcode     string
	agentArtifact string
	// initialShellcodeGenerated records whether cfg.Shellcode was built by the
	// loop, so rotation may delete the original file.
	initialShellcodeGenerated bool
	shellcodeGenerated        bool
	activeProducer            string
	expectedAgentUUID         string
	agentGlibc                string
	agentDynload              string
	agentLibc                 string
	// testedAgentUUIDs and testedShellcodes are sets shared with tool
	// goroutines; sync.Map publishes immutable membership.
	testedAgentUUIDs sync.Map
	testedShellcodes sync.Map
	// buildOpts holds the payload module's effective build flags for the next
	// cycle; producerOpts holds each producer's non-path options, keyed by
	// producer and option name. Both are copied into the cycle summary so a
	// rollback restores the last executing build state.
	buildOpts    sync.Map
	producerOpts sync.Map
	shellSeq     int
	knowledge    *KnowledgeDB
	rules        *ElasticRulesDB
	rulesState   string
	lastAnswer   map[string]any
	// producerReads and producerQueries record the module-reading done before
	// a PICO-contract edit. The map keys are "module|path" and "module".
	producerReads   sync.Map
	producerQueries sync.Map
	operatorPrompts *OperatorPromptQueue
	lastExecuting   *Cycle
	// bestEDR is the blocked cycle with the lowest endpoint malware score.
	// The score is the real-world verdict, so a change that raises it is a
	// regression even when static finding counts fall.
	bestEDR      *Cycle
	bestEDRScore float64
	// lastComparable is the newest verified payload with complete analyzer
	// coverage. Finding comparisons use it instead of an executing payload
	// whose telemetry was incomplete.
	lastComparable *Cycle
	// regressionBaseline is the cycle the last verified regression was
	// measured against. It can be an executing cycle that was held because its
	// instrumentation set had not yet repeated, so the coordinator restores it
	// instead of the older comparable baseline.
	regressionBaseline *Cycle
	// lastComparison is the cycle the last verified cycle was compared with.
	// The current cycle is already appended to e.cycles when the gate runs, so
	// the memory recorder must use this value instead of scanning for a
	// same-instrumentation cycle and finding the current cycle itself.
	lastComparison *Cycle
	// retainedBaseline is the payload whose source state the next cycle will
	// edit. A score rollback restores an older payload, so a discarded cycle
	// must not be the finding baseline for new-high detection.
	retainedBaseline *Cycle
	// executionCheckTimeout overrides PayloadVerifyTimeout in tests.
	executionCheckTimeout time.Duration

	baseLoopID      string
	attempt         int
	globalUsed      int
	priorCycles     []Cycle
	priorAnswer     map[string]any
	pendingEdits    []EditRecord
	priorLastGood   *Cycle
	priorSourceHash string
	sourceTreeHash  string
	lastToolCall    atomic.Int64
	activeTools     atomic.Int32
	deadlineHit     atomic.Bool
	// preservedShellcode is the shellcode of the last payload whose agent
	// checked in. Rotation must not delete it: the execution gate restores it
	// when a later cycle never runs.
	preservedShellcode string
	lastReason         atomic.Value
	usage              usageTracker
	// toolGate closes the race between a deadline cancelling a session and a
	// tool starting in that same session.
	toolGate          sync.Mutex
	knowledgeSeen     sync.Map
	knowledgeSeenOnce sync.Once
	started           time.Time
	cyclesDone        atomic.Int64
	toolCalls         atomic.Int64
	sessions          atomic.Int64
	// agentSeenOnline is the loop-wide "any agent checked in" latch used for
	// reporting and restart decisions.
	agentSeenOnline atomic.Bool
	// pePolicy is the module-declared PE preflight contract, loaded once so a
	// source edit cannot loosen it mid-run.
	moduleCfgOnce sync.Once
	moduleCfg     *def.ModuleConfig
	pePolicyOnce  sync.Once
	pePolicy      PEValidationPolicy
	// payloadSeenOnline is scoped to the current payload. It is reset at the
	// start of every cycle and on agent rotation, so a baseline or debugger
	// relaunch cannot make a later failed payload look verified.
	payloadSeenOnline atomic.Bool
	// agentSourceDirty is set by a successful edit to the agent source root
	// and cleared by BuildBeacon or rotation. A cycle must not reuse an
	// agent artifact built before the edit.
	agentSourceDirty atomic.Bool
	// agentNeedsWrap is set when BuildBeacon builds a new artifact that is
	// not yet wrapped into the active shellcode. A cycle must not reuse the
	// previous shellcode while this is set.
	agentNeedsWrap atomic.Bool
	// guest is the debugger's sandbox surface. Nil when SSH is not configured.
	guest GuestRunner
	// git records source commits in shadow repositories. Nil when disabled.
	git *gitRecorder
	// sessionCycles counts completed RoundEvaluate calls in the current
	// editor session; one plan produces one detonation.
	sessionCycles atomic.Int32
}

func (e *evolver) dynamicEnabled() bool {
	stages, err := stageSet(e.cfg.Stages)
	return err == nil && (stages[string(StageDynamic)] || stages["edr"])
}

func (e *evolver) activeShellcode() string {
	if strings.TrimSpace(e.shellcode) != "" {
		return e.shellcode
	}
	return e.cfg.Shellcode
}

// payloadDir is the directory whose agent artifact and shellcode the producer
// may read. BuildBeacon updates the artifact before a producer runs.
func (e *evolver) payloadDir() string {
	if strings.TrimSpace(e.agentArtifact) != "" {
		return filepath.Dir(e.agentArtifact)
	}
	if e.platform() == platformLinux {
		if root := e.artifactRoot(); root != "" {
			return root
		}
	}
	return filepath.Dir(e.activeShellcode())
}

func (e *evolver) log(format string, args ...any) {
	e.logf(logging.ClassLine, format, args...)
}

func (e *evolver) logClass(class logging.Class, format string, args ...any) {
	e.logf(class, format, args...)
}

// audit records one model-triggered C2 action. An unset callback means the
// caller has its own audit path (the MCP server audits detection_loop itself).
func (e *evolver) audit(action, target, detail string) {
	if e.cfg.Audit != nil {
		e.cfg.Audit(action, target, detail)
	}
}

// sourceRoots builds the named source tree the model sees. The payload module
// is editable; producer modules are editable because the loop must be able to
// tune the shellcode producer; read roots are read-only build inputs.
func (e *evolver) sourceRoots() *sourceRoots {
	roots := []sourceRoot{{Name: e.cfg.Module, Dir: e.cfg.ModuleDir, Writable: true}}
	used := map[string]bool{e.cfg.Module: true}
	if dir := strings.TrimSpace(e.cfg.AgentSourceDir); dir != "" {
		name := dependencyRootName(filepath.Base(dir), used)
		roots = append(roots, sourceRoot{Name: name, Dir: dir, Writable: true})
		used[name] = true
	}
	if e.platform() == platformWindows && strings.TrimSpace(e.cfg.AgentSourceDir) == "" {
		if dir := DefaultGoAgentSourceDir(e.cfg.ModuleDir); strings.TrimSpace(dir) != "" {
			if info, err := os.Stat(dir); err == nil && info.IsDir() {
				name := dependencyRootName("go_agent", used)
				roots = append(roots, sourceRoot{Name: name, Dir: dir, Writable: true})
				used[name] = true
			}
		}
	}
	for name, dir := range e.cfg.ProducerDirs {
		roots = append(roots, sourceRoot{Name: name, Dir: dir, Writable: true})
		used[name] = true
	}
	for _, dir := range e.cfg.ReadRoots {
		name := dependencyRootName(filepath.Base(filepath.Clean(dir)), used)
		used[name] = true
		roots = append(roots, sourceRoot{Name: name, Dir: dir})
	}
	trees, err := newSourceRoots(e.cfg.Module, roots...)
	if err != nil {
		e.log("source roots: %v; falling back to the payload module", err)
		fallback, _ := newSourceRoots(e.cfg.Module, sourceRoot{Name: e.cfg.Module, Dir: e.cfg.ModuleDir, Writable: true})
		return fallback
	}
	return trees
}

// dependencyRootName turns a directory name into a unique source-root name.
func dependencyRootName(base string, used map[string]bool) string {
	name := strings.ToLower(base)
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	name = strings.Trim(b.String(), "_-")
	if name == "" || name[0] < 'a' || name[0] > 'z' {
		name = "dep" + name
	}
	if len(name) > 28 {
		name = name[:28]
	}
	candidate := name
	for i := 2; used[candidate]; i++ {
		candidate = fmt.Sprintf("%s%d", name, i)
	}
	return candidate
}

// openKnowledge attaches the offline reference cache. A missing cache is not a
// loop failure; the knowledge tools then explain how to populate it.
func (e *evolver) openKnowledge() {
	path := strings.TrimSpace(e.cfg.KnowledgePath)
	if path == "" {
		path = KnowledgePath(e.cfg.StoreRoot)
	}
	db, err := OpenKnowledgeDB(path, false)
	if err != nil {
		e.log("knowledge cache unavailable: %v", err)
		return
	}
	e.knowledge = db
	if count, err := db.Count(context.Background()); err == nil {
		e.log("knowledge cache: %d documents from %s", count, path)
	}
}

// openElasticRules loads the public rule cache only for a loop that selects
// the edr stage. A missing cache disables the rule tool; it never fails the
// loop, but the operator and every worker brief see the warning.
func (e *evolver) openElasticRules() {
	if !e.edrSelected() {
		return
	}
	path := ElasticRulesPath(e.cfg.StoreRoot)
	missing := "Elastic rules cache missing at " + path + "; run detect_loop elastic-rules-sync before relying on ElasticRuleSearch"
	db, err := OpenElasticRulesDB(path, false)
	if err != nil {
		e.rulesState = missing
		e.logClass(logging.ClassWarning, "%s: %v", missing, err)
		return
	}
	stats, err := db.Stats(context.Background())
	if err != nil || stats.Rules == 0 {
		_ = db.Close()
		e.rulesState = missing
		e.logClass(logging.ClassWarning, "%s: cache is empty", missing)
		return
	}
	e.rules = db
	e.rulesState = fmt.Sprintf("%d public Elastic rules from package %s at %s", stats.Rules, stats.PackageVersion, path)
	e.log("%s", e.rulesState)
}

func (e *evolver) root(name string) (sourceRoot, error) {
	return e.roots.pick(name)
}

// agentSourceBrief names the actual writable agent root. A custom
// --agent-source-dir can have a different root name, and the Windows Go source
// is mirrored as go_agent; the model must not have to infer either from the
// static prompt.
func (e *evolver) agentSourceBrief() string {
	if e.roots == nil {
		return ""
	}
	expected := e.expectedAgentSourceDir()
	if expected != "" {
		for _, name := range e.roots.names {
			root := e.roots.roots[name]
			if !root.Writable {
				continue
			}
			if sameSourceDir(root.Dir, expected) {
				return fmt.Sprintf("Agent source root: %s=%s (edit). Edit this root for agent behavior, then call BuildBeacon to rebuild it.", name, root.Dir)
			}
		}
	}
	return ""
}

func sameSourceDir(a, b string) bool {
	a, b = filepath.Clean(strings.TrimSpace(a)), filepath.Clean(strings.TrimSpace(b))
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	realA, errA := filepath.EvalSymlinks(a)
	realB, errB := filepath.EvalSymlinks(b)
	return errA == nil && errB == nil && realA == realB
}

// expectedAgentSourceDir is the editable agent root for this platform. It
// mirrors agentSourceBrief so edit tracking and the brief cannot disagree.
func (e *evolver) expectedAgentSourceDir() string {
	if dir := strings.TrimSpace(e.cfg.AgentSourceDir); dir != "" {
		return dir
	}
	if e.platform() == platformLinux {
		return DefaultAgentSourceDir(e.cfg.ModuleDir)
	}
	return DefaultGoAgentSourceDir(e.cfg.ModuleDir)
}

// editTouchesAgentSource reports whether one source root is the agent tree.
// It is used to force a rebuild before a cycle can reuse a stale agent
// artifact.
func (e *evolver) editTouchesAgentSource(root sourceRoot) bool {
	expected := e.expectedAgentSourceDir()
	return expected != "" && sameSourceDir(root.Dir, expected)
}

func (e *evolver) producerNames() []string {
	return slices.Sorted(maps.Keys(e.cfg.ProducerDirs))
}

// ErrSandboxUnreachable means the LitterBox endpoint is not answering. The
// loop cannot build or detonate until it returns; this is a host outage, not a
// hypothesis failure.
var ErrSandboxUnreachable = errors.New("sandbox unreachable")

// errBuildFailed marks a source edit that does not compile. The host restores
// the last executing source and lets the editor retry the same plan; unlike a
// model or sandbox failure, this is repairable without spending the editor
// failure budget.
var errBuildFailed = errors.New("build failed")

// probeRetryDelay returns the backoff before the next transient sandbox probe
// attempt, honoring e.cfg.RetryBase so tests can use a short delay.
func (e *evolver) probeRetryDelay(attempt int) time.Duration {
	base := e.cfg.RetryBase
	if base <= 0 {
		base = 2 * time.Second
	}
	return time.Duration(attempt) * base
}

// waitSandbox probes the sandbox up to planProbeAttempts times to absorb
// transient outages before returning ErrSandboxUnreachable so an infrastructure
// hiccup does not become a candidate or hypothesis failure.
func (e *evolver) waitSandbox(ctx context.Context) (Health, error) {
	var health Health
	for attempt := 1; attempt <= planProbeAttempts; attempt++ {
		health = e.loop.AvailableFor(ctx, e.platform())
		if health.Available {
			return health, nil
		}
		if attempt == planProbeAttempts {
			break
		}
		select {
		case <-ctx.Done():
			return Health{}, ctx.Err()
		case <-time.After(e.probeRetryDelay(attempt)):
		}
	}
	reason := strings.TrimSpace(health.Error)
	if reason == "" {
		reason = strings.Join(health.Issues, "; ")
	}
	if reason == "" {
		reason = "health probe failed"
	}
	return Health{}, fmt.Errorf("%w: %s: %s", ErrSandboxUnreachable, health.URL, reason)
}

// recover logs a failure and waits before the caller retries. Callers bound
// the number of attempts; recover returns false only when the context is done.
func (e *evolver) recover(ctx context.Context, attempt int, what string, err error) bool {
	return e.backoff(ctx, attempt, fmt.Sprintf("%s failed: %v", what, err))
}

// backoff waits before the next session so a model that keeps returning
// without progress cannot spin the loop. It returns false only when the loop
// context is done.
func (e *evolver) backoff(ctx context.Context, attempt int, reason string) bool {
	delay := e.cfg.RetryBase
	if delay <= 0 {
		delay = 2 * time.Second
	}
	for i := 0; i < attempt && delay < 30*time.Second; i++ {
		delay = delay * 3 / 2
	}
	if delay > 30*time.Second {
		delay = 30 * time.Second
	}
	e.logClass(logging.ClassWarning, "%s (attempt %d); retrying in %s", reason, attempt+1, delay)
	select {
	case <-ctx.Done():
		return false
	case <-time.After(delay):
		return true
	}
}

// RunEvolve builds a baseline artifact, then lets a Norma agent drive the
// iteration. Bulk feedback, builds, and telemetry stay in SQLite; the model
// context carries instructions and bounded tool results only.
func RunEvolve(ctx context.Context, cfg EvolveConfig) (*EvolveResult, error) {
	if err := normalizeEvolveConfig(&cfg); err != nil {
		return nil, err
	}
	var err error
	provider := cfg.Provider
	model := cfg.Model
	if provider == nil {
		provider, model, err = configuredProvider()
		if err != nil {
			return nil, err
		}
	}
	if provider == nil {
		return nil, fmt.Errorf("detection loop has no model: set EMP3R0R_DETECTION_MODEL and the provider API key")
	}
	if model == "" {
		model = "configured"
	}
	loop, err := NewLoop(LoopConfig{SandboxURL: cfg.SandboxURL, Platform: cfg.Platform, StoreRoot: cfg.StoreRoot})
	if err != nil {
		return nil, err
	}
	if loop.Telemetry == nil {
		return nil, fmt.Errorf("telemetry database is not configured")
	}
	defer loop.Telemetry.Close()
	e := &evolver{
		cfg: cfg, loop: loop, db: loop.Telemetry, logf: cfg.Logf, shellcode: cfg.Shellcode,
		agentArtifact:             strings.TrimSpace(cfg.InitialAgentArtifact),
		initialShellcodeGenerated: cfg.InitialShellcodeGenerated,
		shellcodeGenerated:        cfg.InitialShellcodeGenerated,
		activeProducer:            strings.ToLower(strings.TrimSpace(cfg.InitialProducer)),
		expectedAgentUUID:         strings.TrimSpace(cfg.ExpectedAgentUUID),
		agentGlibc:                strings.TrimSpace(cfg.AgentGlibc),
		agentDynload:              strings.TrimSpace(cfg.AgentDynload),
		agentLibc:                 strings.TrimSpace(cfg.AgentLibc),
	}
	if e.logf == nil {
		e.logf = func(logging.Class, string, ...any) {}
	}
	e.initBuildOptions(initialBuildOptions(cfg))
	switch {
	case cfg.GuestRunner != nil:
		e.guest = cfg.GuestRunner
		defer func() { _ = cfg.GuestRunner.Close() }()
	case cfg.Guest != nil:
		guest, guestErr := newGuestSSH(*cfg.Guest, cfg.StoreRoot)
		if guestErr != nil {
			return nil, fmt.Errorf("guest SSH: %w", guestErr)
		}
		e.guest = guest
		defer func() { _ = guest.Close() }()
	}
	e.baseLoopID = strings.TrimSpace(cfg.BaseLoopID)
	if e.baseLoopID == "" {
		e.baseLoopID = cfg.LoopID
	}
	e.attempt = cfg.Attempt
	if e.attempt < 1 {
		e.attempt = 1
	}
	e.operatorPrompts = cfg.Prompts
	e.roots = e.sourceRoots()
	recorder, gitErr := newGitRecorder(cfg.StoreRoot, e.baseLoopID, e.roots, e.logf)
	if gitErr != nil {
		return nil, gitErr
	}
	if initErr := recorder.Init(ctx); initErr != nil {
		return nil, fmt.Errorf("git init: %w", initErr)
	}
	e.git = recorder
	e.sourceTreeHash = e.computeSourceTreeHash()
	if e.attempt > 1 || e.baseLoopID != cfg.LoopID {
		if err := e.loadAttemptState(ctx); err != nil {
			return nil, err
		}
	}
	if e.git != nil {
		// A resumed attempt starts from the retained champion, never from the
		// half-applied source a crash left behind.
		if _, ok, err := e.db.Champion(ctx, e.roundLoopID()); err != nil {
			e.logClass(logging.ClassWarning, "read retained champion: %v", err)
		} else if ok {
			if err := e.restoreLiveChampion(ctx); err != nil {
				e.logClass(logging.ClassWarning, "restore retained champion: %v", err)
			}
		}
	}
	if e.usedRounds() >= cfg.Iterations {
		return nil, fmt.Errorf("%w: %d of %d rounds used across attempts", ErrRoundBudgetExhausted, e.usedRounds(), cfg.Iterations)
	}
	if stats, backfillErr := BackfillLoopMemory(ctx, e.db, nil, false, e.logf); backfillErr != nil {
		e.logClass(logging.ClassWarning, "loop memory backfill: %v", backfillErr)
	} else if stats.Recorded > 0 {
		e.log("loop memory: backfilled %d historical observations from %d recorded cycles",
			stats.Recorded, stats.Cycles)
	}
	e.log("detection loop %s: base=%s attempt=%d module=%s model=%s shellcode=%s",
		cfg.LoopID, e.baseLoopID, e.attempt, cfg.Module, model, cfg.Shellcode)
	e.logClass(logging.ClassWarning, "the loop executes model-chosen builds on this host; source review and prompt rules do not contain the model, so run it in a dedicated, disposable VM with no host credentials")
	if roots := e.roots.describe(); roots != "" {
		e.log("source roots: %s", roots)
	}
	if e.sourceTreeHash != "" {
		e.log("source tree: %s", e.sourceTreeHash)
	}
	e.started = time.Now()
	progressDone := make(chan struct{})
	go e.progressLoop(ctx, progressDone)
	defer close(progressDone)
	completed := false
	defer func() {
		if !completed {
			e.persistPartial()
		}
	}()
	e.openKnowledge()
	if e.knowledge != nil {
		defer func() { _ = e.knowledge.Close() }()
	}
	e.openElasticRules()
	if e.rules != nil {
		defer func() { _ = e.rules.Close() }()
	}
	provider = &resilientProvider{next: provider, logf: e.logf}
	provider = &loggingProvider{next: provider, logf: e.logf}

	knowledgeState := "unavailable; ask the operator to run detect_loop knowledge-sync"
	if e.knowledge != nil {
		if stats, statsErr := e.knowledge.Stats(ctx); statsErr == nil {
			switch {
			case stats.Documents == 0:
				knowledgeState = "empty at " + e.knowledge.Path() + "; continue with telemetry and source evidence, and ask the operator to run detect_loop knowledge-sync"
			default:
				notebooks := make([]string, 0, 6)
				for _, item := range stats.Notebooks {
					if len(notebooks) >= 6 {
						notebooks = append(notebooks, "...")
						break
					}
					notebooks = append(notebooks, fmt.Sprintf("%s %d/%d content", item.Notebook, item.Contents, item.Documents))
				}
				knowledgeState = fmt.Sprintf("available: %d documents at %s (%d summaries, %d content); notebooks: %s; call KnowledgeStats before searching an unfamiliar surface",
					stats.Documents, e.knowledge.Path(), stats.Summaries, stats.Contents, strings.Join(notebooks, ", "))
			}
		} else {
			knowledgeState = "available: " + e.knowledge.Path() + " (coverage query failed; KnowledgeSearch still works)"
		}
	}
	coord := newCoordinator(e, provider, model, knowledgeState)
	answer, err := coord.run(ctx)
	if err != nil {
		return nil, err
	}
	if coord.lastDiagnosis != nil {
		answer["debugger_diagnosis"] = coord.lastDiagnosis
	}
	if e.git != nil {
		if commits, gitErr := e.git.CommitAll(ctx, "final"); gitErr != nil {
			e.logClass(logging.ClassWarning, "git final commit: %v", gitErr)
		} else {
			answer["git_heads"] = commits
			answer["git_dir"] = e.git.baseDir
		}
	}
	if answer == nil {
		answer = map[string]any{
			"summary":  "the coordinator returned no answer",
			"edits":    []any{},
			"residual": []string{"no final answer"},
		}
	}
	answer["loop_id"] = cfg.LoopID
	answer["base_loop_id"] = e.baseLoopID
	answer["attempt"] = e.attempt
	answer["global_cycles"] = e.usedRounds()
	answer["expected_agent_uuid"] = e.expectedAgentUUID
	answer["shellcode"] = e.activeShellcode()
	answer["producer"] = e.activeProducer
	answer["shellcode_generated"] = e.shellcodeGenerated
	e.sourceTreeHash = e.computeSourceTreeHash()
	if e.sourceTreeHash != "" {
		answer["source_tree_hash"] = e.sourceTreeHash
	}
	lastGood := e.lastExecuting
	if lastGood == nil {
		lastGood = e.priorLastGood
	}
	if lastGood != nil {
		answer["last_executing_payload"] = lastGood.PayloadKey
	}
	if lastVerified := lastVerifiedCycle(e.recentCycles(0)); lastVerified != nil {
		answer["last_verified_payload"] = lastVerified.PayloadKey
	}
	answer["cycles"] = e.cycles
	if cfg.FinalVerify != nil {
		if e.expectedAgentUUID == "" {
			answer["payload_verified"] = false
			answer["payload_verification_error"] = "no expected agent UUID"
		} else {
			output, verifyErr := cfg.FinalVerify(ctx, e.expectedAgentUUID)
			payloadSeen := e.payloadSeenOnline.Load()
			verified := finalPayloadVerified(output, verifyErr, payloadSeen)
			if verified && (verifyErr != nil || strings.TrimSpace(output) == "") {
				answer["payload_verification_note"] = "this payload checked in; BOF output is not required because the sandbox terminates the beacon after the capture window"
			}
			if !verified && e.guest != nil && !payloadSeen && coord.debuggerPolicy() == debuggerPolicyFinal {
				// A fresh agent restart cannot fix a guest-side execution
				// fault. Let the debugger inspect the sandbox first, then
				// retry the final check once when it reports a fix.
				diag, diagErr := coord.debug(ctx, debugRequest{Trigger: "final payload verification"})
				if diagErr != nil {
					e.logClass(logging.ClassWarning, "final debugger: %v", diagErr)
				}
				if diag != nil {
					answer["final_diagnosis"] = diag
					if diag.AgentOnlineAfter {
						output, verifyErr = cfg.FinalVerify(ctx, e.expectedAgentUUID)
						verified = verifyErr == nil && strings.TrimSpace(output) != ""
					}
				}
			}
			answer["payload_verified"] = verified
			if verified {
				e.agentSeenOnline.Store(true)
			}
			answer["payload_verification_output"] = clip(output, 4000)
			if verifyErr != nil {
				answer["payload_verification_error"] = verifyErr.Error()
			}
			e.logClass(logging.ClassCycle, "final payload verification for %s: verified=%v", e.expectedAgentUUID, verified)
		}
	}
	verified, _ := answer["payload_verified"].(bool)
	answer["agent_online_seen"] = e.agentSeenOnline.Load()
	usage := e.usage.snapshot(cfg.Pricing)
	answer["token_usage"] = usage
	encoded, err := json.Marshal(answer)
	if err != nil {
		return nil, fmt.Errorf("encode loop answer: %w", err)
	}
	edits, _ := e.db.LoopEdits(ctx, cfg.LoopID)
	report := e.loopReport(ctx, answer, edits)
	reportPath, reportErr := writeLoopReport(cfg.StoreRoot, cfg.LoopID, report)
	if reportErr != nil {
		e.logClass(logging.ClassError, "write report: %v", reportErr)
	} else {
		e.logClass(logging.ClassAnswer, "final report: %s", reportPath)
	}
	summary := e.loopSummary(ctx, answer, edits)
	if summaryPath, summaryErr := writeLoopSummary(cfg.StoreRoot, cfg.LoopID, summary); summaryErr != nil {
		e.logClass(logging.ClassError, "write executive summary: %v", summaryErr)
	} else {
		e.logClass(logging.ClassAnswer, "executive summary: %s", summaryPath)
	}
	e.logClass(logging.ClassReport, "%s", report)
	if _, err := e.db.db.ExecContext(ctx, `
		INSERT INTO loop_results(loop_id, answer, report, created_at) VALUES(?, ?, ?, ?)
		ON CONFLICT(loop_id) DO UPDATE SET answer = excluded.answer, report = excluded.report, created_at = excluded.created_at`,
		cfg.LoopID, string(encoded), report, time.Now().UTC().UnixMilli()); err != nil {
		return nil, fmt.Errorf("save loop result: %w", err)
	}
	completed = true
	return &EvolveResult{
		LoopID: cfg.LoopID, BaseLoopID: e.baseLoopID, Attempt: e.attempt,
		GlobalCycles: e.usedRounds(), SourceTreeHash: e.sourceTreeHash,
		Answer: encoded, Report: report, Cycles: e.cycles,
		PayloadVerified: verified, AgentOnlineSeen: e.agentSeenOnline.Load(),
		ExpectedAgentUUID: e.expectedAgentUUID, TokenUsage: usage,
	}, nil
}

func normalizeEvolveConfig(cfg *EvolveConfig) error {
	cfg.Module = strings.ToLower(strings.TrimSpace(cfg.Module))
	if cfg.Module == "" {
		cfg.Module = ModuleNameForDir(cfg.ModuleDir)
	}
	if cfg.Module == "" {
		return fmt.Errorf("module is required: pass --module or a module directory whose manifest declares a detection module")
	}
	cfg.ModuleDir = strings.TrimSpace(cfg.ModuleDir)
	if cfg.ModuleDir == "" {
		return fmt.Errorf("module source directory is required")
	}
	if info, err := os.Stat(cfg.ModuleDir); err != nil || !info.IsDir() {
		return fmt.Errorf("module source directory %q is not readable", cfg.ModuleDir)
	}
	manifest, _ := readModuleConfig(cfg.ModuleDir, cfg.Module)
	if manifest == nil || !manifest.Detection {
		if !Covered(cfg.Module) {
			return fmt.Errorf("module %q is not covered by the detection loop", cfg.Module)
		}
	}
	platform := strings.ToLower(strings.TrimSpace(cfg.Platform))
	if platform == "" && manifest != nil {
		platform = platformForManifest(manifest)
	}
	if platform == "" {
		platform = platformForModule(cfg.Module)
	}
	if platform != platformWindows && platform != platformLinux {
		return fmt.Errorf("module %q has no windows or linux platform in its manifest", cfg.Module)
	}
	if manifest != nil {
		if declared := platformForManifest(manifest); declared != "" && declared != platform {
			return fmt.Errorf("module %q is a %s payload", cfg.Module, declared)
		}
	}
	cfg.Platform = platform
	cfg.Shellcode = strings.TrimSpace(cfg.Shellcode)
	if cfg.Shellcode == "" {
		return fmt.Errorf("shellcode path is required")
	}
	if info, err := os.Stat(cfg.Shellcode); err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("shellcode %q is not readable", cfg.Shellcode)
	}
	if cfg.StoreRoot == "" {
		return fmt.Errorf("detection store root is required")
	}
	if cfg.Guest != nil {
		cfg.Guest.Platform = platform
		if err := cfg.Guest.normalize(cfg.StoreRoot); err != nil {
			return fmt.Errorf("guest SSH: %w", err)
		}
	}
	if cfg.AgentTags != nil {
		tags, err := builder.NormalizeAgentTags(cfg.AgentTags)
		if err != nil {
			return err
		}
		if err := builder.ValidateAgentTagsForConfig(tags, live.RuntimeConfig); err != nil {
			return err
		}
		cfg.AgentTags = tags
	}
	plan, err := ResolveBeacon(platform, cfg.AgentRuntime,
		BeaconKindFromType(cfg.AgentType), cfg.AgentSourceDir, cfg.ModuleDir)
	if err != nil {
		return err
	}
	if cfg.AgentArch != "" && !strings.EqualFold(cfg.AgentArch, "amd64") {
		return fmt.Errorf("this payload is built for amd64; use arch amd64")
	}
	if platform == platformLinux && plan.Kind != builder.BeaconKindSO {
		return fmt.Errorf("stager_linux embeds a linux_so beacon; use agent type linux_so")
	}
	cfg.AgentRuntime = plan.Runtime
	cfg.AgentKind = plan.Kind
	cfg.AgentSourceDir = plan.SourceDir
	cfg.AgentType = plan.AgentType()
	cfg.AgentArch = plan.Arch

	producers, err := ResolveProducerDirs(platform, cfg.ModuleDir, cfg.ProducerDirs)
	if err != nil {
		return err
	}
	cfg.ProducerDirs = producers
	if platform == platformLinux {
		cfg.Format = "executable"
		cfg.SMW = ""
		cfg.Process = ""
		cfg.Inject = ""
	} else {
		if cfg.Format == "" {
			cfg.Format = "exe"
		}
		// An empty inject or process flag means "use the module's own default",
		// so a source edit to that default is testable without the harness
		// overriding it on every build.
		if cfg.SMW == "" {
			cfg.SMW = "on"
		}
	}
	if cfg.LoopID == "" {
		cfg.LoopID = "loop-" + time.Now().UTC().Format("20060102-150405")
	}
	roots := make([]string, 0, len(cfg.ReadRoots))
	for _, dir := range cfg.ReadRoots {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			continue
		}
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			return fmt.Errorf("read root %q is not a directory", dir)
		}
		roots = append(roots, dir)
	}
	cfg.ReadRoots = roots
	if len(cfg.Stages) == 0 {
		cfg.Stages = []string{"static", "dynamic"}
	}
	if err := ValidateStages(cfg.Stages); err != nil {
		return err
	}
	if cfg.Iterations <= 0 {
		cfg.Iterations = defaultEvolveIterations
	}
	cfg.Iterations = min(cfg.Iterations, maxEvolveIterations)
	if cfg.PlannerTimeout <= 0 {
		cfg.PlannerTimeout = defaultPlannerTimeout
	}
	if cfg.EditorTimeout <= 0 {
		cfg.EditorTimeout = defaultEditorTimeout
	}
	if cfg.Turns <= 0 {
		cfg.Turns = defaultEvolveTurns
	}
	cfg.Turns = min(cfg.Turns, maxWorkerTurns)
	cfg.PlannerTurns = min(max(cfg.PlannerTurns, 0), maxWorkerTurns)
	cfg.EditorTurns = min(max(cfg.EditorTurns, 0), maxWorkerTurns)
	cfg.DebuggerTurns = min(max(cfg.DebuggerTurns, 0), maxWorkerTurns)
	cfg.PlannerReadBudget = min(cfg.PlannerReadBudget, maxToolBudget)
	cfg.EditorReadBudget = min(cfg.EditorReadBudget, maxToolBudget)
	cfg.DebuggerToolBudget = min(max(cfg.DebuggerToolBudget, 0), maxToolBudget)
	cfg.PlannerTimeout = min(cfg.PlannerTimeout, maxLoopTimeout)
	cfg.EditorTimeout = min(cfg.EditorTimeout, maxLoopTimeout)
	cfg.DebuggerTimeout = min(max(cfg.DebuggerTimeout, 0), maxLoopTimeout)
	cfg.SessionTimeout = min(max(cfg.SessionTimeout, 0), maxLoopTimeout)
	cfg.ToolIdleTimeout = min(max(cfg.ToolIdleTimeout, 0), maxLoopTimeout)
	if cfg.PlannerReadBudget == 0 {
		cfg.PlannerReadBudget = plannerReadBudget
	}
	if cfg.EditorReadBudget == 0 {
		cfg.EditorReadBudget = editorReadBudget
	}
	for name, price := range map[string]float64{
		"input":       cfg.Pricing.InputPerMillion,
		"output":      cfg.Pricing.OutputPerMillion,
		"cache read":  cfg.Pricing.CacheReadPerMillion,
		"cache write": cfg.Pricing.CacheWritePerMillion,
	} {
		if price < 0 || math.IsNaN(price) || math.IsInf(price, 0) {
			return fmt.Errorf("%s token price must be finite and non-negative", name)
		}
	}
	switch strings.ToLower(strings.TrimSpace(cfg.DebuggerPolicy)) {
	case "":
		cfg.DebuggerPolicy = defaultDebuggerPolicy
	case debuggerPolicyCandidate, debuggerPolicyFinal, debuggerPolicyOff:
		cfg.DebuggerPolicy = strings.ToLower(strings.TrimSpace(cfg.DebuggerPolicy))
	default:
		return fmt.Errorf("unknown debugger policy %q; use final, candidate, or off", cfg.DebuggerPolicy)
	}
	return nil
}

// errStageConflict is the single rejection for a run that selects both
// executing stages: each detonates the artifact, and only one can own its agent
// identity.
var errStageConflict = errors.New("dynamic and EDR stages cannot run together: both detonate the artifact, and the C2 pins the artifact's agent identity to one key")

// ValidateStages rejects unknown stage names, a selection without an executing
// stage, and the dynamic/EDR conflict before a caller builds a payload.
func ValidateStages(stages []string) error {
	static, dynamic, edr, err := parseEvolveStages(stages)
	if err != nil {
		return err
	}
	_ = static
	if !dynamic && !edr {
		return fmt.Errorf("the autonomous loop requires the dynamic or edr stage for per-payload telemetry")
	}
	if dynamic && edr {
		return errStageConflict
	}
	return nil
}

// stageSet normalizes stage names once for parsing, prompting, and the
// dynamic gate.
func stageSet(stages []string) (map[string]bool, error) {
	set := make(map[string]bool, 3)
	for _, stage := range stages {
		name := strings.ToLower(strings.TrimSpace(stage))
		switch name {
		case "":
		case string(StageStatic), string(StageDynamic), string(StageEDR):
			set[name] = true
		default:
			return nil, fmt.Errorf("unknown stage %q; use %s, %s, or %s", stage, StageStatic, StageDynamic, StageEDR)
		}
	}
	return set, nil
}

func parseEvolveStages(stages []string) (static, dynamic, edr bool, err error) {
	set, err := stageSet(stages)
	if err != nil {
		return false, false, false, err
	}
	return set[string(StageStatic)], set[string(StageDynamic)], set[string(StageEDR)], nil
}

// stageSelected reports whether one stage is configured without allocating a
// set; gates and prompts call it on a three-name slice.
func stageConfigured(stages []string, want string) bool {
	for _, stage := range stages {
		if strings.EqualFold(strings.TrimSpace(stage), want) {
			return true
		}
	}
	return false
}

func (e *evolver) edrSelected() bool {
	return e != nil && stageConfigured(e.cfg.Stages, string(StageEDR))
}

// findingSourceCounts groups one cycle's findings by the stage and tool that
// reported them. Class is the same detection/hygiene/context split the
// regression gate uses.
type findingSourceCounts struct {
	Stage  string   `json:"stage,omitempty"`
	Tool   string   `json:"tool,omitempty"`
	Class  string   `json:"class,omitempty"`
	High   int      `json:"high,omitempty"`
	Medium int      `json:"medium,omitempty"`
	Low    int      `json:"low,omitempty"`
	Rules  []string `json:"rules,omitempty"`
}

// hygieneFinding is one static-hygiene item the planner can act on. Stable
// deterministic findings come first; high/medium stringnalyzer rows follow as
// container-string targets. Low stringnalyzer fragments change with every
// build and are omitted.
type hygieneFinding struct {
	Rule      string `json:"rule,omitempty"`
	Tool      string `json:"tool,omitempty"`
	Severity  string `json:"severity,omitempty"`
	Indicator string `json:"indicator"`
	Detail    string `json:"detail,omitempty"`
	Source    string `json:"source,omitempty"`
}

type cycleSummary struct {
	LoopID              string  `json:"loop_id"`
	Iteration           int     `json:"iteration"`
	Attempt             int     `json:"attempt,omitempty"`
	GlobalIteration     int     `json:"global_iteration,omitempty"`
	PayloadKey          string  `json:"payload_key"`
	PayloadTable        string  `json:"payload_table"`
	RunID               string  `json:"run_id"`
	SHA256              string  `json:"sha256"`
	Score               float64 `json:"score"`
	Level               string  `json:"level,omitempty"`
	Findings            int     `json:"findings"`
	HighFindings        int     `json:"high_findings,omitempty"`
	MediumFindings      int     `json:"medium_findings,omitempty"`
	StaticFindings      int     `json:"static_findings,omitempty"`
	DetectionClassified bool    `json:"detection_classified,omitempty"`
	DetectionHigh       int     `json:"detection_high,omitempty"`
	DetectionMedium     int     `json:"detection_medium,omitempty"`
	HygieneHigh         int     `json:"hygiene_high,omitempty"`
	HygieneMedium       int     `json:"hygiene_medium,omitempty"`
	HygieneStatic       int     `json:"hygiene_static,omitempty"`
	StableTotal         int     `json:"stable_total,omitempty"`
	// Sources is the per-stage/tool finding breakdown. It keeps EDR findings
	// separate from LitterBox scanner output, which reports build-random
	// strings and must not be read as an EDR detection.
	Sources []findingSourceCounts `json:"sources,omitempty"`

	// RegionKeys is the identity set of the attributed memory regions the
	// detection findings named, sorted. The gate diffs it so a relabelled or
	// resized region is not a regression rather than a count change; a
	// summary written before identities were persisted carries none.
	RegionKeys  []string        `json:"region_keys,omitempty"`
	Verdicts    []string        `json:"verdicts,omitempty"`
	TraceID     int64           `json:"trace_id,omitempty"`
	Events      int             `json:"telemetry_events"`
	Telemetry   *TelemetryStats `json:"telemetry,omitempty"`
	SourceEdits int             `json:"source_edits"`
	TopFindings []string        `json:"top_findings,omitempty"`
	// ResidualFindings names the findings with no source location, so the
	// planner does not plan a cycle for a behavior no edit can remove.
	ResidualFindings []string `json:"residual_findings,omitempty"`
	// Evidence is the per-finding view the planner plans from: the analyzer
	// that reported it, its own rule, the owner the host attributed, and the
	// concrete region or API the analyzer named.
	Evidence []string `json:"evidence,omitempty"`
	// Regions groups the memory-analyzer findings by address range. Two
	// analyzers that flag the same range are one region to fix, not two
	// findings; the grouping keeps every analyzer's own rule as evidence.
	Regions []string `json:"regions,omitempty"`
	// EffectiveBuild is the module's own report of what it built, read from
	// the build log. A requested option can be inert on the loading path, so
	// the planner must see the effective value, not the requested one.
	EffectiveBuild     map[string]string `json:"effective_build,omitempty"`
	Hygiene            []hygieneFinding  `json:"hygiene,omitempty"`
	BuildTail          []string          `json:"build_tail,omitempty"`
	Edits              []EditRecord      `json:"edits,omitempty"`
	Shellcode          string            `json:"shellcode,omitempty"`
	Producer           string            `json:"producer,omitempty"`
	ShellcodeGenerated bool              `json:"shellcode_generated,omitempty"`
	// AgentType and AgentTags record the agent selection that produced the
	// shellcode. They are restored with the last executing payload so a bad
	// tag change does not survive an execution-gate rollback.
	AgentType string    `json:"agent_type,omitempty"`
	AgentTags *[]string `json:"agent_tags,omitempty"`
	// BuildOptions and ProducerOptions are the effective build state for the
	// cycle. They are restored with the last executing payload, so a build
	// option that regressed cannot leak into a later cycle.
	BuildOptions    map[string]string `json:"build_options"`
	ProducerOptions map[string]string `json:"producer_options"`
	Mechanism       string            `json:"mechanism,omitempty"`
	// Technique narrows Mechanism to the concrete technique under test. A
	// broad mechanism such as producer covers several independent
	// techniques, so the progress budget counts one technique at a time.
	Technique        string   `json:"technique,omitempty"`
	Prediction       string   `json:"prediction,omitempty"`
	PredictionResult string   `json:"prediction_result,omitempty"`
	Observed         string   `json:"observed,omitempty"`
	Stages           []string `json:"stages,omitempty"`
	Note             string   `json:"note,omitempty"`
	Executed         bool     `json:"executed"`
	Execution        string   `json:"execution,omitempty"`
	// ExecutionNote carries the EDR message that stopped a blocked cycle or
	// another host-observed reason the execution state is not verified.
	ExecutionNote string `json:"execution_note,omitempty"`
	// MLModel, MLScore, and MLThreshold record the endpoint's malware
	// classification verdict. The score is the only feedback Elastic exposes
	// for its opaque PE model.
	MLModel         string         `json:"ml_model,omitempty"`
	MLScore         float64        `json:"ml_score,omitempty"`
	MLThreshold     float64        `json:"ml_threshold,omitempty"`
	AgentOnline     *bool          `json:"agent_online,omitempty"`
	NetworkEvents   int            `json:"network_events,omitempty"`
	SourceTreeHash  string         `json:"source_tree_hash,omitempty"`
	DesignKey       string         `json:"design_key,omitempty"`
	CoverageMissing []string       `json:"coverage_missing,omitempty"`
	Knowledge       []KnowledgeHit `json:"knowledge,omitempty"`
	KBRefs          []string       `json:"kb_refs,omitempty"`
	// RecoveredBy, DebuggerCause, and GuestActions record a debugger-assisted
	// execution recovery without changing the cycle's detection data.
	RecoveredBy   string            `json:"recovered_by,omitempty"`
	DebuggerCause string            `json:"debugger_cause,omitempty"`
	GuestActions  []string          `json:"guest_actions,omitempty"`
	GitCommits    map[string]string `json:"git_commits,omitempty"`
	// InstrumentationChanged records that the sandbox delivered a different
	// set of instrumentation features than the baseline, so an offline result
	// is not attributable to a source edit. NewHighFindings lists high top
	// findings that did not exist in the baseline.
	InstrumentationChanged bool     `json:"instrumentation_changed,omitempty"`
	InstrumentationNote    string   `json:"instrumentation_note,omitempty"`
	NewHighFindings        []string `json:"new_high_findings,omitempty"`
	// DynamicRegions attributes executable regions in medium analyzer findings
	// to the loader's outer PICO or the producer's inner PICO by size.
	DynamicRegions []string `json:"dynamic_regions,omitempty"`
	// FailureLayer is the load-pipeline stage where an offline cycle stopped,
	// derived from the trace categories. It is host evidence, not model prose.
	FailureLayer string `json:"failure_layer,omitempty"`
	// Platform is the sandbox runtime that produced the trace.
	Platform string `json:"platform,omitempty"`
}

func ensurePayloadPreserved(shellcode string, artifact Artifact) error {
	info, err := os.Stat(shellcode)
	if err != nil {
		return fmt.Errorf("active shellcode %q: %w", shellcode, err)
	}
	if info.Size() < minAgentShellcodeBytes {
		return fmt.Errorf("active shellcode is only %d bytes; a real agent payload is larger", info.Size())
	}
	if artifact.Size < info.Size()/minArtifactShellcodeRatio {
		return fmt.Errorf("artifact is %d bytes but the active shellcode is %d bytes; the build removed the agent payload",
			artifact.Size, info.Size())
	}
	return nil
}

// runDiagnostics collects the stage errors, sandbox notes, and trace identity
// that explain why a detection run was rejected or unattributed.
func runDiagnostics(run Run) string {
	var parts []string
	for _, stage := range run.Stages {
		if stage.Status == "error" || stage.Error != "" {
			parts = append(parts, stage.Tool+": "+stage.Error)
		}
	}
	if len(run.Notes) > 0 {
		parts = append(parts, "notes="+strings.Join(run.Notes, "; "))
	}
	if run.Telemetry != nil {
		parts = append(parts, fmt.Sprintf("trace=%d events=%d attribution=%s",
			run.Telemetry.TraceID, run.Telemetry.Events, headerOrNone(run.Telemetry.Attribution)))
	}
	if len(parts) == 0 {
		return "no stage error was reported"
	}
	return clipUTF8(sanitizeLine(strings.Join(parts, "; ")), 4000)
}

// hypothesis is the planner's testable claim for one cycle: the mechanism
// under test, the concrete technique inside it, the note stored in loop
// memory, and the falsifiable prediction. Technique is part of the identity
// because a broad mechanism such as producer covers several independent
// techniques with their own progress budgets.
type hypothesis struct {
	Mechanism  string
	Technique  string
	Note       string
	Prediction string
}

// knowledgeQuery builds a compact search from the champion's findings and the
// planned mechanism. The host runs it before a planner session so the model
// starts from relevant references instead of spending its read budget.
func (e *evolver) knowledgeQuery(mechanism string) string {
	if e == nil || e.db == nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	state := e.loadRoundState(ctx)
	var parts []string
	for _, finding := range state.champion.Findings {
		text := strings.TrimSpace(finding)
		for _, prefix := range []string{"high", "medium", "low", "critical"} {
			text = strings.TrimSpace(strings.TrimPrefix(text, prefix))
		}
		if text == "" || strings.Contains(text, "analyzer/") {
			continue
		}
		parts = append(parts, text)
		if len(parts) == 2 {
			break
		}
	}
	if mechanism = strings.TrimSpace(mechanism); mechanism != "" {
		parts = append(parts, mechanism)
	}
	if state.hasChampion && state.champion.Execution == executionOffline {
		parts = append(parts, "offline")
	}
	return strings.Join(parts, " ")
}

// retainedFindingBaseline returns the payload whose findings are the valid
// comparison for the source tree the next cycle edits. Fallbacks cover a
// resumed attempt and older callers that did not set the explicit baseline.
func (e *evolver) retainedFindingBaseline() *Cycle {
	if e == nil {
		return nil
	}
	if e.retainedBaseline != nil {
		return e.retainedBaseline
	}
	if e.lastExecuting != nil {
		return e.lastExecuting
	}
	if e.bestEDR != nil {
		return e.bestEDR
	}
	return e.lastComparison
}

// instrumentationComparable reports whether two cycles were observed under the
// same delivered instrumentation. A cycle without telemetry is treated as
// unknown and comparable, which preserves the pre-telemetry behaviour for
// static cycles and older summaries.
func instrumentationComparable(previous *Cycle, current *cycleSummary) bool {
	if previous == nil || current == nil {
		return false
	}
	var prev cycleSummary
	if json.Unmarshal([]byte(previous.Summary), &prev) != nil || prev.Telemetry == nil || current.Telemetry == nil {
		return true
	}
	return sameDelivered(&prev, current)
}

// sameDelivered compares the telemetry features two reports delivered.
func sameDelivered(a, b *cycleSummary) bool {
	if a == nil || b == nil || a.Telemetry == nil || b.Telemetry == nil {
		return false
	}
	before := stringSet(a.Telemetry.Coverage.Delivered)
	after := stringSet(b.Telemetry.Coverage.Delivered)
	if len(before) != len(after) {
		return false
	}
	for feature := range before {
		if !after[feature] {
			return false
		}
	}
	return true
}

func stringSet(values []string) map[string]bool {
	set := make(map[string]bool, len(values))
	for _, value := range values {
		set[strings.ToLower(strings.TrimSpace(value))] = true
	}
	return set
}

var dynamicRegionPattern = regexp.MustCompile(`(?i)Base:\s*(?:0x)?([0-9a-f]{4,16}).*?Size:\s*(?:0x)?([0-9a-f]{1,16})`)

// attributeFindingOwners labels memory-analyzer regions with the payload
// component that owns them. Ownership is decided by the analyzer's own region
// size against the active shellcode: a page-rounded match is the payload's
// outer PICO; any other executable region is inside the producer's PICO. The
// label is host attribution of analyzer evidence, not a new finding.
func attributeFindingOwners(findings []Finding, shellcode string) {
	size := activeShellcodeSize(shellcode)
	for i := range findings {
		finding := &findings[i]
		if finding.RegionSize <= 0 || finding.Owner != "" {
			continue
		}
		rule := strings.ToLower(finding.Rule)
		if !strings.HasPrefix(rule, "moneta/") && !strings.HasPrefix(rule, "patriot/") && !strings.HasPrefix(rule, "pe_sieve/") {
			continue
		}
		owner := "producer inner PICO"
		if size > 0 && finding.RegionSize >= size && finding.RegionSize <= size+0x2000 {
			owner = "loader outer PICO"
		}
		finding.Owner = owner
		finding.Detail = strings.TrimSpace(fmt.Sprintf(
			"%s; host attribution: %s (region 0x%x, active shellcode %d B)",
			finding.Detail, owner, finding.RegionSize, size))
	}
	// A PE-sieve dump names the region base but not its size. Attribute the
	// dump to the owner the memory analyzers already assigned to that base in
	// this trace, so one analyzed region is not counted twice with two owners.
	// index the analyzer regions as ranges, so a dump inside a region another
	// analyzer called private is attributed even when that exact base was not
	// itself reported as an abnormal page.
	type ownedRange struct {
		base, size uint64
		owner      string
	}
	var owned []ownedRange
	for i := range findings {
		finding := findings[i]
		if finding.RegionBase == "" || finding.Owner == "" || finding.RegionSize <= 0 {
			continue
		}
		value, err := strconv.ParseUint(finding.RegionBase, 16, 64)
		if err != nil {
			continue
		}
		owned = append(owned, ownedRange{base: value, size: uint64(finding.RegionSize), owner: finding.Owner})
	}
	ownerOfAddress := func(address uint64) string {
		for _, r := range owned {
			if address >= r.base && address < r.base+r.size {
				return r.owner
			}
		}
		return ""
	}
	detailBase := regexp.MustCompile(`0x([0-9a-fA-F]{6,16})`)
	for i := range findings {
		finding := &findings[i]
		if finding.Owner != "" || !strings.HasPrefix(strings.ToLower(finding.Rule), "pe_sieve/") {
			continue
		}
		for _, match := range detailBase.FindAllStringSubmatch(finding.Detail, -1) {
			value, err := strconv.ParseUint(match[1], 16, 64)
			if err != nil {
				continue
			}
			owner := ownerOfAddress(value)
			if owner == "" {
				continue
			}
			finding.Owner = owner
			finding.Detail = strings.TrimSpace(fmt.Sprintf(
				"%s; host attribution: %s (dump base 0x%x falls in another analyzer's attributed region)",
				finding.Detail, owner, value))
			break
		}
	}
}

func activeShellcodeSize(path string) int64 {
	info, err := os.Stat(strings.TrimSpace(path))
	if err != nil {
		return 0
	}
	return info.Size()
}

// hygieneSummary keeps the stable static findings and, after a clean
// detection surface, the high/medium stringnalyzer rows. Low stringnalyzer
// fragments are omitted as build-random noise.
func hygieneSummary(findings []Finding) []hygieneFinding {
	return hygieneSummaryFor(findings, true)
}

// hygieneSummaryFor includes high/medium stringnalyzer rows only when
// includeScanner is true. While an EDR or dynamic detection is active, those
// rows are not the objective; the deterministic items remain visible.
func hygieneSummaryFor(findings []Finding, includeScanner bool) []hygieneFinding {
	out := make([]hygieneFinding, 0, 16)
	seen := map[string]struct{}{}
	add := func(finding Finding) bool {
		// Baseline noise is not reducible static work. The continuation check
		// uses the same filter, so the objective and the loop cannot disagree.
		if finding.Signal == "noise" || finding.Signal == "baseline" {
			return false
		}
		indicator := clipUTF8(sanitizeLine(finding.Indicator), 300)
		if indicator == "" {
			return false
		}
		item := hygieneFinding{
			Rule:      clipUTF8(sanitizeLine(finding.Rule), 200),
			Tool:      clipUTF8(sanitizeLine(finding.Tool), 80),
			Severity:  clipUTF8(sanitizeLine(finding.Severity), 20),
			Indicator: indicator,
			Detail:    clipUTF8(sanitizeLine(finding.Detail), 300),
		}
		if len(finding.Sources) > 0 {
			source := finding.Sources[0]
			file := clipUTF8(sanitizeLine(filepath.ToSlash(source.File)), 200)
			item.Source = fmt.Sprintf("%s:%d", file, source.Line)
		}
		key := hygieneKey(item)
		if _, ok := seen[key]; ok {
			return false
		}
		seen[key] = struct{}{}
		out = append(out, item)
		return len(out) >= 16
	}
	for _, finding := range findings {
		if finding.Stage != StageStatic || strings.EqualFold(finding.Tool, "stringnalyzer") {
			continue
		}
		if add(finding) {
			return out
		}
	}
	if !includeScanner {
		return out
	}
	for _, finding := range findings {
		if finding.Stage != StageStatic || !strings.EqualFold(finding.Tool, "stringnalyzer") {
			continue
		}
		if !actionableSeverity(finding.Severity) {
			continue
		}
		if add(finding) {
			return out
		}
	}
	return out
}

func hygieneKey(item hygieneFinding) string {
	return strings.ToLower(strings.TrimSpace(item.Rule)) + "|" + strings.ToLower(strings.TrimSpace(item.Indicator))
}

func formatHygiene(item hygieneFinding) string {
	parts := make([]string, 0, 3)
	if item.Severity != "" {
		parts = append(parts, item.Severity)
	}
	if item.Rule != "" {
		parts = append(parts, item.Rule)
	}
	parts = append(parts, item.Indicator)
	line := strings.Join(parts, " ")
	if item.Source != "" {
		line += " (" + item.Source + ")"
	}
	return clipUTF8(line, 300)
}

// hygieneBacklog reads the stable static findings from the payload later
// cycles restore to, not from a rejected attempt whose state was discarded.
func (e *evolver) hygieneBacklog() []hygieneFinding {
	cycle := e.lastExecuting
	if cycle == nil {
		return nil
	}
	var summary cycleSummary
	if json.Unmarshal([]byte(cycle.Summary), &summary) != nil {
		return nil
	}
	return summary.Hygiene
}

func (e *evolver) hygieneLines() []string {
	items := e.hygieneBacklog()
	out := make([]string, 0, len(items))
	for i, item := range items {
		if i >= 8 {
			break
		}
		out = append(out, formatHygiene(item))
	}
	return out
}

func coverageComplete(summary cycleSummary) bool {
	return len(summary.CoverageMissing) == 0
}

// comparisonBaseline returns the newest payload whose findings can be
// compared. An executing payload with a coverage gap is still the restore
// target, but it cannot reset the finding baseline.
func (e *evolver) comparisonBaseline() *Cycle {
	if e.lastComparable != nil {
		return e.lastComparable
	}
	cycle := e.lastExecuting
	if cycle == nil {
		return nil
	}
	var summary cycleSummary
	if json.Unmarshal([]byte(cycle.Summary), &summary) == nil && !coverageComplete(summary) {
		return nil
	}
	return cycle
}

// comparisonBaselineFor returns the newest verified cycle with complete
// coverage and the same delivered instrumentation as the current one. A cycle
// that was held because its set was new becomes the comparison target as soon
// as the set repeats, so a trade-off that removed findings is not thrown away
// by restoring an older era.
func (e *evolver) comparisonBaselineFor(current *Cycle, summary *cycleSummary) *Cycle {
	if e == nil || summary == nil || summary.Telemetry == nil {
		return e.comparisonBaseline()
	}
	for i := len(e.cycles) - 1; i >= 0; i-- {
		cycle := &e.cycles[i]
		if sameCycle(cycle, current) {
			continue
		}
		if cycle.Execution != executionVerified {
			continue
		}
		var prior cycleSummary
		if json.Unmarshal([]byte(cycle.Summary), &prior) != nil || prior.Telemetry == nil || !coverageComplete(prior) {
			continue
		}
		if sameDelivered(&prior, summary) {
			return cycle
		}
	}
	return e.comparisonBaseline()
}

// memoryBaselineFor returns the previous cycle a verified run can learn from
// when no verified comparison baseline exists. A blocked baseline is valid
// evidence for which finding the edit removed; the regression gate still uses
// only verified cycles.
func (e *evolver) memoryBaselineFor(current *Cycle) *Cycle {
	if e == nil || current == nil {
		return nil
	}
	for i := len(e.cycles) - 1; i >= 0; i-- {
		cycle := &e.cycles[i]
		if sameCycle(cycle, current) {
			continue
		}
		if cycle.Execution != executionVerified && cycle.Execution != executionBlocked {
			continue
		}
		var summary cycleSummary
		if json.Unmarshal([]byte(cycle.Summary), &summary) != nil {
			continue
		}
		if summary.Telemetry == nil || !coverageComplete(summary) {
			continue
		}
		return cycle
	}
	return nil
}

func sameCycle(a, b *Cycle) bool {
	if a == nil || b == nil {
		return false
	}
	if a.ID != 0 && b.ID != 0 {
		return a.ID == b.ID
	}
	return a.LoopID == b.LoopID && a.Iteration == b.Iteration && a.PayloadKey == b.PayloadKey
}

func (e *evolver) coverageHint() string {
	cycle := e.lastExecuting
	if cycle == nil {
		return ""
	}
	var summary cycleSummary
	if json.Unmarshal([]byte(cycle.Summary), &summary) != nil || coverageComplete(summary) {
		return ""
	}
	return fmt.Sprintf("Coverage gap in cycle %d: %s. Its finding counts are not comparable; fix the analyzer coverage or treat the residuals as unresolved.",
		cycle.Iteration, clip(strings.Join(summary.CoverageMissing, "; "), 600))
}

// findingCounts is the metric the loop optimizes: real verdicts, high-severity
// findings, static signature hits, and the total for a secondary comparison.
// Sandbox risk scores are not part of this tuple.
type findingCounts struct {
	High   int
	Medium int
	Static int
	Total  int
	// Verdicts are the sandbox's named detections (Defender threat verdicts on
	// Windows, high-confidence Falco alerts on Linux). They are the loop's
	// primary objective and are compared before the weighted finding score.
	Verdicts int
	// Detection and hygiene are disjoint; context findings (build-random
	// stringnalyzer output, coverage/attribution notes) are excluded from the
	// stable comparison.
	DetectionHigh   int
	DetectionMedium int
	HygieneHigh     int
	HygieneMedium   int
	HygieneStatic   int
	StableTotal     int
	// Keys is the identity set (findingKey) of the attributed memory regions
	// the detection findings name. Two runs of one artifact report the same
	// region under a different rule, so the gate needs the identity to tell a
	// relabelled region from a new one. A summary written before identities
	// were persisted carries none and the gate falls back to the counts.
	Keys map[string]struct{}
}

// countFindings classifies one feedback set. Detection and hygiene are the
// stable classes; context findings are counted in the raw totals but never in
// the comparison.
func countFindings(findings []Finding) findingCounts {
	counts := findingCounts{Total: len(findings)}
	for _, finding := range findings {
		severity := strings.ToLower(strings.TrimSpace(finding.Severity))
		class := classifyFinding(finding)
		switch severity {
		case "critical", "high":
			counts.High++
			switch class {
			case findingDetection:
				counts.DetectionHigh++
			case findingHygiene:
				counts.HygieneHigh++
			}
		case "medium":
			counts.Medium++
			switch class {
			case findingDetection:
				counts.DetectionMedium++
			case findingHygiene:
				counts.HygieneMedium++
			}
		}
		if finding.Stage == StageStatic {
			counts.Static++
		}
		if class == findingHygiene {
			counts.HygieneStatic++
		}
		if class != findingContext {
			counts.StableTotal++
		}
		if class == findingDetection && finding.Owner != "" && finding.RegionSize > 0 {
			if counts.Keys == nil {
				counts.Keys = make(map[string]struct{})
			}
			counts.Keys[findingKey(finding)] = struct{}{}
		}
	}
	return counts
}

// findingNoiseBand is how far the sampled finding score may move between two
// verified cycles without being treated as progress or as a regression. The
// same source and build options do not produce the same finding set twice: a
// thread-sampling analyzer reports a callstack alert on some runs and not
// others, and a memory analyzer reports a region on some runs and not others.
// Four runs of one design in one loop reported 12, 12, 15, and 17 detection
// mediums, and ten runs of another design reported 13 to 16. The observed
// swing is two to five mediums, five weighted, so the band is one step larger
// than the widest measured swing. Within the band the cycle is reported as
// unchanged and the edit neither passes nor fails the gate.
const findingNoiseBand = 10.0

// findingRegression reports whether current is worse than previous. A new
// detection or hygiene high is always a regression. With the high counts
// unchanged, a verdict change decides: a real detection is the loop's primary
// objective, so losing one is progress even when the medium count rises, and
// gaining one is a regression even when the weighted score improves. Only when
// the verdict count is unchanged does the weighted finding score decide, and
// only outside findingNoiseBand, so a material static or hygiene win can
// outweigh a medium increase while run-to-run drift cannot decide anything.
// Inside the band, a cycle that adds an attributed region identity the
// baseline never had is still a regression. Build-random context never decides
// a regression.
func findingRegression(previous, current findingCounts) bool {
	if current.HygieneHigh > previous.HygieneHigh || current.DetectionHigh > previous.DetectionHigh {
		return true
	}
	if current.Verdicts != previous.Verdicts {
		return current.Verdicts > previous.Verdicts
	}
	// A high or a static signature is a property of the artifact, not of a
	// sampling window, so those counts are compared exactly and can still
	// outweigh a medium increase.
	deterministic := deterministicFindingScore(previous, current)
	if deterministic != 0 {
		return deterministic < 0
	}
	// The sampled score decides only outside the band. A stable-total
	// tiebreak would defeat it: the total is mostly sampled mediums, so it
	// moves with them and cannot separate drift from an effect.
	if sampledFindingScore(previous, current) < -findingNoiseBand {
		return true
	}
	// Inside the band the region identities decide what the counts cannot: a
	// cycle that adds a region the baseline did not have is a regression even
	// when the analyzer above it relabelled or resized others, and one that
	// only relabels or drops regions while adding none is drift or progress.
	// A swap (one region replaced by another) is left to the counts above, and
	// a cycle with no identities on either side falls back to them too.
	if len(previous.Keys) > 0 && len(current.Keys) > 0 {
		if added, removed := regionKeyDelta(previous.Keys, current.Keys); added > 0 && removed == 0 {
			return true
		}
	}
	return false
}

// keySet turns a persisted identity list back into the gate's set form.
func keySet(keys []string) map[string]struct{} {
	if len(keys) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(keys))
	for _, key := range keys {
		set[key] = struct{}{}
	}
	return set
}

// regionKeyDelta counts the identities current has that previous lacked and
// the identities previous had that current lost.
func regionKeyDelta(previous, current map[string]struct{}) (added, removed int) {
	for key := range current {
		if _, ok := previous[key]; !ok {
			added++
		}
	}
	for key := range previous {
		if _, ok := current[key]; !ok {
			removed++
		}
	}
	return added, removed
}

// deterministicFindingScore weights the counts a rebuild decides: a static
// signature, a hygiene high. The analyzers' medium counts are excluded because
// they move between runs of one artifact.
func deterministicFindingScore(previous, current findingCounts) float64 {
	return 4*float64(previous.DetectionHigh-current.DetectionHigh) +
		3*float64(previous.Static-current.Static) +
		3*float64(previous.HygieneHigh-current.HygieneHigh)
}

// sampledFindingScore weights only the medium findings the analyzers sample at
// run time. Their count moves between runs of one artifact, so this score is
// compared against findingNoiseBand rather than against zero.
func sampledFindingScore(previous, current findingCounts) float64 {
	return 2 * float64(previous.DetectionMedium-current.DetectionMedium)
}

func shortSHA(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

// finalPayloadVerified treats a check-in from the current payload as healthy
// even when the verification BOF produced no output. LitterBox kills the
// beacon at the capture boundary, so a missing BOF result is not proof of a
// failed payload. The caller passes payloadSeenOnline, never the loop-wide
// agentSeenOnline latch, so a baseline or debugger relaunch cannot vouch for a
// later payload.
func finalPayloadVerified(output string, err error, payloadSeen bool) bool {
	if err == nil && strings.TrimSpace(output) != "" {
		return true
	}
	return payloadSeen
}

// lastVerifiedCycle returns the newest cycle whose payload checked in. The
// finding baseline can lag behind it: a cycle that holds the baseline is still
// the artifact that ran last and the one the final check verifies.
func lastVerifiedCycle(cycles []Cycle) *Cycle {
	for i := len(cycles) - 1; i >= 0; i-- {
		if cycles[i].Execution == executionVerified {
			return &cycles[i]
		}
	}
	return nil
}

// shortPayloadKey abbreviates a payload key for logs and reports.
func shortPayloadKey(key string) string {
	return shortSHA(strings.TrimPrefix(strings.TrimSpace(key), "sha256:"))
}

// watchAgentOnline polls the C2 while one payload runs and latches the first
// successful check-in. The returned flag stays set after the beacon dies.
func (e *evolver) watchAgentOnline(ctx context.Context, uuid string) *atomic.Bool {
	seen := &atomic.Bool{}
	uuid = strings.TrimSpace(uuid)
	if e.cfg.Verify == nil || uuid == "" {
		return seen
	}
	go func() {
		for {
			status, err := e.cfg.Verify.AgentStatus(ctx, uuid)
			if err == nil && status != nil && status.Online {
				seen.Store(true)
				e.agentSeenOnline.Store(true)
				e.payloadSeenOnline.Store(true)
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
		}
	}()
	return seen
}

// checkExecution verifies that a dynamic payload reached the agent runtime. It
// returns the recorded state, the C2 online flag when it was checked, and the
// trace's network event count as corroborating evidence. A latched check-in
// proves the payload ran; only a payload that never checked in and was flagged
// by the EDR is recorded as blocked. The execution state labels the run; the
// round gate still compares measured scores, because a process that checks in
// can be stopped or flagged afterwards.
func (e *evolver) checkExecution(ctx context.Context, traceID int64, dynamic bool, seenOnline *atomic.Bool, edrDetected bool) (string, *bool, int) {
	network := 0
	if e.db != nil && traceID != 0 {
		if count, err := e.db.NetworkEventCount(ctx, traceID); err == nil {
			network = count
		} else {
			e.logClass(logging.ClassWarning, "count network events for trace %d: %v", traceID, err)
		}
	}
	if !dynamic {
		return executionStatic, nil, network
	}
	if seenOnline != nil && seenOnline.Load() {
		online := true
		e.agentSeenOnline.Store(true)
		e.payloadSeenOnline.Store(true)
		return executionVerified, &online, network
	}
	if edrDetected {
		online := false
		return executionBlocked, &online, network
	}
	if e.cfg.Verify == nil || strings.TrimSpace(e.expectedAgentUUID) == "" {
		return executionUnverified, nil, network
	}
	timeout := e.executionCheckTimeout
	if timeout <= 0 {
		timeout = PayloadVerifyTimeout
	}
	deadline := time.Now().Add(timeout)
	for {
		status, err := e.cfg.Verify.AgentStatus(ctx, e.expectedAgentUUID)
		if err != nil {
			// A transient C2 error is not proof that the payload failed to run.
			e.logClass(logging.ClassWarning, "agent status for %s: %v", e.expectedAgentUUID, err)
			return executionUnverified, nil, network
		}
		if status != nil && status.Online {
			online := true
			e.agentSeenOnline.Store(true)
			e.payloadSeenOnline.Store(true)
			return executionVerified, &online, network
		}
		if !time.Now().Before(deadline) {
			break
		}
		wait := time.Second
		if remaining := time.Until(deadline); remaining < wait {
			wait = remaining
		}
		select {
		case <-ctx.Done():
			return executionUnverified, nil, network
		case <-time.After(wait):
		}
	}
	online := false
	return executionOffline, &online, network
}

// applyExecutionGate tracks the last executing cycle and rolls a non-executing
// cycle back to the last payload that actually checked in.
type executionGate int

const (
	gateUnchanged executionGate = iota
	gateExecuting
	gateBlocked
	gateRestore
	gateRegressed
	// gateScoreProgress means the cycle lowered the best endpoint malware
	// score; the source is kept.
	gateScoreProgress
	// gateScoreRegressed means the cycle raised the score above the best one;
	// the host restores the best-scoring source.
	gateScoreRegressed
	// gateDetectionRegressed means the endpoint blocked the cycle after a
	// verified payload; a check-in is stronger real-world proof than a lower
	// blocked score, so the host restores the last executing baseline.
	gateDetectionRegressed
)

// edrScoreEpsilon keeps floating-point noise from flipping the gate.
const edrScoreEpsilon = 0.005

// cycleFindingCounts reads the comparable finding counts from a cycle
// summary. Older rows without the fields count as zero; the total comes from
// the cycle row so it is available even when the summary is absent.
func cycleFindingCounts(cycle *Cycle) findingCounts {
	if cycle == nil {
		return findingCounts{}
	}
	counts := findingCounts{Total: cycle.Findings}
	if strings.TrimSpace(cycle.Summary) == "" {
		return counts
	}
	var summary cycleSummary
	if json.Unmarshal([]byte(cycle.Summary), &summary) != nil {
		return counts
	}
	counts = countsFromSummary(summary, cycle.Findings)
	if cycle.Verdicts > counts.Verdicts {
		// The column is persisted separately from the summary, so an older
		// summary without the verdict list must not hide a real detection.
		counts.Verdicts = cycle.Verdicts
	}
	return counts
}

func summaryFindingCounts(summary cycleSummary, total int) findingCounts {
	return countsFromSummary(summary, total)
}

func countsFromSummary(summary cycleSummary, total int) findingCounts {
	counts := findingCounts{
		High: summary.HighFindings, Medium: summary.MediumFindings,
		Static: summary.StaticFindings, Total: total,
		Verdicts: len(summary.Verdicts),
	}
	if summary.DetectionClassified {
		counts.DetectionHigh = summary.DetectionHigh
		counts.DetectionMedium = summary.DetectionMedium
		counts.HygieneHigh = summary.HygieneHigh
		counts.HygieneMedium = summary.HygieneMedium
		counts.HygieneStatic = summary.HygieneStatic
		counts.StableTotal = summary.StableTotal
		counts.Keys = keySet(summary.RegionKeys)
		return counts
	}
	// Older summaries have no class split. Treat their high/medium/static
	// counts as the stable set so a resumed loop keeps the previous gate.
	counts.DetectionHigh = counts.High
	counts.DetectionMedium = counts.Medium
	counts.HygieneStatic = counts.Static
	counts.StableTotal = total
	return counts
}

// setPreservedShellcode records the shellcode that belongs to the payload the
// execution or score gate can restore. Rotation keeps it so a rollback can
// return to a known executing state or the best endpoint score.
func (e *evolver) setPreservedShellcode(path string) {
	path = strings.TrimSpace(path)
	if path == "" {
		return
	}
	previous := e.preservedShellcode
	e.preservedShellcode = path
	if previous != "" && previous != path {
		e.cleanupShellcode(previous)
	}
}

func (e *evolver) linkEdits(ctx context.Context, iteration int, payloadID int64) error {
	_, err := e.db.db.ExecContext(ctx, `
		UPDATE loop_edits SET next_payload_id = ?
		WHERE loop_id = ? AND iteration = ? AND next_payload_id IS NULL AND reverted = 0 AND kind = ?`,
		payloadID, e.cfg.LoopID, iteration, EditKindModel)
	return err
}

func writeLoopReport(storeRoot, loopID, report string) (string, error) {
	return writeLoopText(storeRoot, loopID, report)
}

func writeLoopSummary(storeRoot, loopID, summary string) (string, error) {
	return writeLoopText(storeRoot, loopID+"-summary", summary)
}

func writeLoopText(storeRoot, name, text string) (string, error) {
	if strings.TrimSpace(storeRoot) == "" {
		return "", fmt.Errorf("store root is empty")
	}
	dir := filepath.Join(storeRoot, "reports")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	name = sanitizeName(name)
	if name == "" {
		name = "loop"
	}
	path := filepath.Join(dir, name+".md")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		return "", err
	}
	return path, nil
}

// executionHint makes a non-executing payload the first thing a resumed session
// sees, because its analyzer score is not evidence about evasion.
func (e *evolver) executionHint() string {
	return "Execution gate: a round candidate that never started or never checked in is rejected; a blocked candidate is a real endpoint measurement, not an execution failure. Fix the execution cause before changing detection code."
}

// dossier is the compact state carried into a fresh agent session. It spans
// attempts so a restart sees the logical loop's history, not just its own
// baseline.
func (e *evolver) dossier() string {
	if hash := e.computeSourceTreeHash(); hash != "" {
		e.sourceTreeHash = hash
	}
	var b strings.Builder
	fmt.Fprintf(&b, "- logical loop: %s; attempt %d (%s)\n", e.baseLoopID, e.attempt, attemptLabel(e.attempt))
	fmt.Fprintf(&b, "- rounds used: %d of %d global; %d in this attempt\n", e.usedRounds(), e.cfg.Iterations, e.iteration())
	if e.globalUsed > 0 {
		fmt.Fprintf(&b, "- prior attempts used %d rounds before this attempt\n", e.globalUsed)
	}
	if e.sourceTreeHash != "" {
		fmt.Fprintf(&b, "- source tree: %s\n", e.sourceTreeHash)
	}
	priorHash := answerString(e.priorAnswer, "source_tree_hash")
	if priorHash == "" {
		priorHash = e.priorSourceHash
	}
	if priorHash != "" && priorHash != e.sourceTreeHash {
		fmt.Fprintf(&b, "- prior attempt source tree: %s\n", priorHash)
	}
	if e.priorLastGood != nil {
		fmt.Fprintf(&b, "- last executing payload from a prior attempt: %s\n", lastGoodRef(e.priorLastGood))
	}
	if len(e.priorAnswer) > 0 {
		if summary := answerString(e.priorAnswer, "summary"); summary != "" {
			fmt.Fprintf(&b, "- prior attempt summary: %s\n", clip(sanitizeLine(summary), 600))
		}
		if residual, ok := e.priorAnswer["residual"]; ok {
			fmt.Fprintf(&b, "- prior attempt residuals: %s\n", clip(fmt.Sprintf("%v", residual), 600))
		}
		if verifyErr := answerString(e.priorAnswer, "payload_verification_error"); verifyErr != "" {
			fmt.Fprintf(&b, "- prior attempt verification error: %s\n", clip(sanitizeLine(verifyErr), 400))
		}
	}
	for _, line := range e.pendingEditLines(6) {
		fmt.Fprintf(&b, "- %s\n", line)
	}
	fmt.Fprintf(&b, "- active shellcode: %s\n", e.shellcode)
	fmt.Fprintf(&b, "- active shellcode producer: %s\n", headerOrNone(e.activeProducer))
	fmt.Fprintf(&b, "- build options: %s\n", formatBuildOptions(e.buildOptionsSnapshot()))
	if producer := strings.TrimSpace(e.activeProducer); producer != "" {
		fmt.Fprintf(&b, "- producer options (%s): %s\n", producer, formatBuildOptions(e.activeProducerOptions()))
	}
	if backlog := e.hygieneLines(); len(backlog) > 0 {
		fmt.Fprintf(&b, "- static hygiene backlog: %s\n", strings.Join(backlog, " | "))
	}
	if names := e.producerNames(); len(names) > 0 {
		fmt.Fprintf(&b, "- producers: %s\n", strings.Join(names, ", "))
	}
	fmt.Fprintf(&b, "- editable roots: %s\n", e.roots.describe())
	for _, cycle := range e.recentCycles(8) {
		var summary cycleSummary
		_ = json.Unmarshal([]byte(cycle.Summary), &summary)
		files := make([]string, 0, len(summary.Edits))
		for _, edit := range summary.Edits {
			files = append(files, edit.Module+"/"+edit.File)
		}
		attempt := cycle.Attempt
		if attempt < 1 {
			attempt = logicalAttempt(e.baseLoopID, cycle.LoopID)
		}
		global := cycle.GlobalIteration
		if global < 1 {
			global = e.globalUsed + cycle.Iteration
		}
		fmt.Fprintf(&b, "- attempt %d cycle %d (global %d): mechanism=%s technique=%s findings=%d high=%d medium=%d static=%d verdicts=%d execution=%s network=%d shellcode=%s files=%s\n",
			attempt, cycle.Iteration, global, headerOrNone(summary.Mechanism), headerOrNone(summary.Technique),
			cycle.Findings, summary.HighFindings, summary.MediumFindings, summary.StaticFindings, cycle.Verdicts,
			headerOrNone(summary.Execution), summary.NetworkEvents,
			headerOrNone(filepath.Base(summary.Shellcode)), joinOrNone(files))
		if len(summary.BuildOptions) > 0 || len(summary.ProducerOptions) > 0 {
			fmt.Fprintf(&b, "  build: %s; producer %s: %s\n",
				formatBuildOptions(summary.BuildOptions), headerOrNone(summary.Producer),
				formatBuildOptions(summary.ProducerOptions))
		}
		if len(summary.CoverageMissing) > 0 {
			fmt.Fprintf(&b, "  coverage: missing %s\n", clip(strings.Join(summary.CoverageMissing, "; "), 400))
		}
		if summary.RecoveredBy != "" {
			fmt.Fprintf(&b, "  recovered_by=%s cause=%s\n", summary.RecoveredBy, clip(sanitizeLine(summary.DebuggerCause), 240))
		}
		if strings.TrimSpace(summary.Note) != "" {
			fmt.Fprintf(&b, "  tested: %s\n", clip(sanitizeLine(summary.Note), 240))
		}
		if strings.TrimSpace(summary.Prediction) != "" {
			fmt.Fprintf(&b, "  predicted: %s -> %s\n", clip(sanitizeLine(summary.Prediction), 240), headerOrNone(summary.PredictionResult))
		}
		for i, edit := range summary.Edits {
			if i >= 2 {
				break
			}
			fmt.Fprintf(&b, "  edit: %s/%s — %s\n", edit.Module, edit.File, clip(sanitizeLine(edit.Reason), 220))
		}
		if len(summary.TopFindings) > 0 {
			fmt.Fprintf(&b, "  top: %s\n", strings.Join(limitStrings(summary.TopFindings, 4), " | "))
		}
		if len(summary.EffectiveBuild) > 0 {
			fmt.Fprintf(&b, "  built: %s\n", formatBuildOptions(summary.EffectiveBuild))
		}
		if len(summary.Regions) > 0 {
			fmt.Fprintf(&b, "  regions: %s\n", strings.Join(summary.Regions, "; "))
		}
		if len(summary.Evidence) > 0 {
			fmt.Fprintf(&b, "  evidence: %s\n", strings.Join(limitStrings(summary.Evidence, 6), "; "))
		}
		if len(summary.ResidualFindings) > 0 {
			fmt.Fprintf(&b, "  residual (no source location; not fixable by an edit): %s\n",
				strings.Join(limitStrings(summary.ResidualFindings, 4), " | "))
		}
		if len(summary.KBRefs) > 0 {
			fmt.Fprintf(&b, "  kb: %s\n", strings.Join(limitStrings(summary.KBRefs, 4), ", "))
		}
	}
	if len(e.lastAnswer) > 0 {
		if mechanism, ok := e.lastAnswer["mechanism"]; ok {
			fmt.Fprintf(&b, "- last mechanism: %s\n", clip(fmt.Sprintf("%v", mechanism), 80))
		}
		if summary, ok := e.lastAnswer["summary"]; ok {
			fmt.Fprintf(&b, "- last answer summary: %s\n", clip(fmt.Sprintf("%v", summary), 600))
		}
		if residual, ok := e.lastAnswer["residual"]; ok {
			fmt.Fprintf(&b, "- decided residuals: %s\n", clip(fmt.Sprintf("%v", residual), 600))
		}
	}
	return b.String()
}

// roundState is the retained state the round objective and stop logic read.
type roundState struct {
	champion       ChampionState
	hasChampion    bool
	undecided      int
	reducible      []string
	baselineReason string
}

// loadRoundState reads the champion and the decision it may still owe.
func (e *evolver) loadRoundState(ctx context.Context) roundState {
	var state roundState
	if e.db == nil {
		return state
	}
	champion, ok, err := e.db.Champion(ctx, e.roundLoopID())
	if err != nil || !ok || strings.TrimSpace(champion.CommitSHA) == "" {
		return state
	}
	state.champion = champion
	state.hasChampion = true
	if round, ok, err := e.db.UndecidedRound(ctx, e.roundLoopID()); err == nil && ok {
		state.undecided = round
	}
	state.reducible = reducibleFindingLines(champion.Findings)
	if !champion.Measured {
		// The reason the retained source produced no measurement is the most
		// actionable evidence for the next round.
		if rounds, err := e.db.Rounds(ctx, e.roundLoopID()); err == nil && len(rounds) > 0 {
			if result, err := e.db.LoadRound(ctx, e.roundLoopID(), rounds[len(rounds)-1].Round); err == nil {
				if baseline, ok := roundBaseline(result); ok {
					state.baselineReason = baseline.Candidate.Reason
				}
			}
		}
	}
	return state
}

// roundNeedsMoreWork reports whether the retained champion still has work:
// no measured champion, an undecided round, a detection high, or a row the
// loop can still act on.
func (e *evolver) roundNeedsMoreWork(ctx context.Context) bool {
	if e.db == nil {
		return false
	}
	state := e.loadRoundState(ctx)
	if !state.hasChampion || state.undecided > 0 {
		return true
	}
	// A verified champion with no endpoint score is a success, not an
	// unmeasured build: the payload ran and checked in, and no
	// malware-prevention alert fired, so the classifier produced no score.
	if !state.champion.Measured && state.champion.Execution != executionVerified {
		return true
	}
	return state.champion.High || len(state.reducible) > 0
}

// reducibleFindingLines returns the high/medium rows a round can still act on.
// The analyzer's sandbox-cleanup baseline is not payload behavior, so it never
// counts as work even though Elastic labels it medium.
func reducibleFindingLines(findings []string) []string {
	var out []string
	for _, finding := range findings {
		fields := strings.Fields(finding)
		if len(fields) == 0 {
			continue
		}
		if len(fields) > 1 && strings.EqualFold(fields[1], elasticHarnessCleanupFinding) {
			continue
		}
		if actionableSeverity(fields[0]) {
			out = append(out, finding)
		}
	}
	return out
}

// roundObjective derives the objective from the retained champion. An
// unmeasured champion is a build failure, a blocked champion is a detection
// result, and only an offline or unverified one is an execution failure.
// Actions name their actor: the editor calls RoundEvaluate, the planner
// applies RoundDecision.
func (e *evolver) roundObjective() string {
	const firstRound = "Plan the first round: name one to four techniques as payload-module source patches. A round composes every single trait and every pair it declares, so a second technique is how a stack is measured, and a known-good trait from an earlier loop is not in this loop's champion until a round promotes it. The editor applies the traits and calls RoundEvaluate; the round measures the retained source as its baseline candidate and the trait candidates under one build identity. No round is measured yet, so no decision is owed: do not call RoundDecision until RoundEvaluate returns a table."
	if e.db == nil {
		return firstRound
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	state := e.loadRoundState(ctx)
	if !state.hasChampion {
		return firstRound
	}
	if state.undecided > 0 {
		return fmt.Sprintf("Decide round %d before changing anything: the planner calls RoundDecision with the candidate id that becomes the champion and the traits to keep or drop.", state.undecided)
	}
	champion := state.champion
	rows := strings.Join(limitStrings(state.reducible, 4), "; ")
	if champion.Execution == executionVerified && !champion.High {
		if rows == "" {
			return "Stop: the retained source executed and its agent checked in, no detection high is recorded, and no actionable finding remains. No endpoint score exists because no malware-prevention alert fired."
		}
		return "Reduce the remaining findings: " + rows + ". The endpoint raised no verdict on a verified champion, so these are static residuals."
	}
	if !champion.Measured {
		if champion.Execution == executionVerified {
			if rows == "" {
				rows = "the highest-priority rows in the round table"
			}
			return "Remove the detection the champion still carries: " + rows + ". The payload verified, so this is a detection result, not an execution failure."
		}
		reason := clip(sanitizeLine(state.baselineReason), 300)
		if reason == "" {
			reason = "the retained artifact was not detonated"
		}
		return "The retained source has no measured artifact: " + reason + ". This is a build or PE preflight failure, not a detection result; fix it first. The round's baseline candidate becomes the reference. The editor calls RoundEvaluate; a decision follows only after a round is measured."
	}
	switch champion.Execution {
	case executionOffline, executionUnverified, "":
		return "Restore execution: the champion did not run or its agent did not check in. Fix that cause before another detection change; detections and static findings are not this run's objective."
	}
	if champion.High {
		if rows == "" {
			rows = "the highest-priority rows in the round table"
		}
		return "Remove the detection the champion still carries: " + rows + ". This is the only objective while a detection remains; static findings are residuals."
	}
	if rows != "" {
		return "Reduce the remaining findings: " + rows + ". No detection high remains, so static and medium rows are this run's objective."
	}
	return "Stop: no detection high is recorded against the champion and no reducible finding remains."
}

func headerOrNone(value string) string {
	if strings.TrimSpace(value) == "" {
		return "none"
	}
	return value
}

func joinOrNone(values []string) string {
	if len(values) == 0 {
		return "none"
	}
	return strings.Join(values, ",")
}

func limitStrings(values []string, n int) []string {
	if len(values) <= n {
		return values
	}
	return values[:n]
}

// takeOperatorPrompts drains queued instructions and logs them. The queue is
// local operator input, not sandbox telemetry, so it is safe to surface as a
// directive to the model.
func (e *evolver) takeOperatorPrompts() []string {
	if e.operatorPrompts == nil {
		return nil
	}
	prompts := e.operatorPrompts.Drain()
	for _, prompt := range prompts {
		e.logClass(logging.ClassWarning, "operator prompt: %s", prompt)
	}
	return prompts
}

func (e *evolver) needsMoreWork(ctx context.Context) bool {
	return e.roundNeedsMoreWork(ctx)
}

func actionableFinding(finding Finding) bool {
	if finding.Signal == "noise" || finding.Signal == "baseline" {
		return false
	}
	if finding.Rule == "defender/verdict" {
		return true
	}
	if isEDRDetection(finding) {
		return true
	}
	// An analyzer region attributed to the payload module or the producer is
	// plannable even without a literal source line: the owner decides the
	// edit. The attribution is analyzer evidence, not a new detection.
	if finding.Owner != "" && actionableSeverity(finding.Severity) {
		return true
	}
	if finding.Stage == StageTelemetry && actionableTelemetryRule(finding.Rule) && actionableSeverity(finding.Severity) {
		return true
	}
	if len(finding.Sources) == 0 {
		return false
	}
	return finding.Severity == "high" || finding.Severity == "critical" ||
		(finding.Stage == StageTelemetry && finding.Severity == "medium")
}

// actionableTelemetryRule names the RedEdr behaviors an EDR can act on. A
// generic analyzer summary or an instrumentation note is not in this set.
func actionableTelemetryRule(rule string) bool {
	switch strings.ToLower(strings.TrimSpace(rule)) {
	case "telemetry/cross-process-write",
		"telemetry/cross-process-protect",
		"telemetry/cross-process-alloc",
		"telemetry/self-protect",
		"telemetry/thread-suspend",
		"telemetry/remote-thread",
		"telemetry/child-process",
		"telemetry/process-access",
		"telemetry/thread-access",
		"telemetry/map-view",
		"telemetry/file-write",
		"telemetry/network",
		"telemetry/hook",
		"telemetry/memfd",
		"telemetry/ptrace",
		"telemetry/process-vm",
		"telemetry/exec-memory",
		"telemetry/kernel-module",
		"telemetry/namespace",
		"telemetry/writable-exec":
		return true
	}
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(rule)), "falco/")
}

// --- Norma agent -----------------------------------------------------------

func (e *evolver) verifyEnabled() bool {
	return e.cfg.Verify != nil
}

func (e *evolver) inspectFeedbackTool() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: toolInspectFeedback,
		Description: "Return the stored feedback for a payload or run: high/static finding counts, top findings " +
			"with source locations, pending stages, telemetry trace, and edits that produced it. The sandbox score is informational. Full feedback stays in SQLite.",
		Prompt: "Inspect stored detection feedback.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"run_id":      map[string]any{"type": "string"},
				"payload_key": map[string]any{"type": "string"},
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
			body, runID, payloadKey, err := e.loadFeedback(ctx, args.RunID, args.PayloadKey)
			if err != nil {
				return tool.Errorf(fmt.Sprintf("%v", err)), nil
			}
			var feedback Feedback
			if err := json.Unmarshal(body, &feedback); err != nil {
				return tool.Errorf("decode feedback"), nil
			}
			edits, _ := e.db.EditsForPayload(ctx, payloadKey)
			out := feedbackSummary(feedback, runID, payloadKey, edits)
			data, _ := json.Marshal(out)
			return tool.Text(string(data)), nil
		},
	})
}

func (e *evolver) payloadsTool() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        toolPayloads,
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
		Name: toolComparePayloads,
		Description: "Diff two payloads' per-payload telemetry views. Returns the largest added and removed " +
			"event signatures, which shows what the source edit changed. Omit from/to to compare the current payload with its parent.",
		Prompt: "Compare payload telemetry.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"from": map[string]any{"type": "string", "description": "Previous payload key."},
				"to":   map[string]any{"type": "string", "description": "Current payload key."},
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
			from, to := args.From, args.To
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

func (e *evolver) editSourceTool() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: toolEditSource,
		Description: "Replace one exact string in a module source file, or create a new file by passing an empty old_string. " +
			"module selects the payload module (default), a producer module (donut, crystal_pack), or an agent source root (c_agent, go_agent). " +
			"Set replace_all to replace every occurrence. For whole-file writes, multi-edit patches, or deletion use SourceWrite, SourceMultiEdit, or SourceDelete. " +
			"crystal_pack links postex-loader/src and rebuilds it on the next BuildShellcode; donut rebuilds src/. " +
			"The edit is atomic, stored in SQLite with before/after text, and takes effect on the next " + toolRoundEvaluate + ".",
		Prompt: "Apply one source edit or create one source file.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"module":      map[string]any{"type": "string", "description": "Writable source root: the payload module (default), donut, crystal_pack, c_agent, or go_agent."},
				"file":        map[string]any{"type": "string", "description": "Path relative to the module root; its parent directory must already exist."},
				"old_string":  map[string]any{"type": "string", "description": "Exact text to replace; must occur once unless replace_all is set. Empty creates the file and requires it not to exist."},
				"new_string":  map[string]any{"type": "string", "description": "Replacement text, or the full content when creating a file."},
				"replace_all": map[string]any{"type": "boolean", "description": "Replace every occurrence instead of requiring a unique match."},
				"reason":      map[string]any{"type": "string", "description": "Why this edit removes the finding."},
			},
			"required": []string{"file", "new_string"},
		},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var args struct {
				Module     string `json:"module"`
				File       string `json:"file"`
				OldString  string `json:"old_string"`
				NewString  string `json:"new_string"`
				ReplaceAll bool   `json:"replace_all"`
				Reason     string `json:"reason"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return tool.Errorf("invalid arguments"), nil
			}
			if e.usedRounds() >= e.cfg.Iterations {
				return tool.Errorf("iteration limit reached; the edit could not be built or tested"), nil
			}
			root, err := e.root(args.Module)
			if err != nil {
				return tool.Errorf(fmt.Sprintf("%v", err)), nil
			}
			if !root.Writable {
				return tool.Errorf(fmt.Sprintf("source root %s is read-only", root.Name)), nil
			}
			if err := e.requireProducerContract(root.Name, args.File); err != nil {
				return tool.Errorf(fmt.Sprintf("%v", err)), nil
			}
			result, err := e.applyEdit(ctx, root, args.File, args.OldString, args.NewString, args.Reason, args.ReplaceAll)
			if err != nil {
				return tool.Errorf(fmt.Sprintf("%v", err)), nil
			}
			data, _ := json.Marshal(result)
			return tool.Text(string(data)), nil
		},
	})
}

// producerContract is the manifest-declared reading a producer edit needs
// before the first change.
type producerContract struct {
	docs     []string
	prefixes []string
	query    []string
}

func (e *evolver) producerContract(module string) producerContract {
	dir, ok := ProducerForName(module)
	if !ok {
		return producerContract{}
	}
	configs, err := modconfig.ReadConfigs(filepath.Join(dir, "config.json"))
	if err != nil {
		return producerContract{}
	}
	for _, mod := range configs {
		if mod != nil && strings.EqualFold(mod.Name, module) {
			return producerContract{
				docs:     mod.ContractDocs,
				prefixes: mod.ContractPrefixes,
				query:    mod.ContractQuery,
			}
		}
	}
	return producerContract{}
}

// requireProducerContract enforces the reading a producer edit needs when its
// manifest declares contract documents.
func (e *evolver) requireProducerContract(module, file string) error {
	if e == nil {
		return nil
	}
	contract := e.producerContract(module)
	if len(contract.prefixes) == 0 {
		return nil
	}
	rel := strings.ToLower(strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(file), "\\", "/"), strings.ToLower(module)+"/"))
	matched := false
	for _, prefix := range contract.prefixes {
		prefix = strings.ToLower(strings.TrimSpace(prefix))
		if prefix != "" && (rel == prefix || strings.HasPrefix(rel, prefix)) {
			matched = true
			break
		}
	}
	if !matched {
		return nil
	}
	var missing []string
	for _, doc := range contract.docs {
		if _, ok := e.producerReads.Load(module + "|" + strings.ToLower(doc)); !ok {
			missing = append(missing, "SourceRead module="+module+" path="+doc)
		}
	}
	if e.knowledge != nil && len(contract.query) > 0 {
		if _, ok := e.producerQueries.Load(module); !ok {
			missing = append(missing, fmt.Sprintf("KnowledgeSearch %q", strings.Join(contract.query, " ")))
		}
	}
	if len(missing) == 0 {
		return nil
	}
	return fmt.Errorf("%s edits require the module contract first: %s", module, strings.Join(missing, "; "))
}

// producerContractQuery reports whether a knowledge query satisfies a
// producer's declared contract tokens.
func producerContractQuery(module, query string) bool {
	dir, ok := ProducerForName(module)
	if !ok {
		return false
	}
	configs, err := modconfig.ReadConfigs(filepath.Join(dir, "config.json"))
	if err != nil {
		return false
	}
	q := strings.ToLower(query)
	for _, mod := range configs {
		if mod == nil || !strings.EqualFold(mod.Name, module) {
			continue
		}
		for _, token := range mod.ContractQuery {
			if token = strings.ToLower(strings.TrimSpace(token)); token != "" && strings.Contains(q, token) {
				return true
			}
		}
	}
	return false
}

// producerForQuery names the configured producer whose contract a query
// satisfies, if any.
func (e *evolver) producerForQuery(query string) string {
	for _, name := range e.producerNames() {
		if producerContractQuery(name, query) {
			return name
		}
	}
	return ""
}

type editResult struct {
	Module  string `json:"module"`
	File    string `json:"file"`
	From    string `json:"from,omitempty"`
	Line    int    `json:"line"`
	Bytes   int    `json:"bytes"`
	Created bool   `json:"created,omitempty"`
	Reason  string `json:"reason,omitempty"`
	Message string `json:"message"`
}

// forbiddenLoaderMechanisms name mechanisms that add an explicit detection
// surface instead of an anonymous mapping. A memfd is a named kernel object
// with its own sandbox verdict, so the host rejects an edit that introduces
// one even when the model's hypothesis says otherwise. Removal remains allowed.
var forbiddenLoaderMechanisms = []string{"sys_memfd_create", "memfd_create(", "__nr_memfd_create"}

func introducesForbiddenLoaderMechanism(oldText, newText string) string {
	oldLower := strings.ToLower(oldText)
	newLower := strings.ToLower(newText)
	for _, token := range forbiddenLoaderMechanisms {
		if strings.Contains(newLower, token) && !strings.Contains(oldLower, token) {
			return token
		}
	}
	return ""
}

func (e *evolver) applyEdit(ctx context.Context, root sourceRoot, file, oldText, newText, reason string, replaceAll bool) (editResult, error) {
	if newText == "" {
		return editResult{}, fmt.Errorf("new_string is required")
	}
	creating := oldText == ""
	if creating {
		if len(newText) > maxSourceFileBytes {
			return editResult{}, fmt.Errorf("new file exceeds the %d byte source bound", maxSourceFileBytes)
		}
	} else {
		if oldText == newText {
			return editResult{}, fmt.Errorf("old_string and new_string are identical")
		}
		if len(oldText) > 16<<10 || len(newText) > 16<<10 {
			return editResult{}, fmt.Errorf("edit text exceeds 16 KiB")
		}
	}
	if token := introducesForbiddenLoaderMechanism(oldText, newText); token != "" {
		return editResult{}, fmt.Errorf("refusing to introduce %s: a memfd is a named kernel object and an explicit detection signal, not an evasion win", token)
	}
	var updated sourceWrite
	var err error
	if creating {
		updated, err = createSourceFile(root, file, newText)
	} else {
		updated, err = writeSourceFileCount(root, file, oldText, newText, replaceAll)
	}
	if err != nil {
		return editResult{}, err
	}
	return e.recordSourceEdit(ctx, root, file, oldText, newText, reason, creating, updated)
}

// recordSourceEdit persists one applied change and rolls the source back when
// the database record fails, so the tree never diverges from loop history.
func (e *evolver) recordSourceEdit(ctx context.Context, root sourceRoot, file, oldText, newText, reason string, created bool, updated sourceWrite) (editResult, error) {
	iteration := e.iteration() + 1
	if err := e.db.SaveEdit(ctx, EditRecord{
		LoopID: e.cfg.LoopID, Iteration: iteration,
		Module: root.Name, File: file, Old: oldText, New: newText, Created: created, Reason: reason,
	}); err != nil {
		if created {
			if removeErr := os.Remove(updated.Path); removeErr != nil {
				return editResult{}, fmt.Errorf("save edit: %w (remove %s failed: %v)", err, file, removeErr)
			}
		} else if restoreErr := restoreSourceFile(updated.Path, updated.Original); restoreErr != nil {
			return editResult{}, fmt.Errorf("save edit: %w (restore %s failed: %v)", err, file, restoreErr)
		}
		return editResult{}, fmt.Errorf("save edit: %w", err)
	}
	e.logClass(logging.ClassEdit, "%s/%s:%d (%s): %s", root.Name, file, updated.Line, reason, clip(newText, 160))
	if e.editTouchesAgentSource(root) {
		e.agentSourceDirty.Store(true)
	}
	message := "edit applied; call " + toolRoundEvaluate + " to rebuild and detonate"
	if created {
		message = "file created; call " + toolRoundEvaluate + " to rebuild and detonate"
	}
	return editResult{
		Module: root.Name, File: file, Line: updated.Line, Bytes: len(updated.Updated),
		Created: created, Reason: reason, Message: message,
	}, nil
}

// sourceWrite records one atomic source replacement and the file state it
// replaced, so a failed database record can be rolled back.
type sourceWrite struct {
	Updated  string
	Line     int
	Path     string
	Original []byte
}

// writeSourceFile replaces one exact string in a writable module file and
// rejects edits that remove a documented module or option from config.json.
func writeSourceFile(root sourceRoot, file, oldText, newText string) (sourceWrite, error) {
	return writeSourceFileCount(root, file, oldText, newText, false)
}

// writeSourceFileCount is writeSourceFile with an optional replace-all mode.
// Reverts always use the unique-match path, so a reverted write cannot spread
// to unrelated text.
func writeSourceFileCount(root sourceRoot, file, oldText, newText string, replaceAll bool) (sourceWrite, error) {
	if !root.Writable {
		return sourceWrite{}, fmt.Errorf("source root %s is read-only", root.Name)
	}
	file = sourceRelativeFile(root, file)
	path, err := analystPath(root.Dir, file)
	if err != nil {
		return sourceWrite{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return sourceWrite{}, fmt.Errorf("read %s: %w", file, err)
	}
	content := string(data)
	count := strings.Count(content, oldText)
	if count == 0 {
		return sourceWrite{}, fmt.Errorf("%s: old_string not found", file)
	}
	if count > 1 && !replaceAll {
		return sourceWrite{}, fmt.Errorf("%s: old_string must occur exactly once (%d matches); add context or set replace_all", file, count)
	}
	index := strings.Index(content, oldText)
	line := strings.Count(content[:index], "\n") + 1
	updated := strings.Replace(content, oldText, newText, 1)
	if replaceAll {
		updated = strings.ReplaceAll(content, oldText, newText)
	}
	if strings.EqualFold(filepath.Base(path), "config.json") {
		if err := guardModuleConfig(content, updated); err != nil {
			return sourceWrite{}, err
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		return sourceWrite{}, fmt.Errorf("stat %s: %w", file, err)
	}
	if err := writeFileAtomic(path, []byte(updated), info.Mode().Perm()); err != nil {
		return sourceWrite{}, fmt.Errorf("replace %s: %w", file, err)
	}
	return sourceWrite{Updated: updated, Line: line, Path: path, Original: data}, nil
}

func sourceRelativeFile(root sourceRoot, file string) string {
	file = strings.TrimSpace(strings.ReplaceAll(file, "\\", "/"))
	if prefix, rest, ok := strings.Cut(file, "/"); ok && strings.EqualFold(prefix, root.Name) {
		file = rest
	}
	return file
}

// createSourceFile writes a new file inside a writable root. The file must not
// exist and its parent directory must already exist, so a create can never
// replace source.
func createSourceFile(root sourceRoot, file, content string) (sourceWrite, error) {
	if !root.Writable {
		return sourceWrite{}, fmt.Errorf("source root %s is read-only", root.Name)
	}
	file = sourceRelativeFile(root, file)
	path, err := newSourcePath(root, file)
	if err != nil {
		return sourceWrite{}, err
	}
	handle, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		if os.IsExist(err) {
			return sourceWrite{}, fmt.Errorf("%s already exists; edit it with old_string and new_string", file)
		}
		return sourceWrite{}, fmt.Errorf("create %s: %w", file, err)
	}
	removeOnError := func(cause error) (sourceWrite, error) {
		_ = handle.Close()
		_ = os.Remove(path)
		return sourceWrite{}, cause
	}
	if _, err := handle.WriteString(content); err != nil {
		return removeOnError(fmt.Errorf("write %s: %w", file, err))
	}
	if err := handle.Sync(); err != nil {
		return removeOnError(fmt.Errorf("sync %s: %w", file, err))
	}
	if err := handle.Close(); err != nil {
		_ = os.Remove(path)
		return sourceWrite{}, fmt.Errorf("close %s: %w", file, err)
	}
	return sourceWrite{Updated: content, Line: 1, Path: path}, nil
}

// newSourcePath resolves a not-yet-existing file inside the root. The parent
// directory is resolved through symlinks and checked against the root, so a
// create cannot escape it.
func newSourcePath(root sourceRoot, file string) (string, error) {
	if file == "" || !analystSourcePath.MatchString(file) {
		return "", fmt.Errorf("invalid source path")
	}
	rootReal, err := filepath.EvalSymlinks(root.Dir)
	if err != nil {
		return "", fmt.Errorf("resolve module directory: %w", err)
	}
	clean := filepath.Clean(filepath.FromSlash(file))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("source path escapes the module directory")
	}
	parent := filepath.Dir(clean)
	parentReal, err := filepath.EvalSymlinks(filepath.Join(rootReal, parent))
	if err != nil {
		return "", fmt.Errorf("resolve source directory: %w", err)
	}
	rel, err := filepath.Rel(rootReal, parentReal)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("source path escapes the module directory")
	}
	path := filepath.Join(parentReal, filepath.Base(clean))
	if _, err := os.Lstat(path); err == nil {
		return "", fmt.Errorf("%s already exists; edit it with old_string and new_string", file)
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("stat %s: %w", file, err)
	}
	return path, nil
}

// removeCreatedSourceFile deletes a file this loop created. It refuses when
// the file no longer matches the recorded content, so a hand edit is not lost.
func removeCreatedSourceFile(root sourceRoot, file, expected string) (string, error) {
	if !root.Writable {
		return "", fmt.Errorf("source root %s is read-only", root.Name)
	}
	file = sourceRelativeFile(root, file)
	path, err := analystPath(root.Dir, file)
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", file, err)
	}
	if string(data) != expected {
		return "", fmt.Errorf("%s changed since it was created; refusing to delete it", file)
	}
	if err := os.Remove(path); err != nil {
		return "", fmt.Errorf("remove %s: %w", file, err)
	}
	return path, nil
}

// restoreSourceFile puts back the bytes a failed edit replaced.
func restoreSourceFile(path string, data []byte) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data, info.Mode().Perm())
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".detect-edit-*")
	if err != nil {
		return fmt.Errorf("create edit file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod edit file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write edit file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync edit file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close edit file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replace %s: %w", filepath.Base(path), err)
	}
	return nil
}

// guardModuleConfig keeps the documented module and option surface intact. It
// allows adding options and changing defaults, but not renaming or removing a
// module, a parameter, or one of its declared choices.
func guardModuleConfig(before, after string) error {
	type parameter struct {
		Name    string   `json:"name"`
		Choices []string `json:"choices"`
	}
	type module struct {
		Name       string      `json:"name"`
		Build      string      `json:"build"`
		Parameters []parameter `json:"parameters"`
	}
	var oldModules, newModules []module
	if err := json.Unmarshal([]byte(before), &oldModules); err != nil {
		return fmt.Errorf("config.json is not valid JSON before the edit: %w", err)
	}
	if err := json.Unmarshal([]byte(after), &newModules); err != nil {
		return fmt.Errorf("config.json is not valid JSON after the edit: %w", err)
	}
	byName := make(map[string]module, len(newModules))
	for _, mod := range newModules {
		if _, exists := byName[mod.Name]; exists {
			return fmt.Errorf("config.json would define module %q twice", mod.Name)
		}
		byName[mod.Name] = mod
	}
	for _, old := range oldModules {
		next, ok := byName[old.Name]
		if !ok {
			return fmt.Errorf("edit removes documented module %q", old.Name)
		}
		if next.Build != old.Build {
			return fmt.Errorf("edit changes the build entrypoint of module %q", old.Name)
		}
		params := make(map[string]parameter, len(next.Parameters))
		for _, param := range next.Parameters {
			params[param.Name] = param
		}
		for _, oldParam := range old.Parameters {
			param, ok := params[oldParam.Name]
			if !ok {
				return fmt.Errorf("edit removes documented option %q from module %q", oldParam.Name, old.Name)
			}
			if len(oldParam.Choices) > 0 {
				for _, choice := range oldParam.Choices {
					found := false
					for _, candidate := range param.Choices {
						if candidate == choice {
							found = true
							break
						}
					}
					if !found {
						return fmt.Errorf("edit removes choice %q from option %q", choice, oldParam.Name)
					}
				}
			}
		}
	}
	return nil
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
		id, err := payloadIDByKey(ctx, e.db.db, payloadKey)
		if err != nil {
			return nil, "", "", err
		}
		query += ` WHERE payload_id = ? ORDER BY id DESC LIMIT 1`
		args = append(args, id)
	default:
		query += ` ORDER BY id DESC LIMIT 1`
	}
	if err := e.db.db.QueryRowContext(ctx, query, args...).Scan(&body, &foundRun, &payloadID); err != nil {
		return nil, "", "", fmt.Errorf("feedback not found: %w", err)
	}
	payload, err := e.db.PayloadByKey(ctx, payloadKey)
	if payloadKey == "" && err == nil {
		payloadKey = payload.Key
	}
	return json.RawMessage(body), foundRun, payloadKey, nil
}

func feedbackSummary(feedback Feedback, runID, payloadKey string, edits []EditRecord) map[string]any {
	SanitizeFeedback(&feedback)
	counts := countFindings(feedback.Findings)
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
			"severity":  sanitizeLine(finding.Severity),
			"tool":      sanitizeLine(finding.Tool),
			"rule":      sanitizeLine(finding.Rule),
			"indicator": sanitizeLine(finding.Indicator),
		}
		if finding.Owner != "" {
			row["owner"] = finding.Owner
		}
		if finding.RegionSize > 0 {
			row["region"] = fmt.Sprintf("0x%s+0x%x", finding.RegionBase, finding.RegionSize)
		}
		if finding.Detail != "" {
			row["detail"] = clipUTF8(sanitizeLine(finding.Detail), 300)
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

// BuildFeedbackFromCycle is a small adapter for logging; the full feedback is
// read from SQLite when the model asks for it.
// loggingProvider forwards Norma's normalized stream events unchanged while
// writing model text, thinking, and tool calls to the loop log. agentcore.Run
// itself returns only the final assistant text, so without this wrapper the log
// shows tools' side effects but no model output.
type loggingProvider struct {
	next     llm.Provider
	logf     func(logging.Class, string, ...any)
	text     strings.Builder
	think    strings.Builder
	tool     strings.Builder
	toolName string
}

func (p *loggingProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		for event, err := range p.next.Stream(ctx, req) {
			p.observe(event)
			if !yield(event, err) {
				return
			}
		}
		p.flush()
	}
}

func (p *loggingProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return p.next.Complete(ctx, req)
}

func (p *loggingProvider) observe(event llm.StreamEvent) {
	switch event.Type {
	case llm.SETextDelta:
		p.text.WriteString(event.Text)
		if strings.Contains(event.Text, "\n") {
			p.flushText()
		}
	case llm.SEThinkingDelta:
		p.think.WriteString(event.Text)
		if strings.Contains(event.Text, "\n") {
			p.flushThinking()
		}
	case llm.SEToolUseStart:
		p.flushText()
		p.flushThinking()
		p.flushTool()
		p.toolName = event.ToolName
	case llm.SEToolInputJSON:
		p.tool.WriteString(event.Text)
	case llm.SEMessageDelta, llm.SEMessageStop:
		p.flush()
	}
}

func (p *loggingProvider) flush() {
	p.flushText()
	p.flushThinking()
	p.flushTool()
}

func (p *loggingProvider) flushText() {
	p.flushBlock(&p.text, logging.ClassModel)
}

func (p *loggingProvider) flushThinking() {
	p.flushBlock(&p.think, logging.ClassThinking)
}

// flushBlock hands the buffered text to the class logger as one block. The
// logger splits it into tagged lines, so indentation and code blocks survive.
func (p *loggingProvider) flushBlock(b *strings.Builder, class logging.Class) {
	text := strings.TrimRight(b.String(), "\r\n")
	b.Reset()
	if strings.TrimSpace(text) == "" {
		return
	}
	p.logf(class, "%s", text)
}

func (p *loggingProvider) flushTool() {
	if p.toolName == "" {
		p.tool.Reset()
		return
	}
	args := strings.TrimSpace(p.tool.String())
	if args == "" {
		p.logf(logging.ClassTool, "%s", p.toolName)
	} else {
		p.logf(logging.ClassTool, "%s %s", p.toolName, args)
	}
	p.toolName = ""
	p.tool.Reset()
}

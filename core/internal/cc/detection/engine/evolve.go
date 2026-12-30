package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/knowledge"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/rounds"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/sandbox"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/telemetry"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/workspace"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
	"github.com/jm33-m0/emp3r0r/core/lib/modconfig"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
)

const (
	maxEvolveBuildLog       = model.MaxEvolveBuildLog
	debuggerPolicyCandidate = model.DebuggerPolicyCandidate
	debuggerPolicyFinal     = model.DebuggerPolicyFinal
	debuggerPolicyOff       = model.DebuggerPolicyOff
	// minAgentShellcodeBytes rejects a tiny blob that no real Go agent could
	// have produced. It catches a build that drops the payload to reduce
	// detections.
	minAgentShellcodeBytes = model.MinAgentShellcodeBytes
)

// Execution states recorded for every cycle. A dynamic cycle is valid only
// when its generated agent checked in on the C2; the analyzer score of a
// payload that never ran says nothing about evasion.
const (
	executionVerified   = model.ExecutionVerified
	executionOffline    = model.ExecutionOffline
	executionUnverified = model.ExecutionUnverified
	executionStatic     = model.ExecutionStatic
	// executionBlocked means the EDR saw the payload and stopped it before it
	// could run. That is a detection result, not an execution failure: the
	// guest debugger has nothing to repair.
	executionBlocked = model.ExecutionBlocked
)

type EvolveConfig = model.EvolveConfig

const (
	platformWindows = model.PlatformWindows
	platformLinux   = model.PlatformLinux
)

// PlatformForModule is the operator-facing form of PlatformForModule.
func PlatformForModule(module string) string { return model.PlatformForModule(module) }

// PlatformForModuleDir derives the platform from the source manifest when the
// module is not in the installed registry.
func PlatformForModuleDir(module, dir string) string {
	if mod, err := model.ReadModuleConfig(dir, module); err == nil {
		return model.PlatformForManifest(mod)
	}
	return model.PlatformForModule(module)
}

// ModuleCovered reports whether the module declares detection support in its
// source manifest, falling back to the installed registry.
func ModuleCovered(module, dir string) bool {
	if mod, err := model.ReadModuleConfig(dir, module); err == nil {
		return mod.Detection
	}
	return sandbox.Covered(module)
}

func (e *evolver) platform() string {
	if e == nil {
		return ""
	}
	if p := strings.ToLower(strings.TrimSpace(e.cfg.Platform)); p != "" {
		return p
	}
	if mod := e.moduleConfig(); mod != nil {
		if p := model.PlatformForManifest(mod); p != "" {
			return p
		}
	}
	return model.PlatformForModule(e.cfg.Module)
}

// moduleConfig returns the current module's manifest from its source tree.
// The detection loop builds from an explicit module directory, so the
// manifest there is authoritative; it is read once per run.
func (e *evolver) moduleConfig() *def.ModuleConfig {
	if e == nil {
		return nil
	}
	e.moduleCfgOnce.Do(func() {
		mod, err := model.ReadModuleConfig(e.cfg.ModuleDir, e.cfg.Module)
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
	dir, ok := workspace.ProducerForName(name)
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
			return model.ClipUTF8(sanitize.SanitizeOneLine(text), 600)
		}
		return model.ClipUTF8(sanitize.SanitizeOneLine(mod.Comment), 300)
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

// peValidationPolicy loads the module's preflight.pe contract. A module
// without a preflight block gets structural validation only.
func (e *evolver) peValidationPolicy() analysis.PEValidationPolicy {
	if e == nil {
		return analysis.PEValidationPolicy{}
	}
	e.pePolicyOnce.Do(func() {
		if pe := e.modulePreflightPE(); pe != nil {
			e.pePolicy = peValidationPolicyFromPreflight(pe)
		}
	})
	return e.pePolicy
}

func (e *evolver) modulePreflightPE() *def.PEPreflight {
	mod := e.moduleConfig()
	if mod == nil || mod.Preflight == nil {
		return nil
	}
	return mod.Preflight.PE
}

func peValidationPolicyFromPreflight(preflight *def.PEPreflight) analysis.PEValidationPolicy {
	return analysis.PEValidationPolicy{
		RequireTimestamp:   preflight.RequireTimestamp,
		RequireChecksum:    preflight.RequireChecksum,
		RequireResources:   preflight.RequireResources,
		RequireVersionInfo: preflight.RequireVersionInfo,
		RequireManifest:    preflight.RequireManifest,
		ManifestLevel:      preflight.ManifestLevel,
		MaxBase64Run:       preflight.MaxBase64Run,
		Subsystem:          analysis.SubsystemValue(preflight.Subsystem),
		SubsystemRaw:       strings.TrimSpace(preflight.Subsystem),
	}
}

type EvolveResult = model.EvolveResult

// artifactState holds the active payload, shellcode, producer, build options,
// and build-freshness latches for a detection loop.
type artifactState struct {
	shellcode                 string
	agentArtifact             string
	initialShellcodeGenerated bool
	shellcodeGenerated        bool
	activeProducer            string
	agentGlibc                string
	agentDynload              string
	agentLibc                 string
	agentResolver             string
	testedAgentUUIDs          sync.Map
	testedShellcodes          sync.Map
	buildOpts                 sync.Map
	producerOpts              sync.Map
	shellSeq                  int
	producerReads             sync.Map
	producerQueries           sync.Map
	preservedShellcode        string
	moduleCfgOnce             sync.Once
	moduleCfg                 *def.ModuleConfig
	pePolicyOnce              sync.Once
	pePolicy                  analysis.PEValidationPolicy
	agentSourceDirty          atomic.Bool
	agentNeedsWrap            atomic.Bool
	activeAgentSpoof          atomic.Value
	builtAgentTreeHash        atomic.Value
	builtProducerTreeHashes   sync.Map
	sessionPayloadUpdated     atomic.Bool
}

// sessionGate coordinates worker sessions, tool concurrency/busy timers,
// deadlines, read budgets, evaluate stop guards, and token usage.
type sessionGate struct {
	iter                      atomic.Int64
	roundMechanism            atomic.Value
	lastToolCall              atomic.Int64
	activeTools               atomic.Int32
	toolIdleMu                sync.Mutex
	toolIdleCh                chan struct{}
	deadlineHit               atomic.Bool
	operatorInterrupt         atomic.Bool
	lastReason                atomic.Value
	usage                     model.Tracker
	toolGate                  sync.Mutex
	toolBusySince             time.Time
	toolBusyTotal             time.Duration
	started                   time.Time
	toolCalls                 atomic.Int64
	sessions                  atomic.Int64
	sessionCycles             atomic.Int32
	sessionEvaluateBlocked    atomic.Bool
	sessionEvaluateLastErr    atomic.Pointer[string]
	sessionEvaluateStopNudges atomic.Int32
	workerBudgets             sync.Map
	workerMu                  sync.Mutex
	workerState               *workerAbortState
}

// verifyState tracks live C2 agent check-in latches and runtime probe snapshots.
type verifyState struct {
	expectedAgentUUID     string
	agentSeenOnline       atomic.Bool
	payloadSeenOnline     atomic.Bool
	executionCheckTimeout time.Duration
	runtimeResults        sync.Map
	runtimeReconnectWait  time.Duration
	runtimeVerifyBudget   time.Duration
}

// debugState holds the guest SSH/SFTP debugger handle, targets, and audit counters.
type debugState struct {
	guest               model.GuestRunner
	debugTargets        atomic.Pointer[[]model.DebugTarget]
	debuggerMu          sync.Mutex
	debuggerGuest       []debuggerGuestExchange
	debuggerSourceEdits atomic.Int32
	debuggerBuilds      atomic.Int32
	debuggerRunCalls    atomic.Int32
	debuggerRunVerified atomic.Bool
	debugBuiltArtifact  atomic.Pointer[debugArtifactRef]
	debugTargetArtifact atomic.Pointer[debugArtifactRef]
}

type evolver struct {
	cfg             EvolveConfig
	loop            *Loop
	db              *telemetry.TelemetryDB
	roots           *workspace.SourceRoots
	git             *workspace.Recorder
	knowledge       *knowledge.KnowledgeDB
	rules           *knowledge.DB
	rulesState      string
	operatorPrompts *model.OperatorPromptQueue
	providerForRole func(evolveRole) llm.Provider
	logf            func(logging.Class, string, ...any)

	baseLoopID     string
	attempt        int
	globalUsed     int
	priorAnswer    map[string]any
	lastAnswer     map[string]any
	pendingEdits   []model.EditRecord
	sourceTreeHash string

	artifactState
	sessionGate
	verifyState
	debugState
}

func (e *evolver) dynamicEnabled() bool {
	stages, err := model.StageSet(e.cfg.Stages)
	return err == nil && (stages[string(model.StageDynamic)] || stages["edr"])
}

func (e *evolver) setEvaluateRejection(reason string, blocked bool) {
	if blocked {
		e.sessionEvaluateBlocked.Store(true)
	}
	trimmed := analysis.Clip(sanitize.SanitizeOneLine(strings.TrimSpace(reason)), 300)
	if trimmed != "" {
		e.sessionEvaluateLastErr.Store(&trimmed)
	}
}

func (e *evolver) clearEvaluateRejection() {
	e.sessionEvaluateBlocked.Store(false)
	e.sessionEvaluateLastErr.Store(nil)
	e.sessionEvaluateStopNudges.Store(0)
}

func (e *evolver) lastEvaluateError() string {
	if p := e.sessionEvaluateLastErr.Load(); p != nil {
		return *p
	}
	return ""
}

func (e *evolver) hasUndecidedRound(ctx context.Context) (int, bool, error) {
	if e == nil || e.db == nil {
		return 0, false, nil
	}
	return e.db.UndecidedRound(ctx, e.roundLoopID())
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
	if e.platform() == platformLinux || !e.moduleRequiresShellcode() {
		if root := e.artifactRoot(); root != "" {
			return root
		}
	}
	if shellcode := e.activeShellcode(); shellcode != "" {
		return filepath.Dir(shellcode)
	}
	if root := e.artifactRoot(); root != "" {
		return root
	}
	return filepath.Dir(e.cfg.ModuleDir)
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

// SourceRoots builds the named source tree the model sees. The payload module
// is editable; producer modules are editable because the loop must be able to
// tune the shellcode producer; read roots are read-only build inputs.
func (e *evolver) sourceRoots() *workspace.SourceRoots {
	roots := []model.SourceRoot{{Name: e.cfg.Module, Dir: e.cfg.ModuleDir, Writable: true}}
	used := map[string]bool{e.cfg.Module: true}
	if dir := strings.TrimSpace(e.cfg.AgentSourceDir); dir != "" {
		name := dependencyRootName(filepath.Base(dir), used)
		roots = append(roots, model.SourceRoot{Name: name, Dir: dir, Writable: true})
		used[name] = true
	}
	if e.platform() == platformWindows && strings.TrimSpace(e.cfg.AgentSourceDir) == "" {
		if dir := model.DefaultGoAgentSourceDir(e.cfg.ModuleDir); strings.TrimSpace(dir) != "" {
			if info, err := os.Stat(dir); err == nil && info.IsDir() {
				name := dependencyRootName("go_agent", used)
				roots = append(roots, model.SourceRoot{Name: name, Dir: dir, Writable: true})
				used[name] = true
			}
		}
	}
	for name, dir := range e.cfg.ProducerDirs {
		roots = append(roots, model.SourceRoot{Name: name, Dir: dir, Writable: true})
		used[name] = true
	}
	for _, dir := range e.cfg.ReadRoots {
		duplicate := false
		for _, existing := range roots {
			if workspace.SameSourceDir(existing.Dir, dir) {
				duplicate = true
				break
			}
		}
		if duplicate {
			continue
		}
		name := dependencyRootName(filepath.Base(filepath.Clean(dir)), used)
		used[name] = true
		roots = append(roots, model.SourceRoot{Name: name, Dir: dir})
	}
	trees, err := workspace.NewSourceRoots(e.cfg.Module, roots...)
	if err != nil {
		e.log("source roots: %v; falling back to the payload module", err)
		fallback, _ := workspace.NewSourceRoots(e.cfg.Module, model.SourceRoot{Name: e.cfg.Module, Dir: e.cfg.ModuleDir, Writable: true})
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
		path = knowledge.KnowledgePath(e.cfg.StoreRoot)
	}
	db, err := knowledge.OpenKnowledgeDB(path, false)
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
	path := knowledge.ElasticRulesPath(e.cfg.StoreRoot)
	missing := "Elastic rules cache missing at " + path + "; run detect_loop elastic-rules-sync before relying on ElasticRuleSearch"
	db, err := knowledge.OpenElasticRulesDB(path, false)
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

func (e *evolver) root(name string) (model.SourceRoot, error) {
	return e.roots.Pick(name)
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
		for _, name := range e.roots.Names {
			root := e.roots.Roots[name]
			if !root.Writable {
				continue
			}
			if workspace.SameSourceDir(root.Dir, expected) {
				return fmt.Sprintf("Agent source root: %s=%s (edit). Edit this root for agent behavior, declare traits against its files (using exact absolute paths or %s/<rel>) or call BuildBeacon and RoundEvaluate with no traits for a single external-source candidate.", name, root.Dir, name)
			}
		}
	}
	return ""
}

// expectedAgentSourceDir is the editable agent root for this platform. It
// mirrors agentSourceBrief so edit tracking and the brief cannot disagree.
func (e *evolver) expectedAgentSourceDir() string {
	if dir := strings.TrimSpace(e.cfg.AgentSourceDir); dir != "" {
		return dir
	}
	if e.platform() == platformLinux {
		return model.DefaultAgentSourceDir(e.cfg.ModuleDir)
	}
	return model.DefaultGoAgentSourceDir(e.cfg.ModuleDir)
}

// editTouchesAgentSource reports whether one source root is the agent tree.
// It is used to force a rebuild before a cycle can reuse a stale agent
// artifact.
func (e *evolver) editTouchesAgentSource(root model.SourceRoot) bool {
	expected := e.expectedAgentSourceDir()
	return expected != "" && workspace.SameSourceDir(root.Dir, expected)
}

func (e *evolver) toolBusyElapsedLocked(now time.Time) time.Duration {
	total := e.toolBusyTotal
	if e.activeTools.Load() > 0 && !e.toolBusySince.IsZero() {
		if delta := now.Sub(e.toolBusySince); delta > 0 {
			total += delta
		}
	}
	return total
}

func (e *evolver) toolBusyElapsed() time.Duration {
	if e == nil {
		return 0
	}
	e.toolGate.Lock()
	defer e.toolGate.Unlock()
	return e.toolBusyElapsedLocked(time.Now())
}

func (e *evolver) recordBuiltAgentTreeHash() {
	if e == nil {
		return
	}
	dir := strings.TrimSpace(e.expectedAgentSourceDir())
	if dir == "" {
		return
	}
	if hash, err := workspace.HashSourceDir(dir); err == nil && hash != "" {
		e.builtAgentTreeHash.Store(hash)
	}
}

func (e *evolver) lastBuiltAgentTreeHash() string {
	if e == nil {
		return ""
	}
	if v, ok := e.builtAgentTreeHash.Load().(string); ok {
		return v
	}
	return ""
}

func (e *evolver) recordBuiltProducerTreeHash(name string) {
	if e == nil || e.roots == nil || strings.TrimSpace(name) == "" {
		return
	}
	root, err := e.roots.Pick(name)
	if err != nil {
		return
	}
	if hash, err := workspace.HashSourceDir(root.Dir); err == nil && hash != "" {
		e.builtProducerTreeHashes.Store(root.Name, hash)
	}
}

func (e *evolver) lastBuiltProducerTreeHash(name string) string {
	if e == nil || strings.TrimSpace(name) == "" {
		return ""
	}
	if v, ok := e.builtProducerTreeHashes.Load(name); ok {
		if hash, ok := v.(string); ok {
			return hash
		}
	}
	return ""
}

func (e *evolver) producerNames() []string {
	return slices.Sorted(maps.Keys(e.cfg.ProducerDirs))
}

// probeRetryDelay returns the backoff before the next transient sandbox probe
// attempt, honoring e.cfg.RetryBase so tests can use a short delay.
func (e *evolver) probeRetryDelay(attempt int) time.Duration {
	base := e.cfg.RetryBase
	if base <= 0 {
		base = 2 * time.Second
	}
	return time.Duration(attempt) * base
}

const (
	// maxSandboxWaitAttempts bounds health probes before a round starts so a
	// permanently unavailable sandbox fails cleanly instead of hanging.
	maxSandboxWaitAttempts = 8
	// maxSandboxRetries bounds transient sandbox retries per replicate.
	maxSandboxRetries = 6
)

func (e *evolver) operatorPromptPending() bool {
	return e != nil && e.operatorPrompts != nil && e.operatorPrompts.Len() > 0
}

func (e *evolver) backoffDelay(attempt int) time.Duration {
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
	return delay
}

// sandboxBackoff waits like backoff while yielding promptly if an operator
// instruction arrives so RoundEvaluate does not block prompt interruption.
func (e *evolver) sandboxBackoff(ctx context.Context, attempt int, reason string) error {
	if e.operatorPromptPending() {
		return fmt.Errorf("%w: interrupted by operator prompt while %s", sandbox.ErrSandboxUnreachable, reason)
	}
	delay := e.backoffDelay(attempt)
	e.logClass(logging.ClassWarning, "%s (attempt %d); retrying in %s", reason, attempt+1, delay)
	timer := time.NewTimer(delay)
	defer timer.Stop()
	if e.operatorPrompts == nil {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		}
	}
	poll := time.NewTicker(min(delay, 100*time.Millisecond))
	defer poll.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		case <-poll.C:
			if e.operatorPromptPending() {
				return fmt.Errorf("%w: interrupted by operator prompt while %s", sandbox.ErrSandboxUnreachable, reason)
			}
		}
	}
}

// waitSandbox probes until the sandbox is healthy again or the retry bound is
// reached. A round must never become an invalid candidate because the
// infrastructure was busy, nor hang indefinitely if the sandbox stays down.
func (e *evolver) waitSandbox(ctx context.Context) (sandbox.Health, error) {
	var lastReason string
	for attempt := 1; attempt <= maxSandboxWaitAttempts; attempt++ {
		if e.operatorPromptPending() {
			return sandbox.Health{}, fmt.Errorf("%w: interrupted by operator prompt while waiting for sandbox", sandbox.ErrSandboxUnreachable)
		}
		health := e.loop.AvailableFor(ctx, e.platform())
		if health.Available {
			return health, nil
		}
		reason := strings.TrimSpace(health.Error)
		if reason == "" {
			reason = strings.Join(health.Issues, "; ")
		}
		if reason == "" {
			reason = "health probe failed"
		}
		lastReason = reason
		if attempt >= maxSandboxWaitAttempts {
			break
		}
		if err := e.sandboxBackoff(ctx, attempt, "waiting for sandbox: "+reason); err != nil {
			return sandbox.Health{}, err
		}
	}
	return sandbox.Health{}, fmt.Errorf("%w: sandbox unavailable after %d attempts: %s", sandbox.ErrSandboxUnreachable, maxSandboxWaitAttempts, lastReason)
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
	delay := e.backoffDelay(attempt)
	e.logClass(logging.ClassWarning, "%s (attempt %d); retrying in %s", reason, attempt+1, delay)
	select {
	case <-ctx.Done():
		return false
	case <-time.After(delay):
		return true
	}
}

func (e *evolver) edrSelected() bool {
	return e != nil && model.StageConfigured(e.cfg.Stages, string(model.StageEDR))
}

type hygieneFinding = model.HygieneFinding

// hypothesis is the planner's testable claim for one cycle: the mechanism
// under test, the concrete technique inside it, the note stored in loop
// memory, and the falsifiable prediction. Technique is part of the identity
// because a broad mechanism such as producer covers several independent
// techniques with their own progress budgets.
type hypothesis = model.Hypothesis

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
	for _, finding := range state.Champion.Findings {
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
	if state.HasChampion && state.Champion.Execution == executionOffline {
		parts = append(parts, "offline")
	}
	return strings.Join(parts, " ")
}

// hygieneSummary keeps the stable static findings and, after a clean
// detection surface, the high/medium stringnalyzer rows. Low stringnalyzer
// fragments are omitted as build-random noise.
func hygieneSummary(findings []model.Finding) []hygieneFinding {
	return hygieneSummaryFor(findings, true)
}

// hygieneSummaryFor includes high/medium stringnalyzer rows only when
// includeScanner is true. While an EDR or dynamic detection is active, those
// rows are not the objective; the deterministic items remain visible.
func hygieneSummaryFor(findings []model.Finding, includeScanner bool) []hygieneFinding {
	out := make([]hygieneFinding, 0, 16)
	seen := map[string]struct{}{}
	add := func(finding model.Finding) bool {
		// Baseline noise is not reducible static work. The continuation check
		// uses the same filter, so the objective and the loop cannot disagree.
		if finding.Signal == "noise" || finding.Signal == "baseline" {
			return false
		}
		indicator := model.ClipUTF8(sanitize.SanitizeOneLine(finding.Indicator), 300)
		if indicator == "" {
			return false
		}
		item := hygieneFinding{
			Rule:      model.ClipUTF8(sanitize.SanitizeOneLine(finding.Rule), 200),
			Tool:      model.ClipUTF8(sanitize.SanitizeOneLine(finding.Tool), 80),
			Severity:  model.ClipUTF8(sanitize.SanitizeOneLine(finding.Severity), 20),
			Indicator: indicator,
			Detail:    model.ClipUTF8(sanitize.SanitizeOneLine(finding.Detail), 300),
		}
		if len(finding.Sources) > 0 {
			source := finding.Sources[0]
			file := model.ClipUTF8(sanitize.SanitizeOneLine(filepath.ToSlash(source.File)), 200)
			item.Source = fmt.Sprintf("%s:%d", file, source.Line)
		}
		key := model.HygieneKey(item)
		if _, ok := seen[key]; ok {
			return false
		}
		seen[key] = struct{}{}
		out = append(out, item)
		return len(out) >= 16
	}
	for _, finding := range findings {
		if finding.Stage != model.StageStatic || strings.EqualFold(finding.Tool, "stringnalyzer") {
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
		if finding.Stage != model.StageStatic || !strings.EqualFold(finding.Tool, "stringnalyzer") {
			continue
		}
		if !analysis.ActionableSeverity(finding.Severity) {
			continue
		}
		if add(finding) {
			return out
		}
	}
	return out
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

// agentWatch is the handle for one payload's C2 watcher. The watcher latches
// the first successful check-in, runs the runtime validation probes while the
// beacon is alive, and publishes the gate result keyed by agent UUID.
type agentWatch struct {
	seen *atomic.Bool
	stop func()
	done <-chan struct{}
}

// watchAgentOnline polls the C2 while one payload runs and latches the first
// successful check-in. The returned flag stays set after the beacon dies. Once
// the agent is online the watcher runs the runtime validation suite before it
// exits; stop ends polling but does not cancel an active probe.
func (e *evolver) watchAgentOnline(ctx context.Context, uuid string) *agentWatch {
	return e.watchAgentOnlineMode(ctx, uuid, true)
}

// watchAgentOnlineMode polls the C2 while one payload runs. When runProbes is
// false (during a short screening run), it only latches check-in and exits
// immediately so runtime validation waits for the extended verified run.
func (e *evolver) watchAgentOnlineMode(ctx context.Context, uuid string, runProbes bool) *agentWatch {
	seen := &atomic.Bool{}
	uuid = strings.TrimSpace(uuid)
	if e.cfg.Verify == nil || uuid == "" {
		return &agentWatch{seen: seen}
	}
	stopCh := make(chan struct{})
	done := make(chan struct{})
	var stopOnce sync.Once
	stop := func() { stopOnce.Do(func() { close(stopCh) }) }
	go func() {
		defer close(done)
		for {
			status, err := e.cfg.Verify.AgentStatus(ctx, uuid)
			if err == nil && status != nil && status.Online {
				seen.Store(true)
				e.agentSeenOnline.Store(true)
				e.payloadSeenOnline.Store(true)
				if runProbes {
					e.runRuntimeVerification(ctx, status)
				}
				return
			}
			select {
			case <-stopCh:
				return
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
		}
	}()
	return &agentWatch{seen: seen, stop: stop, done: done}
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

const edrScoreEpsilon = model.EDRScoreEpsilon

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
	_, err := e.db.SQL().ExecContext(ctx, `
		UPDATE loop_edits SET next_payload_id = ?
		WHERE loop_id = ? AND iteration = ? AND next_payload_id IS NULL AND reverted = 0 AND kind = ?`,
		payloadID, e.cfg.LoopID, iteration, model.EditKindModel)
	return err
}

// executionHint makes a non-executing payload the first thing a resumed session
// sees, because its analyzer score is not evidence about evasion.
func (e *evolver) executionHint() string {
	return "Execution gate: a round candidate that never started or never checked in is rejected; a blocked candidate is a real endpoint measurement, not an execution failure. Fix the execution cause before changing detection code."
}

// roundState is the retained state the round objective and stop logic read.
type roundState = model.RoundState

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
	state.Champion = champion
	state.HasChampion = true
	if round, ok, err := e.db.UndecidedRound(ctx, e.roundLoopID()); err == nil && ok {
		state.Undecided = round
	}
	state.Reducible = reducibleFindingLines(champion.Findings)
	if !champion.Measured {
		// The reason the retained source produced no measurement is the most
		// actionable evidence for the next round.
		if roundList, err := e.db.Rounds(ctx, e.roundLoopID()); err == nil && len(roundList) > 0 {
			if result, err := e.db.LoadRound(ctx, e.roundLoopID(), roundList[len(roundList)-1].Round); err == nil {
				if baseline, ok := rounds.RoundBaseline(result); ok {
					state.BaselineReason = baseline.Candidate.Reason
				}
			}
		}
	}
	return state
}

// roundObjectiveMet reports whether the retained champion is a clean verified
// success: it ran and checked in, no detection high remains, no round decision
// is owed, and no reducible finding remains.
func (e *evolver) roundObjectiveMet(ctx context.Context) bool {
	if e.db == nil {
		return false
	}
	state := e.loadRoundState(ctx)
	if !state.HasChampion || state.Undecided > 0 {
		return false
	}
	return state.Champion.Execution == executionVerified && !state.Champion.High && len(state.Reducible) == 0
}

// roundNeedsMoreWork reports whether the retained champion still has work:
// no measured champion, an undecided round, a detection high, or a row the
// loop can still act on.
func (e *evolver) roundNeedsMoreWork(ctx context.Context) bool {
	if e.db == nil {
		return false
	}
	state := e.loadRoundState(ctx)
	if !state.HasChampion || state.Undecided > 0 {
		return true
	}
	// A verified champion with no endpoint score is a success, not an
	// unmeasured build: the payload ran and checked in, and no
	// malware-prevention alert fired, so the classifier produced no score.
	if !state.Champion.Measured && state.Champion.Execution != executionVerified {
		return true
	}
	return state.Champion.High || len(state.Reducible) > 0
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
		if len(fields) > 1 && strings.EqualFold(fields[1], analysis.ElasticHarnessCleanupFinding) {
			continue
		}
		if analysis.ActionableSeverity(fields[0]) {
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
	const firstRound = "Plan the first round: name one to four techniques as payload-module source patches, or one build-option-only change. This is a fresh loop: its champion is unset, the live source is the untouched baseline, and prior-loop payloads and commits are historical evidence only; do not assume the live source already contains them. When loop memory names a verified winning commit that matches an observed finding, the editor can call ReplayCommit with that loop_id and commit to overlay its source tree instead of retyping the files. A round composes every single trait and every pair it declares, so a second technique is how a stack is measured, and a known-good trait from an earlier loop is not in this loop's champion until a round promotes it. The editor applies the traits (or sets BuildOptions for an option-only round) and calls RoundEvaluate; the round measures the retained source as its baseline candidate and the trait or option candidates under one build identity. No round is measured yet, so no decision is owed: do not call RoundDecision until RoundEvaluate returns a table."
	if e.db == nil {
		return firstRound
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	state := e.loadRoundState(ctx)
	if state.Undecided > 0 {
		return fmt.Sprintf("Decide round %d before changing anything: the planner calls RoundDecision with the candidate id that becomes the champion and the traits to keep or drop.", state.Undecided)
	}
	if !state.HasChampion {
		return firstRound
	}
	champion := state.Champion
	rows := strings.Join(model.LimitStrings(state.Reducible, 4), "; ")
	if champion.Execution == executionVerified && !champion.High {
		if rows == "" {
			return "Stop: the retained source executed and its agent checked in, no detection high is recorded, and no actionable finding remains. No endpoint score exists because no malware-prevention alert fired."
		}
		switch champion.ScoreModel {
		case model.ScoreModelFindingsMemory:
			return "Reduce the remaining findings: " + rows + ". The endpoint raised no verdict on a verified champion, so these are deep memory-scanner residuals."
		case model.ScoreModelFindingsLow:
			return "Reduce the remaining findings: " + rows + ". The endpoint raised no verdict on a verified champion, so these are residual low-severity findings."
		default:
			return "Reduce the remaining findings: " + rows + ". The endpoint raised no verdict on a verified champion, so these are static residuals."
		}
	}
	if !champion.Measured {
		if champion.Execution == executionVerified {
			if rows == "" {
				rows = "the highest-priority rows in the round table"
			}
			return "Remove the detection the champion still carries: " + rows + ". The payload verified, so this is a detection result, not an execution failure."
		}
		reason := analysis.Clip(sanitize.SanitizeOneLine(state.BaselineReason), 300)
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

func actionableFinding(finding model.Finding) bool {
	if finding.Signal == "noise" || finding.Signal == "baseline" {
		return false
	}
	if finding.Rule == "defender/verdict" {
		return true
	}
	if analysis.IsEDRDetection(finding) {
		return true
	}
	// An analyzer region attributed to the payload module or the producer is
	// plannable even without a literal source line: the owner decides the
	// edit. The attribution is analyzer evidence, not a new detection.
	if finding.Owner != "" && analysis.ActionableSeverity(finding.Severity) {
		return true
	}
	if finding.Stage == model.StageTelemetry && actionableTelemetryRule(finding.Rule) && analysis.ActionableSeverity(finding.Severity) {
		return true
	}
	if len(finding.Sources) == 0 {
		return false
	}
	return finding.Severity == "high" || finding.Severity == "critical" ||
		(finding.Stage == model.StageTelemetry && finding.Severity == "medium")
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

func (e *evolver) editSourceTool() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: model.ToolEditSource,
		Description: "Replace one exact string in a source file inside a writable root, or create a new file by passing an empty old_string. " +
			"file must be an exact absolute path inside a writable source root from SourceList, SourceTree, SourceSearch, or the brief. " +
			"Set replace_all to replace every occurrence. For whole-file writes, multi-edit patches, or deletion use SourceWrite, SourceMultiEdit, or SourceDelete. " +
			"The edit is atomic, stored in SQLite with before/after text, and takes effect on the next " + model.ToolRoundEvaluate + ".",
		Prompt: "Apply one source edit or create one source file using its exact absolute path.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"file":        map[string]any{"type": "string", "description": "Exact absolute file path inside a writable source root; its parent directory must already exist."},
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
				File       string `json:"file"`
				Path       string `json:"path"`
				OldString  string `json:"old_string"`
				NewString  string `json:"new_string"`
				ReplaceAll bool   `json:"replace_all"`
				Reason     string `json:"reason"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return tool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			if e.usedRounds() >= e.cfg.Iterations {
				return tool.Errorf("iteration limit reached; the edit could not be built or tested"), nil
			}
			target := strings.TrimSpace(args.File)
			if target == "" {
				target = strings.TrimSpace(args.Path)
			}
			root, relFile, err := e.roots.ResolveWritableAbs(target)
			if err != nil {
				return tool.Errorf(fmt.Sprintf("%v", err)), nil
			}
			if err := e.requireProducerContract(root.Name, relFile); err != nil {
				return tool.Errorf(fmt.Sprintf("%v", err)), nil
			}
			result, err := e.applyEdit(ctx, root, relFile, args.OldString, args.NewString, args.Reason, args.ReplaceAll)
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
	dir, ok := workspace.ProducerForName(module)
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
	root, rootErr := e.root(module)
	for _, doc := range contract.docs {
		if _, ok := e.producerReads.Load(module + "|" + strings.ToLower(doc)); !ok {
			docPath := doc
			if rootErr == nil {
				docPath = filepath.Join(root.Dir, filepath.FromSlash(doc))
			}
			missing = append(missing, "SourceRead path="+docPath)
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
	dir, ok := workspace.ProducerForName(module)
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

type editResult = model.EditResult

func (e *evolver) applyEdit(ctx context.Context, root model.SourceRoot, file, oldText, newText, reason string, replaceAll bool) (editResult, error) {
	if newText == "" {
		return editResult{}, fmt.Errorf("new_string is required")
	}
	creating := oldText == ""
	if creating {
		if len(newText) > workspace.MaxSourceFileBytes {
			return editResult{}, fmt.Errorf("new file exceeds the %d byte source bound", workspace.MaxSourceFileBytes)
		}
	} else {
		if oldText == newText {
			return editResult{}, fmt.Errorf("old_string and new_string are identical")
		}
		if len(oldText) > 16<<10 || len(newText) > 16<<10 {
			return editResult{}, fmt.Errorf("edit text exceeds 16 KiB")
		}
	}
	if token := workspace.IntroducesForbiddenLoaderMechanism(oldText, newText); token != "" {
		return editResult{}, fmt.Errorf("refusing to introduce %s: a memfd is a named kernel object and an explicit detection signal, not an evasion win", token)
	}
	var updated sourceWrite
	var err error
	if creating {
		updated, err = workspace.CreateSourceFile(root, file, newText)
	} else {
		updated, err = workspace.WriteSourceFileCount(root, file, oldText, newText, replaceAll)
	}
	if err != nil {
		return editResult{}, err
	}
	return e.recordSourceEdit(ctx, root, file, oldText, newText, reason, creating, updated)
}

// recordSourceEdit persists one applied change and rolls the source back when
// the database record fails, so the tree never diverges from loop history.
func (e *evolver) recordSourceEdit(ctx context.Context, root model.SourceRoot, file, oldText, newText, reason string, created bool, updated sourceWrite) (editResult, error) {
	iteration := e.iteration() + 1
	if err := e.db.SaveEdit(ctx, model.EditRecord{
		LoopID: e.cfg.LoopID, Iteration: iteration,
		Module: root.Name, File: file, Old: oldText, New: newText, Created: created, Reason: reason,
	}); err != nil {
		if created {
			if removeErr := os.Remove(updated.Path); removeErr != nil {
				return editResult{}, fmt.Errorf("save edit: %w (remove %s failed: %v)", err, file, removeErr)
			}
		} else if restoreErr := workspace.RestoreSourceFile(updated.Path, updated.Original); restoreErr != nil {
			return editResult{}, fmt.Errorf("save edit: %w (restore %s failed: %v)", err, file, restoreErr)
		}
		return editResult{}, fmt.Errorf("save edit: %w", err)
	}
	e.logClass(logging.ClassEdit, "%s/%s:%d (%s): %s", root.Name, file, updated.Line, reason, analysis.Clip(newText, 160))
	if e.editTouchesAgentSource(root) {
		e.agentSourceDirty.Store(true)
	}
	message := "edit applied; call " + model.ToolRoundEvaluate + " to rebuild and detonate"
	if created {
		message = "file created; call " + model.ToolRoundEvaluate + " to rebuild and detonate"
	}
	return editResult{
		Module: root.Name, File: file, Line: updated.Line, Bytes: len(updated.Updated),
		Created: created, Reason: reason, Message: message,
	}, nil
}

// sourceWrite records one atomic source replacement and the file state it
// replaced, so a failed database record can be rolled back.
type sourceWrite = model.SourceWrite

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

type loggingProvider struct {
	next     llm.Provider
	logf     func(logging.Class, string, ...any)
	role     evolveRole
	text     strings.Builder
	think    strings.Builder
	tool     strings.Builder
	toolName string
}

func (p *loggingProvider) WithRole(role evolveRole) llm.Provider {
	return &loggingProvider{next: p.next, logf: p.logf, role: role}
}

func (p *loggingProvider) logClass(class logging.Class, format string, a ...any) {
	if label := p.role.Label(); label != "" {
		p.logf(class, label+": "+format, a...)
		return
	}
	p.logf(class, format, a...)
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
	if label := p.role.Label(); label != "" {
		lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
		for i, line := range lines {
			lines[i] = label + ": " + line
		}
		p.logf(class, "%s", strings.Join(lines, "\n"))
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
		p.logClass(logging.ClassTool, "%s", p.toolName)
	} else {
		p.logClass(logging.ClassTool, "%s %s", p.toolName, args)
	}
	p.toolName = ""
	p.tool.Reset()
}

// memory returns a LoopMemory store bound to this evolver's telemetry database
// and live state callbacks.
func (e *evolver) memory() *knowledge.Store {
	if e == nil {
		return nil
	}
	return &knowledge.Store{
		DB:               e.db,
		Cfg:              e.cfg,
		RoundLoopIDFn:    e.roundLoopID,
		CurrentMechanism: e.currentRoundMechanism,
		EdrSelectedFn:    e.edrSelected,
		LogClassFn:       e.logClass,
		LoadRoundStateFn: e.loadRoundState,
		RoundPlateauFn:   e.roundPlateauState,
	}
}

func (e *evolver) setDebugTargets(targets []model.DebugTarget) {
	if len(targets) == 0 {
		e.debugTargets.Store(nil)
		return
	}
	e.debugTargets.Store(&targets)
}

func (e *evolver) takeDebugTargets() []model.DebugTarget {
	pending := e.debugTargets.Swap(nil)
	if pending == nil {
		return nil
	}
	return *pending
}

func (e *evolver) recordProducerRead(module, rel string) {
	if e == nil {
		return
	}
	e.producerReads.Store(module+"|"+strings.ToLower(rel), struct{}{})
}

func (e *evolver) signatureArtifact(ctx context.Context) (string, error) {
	iteration := e.iteration()
	if record, ok, err := e.db.BuildForIteration(ctx, e.cfg.LoopID, iteration); err == nil && ok && strings.TrimSpace(record.Artifact) != "" {
		return record.Artifact, nil
	}
	if artifact, err := e.db.LatestArtifactForLoop(ctx, e.roundLoopID(), iteration); err == nil && strings.TrimSpace(artifact) != "" {
		return artifact, nil
	}
	if artifact, _ := e.debugArtifact(); strings.TrimSpace(artifact) != "" {
		if info, err := os.Stat(artifact); err == nil && !info.IsDir() {
			return artifact, nil
		}
	}
	return "", fmt.Errorf("no build artifact for cycle %d", iteration)
}

func (e *evolver) mechanismCatalogBrief() string {
	return model.CatalogBriefForPipeline(e.platform(), e.hasProducerPipeline())
}

func (e *evolver) mechanismSpecFor(name string) model.Spec {
	spec := model.Specs[model.Normalize(name)]
	if spec.Name != "producer" && spec.Name != "producer-swap" {
		return spec
	}
	cfg, err := workspace.LoadProducer(e.cfg.ProducerDirs, e.activeProducer)
	if err != nil {
		return spec
	}
	spec.Constraints = append(append([]string(nil), spec.Constraints...), fmt.Sprintf("active producer %s declares input option %q", cfg.Name, cfg.InputName))
	if e.platform() == platformLinux {
		spec.Constraints = append(spec.Constraints, "this producer takes the C agent shared object and emits raw PIC for stager_linux")
	} else if cfg.InputName == "dll" {
		spec.Constraints = append(spec.Constraints, "this producer requires kind=dll")
	} else {
		spec.Constraints = append(spec.Constraints, "this producer takes a PE input; keep the agent kind compatible")
	}
	return spec
}

func (e *evolver) mechanismBrief(name string) string {
	if e.platform() == platformLinux {
		switch model.Normalize(name) {
		case "build-flags":
			return "Selected mechanism: build-flags (layer stager)\n" +
				"Change one declared stager_linux option set instead of its source.\n" +
				"Constraints: format and agent-pic are host-owned; transport, unpacker, mask, dynload-mode, hash-style, ECH, and supervision are design choices. Keep format=executable.\n" +
				"Signals to inspect: build log options, ELF structure/strings, process/file/network events, Falco rules, agent check-in.\n" +
				"Verification: the cycle summary records the new options and the expected UUID checks in."
		case "static-hygiene":
			return "Selected mechanism: static-hygiene (layer hygiene)\n" +
				"Remove ELF, YARA, string, or section surface the static analyzers report.\n" +
				"Constraints: fix the build or source; do not pad or add random bytes to dilute entropy. A static hygiene change does not fix an execution failure.\n" +
				"Signals to inspect: elf/* findings, YARA matches, suspicious strings, section/permission layout.\n" +
				"Verification: the targeted static finding disappears without a new high finding or an execution regression."
		}
	}
	spec := e.mechanismSpecFor(name)
	var b strings.Builder
	fmt.Fprintf(&b, "Selected mechanism: %s (layer %s)\n", spec.Name, spec.Layer)
	fmt.Fprintf(&b, "%s\n", spec.Summary)
	if len(spec.Constraints) > 0 {
		fmt.Fprintf(&b, "Constraints: %s\n", strings.Join(spec.Constraints, " "))
	}
	if len(spec.Signals) > 0 {
		fmt.Fprintf(&b, "Signals to inspect: %s\n", strings.Join(spec.Signals, ", "))
	}
	fmt.Fprintf(&b, "Verification: %s\n", spec.Verification)
	return b.String()
}

func (e *evolver) producerSwapHelp(name string) string {
	if e.platform() == platformLinux {
		return "Linux uses the malasada producer; call BuildBeacon then BuildShellcode producer=malasada, then mechanism=producer"
	}
	cfg, err := workspace.LoadProducer(e.cfg.ProducerDirs, name)
	if err != nil {
		return err.Error()
	}
	name, input := cfg.Name, cfg.InputName
	if input == "dll" {
		return fmt.Sprintf("%s needs BuildBeacon kind=dll, then BuildShellcode producer=%s, then mechanism=producer-swap", name, name)
	}
	kind := "dll"
	if input == "exe" {
		kind = "exe"
	}
	return fmt.Sprintf("%s needs BuildBeacon kind=%s, then BuildShellcode producer=%s, then mechanism=producer-swap", name, kind, name)
}

func (e *evolver) producerRequiresDLL(name string) bool {
	return e.producerAgentType(name) == "windows_dll"
}

func (e *evolver) producerAgentType(name string) string {
	cfg, err := workspace.LoadProducer(e.cfg.ProducerDirs, name)
	if err != nil {
		return ""
	}
	return model.BeaconPayloadTypeForInput(e.platform(), cfg.InputName)
}

func (e *evolver) searchKnowledge(ctx context.Context, query, notebook string, limit int) []knowledge.KnowledgeHit {
	if limit <= 0 || limit > knowledge.MaxKnowledgeHits {
		limit = 10
	}
	notebook = strings.ToLower(strings.TrimSpace(notebook))
	var hits []knowledge.KnowledgeHit
	if notebook == "" || notebook == "methodology" {
		hits = knowledge.MethodologySearchFor(query, limit, e.platform())
	}
	if e.knowledge != nil && notebook != "methodology" {
		external, err := e.knowledge.Search(ctx, query, notebook, limit)
		if err == nil {
			hits = append(hits, external...)
		}
	}
	seen := make(map[string]bool, len(hits))
	merged := hits[:0]
	for _, hit := range hits {
		if hit.DocRef == "" || seen[hit.DocRef] {
			continue
		}
		seen[hit.DocRef] = true
		merged = append(merged, hit)
		if len(merged) == limit {
			break
		}
	}
	return merged
}

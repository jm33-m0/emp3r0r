package engine

import (
	"context"
	"fmt"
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

	baseLoopID         string
	attempt            int
	globalUsed         int
	priorAnswer        map[string]any
	lastAnswer         map[string]any
	pendingEdits       []model.EditRecord
	sourceTreeHash     string
	localRulesOverride bool
	activeRulesSHA     string

	artifactState
	sessionGate
	verifyState
	debugState
}

func (e *evolver) dynamicEnabled() bool {
	stages, err := model.StageSet(e.cfg.Stages)
	return err == nil && (stages[string(model.StageDynamic)] || stages["edr"])
}

// refreshActiveRules checks for on-the-fly YAML ruleset edits (either on the
// watched local rules file or served by LitterBox /api/rules) and logs when a
// new ruleset is hot-loaded mid-loop.
func (e *evolver) refreshActiveRules(ctx context.Context) {
	if e == nil {
		return
	}
	if e.localRulesOverride {
		rs, changed, err := model.ReloadActiveRuleSet()
		if err != nil {
			e.logClass(logging.ClassWarning, "telemetry rules reload skipped: %v", err)
			return
		}
		if rs != nil && (changed || (e.activeRulesSHA != "" && rs.SHA256 != e.activeRulesSHA)) {
			e.activeRulesSHA = rs.SHA256
			e.log("telemetry rules hot-reloaded: %s (sha256=%.12s, %d rules, %d correlations)",
				rs.Source, rs.SHA256, len(rs.Rules), len(rs.Correlations))
			if e.loop != nil && e.loop.Client != nil && len(rs.RawYAML) > 0 {
				pushCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
				if pushErr := e.loop.Client.PushRules(pushCtx, rs.RawYAML, false); pushErr != nil {
					e.logClass(logging.ClassWarning, "telemetry rules sandbox push: %v", pushErr)
				}
				cancel()
			}
		}
		return
	}
	// Check if a local rules.yaml appeared on disk or was loaded via operator command.
	if localPath := model.RulesPath(e.cfg.StoreRoot, e.cfg.RulesFile); localPath != "" {
		if rs, err := model.WatchRulesFile(localPath); err == nil && rs != nil {
			e.localRulesOverride = true
			if rs.SHA256 != e.activeRulesSHA {
				e.activeRulesSHA = rs.SHA256
				e.log("telemetry rules hot-loaded from %s (sha256=%.12s)", rs.Source, rs.SHA256)
				if e.loop != nil && e.loop.Client != nil && len(rs.RawYAML) > 0 {
					pushCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
					_ = e.loop.Client.PushRules(pushCtx, rs.RawYAML, false)
					cancel()
				}
			}
			return
		}
	}
	// Otherwise re-sync from LitterBox /api/rules so PUT /api/rules changes
	// applied on the sandbox propagate automatically into the running loop.
	if e.loop != nil && e.loop.Client != nil {
		syncCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		if synced, err := e.loop.Client.FetchRules(syncCtx); err == nil && synced != nil && synced.SHA256 != e.activeRulesSHA {
			model.SetActiveRuleSet(synced)
			e.activeRulesSHA = synced.SHA256
			e.log("telemetry rules hot-synced from sandbox: %s (sha256=%.12s, %d rules, %d correlations)",
				synced.Source, synced.SHA256, len(synced.Rules), len(synced.Correlations))
		}
		cancel()
	}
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
// planned mechanism, stripping volatile hex addresses so FTS queries match
// technique documents cleanly.
func (e *evolver) knowledgeQuery(mechanism string) string {
	if e == nil || e.db == nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	state := e.loadRoundState(ctx)
	var parts []string
	for _, finding := range state.Champion.Findings {
		text := strings.TrimSpace(knowledge.StripVolatileAddresses(finding))
		for _, prefix := range []string{"critical", "high", "medium", "low"} {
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

// searchKnowledge searches the external knowledge.db FIRST so local
// methodology playbooks never starve out the 1,200+ document reference cache.
// Pass notebook="methodology" to query only playbooks; when no external cache
// is mounted (or external returned fewer than limit), methodology fills the
// remaining slots (at most 2 when external hits already exist).
func (e *evolver) searchKnowledge(ctx context.Context, query, notebook string, limit int) []knowledge.KnowledgeHit {
	if limit <= 0 || limit > knowledge.MaxKnowledgeHits {
		limit = 10
	}
	notebook = strings.ToLower(strings.TrimSpace(notebook))
	if notebook == "methodology" {
		return knowledge.MethodologySearchFor(query, limit, e.platform())
	}
	var hits []knowledge.KnowledgeHit
	if e.knowledge != nil {
		external, err := e.knowledge.Search(ctx, query, notebook, limit)
		if err == nil {
			hits = append(hits, external...)
		}
	}
	if notebook == "" && (e.knowledge == nil || len(hits) < limit) {
		methCap := limit - len(hits)
		if len(hits) > 0 && methCap > 2 {
			methCap = 2
		}
		if methCap > 0 {
			hits = append(hits, knowledge.MethodologySearchFor(query, methCap, e.platform())...)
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

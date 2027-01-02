package engine

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/report"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/rounds"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/sandbox"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/workspace"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/modules"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
)

// setRoundMechanism records the planner mechanism for the active editor
// session so a measured combination keeps the mechanism that proposed it.
func (e *evolver) setRoundMechanism(mechanism string) {
	e.roundMechanism.Store(strings.TrimSpace(mechanism))
}

func (e *evolver) currentRoundMechanism() string {
	if value := e.roundMechanism.Load(); value != nil {
		if mechanism, ok := value.(string); ok {
			return strings.TrimSpace(mechanism)
		}
	}
	return ""
}

// roundLoopID is the loop scope of retained round state. Attempts share the
// base loop, so a resumed attempt keeps the champion and its history.
func (e *evolver) roundLoopID() string {
	if id := strings.TrimSpace(e.baseLoopID); id != "" {
		return id
	}
	return e.cfg.LoopID
}

// Engine wires the round engine to this evolver's build and detonation.
// The engine owns composition and the gate; the evolver only knows how to turn
// a composed tree into an artifact and how to detonate one.
func (e *evolver) roundEngine(round int) (*rounds.Engine, error) {
	if e.git == nil {
		return nil, fmt.Errorf("rounds need source versioning; the loop was started without it")
	}
	if e.roots == nil {
		return nil, fmt.Errorf("rounds need the module source root")
	}
	root, err := e.roots.Pick(e.cfg.Module)
	if err != nil {
		return nil, err
	}
	writableRoots := map[string]model.SourceRoot{root.Name: root}
	rootBases := map[string]string{}
	for _, name := range e.roots.Names {
		other := e.roots.Roots[name]
		if !other.Writable || other.Name == root.Name {
			continue
		}
		writableRoots[other.Name] = other
		if sha, ok, baseErr := e.ensureForeignChampionRef(other); baseErr == nil && ok {
			rootBases[other.Name] = sha
		}
	}
	replicates := e.cfg.Replicates
	if replicates <= 0 {
		replicates = model.DefaultReplicates
	}
	return &rounds.Engine{
		LoopID:                 e.roundLoopID(),
		Round:                  round,
		Rec:                    e.git,
		Root:                   root,
		Roots:                  writableRoots,
		RootBases:              rootBases,
		Store:                  e.db,
		StoreRoot:              e.cfg.StoreRoot,
		Replicates:             replicates,
		Mechanism:              e.currentRoundMechanism(),
		RequireUsableExecution: e.dynamicEnabled(),
		Build:                  e.buildRoundCandidate,
		Detonate:               e.detonateRoundCandidate,
		SwapRoots:              e.swapCandidateRoots,
		Prepare:                e.prepareRoundCandidate,
		Retry:                  e.retrySandboxOperation,
	}, nil
}

// prepareRoundCandidate gives the next detonation a fresh agent identity. The
// C2 pins the first key per UUID, so a beacon must never run twice under the
// same UUID; every candidate replicate gets its own build.
func (e *evolver) prepareRoundCandidate(ctx context.Context) (model.CandidateIdentity, error) {
	if err := e.ensureFreshAgent(ctx); err != nil {
		return model.CandidateIdentity{}, err
	}
	e.payloadSeenOnline.Store(false)
	return model.CandidateIdentity{
		AgentUUID:    strings.TrimSpace(e.expectedAgentUUID),
		ShellcodeSHA: rounds.FileSHA256(e.activeShellcode()),
	}, nil
}

// buildRoundCandidate builds one composed candidate by swapping its source
// into the live module tree for the duration of the build. The live tree is
// restored from the champion afterwards, so the editor's next round always
// starts from the retained source.
func (e *evolver) buildRoundCandidate(ctx context.Context, candidate model.Candidate, dir string) (string, error) {
	champion, ok, err := e.db.Champion(ctx, e.roundLoopID())
	if err != nil {
		return "", err
	}
	if !ok || strings.TrimSpace(champion.CommitSHA) == "" {
		return "", fmt.Errorf("build candidate %s: no champion commit to restore after the build", candidate.Name)
	}
	backup := rounds.LoopWorkDir(e.cfg.StoreRoot, e.roundLoopID(), "live-backup")
	if err := snapshotSourceFiles(e.cfg.ModuleDir, backup); err != nil {
		return "", err
	}
	defer func() {
		if restoreErr := replaceSourceFiles(backup, e.cfg.ModuleDir); restoreErr != nil {
			e.logClass(logging.ClassError, "restore live source after candidate build: %v", restoreErr)
		}
	}()
	if err := replaceSourceFiles(dir, e.cfg.ModuleDir); err != nil {
		return "", err
	}
	flags := e.payloadBuildFlagsFor(e.activeShellcode(), e.iteration()+1, filepath.Base(filepath.Dir(dir)))
	build := e.cfg.Build
	if build == nil {
		build = func(moduleDir string, values map[string]string) (string, error) {
			return modules.BuildLocalModuleAt(moduleDir, e.cfg.Module, values)
		}
	}
	buildLog, buildErr := build(e.cfg.ModuleDir, flags)
	if len(buildLog) > maxEvolveBuildLog {
		buildLog = buildLog[:maxEvolveBuildLog] + "\n[build log truncated]\n"
	}
	e.logClass(logging.ClassBuild, "candidate %s:\n%s", candidate.Name, buildLog)
	if buildErr != nil {
		return "", fmt.Errorf("build candidate %s: %w\n%s", candidate.Name, buildErr,
			model.ClipUTF8(strings.Join(lastLines(buildLog, 20), "\n"), 6000))
	}
	payloads := model.ParseGeneratedPayloads(buildLog)
	if len(payloads) == 0 {
		return "", fmt.Errorf("candidate %s: build did not report a generated payload", candidate.Name)
	}
	artifact, err := model.InspectArtifact(payloads[len(payloads)-1].Path)
	if err != nil {
		return "", err
	}
	if shellcode := e.activeShellcode(); e.moduleRequiresShellcode() || strings.TrimSpace(shellcode) != "" {
		if err := model.EnsurePayloadPreserved(shellcode, artifact); err != nil {
			return "", err
		}
	}
	if err := e.loop.Store.RecordArtifact(e.cfg.Module, artifact); err != nil {
		return "", err
	}
	if artifact.Kind == "pe" {
		validation, err := analysis.ValidatePEWithPolicy(artifact.Path, e.peValidationPolicy())
		if err != nil {
			return "", fmt.Errorf("candidate %s: validate PE: %w", candidate.Name, err)
		}
		if validation.Fatal() {
			return "", fmt.Errorf("candidate %s: PE preflight failed:\n%s", candidate.Name, validation.String())
		}
	}
	return artifact.Path, nil
}

func (e *evolver) retrySandboxOperation(ctx context.Context, what string, operation func() error) error {
	var lastErr error
	for attempt := 1; attempt <= maxSandboxRetries; attempt++ {
		if e.operatorPromptPending() {
			return fmt.Errorf("%w: interrupted by operator prompt before %s", sandbox.ErrSandboxUnreachable, what)
		}
		err := operation()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil || !sandbox.IsSandboxInfrastructureError(err) {
			return err
		}
		lastErr = err
		if attempt >= maxSandboxRetries {
			break
		}
		if waitErr := e.sandboxBackoff(ctx, attempt, what+": "+analysis.Clip(err.Error(), 300)); waitErr != nil {
			return waitErr
		}
	}
	return fmt.Errorf("%w: %s failed after %d attempts: %w", sandbox.ErrSandboxUnreachable, what, maxSandboxRetries, lastErr)
}

// detonateRoundCandidate detonates one candidate artifact and reports the
// endpoint score, the execution verdict, and whether it added a detection high.
func (e *evolver) detonateRoundCandidate(ctx context.Context, candidate model.Candidate, artifactPath string) (model.CandidateEvaluation, error) {
	artifact, err := model.InspectArtifact(artifactPath)
	if err != nil {
		return model.CandidateEvaluation{}, err
	}
	execTimeout := time.Duration(0)
	deferRuntimeVerify := e.cfg.Verify != nil
	if rounds.ExtendedExecTimeout(ctx) {
		execTimeout = e.cfg.SandboxExecTimeout
		deferRuntimeVerify = false
	}
	observation, err := e.observeArtifactWithOptions(ctx, artifact, e.iteration()+1,
		hypothesis{Mechanism: "round", Technique: candidate.Name, Note: candidate.Name},
		analysis.PEValidation{}, e.activeShellcode(), execTimeout, deferRuntimeVerify)
	if err != nil {
		return model.CandidateEvaluation{}, err
	}
	verified := observation.Execution == executionVerified
	runtimeSummary := conciseRuntimeSummary(observation.Runtime)
	if observation.CrashReason != "" {
		prefix := "crashed after check-in: "
		if observation.RuntimeLiveFailure {
			prefix = "failed runtime validation after check-in (agent stayed alive): "
		}
		crashSummary := prefix + analysis.Clip(observation.CrashReason, 160)
		if runtimeSummary != "" {
			runtimeSummary = runtimeSummary + "; " + crashSummary
		} else {
			runtimeSummary = crashSummary
		}
	}
	evaluation := model.CandidateEvaluation{
		Artifact:        artifactPath,
		TracePK:         observation.TraceID,
		Execution:       observation.Execution,
		Blocked:         observation.Execution == executionBlocked,
		Verified:        verified,
		RuntimeDeferred: deferRuntimeVerify && verified && observation.Runtime == nil,
		Runtime:         observation.Runtime,
		RuntimeSummary:  runtimeSummary,
	}
	if run := observation.Run.Telemetry; run != nil {
		evaluation.PayloadKey = run.PayloadKey
		coverage := run.Coverage
		evaluation.Coverage = &coverage
	}
	counts := analysis.CountFindings(observation.Feedback.Findings)
	evaluation.DetectionHigh = observation.EDRDetected || counts.DetectionHigh > 0
	evaluation.Findings = report.TopFindingLines(observation.Feedback.Findings, 8)
	breakdown := analysis.ExtractRoundScores(observation.Run.Stages, observation.Feedback.Findings)
	if breakdown.Score > 0 {
		evaluation.Model = breakdown.Model
		evaluation.Score = breakdown.Score
		evaluation.Threshold = breakdown.Threshold
	}
	evaluation.MemoryScore = breakdown.MemoryScore
	return evaluation, nil
}

// restoreLiveChampion makes the live module tree equal to the champion commit,
// so the next round edits the retained source rather than a rejected candidate.
func (e *evolver) restoreLiveChampion(ctx context.Context) error {
	if e.roots == nil {
		return fmt.Errorf("restore live champion: no module source root is configured")
	}
	root, err := e.roots.Pick(e.cfg.Module)
	if err != nil {
		return err
	}
	champion, ok, err := e.db.Champion(ctx, e.roundLoopID())
	if err != nil {
		return err
	}
	commit := strings.TrimSpace(champion.CommitSHA)
	if !ok || commit == "" {
		head, headErr := e.git.ResolveCommit(root, "HEAD")
		if headErr != nil {
			return fmt.Errorf("restore live champion: no champion commit is recorded and baseline HEAD is unavailable: %w", headErr)
		}
		commit = head.String()
	}
	dir := rounds.LoopWorkDir(e.cfg.StoreRoot, e.roundLoopID(), "champion-live", root.Name)
	if err := e.git.MaterializeCommit(ctx, root, commit, dir); err != nil {
		return err
	}
	if err := replaceSourceFiles(dir, e.cfg.ModuleDir); err != nil {
		return err
	}
	if err := e.restoreLiveForeignChampions(ctx, root); err != nil {
		return err
	}
	if champion.Measured || champion.Candidate > 0 {
		e.replaceBuildOptions(champion.BuildOptions)
		if e.activeProducer != "" {
			e.replaceProducerOptions(e.activeProducer, champion.ProducerOptions)
		}
	}
	e.sourceTreeHash = e.computeSourceTreeHash()
	return nil
}

// markForeignRootChanged flags the matching rebuild stage whenever a writable
// non-payload root (agent tree or producer tree) changes on disk.
func (e *evolver) markForeignRootChanged(other model.SourceRoot) {
	if e == nil {
		return
	}
	if e.editTouchesAgentSource(other) {
		e.agentSourceDirty.Store(true)
		return
	}
	if strings.TrimSpace(e.activeProducer) != "" || len(e.cfg.ProducerDirs) > 0 {
		e.agentNeedsWrap.Store(true)
	}
}

// syncForeignRootDirty marks the agent or producer dirty when the live tree's
// hash differs from the tree that built the currently active artifact.
func (e *evolver) syncForeignRootDirty(other model.SourceRoot, currentHash string) {
	if e == nil {
		return
	}
	if e.editTouchesAgentSource(other) {
		if built := e.lastBuiltAgentTreeHash(); built == "" || currentHash != built {
			e.agentSourceDirty.Store(true)
		}
		return
	}
	if strings.TrimSpace(e.activeProducer) != "" || len(e.cfg.ProducerDirs) > 0 {
		if built := e.lastBuiltProducerTreeHash(other.Name); built == "" || currentHash != built {
			e.agentNeedsWrap.Store(true)
		}
	}
}

// swapCandidateRoots temporarily replaces composed non-primary writable roots
// (such as c_agent or a producer) on disk before a replicate builds the beacon
// and payload carrier, returning a restore function that puts live trees back.
func (e *evolver) swapCandidateRoots(ctx context.Context, rootDirs map[string]string) (func(), error) {
	if e == nil || e.roots == nil || len(rootDirs) == 0 {
		return func() {}, nil
	}
	names := make([]string, 0, len(rootDirs))
	for name := range rootDirs {
		names = append(names, name)
	}
	slices.Sort(names)
	var backups []foreignRoot
	rollback := func() {
		for i := len(backups) - 1; i >= 0; i-- {
			backup := backups[i]
			root, err := e.roots.Pick(backup.name)
			if err != nil {
				_ = os.RemoveAll(backup.dir)
				continue
			}
			if err := replaceSourceFiles(backup.dir, root.Dir); err != nil {
				e.logClass(logging.ClassError, "restore %s source after candidate build: %v", backup.name, err)
			} else if hash, hashErr := workspace.HashSourceDir(root.Dir); hashErr == nil {
				e.syncForeignRootDirty(root, hash)
			}
			_ = os.RemoveAll(backup.dir)
		}
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			rollback()
			return nil, err
		}
		other, err := e.roots.Pick(name)
		if err != nil {
			rollback()
			return nil, fmt.Errorf("swap candidate root %s: %w", name, err)
		}
		backup, ok := e.snapshotSourceDir(other.Name, other.Dir)
		if !ok {
			rollback()
			return nil, fmt.Errorf("snapshot %s source before candidate build", other.Name)
		}
		backups = append(backups, backup)
		if err := replaceSourceFiles(rootDirs[name], other.Dir); err != nil {
			rollback()
			return nil, fmt.Errorf("materialize candidate root %s: %w", other.Name, err)
		}
		if hash, hashErr := workspace.HashSourceDir(other.Dir); hashErr == nil {
			e.syncForeignRootDirty(other, hash)
		} else {
			e.markForeignRootChanged(other)
		}
	}
	return rollback, nil
}

// restoreLiveForeignChampions synchronizes every writable root outside the
// payload module with its retained champion ref (falling back to HEAD before
// any foreign promotion) and flags rebuilds when the live tree changes.
func (e *evolver) restoreLiveForeignChampions(ctx context.Context, primary model.SourceRoot) error {
	if e == nil || e.git == nil || e.roots == nil {
		return nil
	}
	for _, name := range e.roots.Names {
		other := e.roots.Roots[name]
		if !other.Writable || other.Name == primary.Name {
			continue
		}
		commitHash, err := e.git.ResolveCommit(other, workspace.ChampionBranch)
		if err != nil {
			commitHash, err = e.git.ResolveCommit(other, "HEAD")
			if err != nil {
				continue
			}
		}
		beforeHash, _ := workspace.HashSourceDir(other.Dir)
		dir := rounds.LoopWorkDir(e.cfg.StoreRoot, e.roundLoopID(), "champion-live", other.Name)
		if err := e.git.MaterializeCommit(ctx, other, commitHash.String(), dir); err != nil {
			return fmt.Errorf("materialize %s champion: %w", other.Name, err)
		}
		if err := replaceSourceFiles(dir, other.Dir); err != nil {
			return fmt.Errorf("restore %s champion: %w", other.Name, err)
		}
		afterHash, _ := workspace.HashSourceDir(other.Dir)
		if beforeHash != afterHash {
			e.markForeignRootChanged(other)
		}
	}
	return nil
}

// snapshotSourceFiles copies the source files of src into dst, replacing dst.
func snapshotSourceFiles(src, dst string) error {
	if err := os.RemoveAll(dst); err != nil {
		return fmt.Errorf("reset snapshot %s: %w", dst, err)
	}
	return replaceSourceFiles(src, dst)
}

// replaceSourceFiles makes dst's source files equal to src's, leaving files
// WalkSourceFiles does not consider source untouched.
func replaceSourceFiles(src, dst string) error {
	var stale []string
	if err := model.WalkSourceFiles(dst, func(rel, _ string) error {
		stale = append(stale, rel)
		return nil
	}); err != nil {
		return fmt.Errorf("list %s: %w", dst, err)
	}
	for _, rel := range stale {
		if err := os.Remove(filepath.Join(dst, filepath.FromSlash(rel))); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove stale %s: %w", rel, err)
		}
	}
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return err
	}
	return model.WalkSourceFiles(src, func(rel, path string) error {
		return copySourceFile(path, filepath.Join(dst, filepath.FromSlash(rel)))
	})
}

func copySourceFile(src, dst string) error {
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	body, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	return os.WriteFile(dst, body, info.Mode().Perm())
}

// ensureChampion resolves the retained commit, recording HEAD as the champion
// on a fresh loop. Trait extraction needs the base commit before a round runs.
func (e *evolver) ensureChampion(ctx context.Context, engine *rounds.Engine) (model.ChampionState, error) {
	return engine.EnsureChampion(ctx, model.ChampionState{LoopID: e.roundLoopID()})
}

// AfterRound gives the planner the decision it owes before it can plan again.
func (c *coordinator) AfterRound(ctx context.Context) error {
	e := c.e
	if e.db == nil {
		return nil
	}
	round, ok, err := e.db.UndecidedRound(ctx, e.roundLoopID())
	if err != nil || !ok {
		return err
	}
	// A newly measured round supersedes any previous round's diagnosis so a
	// resolved crash brief cannot leak into later planner or editor prompts.
	c.LastDiagnosis = nil
	note := fmt.Sprintf("Round %d was measured and is awaiting a decision: call RoundDecision with the candidate id that should become the champion (0 keeps the current one) and the traits to keep or drop, then plan the next round.", round)
	targets := e.takeDebugTargets()
	if c.DebuggerPolicy() == debuggerPolicyCandidate && len(targets) > 0 {
		trigger := fmt.Sprintf("round %d: %d candidate(s) produced no verified check-in", round, len(targets))
		diag, debugErr := c.Debug(ctx, debugRequest{Trigger: trigger, Targets: targets})
		switch {
		case debugErr != nil:
			note += " The candidate debugger failed: " + analysis.Clip(debugErr.Error(), 400) + "."
		case diag != nil:
			names := make([]string, 0, len(targets))
			for _, target := range targets {
				names = append(names, fmt.Sprintf("candidate %d %s", target.CandidateID, model.HeaderOrNone(target.Name)))
			}
			note += fmt.Sprintf(" The debugger inspected %s: cause=%s, source_fix_required=%v.",
				strings.Join(names, ", "), analysis.Clip(sanitize.SanitizeOneLine(diag.Cause), 500), diag.SourceFixRequired)
			if diag.EditorBrief != "" {
				note += " Debugger fix: " + analysis.Clip(sanitize.SanitizeOneLine(diag.EditorBrief), 700) + "."
			}
			if diag.SourceFixRequired {
				note += " The debugger applied and verified the source crash fix inside its own session; plan detection work against the retained source."
			}
		}
	}
	c.PlannerNote = note
	return nil
}

// foreignRootFor names another writable source root that holds rel. A round
// composes patches of the payload module only, so an edit in another root
// cannot become a trait and the error says where the file actually lives.
func (e *evolver) foreignRootFor(payload model.SourceRoot, rel string) string {
	if e == nil || e.roots == nil {
		return ""
	}
	if rel == "" || strings.HasPrefix(rel, "../") || filepath.IsAbs(rel) {
		return ""
	}
	for _, name := range e.roots.Names {
		root := e.roots.Roots[name]
		if !root.Writable || root.Name == payload.Name {
			continue
		}
		candidate := rel
		if prefix, rest, ok := strings.Cut(rel, "/"); ok && strings.EqualFold(prefix, name) {
			candidate = rest
		}
		if _, err := os.Stat(filepath.Join(root.Dir, filepath.FromSlash(candidate))); err == nil {
			return name
		}
	}
	return ""
}

// foreignRoot is one writable root a round cannot compose, snapshotted so an
// edit made while preparing the round cannot leak into the next one.
type foreignRoot struct {
	name string
	dir  string
}

// roundStateGuard is the live state a round cannot score: build options,
// producer options, and the source of every writable root other than the
// payload module. A round composes payload-module patches only, so anything
// outside that root is restored when the round ends, measured or not.
type roundStateGuard struct {
	options         map[string]string
	producer        string
	producerOptions map[string]string
	foreign         []foreignRoot
}

// snapshotRoundState captures the unscored state before a round runs.
func (e *evolver) snapshotRoundState(payload model.SourceRoot, champion model.ChampionState) roundStateGuard {
	opts := e.buildOptionsSnapshot()
	prodOpts := e.activeProducerOptions()
	if champion.Measured || champion.Candidate > 0 {
		// Restore to the champion's option set, not the editor's pre-round
		// mutations; otherwise a rejected or unpromoted option change leaks
		// into every later round.
		opts = maps.Clone(champion.BuildOptions)
		prodOpts = maps.Clone(champion.ProducerOptions)
	}
	guard := roundStateGuard{
		options:         opts,
		producer:        e.activeProducer,
		producerOptions: prodOpts,
		foreign:         e.snapshotForeignRoots(payload),
	}
	return guard
}

// snapshotForeignRoots copies every writable root other than the payload
// module before the editor can touch it. RoundEvaluate snapshots late, after
// the editor session has already edited the tree, so the editor wrapper needs
// its own pristine copy to discard unscored edits outside the module.
func (e *evolver) snapshotForeignRoots(payload model.SourceRoot) []foreignRoot {
	if e == nil || e.roots == nil || strings.TrimSpace(e.cfg.StoreRoot) == "" {
		return nil
	}
	var foreign []foreignRoot
	for _, name := range e.roots.Names {
		root := e.roots.Roots[name]
		if !root.Writable || root.Name == payload.Name {
			continue
		}
		if backup, ok := e.snapshotSourceDir(root.Name, root.Dir); ok {
			foreign = append(foreign, backup)
		}
	}
	return foreign
}

func (e *evolver) snapshotSourceDir(name, dir string) (foreignRoot, bool) {
	if e == nil || strings.TrimSpace(e.cfg.StoreRoot) == "" {
		return foreignRoot{}, false
	}
	base := rounds.LoopWorkDir(e.cfg.StoreRoot, e.roundLoopID(), "round-backup")
	if err := os.MkdirAll(base, 0o700); err != nil {
		e.logClass(logging.ClassWarning, "create round backup directory: %v", err)
		return foreignRoot{}, false
	}
	backupDir, err := os.MkdirTemp(base, model.SanitizeName(name)+"-*")
	if err != nil {
		e.logClass(logging.ClassWarning, "create snapshot %s before round: %v", name, err)
		return foreignRoot{}, false
	}
	if err := snapshotSourceFiles(dir, backupDir); err != nil {
		_ = os.RemoveAll(backupDir)
		e.logClass(logging.ClassWarning, "snapshot %s source before round: %v", name, err)
		return foreignRoot{}, false
	}
	return foreignRoot{name: name, dir: backupDir}, true
}

func discardForeignRoots(backups []foreignRoot) {
	for _, backup := range backups {
		_ = os.RemoveAll(backup.dir)
	}
}

func (e *evolver) restoreForeignRoots(foreign []foreignRoot) {
	if e == nil || e.roots == nil {
		return
	}
	for _, backup := range foreign {
		root, err := e.roots.Pick(backup.name)
		if err != nil {
			continue
		}
		beforeHash, _ := workspace.HashSourceDir(root.Dir)
		if err := replaceSourceFiles(backup.dir, root.Dir); err != nil {
			e.logClass(logging.ClassWarning, "restore %s source after round: %v", backup.name, err)
			continue
		}
		afterHash, _ := workspace.HashSourceDir(root.Dir)
		if beforeHash != afterHash {
			e.markForeignRootChanged(root)
		}
		_ = os.RemoveAll(backup.dir)
	}
}

func (e *evolver) restoreRoundOptions(guard roundStateGuard) {
	e.replaceBuildOptions(guard.options)
	if guard.producer != "" {
		e.replaceProducerOptions(guard.producer, guard.producerOptions)
	}
}

// restoreRoundState puts the unscored state back after the round, so the next
// round starts from the champion's build options and producer source.
func (e *evolver) restoreRoundState(guard roundStateGuard) {
	e.restoreRoundOptions(guard)
	e.restoreForeignRoots(guard.foreign)
}

func roundForeignBranch(round int) string {
	return fmt.Sprintf("rounds-foreign/%d", round)
}

func roundCandidateNeedsForeignPromote(result model.RoundResult, candidateID int64) bool {
	for _, candidate := range result.Candidates {
		if candidate.Candidate.ID == candidateID {
			return len(candidate.Candidate.TraitNames) == 0 && !model.IsBaselineCandidate(candidate.Candidate)
		}
	}
	return false
}

// ensureForeignChampionRef pins refs/heads/champion on a non-payload writable
// root before committing round candidates so CommitOnBase moving HEAD cannot
// advance the retained champion reference.
func (e *evolver) ensureForeignChampionRef(root model.SourceRoot) (string, bool, error) {
	if e == nil || e.git == nil {
		return "", false, nil
	}
	if commit, err := e.git.ResolveCommit(root, workspace.ChampionBranch); err == nil {
		return commit.String(), true, nil
	}
	head, err := e.git.ResolveCommit(root, "HEAD")
	if err != nil {
		return "", false, nil
	}
	if err := e.git.MoveRef(root, workspace.ChampionBranch, head.String()); err != nil {
		return "", false, fmt.Errorf("init champion ref (%s): %w", root.Name, err)
	}
	return head.String(), true, nil
}

// hasSessionForeignChange reports whether the current session modified any
// writable root outside the payload module relative to its retained champion.
// When git history is unavailable, it falls back to agentSourceDirty.
func (e *evolver) hasSessionForeignChange(ctx context.Context, primary model.SourceRoot) bool {
	if e == nil {
		return false
	}
	if e.git != nil && e.roots != nil && strings.TrimSpace(e.cfg.StoreRoot) != "" {
		return e.hasForeignRootChanges(ctx, primary)
	}
	return e.agentSourceDirty.Load()
}

// hasForeignRootChanges reports whether any writable root outside the payload
// module differs from its retained champion commit.
func (e *evolver) hasForeignRootChanges(ctx context.Context, primary model.SourceRoot) bool {
	if e == nil || e.git == nil || e.roots == nil || strings.TrimSpace(e.cfg.StoreRoot) == "" {
		return false
	}
	for _, name := range e.roots.Names {
		other := e.roots.Roots[name]
		if !other.Writable || other.Name == primary.Name {
			continue
		}
		ref := workspace.ChampionBranch
		if _, err := e.git.ResolveCommit(other, ref); err != nil {
			if _, headErr := e.git.ResolveCommit(other, "HEAD"); headErr != nil {
				continue
			}
			ref = "HEAD"
		}
		baselineDir := rounds.LoopWorkDir(e.cfg.StoreRoot, e.roundLoopID(), "foreign-baseline", other.Name)
		err := e.git.MaterializeCommit(ctx, other, ref, baselineDir)
		if err != nil {
			_ = os.RemoveAll(baselineDir)
			continue
		}
		baseHash, err1 := workspace.HashSourceDir(baselineDir)
		_ = os.RemoveAll(baselineDir)
		liveHash, err2 := workspace.HashSourceDir(other.Dir)
		if err1 == nil && err2 == nil && baseHash != liveHash {
			return true
		}
	}
	return false
}

// clearRoundForeignCommits deletes any pre-existing per-round foreign branch
// refs for round so a retried or trait-composed round cannot promote stale refs.
func (e *evolver) clearRoundForeignCommits(round int, primary model.SourceRoot) {
	if e == nil || e.git == nil || e.roots == nil {
		return
	}
	branch := roundForeignBranch(round)
	for _, name := range e.roots.Names {
		other := e.roots.Roots[name]
		if !other.Writable || other.Name == primary.Name {
			continue
		}
		_ = e.git.DeleteRef(other, branch)
	}
}

// recordRoundForeignCommits snapshots every modified writable root outside the
// payload module onto a per-round branch so RoundDecision can promote or
// discard those edits atomically with a traitless round's chosen candidate.
func (e *evolver) recordRoundForeignCommits(ctx context.Context, round int, primary model.SourceRoot) ([]string, error) {
	if e == nil || e.git == nil || e.roots == nil {
		return nil, nil
	}
	branch := roundForeignBranch(round)
	var (
		recorded      []string
		recordedRoots []model.SourceRoot
	)
	rollback := func() {
		for _, rt := range recordedRoots {
			_ = e.git.DeleteRef(rt, branch)
		}
	}
	for _, name := range e.roots.Names {
		other := e.roots.Roots[name]
		if !other.Writable || other.Name == primary.Name {
			continue
		}
		otherBase, ok, err := e.ensureForeignChampionRef(other)
		if err != nil {
			rollback()
			return nil, err
		}
		if !ok {
			continue
		}
		msg := fmt.Sprintf("round %d: %s", round, other.Name)
		commit, changed, err := e.git.CommitOnBase(ctx, other, other.Dir, otherBase, msg, false)
		if err != nil {
			rollback()
			return nil, fmt.Errorf("commit round %d (%s): %w", round, other.Name, err)
		}
		if !changed {
			if err := e.git.DeleteRef(other, branch); err != nil {
				rollback()
				return nil, fmt.Errorf("clear stale round %d ref (%s): %w", round, other.Name, err)
			}
			continue
		}
		if err := e.git.MoveRef(other, branch, commit); err != nil {
			rollback()
			return nil, fmt.Errorf("record round %d ref (%s): %w", round, other.Name, err)
		}
		recorded = append(recorded, other.Name)
		recordedRoots = append(recordedRoots, other)
	}
	return recorded, nil
}

// promoteRoundForeignRoots advances refs/heads/champion on every non-payload
// writable root that was modified and measured in a traitless round.
func (e *evolver) promoteRoundForeignRoots(ctx context.Context, round int, primary model.SourceRoot) ([]string, error) {
	if e == nil || e.git == nil || e.roots == nil {
		return nil, nil
	}
	var promoted []string
	branch := roundForeignBranch(round)
	for _, name := range e.roots.Names {
		other := e.roots.Roots[name]
		if !other.Writable || other.Name == primary.Name {
			continue
		}
		commit, err := e.git.ResolveCommit(other, branch)
		if err != nil {
			continue
		}
		if err := e.git.MoveRef(other, workspace.ChampionBranch, commit.String()); err != nil {
			return promoted, fmt.Errorf("promote champion ref (%s): %w", other.Name, err)
		}
		if err := e.git.TagRound(other, round, commit.String()); err != nil {
			return promoted, fmt.Errorf("tag round %d (%s): %w", round, other.Name, err)
		}
		promoted = append(promoted, other.Name)
		e.logClass(logging.ClassEdit, "promoted %s source to champion %s (round %d)", other.Name, model.ShortSHA(commit.String()), round)
	}
	return promoted, nil
}

package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/modules"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/artifacts"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/pathutil"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/pe"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/report"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/rounds"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/sandbox"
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
	return &rounds.Engine{
		LoopID:                 e.roundLoopID(),
		Round:                  round,
		Rec:                    e.git,
		Root:                   root,
		Store:                  e.db,
		StoreRoot:              e.cfg.StoreRoot,
		Replicates:             model.DefaultReplicates,
		Mechanism:              e.currentRoundMechanism(),
		RequireUsableExecution: e.dynamicEnabled(),
		Build:                  e.buildRoundCandidate,
		Detonate:               e.detonateRoundCandidate,
		Prepare:                e.prepareRoundCandidate,
		Retry:                  e.retrySandboxOperation,
	}, nil
}

// prepareRoundCandidate gives the next detonation a fresh agent identity. The
// C2 pins the first key per UUID, so a beacon must never run twice under the
// same UUID; every candidate replicate gets its own build.
func (e *evolver) prepareRoundCandidate(ctx context.Context) (evolvecore.CandidateIdentity, error) {
	if err := e.ensureFreshAgent(ctx); err != nil {
		return evolvecore.CandidateIdentity{}, err
	}
	e.payloadSeenOnline.Store(false)
	return evolvecore.CandidateIdentity{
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
	payloads := artifacts.ParseGeneratedPayloads(buildLog)
	if len(payloads) == 0 {
		return "", fmt.Errorf("candidate %s: build did not report a generated payload", candidate.Name)
	}
	artifact, err := artifacts.InspectArtifact(payloads[len(payloads)-1].Path)
	if err != nil {
		return "", err
	}
	if shellcode := e.activeShellcode(); e.moduleRequiresShellcode() || strings.TrimSpace(shellcode) != "" {
		if err := evolvecore.EnsurePayloadPreserved(shellcode, artifact); err != nil {
			return "", err
		}
	}
	if err := e.loop.Store.RecordArtifact(e.cfg.Module, artifact); err != nil {
		return "", err
	}
	if artifact.Kind == "pe" {
		validation, err := pe.ValidatePEWithPolicy(artifact.Path, e.peValidationPolicy())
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
	artifact, err := artifacts.InspectArtifact(artifactPath)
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
		pe.PEValidation{}, e.activeShellcode(), execTimeout, deferRuntimeVerify)
	if err != nil {
		return model.CandidateEvaluation{}, err
	}
	verified := observation.Execution == executionVerified
	if verified && e.cfg.Verify != nil {
		verified = observation.Runtime != nil && observation.Runtime.Verified
	}
	evaluation := model.CandidateEvaluation{
		Artifact:  artifactPath,
		TracePK:   observation.TraceID,
		Execution: observation.Execution,
		Blocked:   observation.Execution == executionBlocked,
		Verified:  verified,
		Runtime:   observation.Runtime,
	}
	if run := observation.Run.Telemetry; run != nil {
		evaluation.PayloadKey = run.PayloadKey
		coverage := run.Coverage
		evaluation.Coverage = &coverage
	}
	counts := evolvecore.CountFindings(observation.Feedback.Findings)
	evaluation.DetectionHigh = observation.EDRDetected || counts.DetectionHigh > 0
	evaluation.Findings = report.TopFindingLines(observation.Feedback.Findings, 8)
	if model, score, threshold := rounds.ExtractRoundScore(observation.Run.Stages, observation.Feedback.Findings); score > 0 {
		evaluation.Model = model
		evaluation.Score = score
		evaluation.Threshold = threshold
	}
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
	if champion.Measured || champion.Candidate > 0 {
		e.replaceBuildOptions(champion.BuildOptions)
		if e.activeProducer != "" {
			e.replaceProducerOptions(e.activeProducer, champion.ProducerOptions)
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
	if err := pathutil.WalkSourceFiles(dst, func(rel, _ string) error {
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
	return pathutil.WalkSourceFiles(src, func(rel, path string) error {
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

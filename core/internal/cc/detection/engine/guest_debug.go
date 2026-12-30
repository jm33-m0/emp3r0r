package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/gitstore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/pathutil"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/sandbox"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/sourcetree"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
)

type debugArtifactRef = evolvecore.DebugArtifactRef

func (e *evolver) setDebugBuiltArtifact(path string) {
	path = strings.TrimSpace(path)
	if path == "" {
		e.debugBuiltArtifact.Store(nil)
		return
	}
	e.debugBuiltArtifact.Store(&debugArtifactRef{Path: path})
}

func (e *evolver) clearDebugBuiltArtifact() {
	e.debugBuiltArtifact.Store(nil)
	e.debuggerRunVerified.Store(false)
}

func (e *evolver) setDebugTargetArtifact(path string) {
	path = strings.TrimSpace(path)
	if path == "" {
		e.debugTargetArtifact.Store(nil)
		return
	}
	e.debugTargetArtifact.Store(&debugArtifactRef{Path: path})
}

// materializeDebugTarget loads the first offline candidate's composed source
// into the live writable root before debugging. A successful source fix is
// then committed on the champion base together with the candidate traits, so
// the fixed candidate is re-measured instead of dropped or replaced by a
// blocked one.
func (e *evolver) materializeDebugTarget(ctx context.Context, target evolvecore.DebugTarget) error {
	if e == nil || e.git == nil || e.roots == nil || len(target.CompositionCommits) == 0 {
		return nil
	}
	primary, err := e.roots.Pick(e.cfg.Module)
	if err != nil {
		return err
	}
	base := strings.TrimSpace(target.BaseCommit)
	if base == "" {
		return fmt.Errorf("debug target candidate %d has no base commit", target.CandidateID)
	}
	traits := make([]gitstore.ComposedTrait, 0, len(target.CompositionCommits))
	for i, commit := range target.CompositionCommits {
		name := fmt.Sprintf("trait-%d", i+1)
		if i < len(target.Traits) && strings.TrimSpace(target.Traits[i]) != "" {
			name = target.Traits[i]
		}
		traits = append(traits, gitstore.ComposedTrait{Name: name, Commit: commit})
	}
	tmpDir, err := os.MkdirTemp("", "detect-debug-target-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	conflicts, err := e.git.ComposeCandidate(ctx, primary, base, traits, tmpDir)
	if err != nil {
		return fmt.Errorf("compose debug target candidate %d: %w", target.CandidateID, err)
	}
	if len(conflicts) > 0 {
		return fmt.Errorf("debug target candidate %d has %d trait conflicts", target.CandidateID, len(conflicts))
	}
	if err := sourcetree.ReplaceSourceFiles(tmpDir, primary.Dir); err != nil {
		return fmt.Errorf("materialize debug target candidate %d: %w", target.CandidateID, err)
	}
	e.sourceTreeHash = e.computeSourceTreeHash()
	return nil
}

// adoptDebugFix commits a verified live-source crash fix across all changed
// writable roots onto the champion commit, moves refs/heads/champion, and
// invalidates the stale measurement so the next round re-measures the fixed
// baseline.
func (e *evolver) adoptDebugFix(ctx context.Context, cause string, targetTraits ...string) error {
	if e == nil || e.git == nil || e.roots == nil || e.db == nil {
		return nil
	}
	primary, err := e.roots.Pick(e.cfg.Module)
	if err != nil {
		return err
	}
	champion, ok, err := e.db.Champion(ctx, e.roundLoopID())
	if err != nil {
		return fmt.Errorf("load champion for debugger fix: %w", err)
	}
	baseSHA := strings.TrimSpace(champion.CommitSHA)
	message := "debugger crash fix: " + analysis.Clip(sanitize.SanitizeOneLine(cause), 200)

	// Commit any verified crash fixes in non-module writable roots (go_agent,
	// c_agent, producer roots) first so they are versioned alongside the module.
	nonModuleChanged := false
	for _, name := range e.roots.Names {
		other := e.roots.Roots[name]
		if !other.Writable || other.Name == primary.Name {
			continue
		}
		otherBase := gitstore.ChampionBranch
		if _, refErr := e.git.ResolveCommit(other, otherBase); refErr != nil {
			otherBase = "HEAD"
		}
		otherCommit, changed, commitErr := e.git.CommitOnBase(ctx, other, other.Dir, otherBase, message+": "+other.Name, false)
		if commitErr != nil {
			return fmt.Errorf("commit debugger crash fix (%s): %w", other.Name, commitErr)
		}
		if changed {
			nonModuleChanged = true
			if err := e.git.MoveRef(other, gitstore.ChampionBranch, otherCommit); err != nil {
				return fmt.Errorf("move champion ref (%s): %w", other.Name, err)
			}
		}
	}

	commitBase := baseSHA
	if commitBase == "" {
		commitBase = "HEAD"
	}
	commit, changed, err := e.git.CommitOnBase(ctx, primary, primary.Dir, commitBase, message, nonModuleChanged)
	if err != nil {
		return fmt.Errorf("commit debugger crash fix: %w", err)
	}
	if !changed && !nonModuleChanged {
		return nil
	}
	if err := e.git.MoveRef(primary, gitstore.ChampionBranch, commit); err != nil {
		return fmt.Errorf("move champion ref: %w", err)
	}
	if !ok || baseSHA == "" || baseSHA == commit {
		e.sourceTreeHash = e.computeSourceTreeHash()
		return nil
	}
	champion.CommitSHA = commit
	champion.Candidate = 0
	champion.Measured = false
	champion.Score = 0
	champion.ScoreModel = ""
	champion.Execution = ""
	champion.Findings = nil
	champion.High = false
	champion.Requires = nil
	for _, trait := range targetTraits {
		if trait = strings.TrimSpace(trait); trait != "" {
			champion.Traits = analysis.AppendUnique(champion.Traits, trait)
		}
	}
	champion.Module = e.cfg.Module
	if err := e.db.SetChampion(ctx, champion); err != nil {
		return fmt.Errorf("record debugger crash fix: %w", err)
	}
	e.sourceTreeHash = e.computeSourceTreeHash()
	e.logClass(logging.ClassEdit, "debugger crash fix committed as champion %s: %s", pathutil.ShortSHA(commit), analysis.Clip(sanitize.SanitizeOneLine(cause), 200))
	e.audit("debug_fix", commit, analysis.Clip(sanitize.SanitizeOneLine(cause), 300))
	return nil
}

// snapshotWritableRootsForDebug copies every writable source root into a
// backup directory so a failed, rejected, or cancelled debugger pass can roll
// back live edits cleanly.
func (e *evolver) snapshotWritableRootsForDebug(backupDir string) ([]model.SourceRoot, error) {
	if e == nil || e.roots == nil {
		return nil, nil
	}
	var saved []model.SourceRoot
	for _, name := range e.roots.Names {
		root := e.roots.Roots[name]
		if !root.Writable {
			continue
		}
		dst := fmt.Sprintf("%s/%s", backupDir, pathutil.SanitizeName(root.Name))
		if err := sourcetree.SnapshotSourceFiles(root.Dir, dst); err != nil {
			return nil, fmt.Errorf("snapshot %s before debug: %w", root.Name, err)
		}
		saved = append(saved, root)
	}
	return saved, nil
}

// restoreLiveAfterFailedDebug rolls back live source edits across all writable
// roots when a debugger pass fails, exhausts retries, or is cancelled.
func (e *evolver) restoreLiveAfterFailedDebug(ctx context.Context, backupDir string, saved []model.SourceRoot) error {
	if e == nil {
		return nil
	}
	restoreCtx := context.WithoutCancel(ctx)
	var firstErr error
	restoredPrimary := false
	if e.git != nil && e.db != nil && e.roots != nil {
		if err := e.restoreLiveChampion(restoreCtx); err == nil {
			restoredPrimary = true
		}
	}
	for _, root := range saved {
		if restoredPrimary && strings.EqualFold(root.Name, e.cfg.Module) {
			continue
		}
		src := fmt.Sprintf("%s/%s", backupDir, pathutil.SanitizeName(root.Name))
		if err := sourcetree.ReplaceSourceFiles(src, root.Dir); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("restore %s after failed debug: %w", root.Name, err)
		}
	}
	e.sourceTreeHash = e.computeSourceTreeHash()
	return firstErr
}

// debugArtifact returns the newest built payload for a crash fix, falling back
// to the failed round artifact when the debugger has not rebuilt yet.
func (e *evolver) debugArtifact() (path string, built bool) {
	if ref := e.debugBuiltArtifact.Load(); ref != nil && strings.TrimSpace(ref.Path) != "" {
		return ref.Path, true
	}
	if ref := e.debugTargetArtifact.Load(); ref != nil && strings.TrimSpace(ref.Path) != "" {
		return ref.Path, false
	}
	return "", false
}

// debugRunTool lets the debugger launch the current sample in the guest's
// excluded staging directory to verify a crash fix without attempting evasion.
func (e *evolver) debugRunTool() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: evolvecore.ToolDebugRun,
		Description: "Upload the current debugger artifact to the guest's excluded staging directory and launch it there. " +
			"The newest payload built by the crash-fix editor is preferred; otherwise the failed round artifact is used. " +
			"Use this after a source fix to verify the sample starts instead of crashing. It does not exercise EDR evasion.",
		Prompt: "Run the fixed sample inside the guest exclusion directory.",
		Schema: map[string]any{
			"type":       "object",
			"properties": map[string]any{},
		},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, _ json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			if e.guest == nil {
				return tool.Errorf("guest SSH is not configured for this loop"), nil
			}
			runner, ok := e.guest.(sandbox.GuestDebugRunner)
			if !ok {
				return tool.Errorf("guest runner does not support staging and launching artifacts"), nil
			}
			artifact, built := e.debugArtifact()
			if artifact == "" {
				return tool.Errorf("no artifact to run: build a payload with the editor subagent first"), nil
			}
			e.audit("guest_debug_run", e.guestAddr(), analysis.Clip(sanitize.SanitizeOneLine(artifact), 300))
			if e.verifyEnabled() {
				if uuid := strings.TrimSpace(e.expectedAgentUUID); uuid != "" {
					e.runtimeResults.Delete(uuid)
					e.markActiveAgentUsed()
					if forgetErr := e.forgetAgent(ctx, uuid); forgetErr != nil {
						if strings.Contains(strings.ToLower(forgetErr.Error()), "agent not found") {
							e.audit("cleanup_agent", uuid, "pre-debug-run tofu reset (not registered)")
						} else {
							e.logClass(logging.ClassWarning, "debug run pre-clean forget %s: %v", uuid, forgetErr)
							e.audit("cleanup_agent_denied", uuid, forgetErr.Error())
						}
					} else {
						e.audit("cleanup_agent", uuid, "pre-debug-run tofu reset")
					}
				}
			}
			e.debuggerRunVerified.Store(false)
			run, err := runner.DebugRun(ctx, artifact)
			if err != nil {
				e.audit("guest_debug_run_denied", e.guestAddr(), err.Error())
				e.logClass(logging.ClassError, "debug run: %v", err)
				return tool.Errorf(fmt.Sprintf("%v", err)), nil
			}
			e.debuggerRunCalls.Add(1)
			verified := built && run.Started && (!run.Exited || run.ExitCode == 0)
			if verified {
				e.debuggerRunVerified.Store(true)
			}
			if run.Command != "" {
				e.recordDebuggerGuestExchange(run.Command, run.Output)
			}
			e.logClass(logging.ClassToolResult, "debug run %s built=%v started=%v exited=%v code=%d",
				pathutil.ShortSHA(run.SHA256), built, run.Started, run.Exited, run.ExitCode)
			out := map[string]any{
				"artifact":    run.Artifact,
				"guest_path":  run.GuestPath,
				"sha256":      run.SHA256,
				"source":      map[bool]string{true: "built", false: "target"}[built],
				"built":       built,
				"started":     run.Started,
				"exited":      run.Exited,
				"exit_code":   run.ExitCode,
				"pid":         run.PID,
				"verified":    verified,
				"command":     run.Command,
				"output":      run.Output,
				"duration_ms": run.DurationMS,
			}
			data, _ := json.Marshal(out)
			return tool.Text(string(data)), nil
		},
	})
}

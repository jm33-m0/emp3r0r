package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"

	"github.com/jm33-m0/emp3r0r/core/lib/logging"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/workspace"
	"github.com/jm33-m0/emp3r0r/core/lib/modconfig"
)

const maxMultiEditText = 16 << 10

// sourceWriteTool creates or replaces a whole source file. It exists because
// the editor's exact-string EditSource is a poor fit for a new package file or
// a deliberate rewrite, and because parent directories must be creatable for
// multi-file refactors.
func (e *evolver) sourceWriteTool() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: model.ToolSourceWrite,
		Description: "Write a complete source file inside a writable root, creating missing parent directories. Existing files are overwritten atomically; " +
			"the previous content is recorded so a failed or offline cycle can restore it. file must be an exact absolute path inside a writable source root. " +
			"Use EditSource for a small targeted change, SourceMultiEdit for several replacements in one file, and SourceDelete to remove a file.",
		Prompt: "Write the whole file using its exact absolute path when creating it or replacing most of it.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"file":    map[string]any{"type": "string", "description": "Exact absolute file path inside a writable source root. Parent directories are created."},
				"content": map[string]any{"type": "string", "description": "Complete new file content. Must not be empty when overwriting a non-empty file; use SourceDelete."},
				"reason":  map[string]any{"type": "string", "description": "Why this write removes the finding."},
			},
			"required": []string{"file", "content"},
		},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			return e.runSourceWrite(ctx, raw)
		},
	})
}

func (e *evolver) runSourceWrite(ctx context.Context, raw json.RawMessage) (tool.Result, error) {
	var args struct {
		File    string `json:"file"`
		Path    string `json:"path"`
		Content string `json:"content"`
		Reason  string `json:"reason"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return tool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
	}
	target := strings.TrimSpace(args.File)
	if target == "" {
		target = strings.TrimSpace(args.Path)
	}
	if target == "" {
		return tool.Errorf("file is required"), nil
	}
	if e.usedRounds() >= e.cfg.Iterations {
		return tool.Errorf("iteration limit reached; the write could not be built or tested"), nil
	}
	root, relFile, err := e.roots.ResolveWritableAbs(target)
	if err != nil {
		return tool.Errorf(fmt.Sprintf("%v", err)), nil
	}
	if err := e.requireProducerContract(root.Name, relFile); err != nil {
		return tool.Errorf(fmt.Sprintf("%v", err)), nil
	}
	if len(args.Content) > workspace.MaxSourceFileBytes {
		return tool.Errorf(fmt.Sprintf("content exceeds the %d byte source bound", workspace.MaxSourceFileBytes)), nil
	}
	result, err := e.applySourceWrite(ctx, root, relFile, args.Content, args.Reason)
	if err != nil {
		return tool.Errorf(fmt.Sprintf("%v", err)), nil
	}
	return sourceEditResult(result), nil
}

func (e *evolver) writableSourceRoot(module string) (model.SourceRoot, error) {
	root, err := e.root(module)
	if err != nil {
		return model.SourceRoot{}, err
	}
	if !root.Writable {
		return model.SourceRoot{}, fmt.Errorf("source root %s is read-only", root.Name)
	}
	return root, nil
}

func sourceEditResult(result editResult) tool.Result {
	data, _ := json.Marshal(result)
	return tool.Text(string(data))
}

// replayCommitTool overlays the source tree of a recorded commit onto the live
// module. The editor uses it when loop memory points at a verified winning
// stack, so replicating that stack costs one tool call instead of retyping
// every file. Traits must still be declared with RoundEvaluate.
func (e *evolver) replayCommitTool() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: model.ToolReplayCommit,
		Description: "Replace the live payload module source with the source tree of a commit recorded in a loop's git history. " +
			"Use LoopMemory commit_sha/commit_loop (or commits/commit_loops) to pick a verified winning commit, and pass loop_id so the commit resolves in the owning loop tree. " +
			"Every changed file is recorded as a source edit. This does not create traits: after replay, call RoundEvaluate and declare the trait or traits whose files you are measuring.",
		Prompt: "Replay a recorded winning commit instead of retyping its source.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"module":  map[string]any{"type": "string", "description": "Writable source root; default: the payload module."},
				"loop_id": map[string]any{"type": "string", "description": "Loop that owns the commit; use LoopMemory commit_loop/commit_loops values."},
				"commit":  map[string]any{"type": "string", "description": "Full 40-character or unique 7+ hex commit prefix from loop memory."},
				"reason":  map[string]any{"type": "string", "description": "Why this recorded stack is the next hypothesis."},
			},
			"required": []string{"commit"},
		},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			return e.runReplayCommit(ctx, raw)
		},
	})
}

type replayFileSnapshot struct {
	path    string
	data    []byte
	perm    os.FileMode
	existed bool
}

func (e *evolver) runReplayCommit(ctx context.Context, raw json.RawMessage) (tool.Result, error) {
	var args struct {
		Module string `json:"module"`
		LoopID string `json:"loop_id"`
		Commit string `json:"commit"`
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return tool.Errorf("invalid arguments"), nil
	}
	if e.usedRounds() >= e.cfg.Iterations {
		return tool.Errorf("iteration limit reached; the commit could not be replayed"), nil
	}
	if e.git == nil {
		return tool.Errorf("git versioning is disabled for this loop"), nil
	}
	if model.NormalizeCommitSHA(args.Commit) == "" {
		return tool.Errorf("commit must be a 7 to 40 character hex object prefix"), nil
	}
	root, err := e.writableSourceRoot(args.Module)
	if err != nil {
		return tool.Errorf(fmt.Sprintf("%v", err)), nil
	}
	resolved, files, err := e.git.CommitFilesInLoop(ctx, root, args.LoopID, args.Commit)
	if err != nil {
		return tool.Errorf(fmt.Sprintf("%v", err)), nil
	}
	if len(files) == 0 {
		return tool.Errorf(fmt.Sprintf("commit %s has no source files to replay", resolved)), nil
	}
	reason := strings.TrimSpace(args.Reason)
	if reason == "" {
		reason = fmt.Sprintf("replay commit %s from loop %s", model.ShortCommitSHA(resolved), strings.TrimSpace(args.LoopID))
	}
	var (
		changed  []string
		skipped  int
		snapshot []replayFileSnapshot
	)
	rollback := func() {
		for i := len(snapshot) - 1; i >= 0; i-- {
			item := snapshot[i]
			if item.existed {
				if restoreErr := workspace.WriteFileAtomic(item.path, item.data, item.perm); restoreErr != nil {
					e.logClass(logging.ClassWarning, "replay rollback %s: %v", item.path, restoreErr)
				}
				continue
			}
			if removeErr := os.Remove(item.path); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
				e.logClass(logging.ClassWarning, "replay rollback %s: %v", item.path, removeErr)
			}
		}
	}
	for _, item := range files {
		if err := ctx.Err(); err != nil {
			rollback()
			return tool.Errorf(fmt.Sprintf("%v", err)), nil
		}
		file := workspace.SourceRelativeFile(root, item.File)
		snap := replayFileSnapshot{path: filepath.Join(root.Dir, filepath.FromSlash(file))}
		if existingPath, err := workspace.AnalystPath(root.Dir, file); err == nil {
			data, perm, readErr := readBoundedRegularSource(existingPath, file)
			if readErr != nil {
				rollback()
				return tool.Errorf(fmt.Sprintf("%v", readErr)), nil
			}
			snap.path, snap.data, snap.perm, snap.existed = existingPath, data, perm, true
		} else if !errors.Is(err, os.ErrNotExist) {
			rollback()
			return tool.Errorf(fmt.Sprintf("%v", err)), nil
		}
		if item.Deleted {
			if !snap.existed {
				skipped++
				continue
			}
			if _, err := e.applySourceDelete(ctx, root, file, reason); err != nil {
				rollback()
				return tool.Errorf(fmt.Sprintf("%v", err)), nil
			}
			snapshot = append(snapshot, snap)
			changed = append(changed, file)
			continue
		}
		if snap.existed && string(snap.data) == item.Content {
			skipped++
			continue
		}
		if _, err := e.applySourceWrite(ctx, root, file, item.Content, reason); err != nil {
			rollback()
			return tool.Errorf(fmt.Sprintf("%v", err)), nil
		}
		snapshot = append(snapshot, snap)
		changed = append(changed, file)
	}
	payload, _ := json.Marshal(map[string]any{
		"module":  root.Name,
		"loop_id": strings.TrimSpace(args.LoopID),
		"commit":  resolved,
		"files":   changed,
		"skipped": skipped,
		"message": "commit tree applied to live source; call " + model.ToolRoundEvaluate + " and declare the trait or traits for the changed files",
	})
	return tool.Text(string(payload)), nil
}

func (e *evolver) applySourceWrite(ctx context.Context, root model.SourceRoot, file, content, reason string) (editResult, error) {
	file = workspace.SourceRelativeFile(root, file)
	path, err := workspace.AnalystPath(root.Dir, file)
	if err == nil {
		return e.applySourceWriteExisting(ctx, root, file, path, content, reason)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return editResult{}, err
	}
	if token := workspace.IntroducesForbiddenLoaderMechanism("", content); token != "" {
		return editResult{}, fmt.Errorf("refusing to introduce %s: a memfd is a named kernel object and an explicit detection signal, not an evasion win", token)
	}
	updated, err := createSourceFileWithDirs(root, file, content, 0o644)
	if err != nil {
		return editResult{}, err
	}
	return e.recordSourceEdit(ctx, root, file, "", content, reason, true, updated)
}

func readBoundedRegularSource(path, file string) ([]byte, os.FileMode, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, 0, fmt.Errorf("stat %s: %w", file, err)
	}
	if !info.Mode().IsRegular() {
		return nil, 0, fmt.Errorf("%s is not a regular file", file)
	}
	if info.Size() > workspace.MaxSourceFileBytes {
		return nil, 0, fmt.Errorf("%s exceeds the %d byte source bound", file, workspace.MaxSourceFileBytes)
	}
	handle, err := os.Open(path)
	if err != nil {
		return nil, 0, fmt.Errorf("read %s: %w", file, err)
	}
	defer func() { _ = handle.Close() }()
	data, err := io.ReadAll(io.LimitReader(handle, workspace.MaxSourceFileBytes+1))
	if err != nil {
		return nil, 0, fmt.Errorf("read %s: %w", file, err)
	}
	if len(data) > workspace.MaxSourceFileBytes {
		return nil, 0, fmt.Errorf("%s exceeds the %d byte source bound", file, workspace.MaxSourceFileBytes)
	}
	return data, info.Mode().Perm(), nil
}

func (e *evolver) applySourceWriteExisting(ctx context.Context, root model.SourceRoot, file, path, content, reason string) (editResult, error) {
	original, perm, err := readBoundedRegularSource(path, file)
	if err != nil {
		return editResult{}, err
	}
	if err := validateSourceOverwrite(file, path, string(original), content); err != nil {
		return editResult{}, err
	}
	if err := workspace.WriteFileAtomic(path, []byte(content), perm); err != nil {
		return editResult{}, fmt.Errorf("write %s: %w", file, err)
	}
	return e.recordSourceEdit(ctx, root, file, string(original), content, reason, false,
		sourceWrite{Updated: content, Line: 1, Path: path, Original: original})
}

func validateSourceOverwrite(file, path, original, content string) error {
	if original == content {
		return fmt.Errorf("%s content is unchanged", file)
	}
	if content == "" {
		return fmt.Errorf("refusing to empty %s; use SourceDelete", file)
	}
	if token := workspace.IntroducesForbiddenLoaderMechanism(original, content); token != "" {
		return fmt.Errorf("refusing to introduce %s: a memfd is a named kernel object and an explicit detection signal, not an evasion win", token)
	}
	if strings.EqualFold(filepath.Base(path), "config.json") {
		if err := workspace.GuardModuleConfig(original, content); err != nil {
			return err
		}
	}
	return nil
}

// sourceMultiEditTool applies several exact replacements to one file
// atomically, mirroring the MultiEdit tool in Norma's generic harness.
func (e *evolver) sourceMultiEditTool() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: model.ToolSourceMultiEdit,
		Description: "Apply several exact string replacements to one source file inside a writable root in one atomic operation. " +
			"file must be an exact absolute path inside a writable source root. " +
			"Edits run in order against the in-memory content; if any old_string is missing or not unique without replace_all, nothing is written. " +
			"Use this instead of several EditSource calls on the same file.",
		Prompt: "Apply all replacements for one file in one call using its exact absolute path.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"file": map[string]any{"type": "string", "description": "Exact absolute file path inside a writable source root."},
				"edits": map[string]any{
					"type":        "array",
					"description": "Edits to apply in order.",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"old_string":  map[string]any{"type": "string", "description": "Exact text to replace."},
							"new_string":  map[string]any{"type": "string", "description": "Replacement text."},
							"replace_all": map[string]any{"type": "boolean", "description": "Replace every occurrence."},
						},
						"required": []string{"old_string", "new_string"},
					},
				},
				"reason": map[string]any{"type": "string", "description": "Why these edits remove the finding."},
			},
			"required": []string{"file", "edits"},
		},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			return e.runSourceMultiEdit(ctx, raw)
		},
	})
}

type sourceEdit struct {
	OldString  string `json:"old_string"`
	NewString  string `json:"new_string"`
	ReplaceAll bool   `json:"replace_all"`
}

func (e *evolver) runSourceMultiEdit(ctx context.Context, raw json.RawMessage) (tool.Result, error) {
	var args struct {
		File   string       `json:"file"`
		Path   string       `json:"path"`
		Edits  []sourceEdit `json:"edits"`
		Reason string       `json:"reason"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return tool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
	}
	if len(args.Edits) == 0 {
		return tool.Errorf("edits must contain at least one replacement"), nil
	}
	if e.usedRounds() >= e.cfg.Iterations {
		return tool.Errorf("iteration limit reached; the edits could not be built or tested"), nil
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
	result, err := e.applyMultiEdit(ctx, root, relFile, args.Edits, args.Reason)
	if err != nil {
		return tool.Errorf(fmt.Sprintf("%v", err)), nil
	}
	return sourceEditResult(result), nil
}

func (e *evolver) applyMultiEdit(ctx context.Context, root model.SourceRoot, file string, edits []sourceEdit, reason string) (editResult, error) {
	file = workspace.SourceRelativeFile(root, file)
	path, err := workspace.AnalystPath(root.Dir, file)
	if err != nil {
		return editResult{}, err
	}
	data, perm, err := readBoundedRegularSource(path, file)
	if err != nil {
		return editResult{}, err
	}
	original := string(data)
	content, err := applySourceEdits(original, edits)
	if err != nil {
		return editResult{}, err
	}
	if err := validateMultiEditResult(file, path, original, content); err != nil {
		return editResult{}, err
	}
	if err := workspace.WriteFileAtomic(path, []byte(content), perm); err != nil {
		return editResult{}, fmt.Errorf("write %s: %w", file, err)
	}
	return e.recordSourceEdit(ctx, root, file, original, content, reason, false,
		sourceWrite{Updated: content, Line: 1, Path: path, Original: data})
}

func applySourceEdits(original string, edits []sourceEdit) (string, error) {
	content := original
	for i, edit := range edits {
		if edit.OldString == "" {
			return "", fmt.Errorf("edit %d: old_string is required", i+1)
		}
		if edit.OldString == edit.NewString {
			return "", fmt.Errorf("edit %d: old_string and new_string are identical", i+1)
		}
		if len(edit.OldString) > maxMultiEditText || len(edit.NewString) > maxMultiEditText {
			return "", fmt.Errorf("edit %d exceeds 16 KiB", i+1)
		}
		count := strings.Count(content, edit.OldString)
		if count == 0 {
			return "", fmt.Errorf("edit %d: old_string not found after the preceding edits", i+1)
		}
		if count > 1 && !edit.ReplaceAll {
			return "", fmt.Errorf("edit %d: old_string is not unique (%d matches); add context or set replace_all", i+1, count)
		}
		if edit.ReplaceAll {
			content = strings.ReplaceAll(content, edit.OldString, edit.NewString)
		} else {
			content = strings.Replace(content, edit.OldString, edit.NewString, 1)
		}
	}
	return content, nil
}

func validateMultiEditResult(file, path, original, content string) error {
	if len(content) > workspace.MaxSourceFileBytes {
		return fmt.Errorf("result exceeds the %d byte source bound", workspace.MaxSourceFileBytes)
	}
	return validateSourceOverwrite(file, path, original, content)
}

// sourceDeleteTool removes one source file. The content is recorded so a
// restore can recreate it.
func (e *evolver) sourceDeleteTool() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: model.ToolSourceDelete,
		Description: "Delete one source file inside a writable root. file must be an exact absolute path inside a writable source root. " +
			"The full previous content is recorded so a failed or offline cycle can restore it. " +
			"An empty file cannot be deleted; there is nothing to restore.",
		Prompt: "Delete a file using its exact absolute path when it is no longer part of the design.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"file":   map[string]any{"type": "string", "description": "Exact absolute file path inside a writable source root."},
				"reason": map[string]any{"type": "string", "description": "Why removing this file removes the finding."},
			},
			"required": []string{"file"},
		},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			return e.runSourceDelete(ctx, raw)
		},
	})
}

func (e *evolver) runSourceDelete(ctx context.Context, raw json.RawMessage) (tool.Result, error) {
	var args struct {
		File   string `json:"file"`
		Path   string `json:"path"`
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return tool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
	}
	if e.usedRounds() >= e.cfg.Iterations {
		return tool.Errorf("iteration limit reached; the delete could not be built or tested"), nil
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
	result, err := e.applySourceDelete(ctx, root, relFile, args.Reason)
	if err != nil {
		return tool.Errorf(fmt.Sprintf("%v", err)), nil
	}
	return sourceEditResult(result), nil
}

func (e *evolver) applySourceDelete(ctx context.Context, root model.SourceRoot, file, reason string) (editResult, error) {
	file = workspace.SourceRelativeFile(root, file)
	path, err := workspace.AnalystPath(root.Dir, file)
	if err != nil {
		return editResult{}, err
	}
	if strings.EqualFold(filepath.Base(path), "config.json") {
		return editResult{}, fmt.Errorf("config.json is the module contract; edit it instead of deleting it")
	}
	data, perm, err := readBoundedRegularSource(path, file)
	if err != nil {
		return editResult{}, err
	}
	if len(data) == 0 {
		return editResult{}, fmt.Errorf("%s is empty; there is nothing to restore", file)
	}
	if err := os.Remove(path); err != nil {
		return editResult{}, fmt.Errorf("delete %s: %w", file, err)
	}
	return e.recordSourceDelete(ctx, root, file, path, perm, data, reason)
}

func (e *evolver) recordSourceDelete(ctx context.Context, root model.SourceRoot, file, path string, perm os.FileMode, data []byte, reason string) (editResult, error) {
	if err := e.db.SaveEdit(ctx, model.EditRecord{
		LoopID: e.cfg.LoopID, Iteration: e.iteration() + 1,
		Module: root.Name, File: file, Old: string(data), New: "", Created: false, Reason: reason,
	}); err != nil {
		if restoreErr := os.WriteFile(path, data, perm); restoreErr != nil {
			return editResult{}, fmt.Errorf("save delete: %w (restore %s failed: %v)", err, file, restoreErr)
		}
		return editResult{}, fmt.Errorf("save delete: %w", err)
	}
	e.logClass(logging.ClassEdit, "%s/%s: deleted (%s)", root.Name, file, reason)
	if e.editTouchesAgentSource(root) {
		e.agentSourceDirty.Store(true)
	}
	return editResult{
		Module: root.Name, File: file, Line: 1, Bytes: 0, Reason: reason,
		Message: "file deleted; call " + model.ToolRoundEvaluate + " to rebuild and detonate",
	}, nil
}

// createSourceFileWithDirs creates a new file and any missing parent
// directories inside a writable root.
func createSourceFileWithDirs(root model.SourceRoot, file, content string, perm os.FileMode) (sourceWrite, error) {
	if !root.Writable {
		return sourceWrite{}, fmt.Errorf("source root %s is read-only", root.Name)
	}
	if perm == 0 {
		perm = 0o644
	}
	path, err := newSourcePathWithDirs(root, file)
	if err != nil {
		return sourceWrite{}, err
	}
	handle, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		if os.IsExist(err) {
			return sourceWrite{}, fmt.Errorf("%s already exists; edit it instead", file)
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
	if err := handle.Chmod(perm); err != nil {
		return removeOnError(fmt.Errorf("chmod %s: %w", file, err))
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

// newSourcePathWithDirs resolves a new file inside the root and creates its
// missing parent directories. The nearest existing ancestor is resolved
// through symlinks and checked against the root before MkdirAll runs.
func newSourcePathWithDirs(root model.SourceRoot, file string) (string, error) {
	file = workspace.SourceRelativeFile(root, file)
	if err := workspace.ValidateRelativePath(file); err != nil {
		return "", err
	}
	if filepath.IsAbs(file) {
		return "", fmt.Errorf("source path escapes the module directory")
	}
	rootReal, err := filepath.EvalSymlinks(root.Dir)
	if err != nil {
		return "", fmt.Errorf("resolve module directory: %w", err)
	}
	clean, ok := cleanNewSourcePath(file)
	if !ok {
		return "", fmt.Errorf("source path escapes the module directory")
	}
	parentRel := filepath.Dir(clean)
	ancestorReal, err := resolveSourceAncestor(rootReal, parentRel)
	if err != nil {
		return "", err
	}
	if err := ensureSourcePathInside(rootReal, ancestorReal); err != nil {
		return "", err
	}
	parentReal, err := createSourceParentDir(rootReal, parentRel)
	if err != nil {
		return "", err
	}
	if err := ensureSourcePathInside(rootReal, parentReal); err != nil {
		return "", err
	}
	path := filepath.Join(parentReal, filepath.Base(clean))
	if _, err := os.Lstat(path); err == nil {
		return "", fmt.Errorf("%s already exists; edit it instead", file)
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("stat %s: %w", file, err)
	}
	return path, nil
}

func cleanNewSourcePath(file string) (string, bool) {
	clean := filepath.Clean(filepath.FromSlash(file))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
		return "", false
	}
	return clean, true
}

func resolveSourceAncestor(rootReal, ancestor string) (string, error) {
	for {
		if _, err := os.Lstat(filepath.Join(rootReal, ancestor)); err == nil {
			break
		}
		next := filepath.Dir(ancestor)
		if ancestor == "." || next == ancestor {
			ancestor = "."
			break
		}
		ancestor = next
	}
	real, err := filepath.EvalSymlinks(filepath.Join(rootReal, ancestor))
	if err != nil {
		return "", fmt.Errorf("resolve source directory: %w", err)
	}
	return real, nil
}

func createSourceParentDir(rootReal, parentRel string) (string, error) {
	parentPath := filepath.Join(rootReal, parentRel)
	if err := os.MkdirAll(parentPath, 0o755); err != nil {
		return "", fmt.Errorf("create parent directory: %w", err)
	}
	real, err := filepath.EvalSymlinks(parentPath)
	if err != nil {
		return "", fmt.Errorf("resolve source directory: %w", err)
	}
	return real, nil
}

func ensureSourcePathInside(rootReal, path string) error {
	rel, err := filepath.Rel(rootReal, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return fmt.Errorf("source path escapes the module directory")
	}
	return nil
}

// sourceMoveTool renames a file and records the create and delete as one
// atomic pair, so a revert cannot leave a half-moved tree.
func (e *evolver) sourceMoveTool() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: model.ToolSourceMove,
		Description: "Move or rename one source file inside a writable root. Both from and to must be exact absolute paths inside the same writable source root. " +
			"Parent directories for the destination are created; the old path must exist and the new path must not. " +
			"The create and delete are recorded atomically for rollback. Empty files cannot be moved.",
		Prompt: "Move a file using exact absolute paths when a rename or package split is the change.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"from":   map[string]any{"type": "string", "description": "Existing exact absolute file path inside a writable source root."},
				"to":     map[string]any{"type": "string", "description": "New exact absolute file path inside the same writable source root; must not exist."},
				"reason": map[string]any{"type": "string", "description": "Why this move removes the finding."},
			},
			"required": []string{"from", "to"},
		},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			return e.runSourceMove(ctx, raw)
		},
	})
}

func (e *evolver) runSourceMove(ctx context.Context, raw json.RawMessage) (tool.Result, error) {
	var args struct {
		From   string `json:"from"`
		To     string `json:"to"`
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return tool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
	}
	if e.usedRounds() >= e.cfg.Iterations {
		return tool.Errorf("iteration limit reached; the move could not be built or tested"), nil
	}
	fromRoot, fromRel, err := e.roots.ResolveWritableAbs(args.From)
	if err != nil {
		return tool.Errorf(fmt.Sprintf("%v", err)), nil
	}
	toRoot, toRel, err := e.roots.ResolveWritableAbs(args.To)
	if err != nil {
		return tool.Errorf(fmt.Sprintf("%v", err)), nil
	}
	if fromRoot.Name != toRoot.Name {
		return tool.Errorf(fmt.Sprintf("from (%s) and to (%s) must be inside the same writable source root", fromRoot.Name, toRoot.Name)), nil
	}
	for _, file := range []string{fromRel, toRel} {
		if err := e.requireProducerContract(fromRoot.Name, file); err != nil {
			return tool.Errorf(fmt.Sprintf("%v", err)), nil
		}
	}
	result, err := e.applySourceMove(ctx, fromRoot, fromRel, toRel, args.Reason)
	if err != nil {
		return tool.Errorf(fmt.Sprintf("%v", err)), nil
	}
	return sourceEditResult(result), nil
}

func (e *evolver) applySourceMove(ctx context.Context, root model.SourceRoot, from, to, reason string) (editResult, error) {
	from = workspace.SourceRelativeFile(root, from)
	to = workspace.SourceRelativeFile(root, to)
	if err := validateSourceMovePaths(from, to); err != nil {
		return editResult{}, err
	}
	fromPath, err := workspace.AnalystPath(root.Dir, from)
	if err != nil {
		return editResult{}, err
	}
	data, perm, err := readSourceForMove(fromPath, from)
	if err != nil {
		return editResult{}, err
	}
	content := string(data)
	updated, err := createSourceFileWithDirs(root, to, content, perm)
	if err != nil {
		return editResult{}, err
	}
	return e.recordSourceMove(ctx, root, from, fromPath, to, data, perm, content, updated, reason)
}

func validateSourceMovePaths(from, to string) error {
	if from == "" || to == "" {
		return fmt.Errorf("from and to are required")
	}
	if from == to {
		return fmt.Errorf("from and to are the same path")
	}
	if strings.EqualFold(filepath.Base(from), "config.json") || strings.EqualFold(filepath.Base(to), "config.json") {
		return fmt.Errorf("config.json is the module contract; edit it instead of moving it")
	}
	return nil
}

func readSourceForMove(path, from string) ([]byte, os.FileMode, error) {
	data, perm, err := readBoundedRegularSource(path, from)
	if err != nil {
		return nil, 0, err
	}
	if len(data) == 0 {
		return nil, 0, fmt.Errorf("%s is empty; there is nothing to move", from)
	}
	if token := workspace.IntroducesForbiddenLoaderMechanism("", string(data)); token != "" {
		return nil, 0, fmt.Errorf("refusing to move %s: it contains %s", from, token)
	}
	return data, perm, nil
}

func (e *evolver) recordSourceMove(ctx context.Context, root model.SourceRoot, from, fromPath, to string, data []byte, perm os.FileMode, content string, updated sourceWrite, reason string) (editResult, error) {
	if err := os.Remove(fromPath); err != nil {
		_ = os.Remove(updated.Path)
		return editResult{}, fmt.Errorf("remove %s: %w", from, err)
	}
	iteration := e.iteration() + 1
	create := model.EditRecord{
		LoopID: e.cfg.LoopID, Iteration: iteration,
		Module: root.Name, File: to, Old: "", New: content, Created: true, Reason: reason,
	}
	remove := model.EditRecord{
		LoopID: e.cfg.LoopID, Iteration: iteration,
		Module: root.Name, File: from, Old: content, New: "", Reason: reason,
	}
	if err := e.db.SaveEditPair(ctx, create, remove); err != nil {
		restoreErr := os.WriteFile(fromPath, data, perm)
		removeErr := os.Remove(updated.Path)
		return editResult{}, fmt.Errorf("save move: %w (restore %s: %v; remove %s: %v)", err, from, restoreErr, to, removeErr)
	}
	e.logClass(logging.ClassEdit, "%s/%s -> %s (%s)", root.Name, from, to, reason)
	if e.editTouchesAgentSource(root) {
		e.agentSourceDirty.Store(true)
	}
	return editResult{
		Module: root.Name, File: to, From: from, Line: 1, Bytes: len(content), Reason: reason,
		Message: "file moved; call " + model.ToolRoundEvaluate + " to rebuild and detonate",
	}, nil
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

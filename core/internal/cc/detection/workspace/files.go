package workspace

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

const (
	MaxAnalystReadLines = 400
	MaxAnalystHits      = 40
	MaxSourceFileBytes  = model.MaxSourceFileBytes
)

var (
	AnalystSourcePath = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,240}$`)
	AnalystSchemaPath = map[string]any{
		"type":        "string",
		"description": "Path relative to the module directory.",
	}
	forbiddenLoaderMechanisms = []string{"sys_memfd_create", "memfd_create(", "__nr_memfd_create"}
)

// ValidateRelativePath verifies a root-relative path is non-empty, bounded,
// and free of NUL or control characters.
func ValidateRelativePath(supplied string) error {
	supplied = strings.TrimSpace(strings.ReplaceAll(supplied, "\\", "/"))
	if supplied == "" {
		return fmt.Errorf("source path is empty")
	}
	if len(supplied) > 512 {
		return fmt.Errorf("source path is too long")
	}
	for _, r := range supplied {
		if r == 0 || r < 0x20 || r == 0x7f {
			return fmt.Errorf("source path contains control characters")
		}
	}
	return nil
}

// AnalystPath resolves a relative path inside root, rejecting traversal and
// symlink escapes.
func AnalystPath(root, supplied string) (string, error) {
	supplied = strings.TrimSpace(strings.ReplaceAll(supplied, "\\", "/"))
	if err := ValidateRelativePath(supplied); err != nil {
		return "", err
	}
	if filepath.IsAbs(supplied) {
		return "", fmt.Errorf("source path escapes the module directory")
	}
	rootReal, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", fmt.Errorf("resolve module directory: %w", err)
	}
	clean := filepath.Clean(filepath.FromSlash(supplied))
	if clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("source path escapes the module directory")
	}
	candidate := filepath.Join(rootReal, clean)
	real, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", fmt.Errorf("resolve %s: %w", supplied, err)
	}
	rel, err := filepath.Rel(rootReal, real)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("source path escapes the module directory")
	}
	return real, nil
}

// SameSourceDir reports whether two paths refer to the same directory.
func SameSourceDir(a, b string) bool {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == "" || b == "" {
		return false
	}
	a, b = filepath.Clean(a), filepath.Clean(b)
	if a == b {
		return true
	}
	absA, errAbsA := filepath.Abs(a)
	absB, errAbsB := filepath.Abs(b)
	if errAbsA == nil && errAbsB == nil && absA == absB {
		return true
	}
	realA, errA := filepath.EvalSymlinks(a)
	realB, errB := filepath.EvalSymlinks(b)
	return errA == nil && errB == nil && realA == realB
}

// HashSourceDir hashes all source-like files under dir.
func HashSourceDir(dir string) (string, error) {
	hash := sha256.New()
	files := 0
	err := model.WalkSourceFiles(dir, func(rel, path string) error {
		body, err := os.Open(path)
		if err != nil {
			return err
		}
		defer func() { _ = body.Close() }()
		_, _ = fmt.Fprintf(hash, "%s\x00", rel)
		if _, err := io.Copy(hash, body); err != nil {
			return err
		}
		_, err = hash.Write([]byte{0})
		files++
		return err
	})
	if err != nil {
		return "", err
	}
	if files == 0 {
		return "", nil
	}
	return "sha256:" + hex.EncodeToString(hash.Sum(nil)), nil
}

// HashWritableRoots returns a per-root content digest for every writable root.
func HashWritableRoots(roots *SourceRoots) map[string]string {
	if roots == nil {
		return nil
	}
	out := make(map[string]string, len(roots.Names))
	for _, name := range roots.Names {
		root := roots.Roots[name]
		if !root.Writable {
			continue
		}
		digest, err := HashSourceDir(root.Dir)
		if err == nil {
			out[root.Name] = digest
		}
	}
	return out
}

// WritableRootHashesEqual reports whether two writable root digest maps match.
func WritableRootHashesEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// ChangedWritableRoots returns the sorted names of writable roots whose digest
// changed between before and after.
func ChangedWritableRoots(before, after map[string]string) []string {
	var changed []string
	seen := make(map[string]struct{}, len(before)+len(after))
	for k := range before {
		seen[k] = struct{}{}
	}
	for k := range after {
		seen[k] = struct{}{}
	}
	for k := range seen {
		if before[k] != after[k] {
			changed = append(changed, k)
		}
	}
	sort.Strings(changed)
	return changed
}

// SnapshotSourceFiles copies the source files of src into dst, replacing dst.
func SnapshotSourceFiles(src, dst string) error {
	if err := os.RemoveAll(dst); err != nil {
		return fmt.Errorf("reset snapshot %s: %w", dst, err)
	}
	return ReplaceSourceFiles(src, dst)
}

// ReplaceSourceFiles makes dst's source files equal to src's, leaving files
// WalkSourceFiles does not consider source untouched.
func ReplaceSourceFiles(src, dst string) error {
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
		return CopySourceFile(path, filepath.Join(dst, filepath.FromSlash(rel)))
	})
}

// CopySourceFile copies one source file preserving permissions.
func CopySourceFile(src, dst string) error {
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

// IntroducesForbiddenLoaderMechanism reports if newText adds a banned loader call.
func IntroducesForbiddenLoaderMechanism(oldText, newText string) string {
	oldLower := strings.ToLower(oldText)
	newLower := strings.ToLower(newText)
	for _, token := range forbiddenLoaderMechanisms {
		if strings.Contains(newLower, token) && !strings.Contains(oldLower, token) {
			return token
		}
	}
	return ""
}

// SourceRelativeFile strips an optional leading root-name prefix from file.
func SourceRelativeFile(root model.SourceRoot, file string) string {
	file = strings.TrimSpace(strings.ReplaceAll(file, "\\", "/"))
	if prefix, rest, ok := strings.Cut(file, "/"); ok && strings.EqualFold(prefix, root.Name) {
		file = rest
	}
	return file
}

// WriteSourceFile replaces one unique occurrence of oldText with newText.
func WriteSourceFile(root model.SourceRoot, file, oldText, newText string) (model.SourceWrite, error) {
	return WriteSourceFileCount(root, file, oldText, newText, false)
}

// WriteSourceFileCount replaces oldText with newText inside root.
func WriteSourceFileCount(root model.SourceRoot, file, oldText, newText string, replaceAll bool) (model.SourceWrite, error) {
	if !root.Writable {
		return model.SourceWrite{}, fmt.Errorf("source root %s is read-only", root.Name)
	}
	file = SourceRelativeFile(root, file)
	path, err := AnalystPath(root.Dir, file)
	if err != nil {
		return model.SourceWrite{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return model.SourceWrite{}, fmt.Errorf("read %s: %w", file, err)
	}
	content := string(data)
	count := strings.Count(content, oldText)
	if count == 0 {
		return model.SourceWrite{}, fmt.Errorf("%s: old_string not found", file)
	}
	if count > 1 && !replaceAll {
		return model.SourceWrite{}, fmt.Errorf("%s: old_string must occur exactly once (%d matches); add context or set replace_all", file, count)
	}
	index := strings.Index(content, oldText)
	line := strings.Count(content[:index], "\n") + 1
	updated := strings.Replace(content, oldText, newText, 1)
	if replaceAll {
		updated = strings.ReplaceAll(content, oldText, newText)
	}
	if strings.EqualFold(filepath.Base(path), "config.json") {
		if err := GuardModuleConfig(content, updated); err != nil {
			return model.SourceWrite{}, err
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		return model.SourceWrite{}, fmt.Errorf("stat %s: %w", file, err)
	}
	if err := WriteFileAtomic(path, []byte(updated), info.Mode().Perm()); err != nil {
		return model.SourceWrite{}, fmt.Errorf("replace %s: %w", file, err)
	}
	return model.SourceWrite{Updated: updated, Line: line, Path: path, Original: data}, nil
}

// NewSourcePath validates and returns the destination path for a new file.
func NewSourcePath(root model.SourceRoot, file string) (string, error) {
	if err := ValidateRelativePath(file); err != nil {
		return "", err
	}
	if filepath.IsAbs(file) {
		return "", fmt.Errorf("source path escapes the module directory")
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

// CreateSourceFile creates a new source file atomically inside root.
func CreateSourceFile(root model.SourceRoot, file, content string) (model.SourceWrite, error) {
	if !root.Writable {
		return model.SourceWrite{}, fmt.Errorf("source root %s is read-only", root.Name)
	}
	file = SourceRelativeFile(root, file)
	path, err := NewSourcePath(root, file)
	if err != nil {
		return model.SourceWrite{}, err
	}
	handle, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		if os.IsExist(err) {
			return model.SourceWrite{}, fmt.Errorf("%s already exists; edit it with old_string and new_string", file)
		}
		return model.SourceWrite{}, fmt.Errorf("create %s: %w", file, err)
	}
	removeOnError := func(cause error) (model.SourceWrite, error) {
		_ = handle.Close()
		_ = os.Remove(path)
		return model.SourceWrite{}, cause
	}
	if _, err := handle.WriteString(content); err != nil {
		return removeOnError(fmt.Errorf("write %s: %w", file, err))
	}
	if err := handle.Sync(); err != nil {
		return removeOnError(fmt.Errorf("sync %s: %w", file, err))
	}
	if err := handle.Close(); err != nil {
		_ = os.Remove(path)
		return model.SourceWrite{}, fmt.Errorf("close %s: %w", file, err)
	}
	return model.SourceWrite{Updated: content, Line: 1, Path: path}, nil
}

// RemoveCreatedSourceFile deletes a created file only if its content matches expected.
func RemoveCreatedSourceFile(root model.SourceRoot, file, expected string) (string, error) {
	if !root.Writable {
		return "", fmt.Errorf("source root %s is read-only", root.Name)
	}
	file = SourceRelativeFile(root, file)
	path, err := AnalystPath(root.Dir, file)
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

// RestoreSourceFile overwrites path with data while preserving its mode.
func RestoreSourceFile(path string, data []byte) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	return WriteFileAtomic(path, data, info.Mode().Perm())
}

// WriteFileAtomic writes data to a sibling temp file and renames it into place.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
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

// GuardModuleConfig rejects edits that drop documented modules, build commands,
// options, or option choices from config.json.
func GuardModuleConfig(before, after string) error {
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

const (
	defaultSourceTreeDepth   = 2
	maxSourceTreeDepth       = 4
	defaultSourceTreeEntries = 200
	maxSourceTreeEntries     = 1000
)

// sourceTreeTool lists a directory as a bounded, indented tree. It is the
// discovery tool for large roots such as go_agent, where a flat file list is
// thousands of dependency files and no help at all.
func SourceTreeTool(trees *SourceRoots) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: model.ToolSourceTree,
		Description: "List one source directory as a bounded tree anchored to its exact absolute directory path. Defaults to the payload module root, depth 2, and 200 entries. " +
			"Dependency directories (vendor, node_modules, .git) are hidden unless include_vendor is true. " +
			"Pass path as an absolute directory path inside any configured source root to descend; SourceList emits flat absolute file paths, SourceRead reads a file, and SourceSearch searches contents.",
		Prompt: "Map a source directory before reading files. Combine the header absolute path with listed entries, or call SourceList for flat absolute file paths.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"path":           map[string]any{"type": "string", "description": "Optional absolute directory path inside a configured source root; default: the payload module root."},
				"depth":          map[string]any{"type": "integer", "description": "Directory levels below path, 1-4. Default 2."},
				"max_entries":    map[string]any{"type": "integer", "description": "Maximum output entries, 1-1000. Default 200."},
				"include_vendor": map[string]any{"type": "boolean", "description": "Show vendor, node_modules, and VCS directories."},
			},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var args struct {
				Path          string `json:"path"`
				Depth         int    `json:"depth"`
				MaxEntries    int    `json:"max_entries"`
				IncludeVendor bool   `json:"include_vendor"`
			}
			if len(strings.TrimSpace(string(raw))) > 0 {
				if err := json.Unmarshal(raw, &args); err != nil {
					return tool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
				}
			}
			var dir string
			if strings.TrimSpace(args.Path) == "" {
				root, err := trees.pick("")
				if err != nil {
					return tool.Errorf(fmt.Sprintf("%v", err)), nil
				}
				dir = root.Dir
			} else {
				_, resolved, err := trees.ResolveAbs(args.Path)
				if err != nil {
					return tool.Errorf(fmt.Sprintf("%v", err)), nil
				}
				dir = resolved
			}
			info, err := os.Stat(dir)
			if err != nil {
				return tool.Errorf(fmt.Sprintf("list %s: %v", args.Path, err)), nil
			}
			if !info.IsDir() {
				return tool.Errorf(fmt.Sprintf("%s is a file; use SourceRead", dir)), nil
			}
			depth := args.Depth
			if depth <= 0 {
				depth = defaultSourceTreeDepth
			}
			if depth > maxSourceTreeDepth {
				depth = maxSourceTreeDepth
			}
			budget := args.MaxEntries
			if budget <= 0 {
				budget = defaultSourceTreeEntries
			}
			if budget > maxSourceTreeEntries {
				budget = maxSourceTreeEntries
			}
			return tool.Text(listSourceTree(dir, depth, budget, args.IncludeVendor)), nil
		},
	})
}

func listSourceTree(dir string, depth, budget int, includeVendor bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n", dir)
	lines := 0
	var walk func(path, prefix string, level int)
	walk = func(path, prefix string, level int) {
		if lines >= budget {
			return
		}
		entries, err := os.ReadDir(path)
		if err != nil {
			fmt.Fprintf(&b, "%s[error: %v]\n", prefix, err)
			lines++
			return
		}
		sort.Slice(entries, func(i, j int) bool {
			if entries[i].IsDir() != entries[j].IsDir() {
				return entries[i].IsDir()
			}
			return entries[i].Name() < entries[j].Name()
		})
		for _, entry := range entries {
			if lines >= budget {
				return
			}
			name := entry.Name()
			if entry.IsDir() {
				if skipSourceTreeDir(name, includeVendor) {
					fmt.Fprintf(&b, "%s%s/ (skipped; set include_vendor=true)\n", prefix, name)
					lines++
					continue
				}
				dirs, files := countSourceTreeChildren(filepath.Join(path, name))
				fmt.Fprintf(&b, "%s%s/ (%d dirs, %d files)\n", prefix, name, dirs, files)
				lines++
				if level+1 < depth {
					walk(filepath.Join(path, name), prefix+"  ", level+1)
				}
				continue
			}
			if entry.Type()&os.ModeSymlink != 0 {
				fmt.Fprintf(&b, "%s%s (symlink)\n", prefix, name)
				lines++
				continue
			}
			var size int64
			if info, err := entry.Info(); err == nil {
				size = info.Size()
			}
			fmt.Fprintf(&b, "%s%s (%s)\n", prefix, name, humanSourceSize(size))
			lines++
		}
	}
	walk(dir, "  ", 0)
	if lines >= budget {
		b.WriteString("  ... truncated; narrow with path= or depth=, or raise max_entries ...\n")
	}
	return b.String()
}

func skipSourceTreeDir(name string, includeVendor bool) bool {
	if includeVendor && strings.EqualFold(name, "vendor") {
		return false
	}
	return model.SkipSourceDir(name)
}

func countSourceTreeChildren(dir string) (dirs, files int) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, 0
	}
	for _, entry := range entries {
		if entry.IsDir() {
			dirs++
			continue
		}
		files++
	}
	return dirs, files
}

func humanSourceSize(size int64) string {
	const unit = 1024
	if size < unit {
		return fmt.Sprintf("%d B", size)
	}
	div, exp := int64(unit), 0
	for n := size / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(size)/float64(div), "KMGTPE"[exp])
}

package sourcetree

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/pathutil"
)

// platformForSourceDir derives the platform a module source tree declares.
func platformForSourceDir(moduleDir string) string {
	name := evolvecore.ModuleNameForDir(moduleDir)
	if name == "" {
		return ""
	}
	mod, err := evolvecore.ReadModuleConfig(moduleDir, name)
	if err != nil {
		return ""
	}
	return model.PlatformForManifest(mod)
}

// DefaultReadRoots returns the shared build inputs a module links but does not
// own. They are read-only source roots for the model: the complete modules
// directory (when moduleDir lives under a modules parent) and its common
// sibling, plus the C agent utility headers used by Windows loaders. A Linux
// loop edits the whole C agent tree as a writable root, so it does not list
// its subdirectories here.
func DefaultReadRoots(moduleDir string) []string {
	moduleDir, _, ok := normalizeReadRoot(moduleDir)
	if !ok {
		return nil
	}
	parent := filepath.Dir(moduleDir)
	if parent == moduleDir || filepath.Dir(parent) == parent {
		return nil
	}
	root := filepath.Dir(parent)
	var dirs []string
	// Expose the parent tree only when it is a modules container; arbitrary
	// parents such as $HOME or /tmp would expose unrelated host files.
	if strings.EqualFold(filepath.Base(parent), "modules") {
		dirs = append(dirs, parent)
	}
	commonDir := filepath.Join(parent, "common")
	if !SameSourceDir(commonDir, moduleDir) {
		dirs = append(dirs, commonDir)
	}
	if platformForSourceDir(moduleDir) != model.PlatformLinux && root != parent {
		dirs = append(dirs,
			filepath.Join(root, "c_agent", "src", "util"),
			filepath.Join(root, "c_agent", "include", "util"),
		)
	}
	var roots []string
	seen := make(map[string]bool, len(dirs))
	for _, raw := range dirs {
		dir, key, ok := normalizeReadRoot(raw)
		if !ok || seen[key] {
			continue
		}
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			seen[key] = true
			roots = append(roots, dir)
		}
	}
	return roots
}

// MergeReadRoots preserves the default read roots for moduleDir and appends
// operator-supplied extra roots, expanding home prefixes, resolving relative
// paths, and deduplicating aliases by real directory target. Non-existent extra
// entries are kept so config validation reports them instead of dropping typos.
func MergeReadRoots(moduleDir string, extra []string) []string {
	defaults := DefaultReadRoots(moduleDir)
	seen := make(map[string]bool, len(defaults)+len(extra))
	out := make([]string, 0, len(defaults)+len(extra))
	add := func(raw string) {
		dir, key, ok := normalizeReadRoot(raw)
		if !ok || seen[key] {
			return
		}
		seen[key] = true
		out = append(out, dir)
	}
	for _, dir := range defaults {
		add(dir)
	}
	for _, dir := range extra {
		add(dir)
	}
	return out
}

// ValidateReadRoots expands home prefixes, verifies each read root is an
// existing directory, and deduplicates aliases by real directory target.
func ValidateReadRoots(dirs []string) ([]string, error) {
	roots := make([]string, 0, len(dirs))
	seen := make(map[string]bool, len(dirs))
	for _, raw := range dirs {
		dir, key, ok := normalizeReadRoot(raw)
		if !ok {
			continue
		}
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			return nil, fmt.Errorf("read root %q is not a directory", dir)
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		roots = append(roots, dir)
	}
	return roots, nil
}

func normalizeReadRoot(raw string) (dir, key string, ok bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", false
	}
	dir = pathutil.ExpandHomePath(trimmed)
	if !filepath.IsAbs(dir) {
		if abs, err := filepath.Abs(dir); err == nil {
			dir = abs
		} else {
			dir = filepath.Clean(dir)
		}
	} else {
		dir = filepath.Clean(dir)
	}
	key = dir
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		key = real
	}
	return dir, key, true
}

type sourceRoot = model.SourceRoot

var SourceRootName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

var sourceRootName = SourceRootName

// SourceRoots resolves the named roots the source tools expose.
type SourceRoots struct {
	Def   string
	Names []string
	Roots map[string]sourceRoot
}

func NewSingleRoot(dir string) *SourceRoots {
	roots, err := NewSourceRoots("module", sourceRoot{Name: "module", Dir: dir, Writable: true})
	if err != nil {
		return &SourceRoots{Def: "module", Roots: map[string]sourceRoot{}}
	}
	return roots
}

// NewSourceRoots validates and indexes the roots. Names are unique, lowercase,
// and the directories must exist. Symlinks are resolved once so every later
// path check compares real paths.
func NewSourceRoots(def string, roots ...sourceRoot) (*SourceRoots, error) {
	out := &SourceRoots{Def: def, Roots: map[string]sourceRoot{}}
	for _, root := range roots {
		name, err := normalizeSourceRootName(root.Name)
		if err != nil {
			return nil, err
		}
		if _, exists := out.Roots[name]; exists {
			return nil, fmt.Errorf("duplicate source root %q", name)
		}
		real, err := resolveSourceRootDir(name, root.Dir)
		if err != nil {
			return nil, err
		}
		out.Roots[name] = sourceRoot{Name: name, Dir: real, Writable: root.Writable}
		out.Names = append(out.Names, name)
	}
	slices.Sort(out.Names)
	if _, ok := out.Roots[out.Def]; !ok && len(out.Names) > 0 {
		out.Def = out.Names[0]
	}
	return out, nil
}

func normalizeSourceRootName(raw string) (string, error) {
	name := strings.ToLower(strings.TrimSpace(raw))
	if !sourceRootName.MatchString(name) {
		return "", fmt.Errorf("invalid source root name %q", raw)
	}
	return name, nil
}

func resolveSourceRootDir(name, rawDir string) (string, error) {
	dir, err := filepath.Abs(strings.TrimSpace(rawDir))
	if err != nil {
		return "", fmt.Errorf("resolve source root %s: %w", name, err)
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", fmt.Errorf("resolve source root %s: %w", name, err)
	}
	info, err := os.Stat(real)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("source root %s is not a directory: %s", name, dir)
	}
	return real, nil
}

func (s *SourceRoots) pick(name string) (sourceRoot, error) {
	if s == nil || len(s.Roots) == 0 {
		return sourceRoot{}, fmt.Errorf("no source roots are configured")
	}
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		name = s.Def
	}
	root, ok := s.Roots[name]
	if !ok {
		return sourceRoot{}, fmt.Errorf("unknown source root %q; available: %s", name, strings.Join(s.Names, ", "))
	}
	return root, nil
}

func (s *SourceRoots) resolve(_, supplied string) (sourceRoot, string, error) {
	return s.ResolveAbs(supplied)
}

// ResolveAbs validates that supplied is an absolute path inside one of the
// configured source roots, resolving symlinks and selecting the most specific
// containing root.
func (s *SourceRoots) ResolveAbs(supplied string) (sourceRoot, string, error) {
	if s == nil || len(s.Roots) == 0 {
		return sourceRoot{}, "", fmt.Errorf("no source roots are configured")
	}
	cleaned, err := validateAbsSourcePath(supplied)
	if err != nil {
		return sourceRoot{}, "", fmt.Errorf("%w; %s", err, s.absRootHint())
	}
	real, exists, err := resolvePathThroughSymlinks(cleaned)
	if err != nil {
		return sourceRoot{}, "", fmt.Errorf("resolve %s: %w; %s", cleaned, err, s.absRootHint())
	}
	root, ok := s.matchContainingRoot(real)
	if !ok {
		return sourceRoot{}, "", fmt.Errorf("path %q is outside configured source roots; %s", cleaned, s.absRootHint())
	}
	if !exists {
		return sourceRoot{}, "", fmt.Errorf("resolve %s: %w; %s", cleaned, os.ErrNotExist, s.absRootHint())
	}
	return root, real, nil
}

// ResolveWritableAbs validates that supplied is an absolute path inside a
// configured writable source root (allowing not-yet-created files and parent
// directories while rejecting symlink escapes and read-only roots) and returns
// the owning root plus the canonical root-relative slash path.
func (s *SourceRoots) ResolveWritableAbs(supplied string) (sourceRoot, string, error) {
	if s == nil || len(s.Roots) == 0 {
		return sourceRoot{}, "", fmt.Errorf("no source roots are configured")
	}
	cleaned, err := validateAbsSourcePath(supplied)
	if err != nil {
		return sourceRoot{}, "", fmt.Errorf("%w; %s", err, s.absRootHint())
	}
	real, _, err := resolvePathThroughSymlinks(cleaned)
	if err != nil {
		return sourceRoot{}, "", fmt.Errorf("resolve %s: %w; %s", cleaned, err, s.absRootHint())
	}
	root, ok := s.matchContainingRoot(real)
	if !ok {
		return sourceRoot{}, "", fmt.Errorf("path %q is outside configured source roots; %s", cleaned, s.absRootHint())
	}
	if !root.Writable {
		return sourceRoot{}, "", fmt.Errorf("source root %s (%s) is read-only", root.Name, root.Dir)
	}
	rel, err := filepath.Rel(root.Dir, real)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return sourceRoot{}, "", fmt.Errorf("path %q must name a file inside writable root %s", cleaned, root.Dir)
	}
	return root, filepath.ToSlash(rel), nil
}

func validateAbsSourcePath(supplied string) (string, error) {
	trimmed := strings.TrimSpace(supplied)
	if trimmed == "" {
		return "", fmt.Errorf("absolute path is required")
	}
	if len(trimmed) > 1024 {
		return "", fmt.Errorf("source path is too long")
	}
	for _, r := range trimmed {
		if r == 0 || r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("source path contains control characters")
		}
	}
	if !filepath.IsAbs(trimmed) {
		return "", fmt.Errorf("path %q must be an absolute path inside a configured source root", trimmed)
	}
	return filepath.Clean(trimmed), nil
}

// resolvePathThroughSymlinks resolves symlinks on cleaned when it exists, or
// on its deepest existing ancestor when creating a new file or directory. A
// dangling symlink is rejected immediately rather than walking past it.
func resolvePathThroughSymlinks(cleaned string) (real string, exists bool, err error) {
	cur := cleaned
	var tail []string
	for {
		info, statErr := os.Lstat(cur)
		if statErr == nil {
			resolved, evalErr := filepath.EvalSymlinks(cur)
			if evalErr != nil {
				if info.Mode()&os.ModeSymlink != 0 {
					return "", false, fmt.Errorf("dangling symlink %s: %w", cur, evalErr)
				}
				return "", false, evalErr
			}
			if len(tail) == 0 {
				return resolved, true, nil
			}
			slices.Reverse(tail)
			return filepath.Join(append([]string{resolved}, tail...)...), false, nil
		}
		if !errors.Is(statErr, os.ErrNotExist) {
			return "", false, statErr
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return cleaned, false, nil
		}
		base := filepath.Base(cur)
		if base == "." || base == ".." {
			return "", false, fmt.Errorf("invalid path segment %q", base)
		}
		tail = append(tail, base)
		cur = parent
	}
}

// matchContainingRoot returns the most specific configured root containing
// real so nested roots (for example writable loader_windows inside read-only
// modules) resolve to their tightest boundary.
func (s *SourceRoots) matchContainingRoot(real string) (sourceRoot, bool) {
	var best sourceRoot
	matched := false
	for _, name := range s.Names {
		root := s.Roots[name]
		rel, err := filepath.Rel(root.Dir, real)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			continue
		}
		if !matched || len(root.Dir) > len(best.Dir) {
			best = root
			matched = true
		}
	}
	return best, matched
}

// absRootHint explains a path failure by listing the configured root paths.
func (s *SourceRoots) absRootHint() string {
	return fmt.Sprintf("use an exact absolute path from SourceList, SourceTree, or SourceSearch (roots: %s)", s.describe())
}

// sourceSniffBytes is the prefix checked for NUL bytes before a file is
// treated as source text.
const sourceSniffBytes = 8 << 10

// maxSourceDirEntries bounds a directory listing returned by SourceRead.
const maxSourceDirEntries = 200

// maxSourceReadScanBytes bounds total bytes scanned during a streaming
// SourceRead slice so oversized text files cannot exhaust memory or time.
const maxSourceReadScanBytes = 16 << 20

// maxSourceReadLineBytes bounds bytes retained from a single line before
// display clipping.
const maxSourceReadLineBytes = 4 << 10

// readBoundedSource reads one source file without loading more than the
// per-file budget. Any text file under the root is readable; a binary prefix
// is rejected so a read cannot pull build artifacts into the model context.
func readBoundedSource(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%s is a directory", filepath.Base(path))
	}
	head := make([]byte, sourceSniffBytes)
	n, err := io.ReadFull(file, head)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil, err
	}
	head = head[:n]
	if bytes.IndexByte(head, 0) >= 0 {
		return nil, fmt.Errorf("%s is a binary file", filepath.Base(path))
	}
	rest, err := io.ReadAll(io.LimitReader(file, MaxSourceFileBytes+1-int64(n)))
	if err != nil {
		return nil, err
	}
	data := append(head, rest...)
	if len(data) > MaxSourceFileBytes {
		return nil, fmt.Errorf("%s exceeds the read bound", filepath.Base(path))
	}
	return data, nil
}

type sourceLineSlice struct {
	lines       []string
	start       int
	end         int
	totalLines  int
	totalCapped bool
}

// readSourceLines streams a bounded line slice from a text file so files larger
// than MaxSourceFileBytes can still be inspected in 400-line pages without
// loading the whole file into memory.
func readSourceLines(path string, start, end int) (sourceLineSlice, error) {
	file, err := os.Open(path)
	if err != nil {
		return sourceLineSlice{}, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return sourceLineSlice{}, err
	}
	if info.IsDir() {
		return sourceLineSlice{}, fmt.Errorf("%s is a directory", filepath.Base(path))
	}
	head := make([]byte, sourceSniffBytes)
	n, err := io.ReadFull(file, head)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return sourceLineSlice{}, err
	}
	head = head[:n]
	if bytes.IndexByte(head, 0) >= 0 {
		return sourceLineSlice{}, fmt.Errorf("%s is a binary file", filepath.Base(path))
	}
	if start <= 0 {
		start = 1
	}
	if end > 0 && end < start {
		return sourceLineSlice{}, fmt.Errorf("end_line is before start_line")
	}
	maxEnd := start + MaxAnalystReadLines - 1
	if end <= 0 || end > maxEnd {
		end = maxEnd
	}
	reader := bufio.NewReaderSize(io.MultiReader(bytes.NewReader(head), file), 64<<10)
	var (
		out         []string
		lineNo      int
		scanned     int64
		totalCapped bool
	)
	for {
		line, readBytes, lineErr := readNextBoundedLine(reader)
		scanned += int64(readBytes)
		if readBytes > 0 {
			lineNo++
			if lineNo >= start && lineNo <= end {
				out = append(out, line)
			}
		}
		if errors.Is(lineErr, io.EOF) {
			break
		}
		if lineErr != nil {
			return sourceLineSlice{}, lineErr
		}
		if scanned >= maxSourceReadScanBytes {
			totalCapped = true
			if lineNo >= end {
				break
			}
			return sourceLineSlice{}, fmt.Errorf("%s exceeds the %d MiB scan limit before line %d", filepath.Base(path), maxSourceReadScanBytes>>20, start)
		}
	}
	if lineNo == 0 {
		if start > 1 {
			return sourceLineSlice{}, fmt.Errorf("start_line %d is beyond end of file (0 lines)", start)
		}
		return sourceLineSlice{start: 0, end: 0, totalLines: 0}, nil
	}
	if start > lineNo {
		return sourceLineSlice{}, fmt.Errorf("start_line %d is beyond end of file (%d lines)", start, lineNo)
	}
	actualEnd := start + len(out) - 1
	return sourceLineSlice{
		lines:       out,
		start:       start,
		end:         actualEnd,
		totalLines:  lineNo,
		totalCapped: totalCapped,
	}, nil
}

func readNextBoundedLine(r *bufio.Reader) (string, int, error) {
	var buf []byte
	total := 0
	for {
		frag, err := r.ReadSlice('\n')
		total += len(frag)
		if len(buf) < maxSourceReadLineBytes {
			rem := maxSourceReadLineBytes - len(buf)
			if len(frag) > rem {
				buf = append(buf, frag[:rem]...)
			} else {
				buf = append(buf, frag...)
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		line := strings.TrimRight(string(buf), "\r\n")
		return line, total, err
	}
}

// listSourceDirectory returns a bounded list of exact absolute paths for a
// SourceRead directory so the model can pass any entry straight back to
// SourceRead or an edit tool.
func listSourceDirectory(path string) (string, error) {
	entries, err := os.ReadDir(path)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# %s (%d entries)\n", path, len(entries))
	for i, entry := range entries {
		if i >= maxSourceDirEntries {
			fmt.Fprintf(&b, "... %d more entries; call SourceList with path=%s to list all files\n", len(entries)-maxSourceDirEntries, path)
			break
		}
		full := filepath.Join(path, entry.Name())
		if entry.IsDir() {
			full += string(os.PathSeparator)
		}
		b.WriteString(full)
		b.WriteByte('\n')
	}
	return b.String(), nil
}

func (s *SourceRoots) describe() string {
	if s == nil {
		return ""
	}
	parts := make([]string, 0, len(s.Names))
	for _, name := range s.Names {
		root := s.Roots[name]
		mode := "read"
		if root.Writable {
			mode = "edit"
		}
		parts = append(parts, fmt.Sprintf("%s=%s (%s)", name, root.Dir, mode))
	}
	return strings.Join(parts, "; ")
}

// ModuleListTool lists source files as exact absolute paths inside a
// configured root. Omitting path defaults to the payload module root.
func ModuleListTool(trees *SourceRoots) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: evolvecore.ToolSourceList,
		Description: "List source files as exact absolute paths. Defaults to the payload module root. " +
			"Pass path as an absolute directory path inside any configured source root to list that root or subdirectory.",
		Prompt: "List source files and pass returned absolute paths to SourceRead or edit tools.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"path": map[string]any{"type": "string", "description": "Optional absolute directory path inside a configured source root; default: the payload module root."},
			},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var args struct {
				Path string `json:"path"`
			}
			if len(bytes.TrimSpace(raw)) > 0 {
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
				info, err := os.Stat(resolved)
				if err != nil {
					return tool.Errorf(fmt.Sprintf("list %s: %v", args.Path, err)), nil
				}
				if !info.IsDir() {
					return tool.Text(resolved), nil
				}
				dir = resolved
			}
			index := analysis.NewSourceIndex(dir)
			names := make([]string, 0, len(index.Files))
			for _, file := range index.Files {
				names = append(names, filepath.Join(dir, filepath.FromSlash(file.Rel)))
			}
			return tool.Text(strings.Join(names, "\n")), nil
		},
	})
}

type flexInt int

func (f *flexInt) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*f = 0
		return nil
	}
	var n int
	if err := json.Unmarshal(trimmed, &n); err == nil {
		*f = flexInt(n)
		return nil
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err == nil {
		parsed, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil {
			return err
		}
		*f = flexInt(parsed)
		return nil
	}
	return fmt.Errorf("expected integer, got %s", string(trimmed))
}

// splitAbsPathLineRange strips an optional :line, :line:col, or :start-end
// suffix from an absolute path copied from SourceSearch or compiler output.
func splitAbsPathLineRange(raw string) (path string, start, end int, ok bool) {
	trimmed := strings.TrimSpace(raw)
	if !filepath.IsAbs(trimmed) {
		return "", 0, 0, false
	}
	if _, err := os.Stat(filepath.Clean(trimmed)); err == nil {
		return "", 0, 0, false
	}
	// Strip optional :col from file:line:col first.
	candidate := trimmed
	if last := strings.LastIndexByte(candidate, ':'); last > 0 {
		suffix := candidate[last+1:]
		if col, err := strconv.Atoi(suffix); err == nil && col > 0 {
			before := candidate[:last]
			if prev := strings.LastIndexByte(before, ':'); prev > 0 {
				if line, err := strconv.Atoi(before[prev+1:]); err == nil && line > 0 {
					return before[:prev], line, 0, true
				}
			}
		}
	}
	last := strings.LastIndexByte(candidate, ':')
	if last <= 0 {
		return "", 0, 0, false
	}
	spec := candidate[last+1:]
	base := candidate[:last]
	if a, b, hasDash := strings.Cut(spec, "-"); hasDash {
		s, errA := strconv.Atoi(a)
		e, errB := strconv.Atoi(b)
		if errA == nil && errB == nil && s > 0 && e > 0 {
			return base, s, e, true
		}
		return "", 0, 0, false
	}
	if s, err := strconv.Atoi(spec); err == nil && s > 0 {
		return base, s, 0, true
	}
	return "", 0, 0, false
}

func ModuleReadTool(trees *SourceRoots, onRead func(module, rel string)) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: evolvecore.ToolSourceRead,
		Description: "Read one source file (or list a directory) by exact absolute path inside a configured source root. " +
			"Call SourceList, SourceTree, or SourceSearch first to obtain exact absolute paths. " +
			"Returns up to 400 numbered lines with total line counts; use start_line and end_line to paginate.",
		Prompt: "Read a source file by exact absolute path.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"path":       map[string]any{"type": "string", "description": "Exact absolute file or directory path inside a configured source root."},
				"start_line": map[string]any{"type": "integer", "description": "First line, 1-based."},
				"end_line":   map[string]any{"type": "integer", "description": "Last line, inclusive."},
			},
			"required": []string{"path"},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var args struct {
				Path      string  `json:"path"`
				File      string  `json:"file"`
				StartLine flexInt `json:"start_line"`
				EndLine   flexInt `json:"end_line"`
				Offset    flexInt `json:"offset"`
				Limit     flexInt `json:"limit"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return tool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			rawPath := strings.TrimSpace(args.Path)
			if rawPath == "" {
				rawPath = strings.TrimSpace(args.File)
			}
			start := int(args.StartLine)
			if start <= 0 && args.Offset > 0 {
				start = int(args.Offset)
			}
			end := int(args.EndLine)
			if end <= 0 && args.Limit > 0 {
				base := start
				if base <= 0 {
					base = 1
				}
				end = base + int(args.Limit) - 1
			}
			if start == 0 && end == 0 {
				if basePath, s, e, ok := splitAbsPathLineRange(rawPath); ok {
					rawPath, start, end = basePath, s, e
				}
			}
			root, path, err := trees.ResolveAbs(rawPath)
			if err != nil {
				return tool.Errorf(fmt.Sprintf("%v", err)), nil
			}
			info, err := os.Stat(path)
			if err != nil {
				return tool.Errorf(fmt.Sprintf("read %s: %v", rawPath, err)), nil
			}
			if info.IsDir() {
				listing, err := listSourceDirectory(path)
				if err != nil {
					return tool.Errorf(fmt.Sprintf("list %s: %v", rawPath, err)), nil
				}
				return tool.Text(listing), nil
			}
			slice, err := readSourceLines(path, start, end)
			if err != nil {
				return tool.Errorf(fmt.Sprintf("read %s: %v", path, err)), nil
			}
			var b strings.Builder
			if slice.totalLines == 0 {
				fmt.Fprintf(&b, "# %s (empty file, 0 lines)\n", path)
			} else {
				totalLabel := strconv.Itoa(slice.totalLines)
				if slice.totalCapped {
					totalLabel += "+"
				}
				fmt.Fprintf(&b, "# %s (lines %d-%d of %s)\n", path, slice.start, slice.end, totalLabel)
				for i, line := range slice.lines {
					fmt.Fprintf(&b, "%d: %s\n", slice.start+i, model.ClipUTF8(line, 400))
				}
				if slice.totalCapped {
					fmt.Fprintf(&b, "... (more lines after %d; call SourceRead with start_line=%d to continue)\n", slice.end, slice.end+1)
				} else if slice.end < slice.totalLines {
					fmt.Fprintf(&b, "... (%d more lines; call SourceRead with start_line=%d to continue)\n", slice.totalLines-slice.end, slice.end+1)
				}
			}
			if onRead != nil && root.Name != trees.Def {
				if rel, relErr := filepath.Rel(root.Dir, path); relErr == nil {
					onRead(root.Name, strings.ToLower(filepath.ToSlash(rel)))
				}
			}
			return tool.Text(b.String()), nil
		},
	})
}

func ModuleSearchTool(trees *SourceRoots) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: evolvecore.ToolSourceSearch,
		Description: "Search source files with a Go regular expression and return matches with exact absolute file paths. " +
			"Defaults to the payload module root; pass path as an absolute file or directory path inside any configured source root to scope the search.",
		Prompt: "Search source files and pass returned absolute paths to SourceRead.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"pattern": map[string]any{"type": "string", "description": "Go regular expression."},
				"path":    map[string]any{"type": "string", "description": "Optional absolute file or directory path inside a configured source root; default: the payload module root."},
			},
			"required": []string{"pattern"},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			return runModuleSearch(trees, raw)
		},
	})
}

func runModuleSearch(trees *SourceRoots, raw json.RawMessage) (tool.Result, error) {
	var args struct {
		Pattern string `json:"pattern"`
		Path    string `json:"path"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return tool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
	}
	if len(args.Pattern) > 200 {
		return tool.Errorf("pattern is too long"), nil
	}
	re, err := regexp.Compile(args.Pattern)
	if err != nil {
		return tool.Errorf(fmt.Sprintf("invalid pattern: %v", err)), nil
	}
	files, emptyMsg, err := moduleSearchFiles(trees, args.Path)
	if err != nil {
		return tool.Errorf(fmt.Sprintf("%v", err)), nil
	}
	if emptyMsg != "" {
		return tool.Text(emptyMsg), nil
	}
	return tool.Text(searchSourceFiles(files, re)), nil
}

func moduleSearchFiles(trees *SourceRoots, pathArg string) ([]analysis.SourceFile, string, error) {
	if strings.TrimSpace(pathArg) == "" {
		root, err := trees.pick("")
		if err != nil {
			return nil, "", err
		}
		return absSearchFiles(root.Dir, analysis.NewSourceIndex(root.Dir).Files), "", nil
	}
	_, path, err := trees.ResolveAbs(pathArg)
	if err != nil {
		return nil, "", err
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, "", fmt.Errorf("read %s: %w", pathArg, err)
	}
	if !info.IsDir() {
		data, err := readBoundedSource(path)
		if err != nil {
			return nil, "", fmt.Errorf("read %s: %w", pathArg, err)
		}
		return []analysis.SourceFile{{Rel: path, Lines: strings.Split(string(data), "\n")}}, "", nil
	}
	files := absSearchFiles(path, analysis.NewSourceIndex(path).Files)
	if len(files) == 0 {
		return nil, fmt.Sprintf("no source files under %s", path), nil
	}
	return files, "", nil
}

func absSearchFiles(baseDir string, files []analysis.SourceFile) []analysis.SourceFile {
	out := make([]analysis.SourceFile, 0, len(files))
	for _, file := range files {
		out = append(out, analysis.SourceFile{
			Rel:   filepath.Join(baseDir, filepath.FromSlash(file.Rel)),
			Lines: file.Lines,
		})
	}
	return out
}

func searchSourceFiles(files []analysis.SourceFile, re *regexp.Regexp) string {
	var b strings.Builder
	hits := 0
	for _, file := range files {
		for lineNo, line := range file.Lines {
			if !re.MatchString(line) {
				continue
			}
			hits++
			fmt.Fprintf(&b, "%s:%d: %s\n", file.Rel, lineNo+1, model.ClipUTF8(strings.TrimSpace(line), 300))
			if hits >= MaxAnalystHits {
				return b.String()
			}
		}
	}
	if hits == 0 {
		return "no match"
	}
	return b.String()
}

// Pick resolves one named source root.
func (s *SourceRoots) Pick(name string) (sourceRoot, error) { return s.pick(name) }

// Describe summarizes the available source roots.
func (s *SourceRoots) Describe() string { return s.describe() }

// Resolve resolves an absolute path inside a configured source root.
func (s *SourceRoots) Resolve(name, supplied string) (sourceRoot, string, error) {
	return s.resolve(name, supplied)
}

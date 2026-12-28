package sourcetree

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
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

func (s *SourceRoots) resolve(name, supplied string) (sourceRoot, string, error) {
	supplied = strings.TrimSpace(strings.ReplaceAll(supplied, "\\", "/"))
	name = strings.ToLower(strings.TrimSpace(name))
	name, supplied = s.splitRootPrefixedPath(name, supplied)
	root, err := s.pick(name)
	if err != nil {
		return sourceRoot{}, "", err
	}
	path, err := AnalystPath(root.Dir, supplied)
	if err != nil {
		return sourceRoot{}, "", fmt.Errorf("%w; %s", err, s.rootHint(root))
	}
	return root, path, nil
}

func (s *SourceRoots) splitRootPrefixedPath(name, supplied string) (string, string) {
	prefix, rest, ok := strings.Cut(supplied, "/")
	if !ok {
		return name, supplied
	}
	prefix = strings.ToLower(prefix)
	if _, exists := s.Roots[prefix]; exists && (name == "" || name == prefix) {
		return prefix, rest
	}
	return name, supplied
}

// rootHint explains a path failure without dumping the root's contents.
func (s *SourceRoots) rootHint(root sourceRoot) string {
	return fmt.Sprintf("paths are relative to root %q; call SourceList to list files (roots: %s)",
		root.Name, s.describe())
}

// sourceSniffBytes is the prefix checked for NUL bytes before a file is
// treated as source text.
const sourceSniffBytes = 8 << 10

// maxSourceDirEntries bounds a directory listing returned by SourceRead.
const maxSourceDirEntries = 200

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

// listSourceDirectory returns a bounded entry list for a SourceRead directory.
// The model gets the names it can descend into without the tool failing on a
// path it already discovered with SourceList or a rejected guess.
func listSourceDirectory(rootDir, path string) (string, error) {
	entries, err := os.ReadDir(path)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(rootDir, path)
	if err != nil {
		rel = "."
	}
	rel = filepath.ToSlash(rel)
	var b strings.Builder
	fmt.Fprintf(&b, "directory %s (%d entries)\n", rel, len(entries))
	for i, entry := range entries {
		if i >= maxSourceDirEntries {
			fmt.Fprintf(&b, "... %d more entries; use SourceList to list the whole root\n", len(entries)-maxSourceDirEntries)
			break
		}
		name := entry.Name()
		if entry.IsDir() {
			name += "/"
		}
		b.WriteString(name)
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

// ModuleListTool lists one root. With no module argument it lists the payload
// module; producers, agent sources, and read-only dependencies are addressed
// by name.
func ModuleListTool(trees *SourceRoots) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: evolvecore.ToolSourceList,
		Description: "List source files in one root. Defaults to the payload module. " +
			"Set module to a producer (donut, crystal_pack), an agent source (c_agent, go_agent), or a configured read-only dependency.",
		Prompt: "List module source files.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"module": map[string]any{"type": "string", "description": "Source root name; default: the payload module."},
			},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var args struct {
				Module string `json:"module"`
			}
			_ = json.Unmarshal(raw, &args)
			root, err := trees.pick(args.Module)
			if err != nil {
				return tool.Errorf(fmt.Sprintf("%v", err)), nil
			}
			index := analysis.NewSourceIndex(root.Dir)
			names := make([]string, 0, len(index.Files))
			for _, file := range index.Files {
				names = append(names, file.Rel)
			}
			return tool.Text(strings.Join(names, "\n")), nil
		},
	})
}

func ModuleReadTool(trees *SourceRoots, onRead func(module, rel string)) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: evolvecore.ToolSourceRead,
		Description: "Read one source file from a root, optionally a line range. " +
			"Use module to read the payload module, a configured producer or agent source root, or a configured dependency; edits are limited to writable roots.",
		Prompt: "Read a module source file.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"module":     map[string]any{"type": "string", "description": "Source root name; default: the payload module."},
				"path":       AnalystSchemaPath,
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
				Module    string `json:"module"`
				Path      string `json:"path"`
				StartLine int    `json:"start_line"`
				EndLine   int    `json:"end_line"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return tool.Errorf("invalid arguments"), nil
			}
			root, path, err := trees.resolve(args.Module, args.Path)
			if err != nil {
				return tool.Errorf(fmt.Sprintf("%v", err)), nil
			}
			info, err := os.Stat(path)
			if err != nil {
				return tool.Errorf(fmt.Sprintf("read %s: %v", args.Path, err)), nil
			}
			if info.IsDir() {
				listing, err := listSourceDirectory(root.Dir, path)
				if err != nil {
					return tool.Errorf(fmt.Sprintf("list %s: %v", args.Path, err)), nil
				}
				if root.Name != trees.Def {
					return tool.Text(fmt.Sprintf("# %s\n%s", root.Name, listing)), nil
				}
				return tool.Text(listing), nil
			}
			data, err := readBoundedSource(path)
			if err != nil {
				return tool.Errorf(fmt.Sprintf("read %s: %v", args.Path, err)), nil
			}
			lines := strings.Split(string(data), "\n")
			start := args.StartLine
			if start <= 0 {
				start = 1
			}
			end := args.EndLine
			if end > 0 && end < start {
				return tool.Errorf("end_line is before start_line"), nil
			}
			if start > len(lines) {
				return tool.Errorf(fmt.Sprintf("start_line %d is beyond end of file (%d lines)", start, len(lines))), nil
			}
			if end <= 0 || end > len(lines) {
				end = len(lines)
			}
			if end-start+1 > MaxAnalystReadLines {
				end = start + MaxAnalystReadLines - 1
			}
			var b strings.Builder
			for lineNo := start; lineNo <= end && lineNo <= len(lines); lineNo++ {
				fmt.Fprintf(&b, "%d: %s\n", lineNo, model.ClipUTF8(lines[lineNo-1], 400))
			}
			if onRead != nil && root.Name != trees.Def {
				rel := strings.TrimPrefix(strings.ReplaceAll(args.Path, "\\", "/"), root.Name+"/")
				onRead(root.Name, strings.ToLower(rel))
			}
			if root.Name != trees.Def {
				return tool.Text(fmt.Sprintf("# %s\n%s", root.Name, b.String())), nil
			}
			return tool.Text(b.String()), nil
		},
	})
}

func ModuleSearchTool(trees *SourceRoots) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: evolvecore.ToolSourceSearch,
		Description: "Search one source root with a regular expression. Defaults to the payload module; " +
			"use module for a producer, an agent source (c_agent, go_agent), or a configured dependency.",
		Prompt: "Search module source.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"module":  map[string]any{"type": "string", "description": "Source root name; default: the payload module."},
				"pattern": map[string]any{"type": "string", "description": "Go regular expression."},
				"path":    map[string]any{"type": "string", "description": "Optional file to search; default all source files."},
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
		Module  string `json:"module"`
		Pattern string `json:"pattern"`
		Path    string `json:"path"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return tool.Errorf("invalid arguments"), nil
	}
	if len(args.Pattern) > 200 {
		return tool.Errorf("pattern is too long"), nil
	}
	re, err := regexp.Compile(args.Pattern)
	if err != nil {
		return tool.Errorf(fmt.Sprintf("invalid pattern: %v", err)), nil
	}
	root, err := trees.pick(args.Module)
	if err != nil {
		return tool.Errorf(fmt.Sprintf("%v", err)), nil
	}
	files, emptyMsg, err := moduleSearchFiles(trees, root, args.Module, args.Path)
	if err != nil {
		return tool.Errorf(fmt.Sprintf("%v", err)), nil
	}
	if emptyMsg != "" {
		return tool.Text(emptyMsg), nil
	}
	return tool.Text(searchSourceFiles(files, re)), nil
}

func moduleSearchFiles(trees *SourceRoots, root sourceRoot, module, pathArg string) ([]analysis.SourceFile, string, error) {
	if pathArg == "" {
		return analysis.NewSourceIndex(root.Dir).Files, "", nil
	}
	resolvedRoot, path, err := trees.resolve(module, pathArg)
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
		rel, err := filepath.Rel(resolvedRoot.Dir, path)
		if err != nil {
			return nil, "", fmt.Errorf("resolve %s: %w", pathArg, err)
		}
		return []analysis.SourceFile{{Rel: filepath.ToSlash(rel), Lines: strings.Split(string(data), "\n")}}, "", nil
	}
	files := analysis.NewSourceIndex(resolvedRoot.Dir).Files
	rel, err := filepath.Rel(resolvedRoot.Dir, path)
	if err != nil {
		return nil, "", fmt.Errorf("resolve %s: %w", pathArg, err)
	}
	prefix := filepath.ToSlash(rel)
	if prefix == "." {
		prefix = ""
	} else {
		prefix = strings.TrimSuffix(prefix, "/") + "/"
	}
	scoped := make([]analysis.SourceFile, 0, len(files))
	for _, file := range files {
		if prefix == "" || strings.HasPrefix(file.Rel, prefix) {
			scoped = append(scoped, file)
		}
	}
	if len(scoped) == 0 {
		return nil, fmt.Sprintf("no source files under %s", pathArg), nil
	}
	return scoped, "", nil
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

// Resolve resolves one named source root and optional relative path.
func (s *SourceRoots) Resolve(name, supplied string) (sourceRoot, string, error) {
	return s.resolve(name, supplied)
}

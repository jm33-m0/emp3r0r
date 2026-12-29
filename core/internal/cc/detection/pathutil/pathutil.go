// Package pathutil holds shared path helpers for source roots and sandbox
// staging.
package pathutil

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const (
	// MaxSourceFileBytes bounds one editable source file across source-tree,
	// replay, and analysis readers.
	MaxSourceFileBytes = 512 << 10
	// MaxArtifactBytes bounds one PE or signature-inspection artifact.
	MaxArtifactBytes = 64 << 20
)

// ExpandHomePath expands a leading ~ or ~/ using the current user's home.
func ExpandHomePath(path string) string {
	path = strings.TrimSpace(path)
	if path == "" || path[0] != '~' {
		return path
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return path
	}
	if path == "~" {
		return home
	}
	if strings.HasPrefix(path, "~/") {
		return filepath.Join(home, path[2:])
	}
	return path
}

// DefaultAgentSourceDir returns the C agent tree next to a module directory.
func DefaultAgentSourceDir(moduleDir string) string {
	modules := filepath.Dir(filepath.Clean(moduleDir))
	return filepath.Join(filepath.Dir(modules), "c_agent")
}

// DefaultGoAgentSourceDir returns the editable Go agent tree next to a module
// directory.
func DefaultGoAgentSourceDir(moduleDir string) string {
	modules := filepath.Dir(filepath.Clean(moduleDir))
	return filepath.Join(filepath.Dir(modules), "go_agent")
}

// ShortSHA abbreviates a commit or artifact digest for display.
func ShortSHA(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

// NormalizeCommitSHA validates a 7 to 40 character hex git object prefix and
// returns it lowercase. Invalid input returns an empty string.
func NormalizeCommitSHA(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if len(value) < 7 || len(value) > 40 {
		return ""
	}
	for _, char := range value {
		if (char < '0' || char > '9') && (char < 'a' || char > 'f') {
			return ""
		}
	}
	return value
}

// IsFullCommitSHA reports whether value is a complete 40 character hex object
// name.
func IsFullCommitSHA(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	return len(value) == 40 && NormalizeCommitSHA(value) != ""
}

// ShortCommitSHA validates and abbreviates a commit reference for display.
func ShortCommitSHA(value string) string {
	value = NormalizeCommitSHA(value)
	if len(value) > 12 {
		return value[:12]
	}
	return value
}

// SanitizeName turns an identifier into a safe directory component.
func SanitizeName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	out := strings.Trim(b.String(), "-.")
	if out == "" {
		return "module"
	}
	if len(out) > 96 {
		out = out[:96]
	}
	return out
}

// SourceTreeFile reports whether a file name is part of the source tree.
func SourceTreeFile(name string) bool {
	switch strings.ToLower(name) {
	case "makefile", "dockerfile", "vagrantfile", "cmakelists.txt":
		return true
	}
	switch strings.ToLower(filepath.Ext(name)) {
	case ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hxx", ".inl", ".inc",
		".go", ".s", ".asm", ".sh", ".py", ".cs", ".java", ".json", ".md",
		".txt", ".mk", ".cmake", ".ld", ".def", ".rc", ".bat", ".ps1",
		".spec", ".yml", ".yaml", ".toml", ".mod", ".sum":
		return true
	}
	return false
}

// WalkSourceFiles visits source-like regular files under dir.
func WalkSourceFiles(dir string, visit func(rel, path string) error) error {
	return filepath.WalkDir(dir, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return nil
		}
		if entry.IsDir() {
			if rel != "." && SkipSourceDir(entry.Name()) {
				return fs.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() || !SourceTreeFile(entry.Name()) {
			return nil
		}
		info, err := entry.Info()
		if err != nil || info.Size() > MaxSourceFileBytes {
			return nil
		}
		return visit(filepath.ToSlash(rel), path)
	})
}

// SkipSourceDir reports generated or dependency directories.
func SkipSourceDir(name string) bool {
	switch strings.ToLower(name) {
	case ".git", ".hg", ".svn", "node_modules", "vendor", "__pycache__", ".cache",
		"build", "dist", "out", "target", "bin", "obj":
		return true
	}
	return false
}

// SourceRelPath normalizes a module-relative path to slash form.
func SourceRelPath(name string) string {
	return strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(name)), "./")
}

// EnsureWithin verifies that path resolves inside root after symlink expansion.
func EnsureWithin(root, path string) error {
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return err
	}
	realPath, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(realRoot, realPath)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return fmt.Errorf("path escapes the root")
	}
	return nil
}

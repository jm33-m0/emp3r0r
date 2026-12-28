package sourcetree

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestModuleSearchUsesResolvedOtherRoot(t *testing.T) {
	mainDir := t.TempDir()
	otherDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(mainDir, "main.c"), []byte("int main(void) { return 0; }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	subDir := filepath.Join(otherDir, "sub")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "helper.c"), []byte("int unique_needle_symbol(void) { return 42; }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	trees, err := NewSourceRoots("module",
		sourceRoot{Name: "module", Dir: mainDir, Writable: true},
		sourceRoot{Name: "other", Dir: otherDir, Writable: false},
	)
	if err != nil {
		t.Fatal(err)
	}
	res, err := runModuleSearch(trees, []byte(`{"pattern":"unique_needle_symbol","path":"other/sub"}`))
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("runModuleSearch failed: %s", res.Flatten())
	}
	out := res.Flatten()
	if !strings.Contains(out, "sub/helper.c:1:") {
		t.Fatalf("search output = %q, want sub/helper.c:1:", out)
	}
}

func TestSourceTreeAcceptsDotRootPath(t *testing.T) {
	mainDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(mainDir, "main.c"), []byte("int main(void) { return 0; }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	trees, err := NewSourceRoots("module", sourceRoot{Name: "module", Dir: mainDir, Writable: true})
	if err != nil {
		t.Fatal(err)
	}
	res, err := SourceTreeTool(trees).Call(context.Background(), json.RawMessage(`{"module":"module","path":".","depth":2}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("SourceTree(path=.) failed: %s", res.Flatten())
	}
	if out := res.Flatten(); !strings.Contains(out, "main.c") {
		t.Fatalf("SourceTree(path=.) output = %q, want main.c", out)
	}
}

func TestDefaultReadRootsHandlesTrailingSlashAndListsModules(t *testing.T) {
	root := t.TempDir()
	modules := filepath.Join(root, "modules")
	moduleDir := filepath.Join(modules, "loader_windows")
	common := filepath.Join(modules, "common")
	srcUtil := filepath.Join(root, "c_agent", "src", "util")
	incUtil := filepath.Join(root, "c_agent", "include", "util")
	for _, dir := range []string{moduleDir, common, srcUtil, incUtil} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	roots := DefaultReadRoots(moduleDir + string(os.PathSeparator))
	if len(roots) == 0 || roots[0] != modules {
		t.Fatalf("DefaultReadRoots = %v, want modules dir first", roots)
	}
	want := map[string]bool{modules: true, common: true, srcUtil: true, incUtil: true}
	for _, dir := range roots {
		delete(want, dir)
	}
	if len(want) != 0 {
		t.Fatalf("DefaultReadRoots = %v, missing %v", roots, want)
	}

	linuxDir := filepath.Join(modules, "stager_linux")
	if err := os.MkdirAll(linuxDir, 0o755); err != nil {
		t.Fatal(err)
	}
	linuxManifest := `[{"name":"stager_linux","platform":"Linux","is_local":true}]`
	if err := os.WriteFile(filepath.Join(linuxDir, "config.json"), []byte(linuxManifest), 0o600); err != nil {
		t.Fatal(err)
	}
	linuxRoots := DefaultReadRoots(linuxDir)
	for _, dir := range linuxRoots {
		if dir == srcUtil || dir == incUtil {
			t.Fatalf("Linux DefaultReadRoots unexpectedly included %q: %v", dir, linuxRoots)
		}
	}
	if len(linuxRoots) < 2 || linuxRoots[0] != modules || linuxRoots[1] != common {
		t.Fatalf("Linux DefaultReadRoots = %v, want modules and common", linuxRoots)
	}
}

func TestDefaultReadRootsRejectsUnsafeParents(t *testing.T) {
	if got := DefaultReadRoots(""); len(got) != 0 {
		t.Fatalf("DefaultReadRoots(\"\") = %v, want empty", got)
	}
	if got := DefaultReadRoots("   "); len(got) != 0 {
		t.Fatalf("DefaultReadRoots(whitespace) = %v, want empty", got)
	}
	if got := DefaultReadRoots(string(os.PathSeparator) + "loader_windows"); len(got) != 0 {
		t.Fatalf("DefaultReadRoots(/loader_windows) = %v, want empty", got)
	}

	root := t.TempDir()
	homeLike := filepath.Join(root, "home")
	standalone := filepath.Join(homeLike, "loader_windows")
	common := filepath.Join(homeLike, "common")
	for _, dir := range []string{standalone, common} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	got := DefaultReadRoots(standalone)
	for _, dir := range got {
		if dir == homeLike {
			t.Fatalf("DefaultReadRoots exposed non-modules parent %q: %v", homeLike, got)
		}
	}
	if len(got) != 1 || got[0] != common {
		t.Fatalf("DefaultReadRoots(standalone) = %v, want [%s]", got, common)
	}

	modules := filepath.Join(root, "modules")
	relMod := filepath.Join(modules, "loader_windows")
	if err := os.MkdirAll(relMod, 0o755); err != nil {
		t.Fatal(err)
	}
	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(modules); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldWD) })
	relRoots := DefaultReadRoots("loader_windows")
	if len(relRoots) != 1 || !SameSourceDir(relRoots[0], modules) {
		t.Fatalf("DefaultReadRoots(relative) = %v, want [%s]", relRoots, modules)
	}
}

func TestMergeReadRootsPreservesDotExpandsHomeAndDeduplicatesSymlinks(t *testing.T) {
	root := t.TempDir()
	modules := filepath.Join(root, "modules")
	moduleDir := filepath.Join(modules, "loader_windows")
	common := filepath.Join(modules, "common")
	homeDir := filepath.Join(root, "fakehome")
	homeDeps := filepath.Join(homeDir, "deps")
	dotDir := filepath.Join(root, "cwd")
	for _, dir := range []string{moduleDir, common, homeDeps, dotDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	linkModules := filepath.Join(root, "modules_link")
	if err := os.Symlink(modules, linkModules); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", homeDir)
	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dotDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldWD) })

	missing := filepath.Join(root, "does-not-exist")
	roots := MergeReadRoots(moduleDir, []string{"", "   ", ".", "~/deps", linkModules, missing})
	want := []string{modules, common, dotDir, homeDeps, missing}
	if len(roots) != len(want) {
		t.Fatalf("MergeReadRoots = %v (len %d), want len %d (%v)", roots, len(roots), len(want), want)
	}
	for i, w := range want {
		if !SameSourceDir(roots[i], w) {
			t.Fatalf("MergeReadRoots[%d] = %q, want %q (all=%v)", i, roots[i], w, roots)
		}
	}
}

func TestSameSourceDirRejectsEmptyAndMatchesAbsSymlinks(t *testing.T) {
	if SameSourceDir("", "") || SameSourceDir("   ", ".") || SameSourceDir("", "/tmp") {
		t.Fatal("SameSourceDir accepted empty path")
	}
	root := t.TempDir()
	realDir := filepath.Join(root, "real")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(root, "link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	if !SameSourceDir(realDir, linkDir) {
		t.Fatalf("SameSourceDir(%q, %q) = false, want true", realDir, linkDir)
	}
	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldWD) })
	if !SameSourceDir("real", realDir) {
		t.Fatalf("SameSourceDir(relative, abs) = false, want true")
	}
}

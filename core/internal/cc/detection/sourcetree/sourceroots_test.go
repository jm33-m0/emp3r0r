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
	helperPath := filepath.Join(subDir, "helper.c")
	if err := os.WriteFile(helperPath, []byte("int unique_needle_symbol(void) { return 42; }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	trees, err := NewSourceRoots("module",
		sourceRoot{Name: "module", Dir: mainDir, Writable: true},
		sourceRoot{Name: "other", Dir: otherDir, Writable: false},
	)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{"pattern": "unique_needle_symbol", "path": subDir})
	if err != nil {
		t.Fatal(err)
	}
	res, err := runModuleSearch(trees, raw)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("runModuleSearch failed: %s", res.Flatten())
	}
	out := res.Flatten()
	realHelper, err := filepath.EvalSymlinks(helperPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, realHelper+":1:") {
		t.Fatalf("search output = %q, want %s:1:", out, realHelper)
	}
	// Relative path must be rejected.
	if bad, _ := runModuleSearch(trees, []byte(`{"pattern":"unique_needle_symbol","path":"other/sub"}`)); !bad.IsError {
		t.Fatalf("relative search path was accepted: %s", bad.Flatten())
	}
}

func TestSourceTreeAcceptsAbsoluteRootPath(t *testing.T) {
	mainDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(mainDir, "main.c"), []byte("int main(void) { return 0; }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	trees, err := NewSourceRoots("module", sourceRoot{Name: "module", Dir: mainDir, Writable: true})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{"path": mainDir, "depth": 2})
	if err != nil {
		t.Fatal(err)
	}
	res, err := SourceTreeTool(trees).Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("SourceTree(abs path) failed: %s", res.Flatten())
	}
	realMain, err := filepath.EvalSymlinks(mainDir)
	if err != nil {
		t.Fatal(err)
	}
	if out := res.Flatten(); !strings.Contains(out, "# "+realMain) || !strings.Contains(out, "main.c") {
		t.Fatalf("SourceTree(abs path) output = %q, want header %q and main.c", out, "# "+realMain)
	}
	if bad, _ := SourceTreeTool(trees).Call(context.Background(), json.RawMessage(`{"path":".","depth":2}`), nil); !bad.IsError {
		t.Fatalf("SourceTree accepted relative path '.': %s", bad.Flatten())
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

func TestSourceListAndReadWorkflowWithStrictConfinement(t *testing.T) {
	base := t.TempDir()
	modules := filepath.Join(base, "modules")
	loader := filepath.Join(modules, "loader_windows")
	common := filepath.Join(modules, "common")
	outside := filepath.Join(base, "outside")
	for _, dir := range []string{loader, common, outside} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	loaderMain := filepath.Join(loader, "main.c")
	commonHdr := filepath.Join(common, "ntsys.h")
	outsideSecret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(loaderMain, []byte("line1\nline2\nline3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(commonHdr, []byte("#pragma once\nint nt_call(void);\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outsideSecret, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	escapeLink := filepath.Join(loader, "escape")
	if err := os.Symlink(outside, escapeLink); err != nil {
		t.Fatal(err)
	}
	danglingLink := filepath.Join(loader, "dangling")
	if err := os.Symlink(filepath.Join(outside, "nonexistent.c"), danglingLink); err != nil {
		t.Fatal(err)
	}

	trees, err := NewSourceRoots("loader_windows",
		sourceRoot{Name: "loader_windows", Dir: loader, Writable: true},
		sourceRoot{Name: "modules", Dir: modules, Writable: false},
		sourceRoot{Name: "common", Dir: common, Writable: false},
	)
	if err != nil {
		t.Fatal(err)
	}

	// SourceList returns exact absolute paths that feed straight into SourceRead.
	listRaw, _ := json.Marshal(map[string]any{"path": common})
	listRes, err := ModuleListTool(trees).Call(context.Background(), listRaw, nil)
	if err != nil || listRes.IsError {
		t.Fatalf("SourceList(common) failed: err=%v out=%s", err, listRes.Flatten())
	}
	listedPath := strings.TrimSpace(listRes.Flatten())
	if !filepath.IsAbs(listedPath) || filepath.Base(listedPath) != "ntsys.h" {
		t.Fatalf("SourceList(common) = %q, want abs path to ntsys.h", listedPath)
	}

	var recordedModule, recordedRel string
	readTool := ModuleReadTool(trees, func(module, rel string) {
		recordedModule, recordedRel = module, rel
	})
	readRaw, _ := json.Marshal(map[string]any{"path": listedPath})
	readRes, err := readTool.Call(context.Background(), readRaw, nil)
	if err != nil || readRes.IsError {
		t.Fatalf("SourceRead(%q) failed: err=%v out=%s", listedPath, err, readRes.Flatten())
	}
	if got := readRes.Flatten(); !strings.Contains(got, "# "+listedPath+" (lines 1-2 of 2)") || !strings.Contains(got, "2: int nt_call(void);") {
		t.Fatalf("SourceRead output = %q", got)
	}
	if recordedModule != "common" || recordedRel != "ntsys.h" {
		t.Fatalf("onRead = (%q, %q), want (common, ntsys.h)", recordedModule, recordedRel)
	}

	// Strict confinement: relative paths, out-of-root paths, .. escapes, and symlinks must fail.
	for _, bad := range []string{
		"main.c",
		"common/ntsys.h",
		outsideSecret,
		filepath.Join(loader, "..", "..", "outside", "secret.txt"),
		filepath.Join(escapeLink, "secret.txt"),
		danglingLink,
	} {
		raw, _ := json.Marshal(map[string]any{"path": bad})
		res, callErr := readTool.Call(context.Background(), raw, nil)
		if callErr != nil || !res.IsError {
			t.Fatalf("SourceRead(%q) was accepted: err=%v out=%s", bad, callErr, res.Flatten())
		}
	}

	// ResolveWritableAbs allows writable loader_windows (including new subdirs) and blocks read-only/escaped targets.
	root, rel, err := trees.ResolveWritableAbs(filepath.Join(loader, "sub", "new.c"))
	if err != nil || root.Name != "loader_windows" || rel != "sub/new.c" {
		t.Fatalf("ResolveWritableAbs(new.c) = (%+v, %q, %v)", root, rel, err)
	}
	for _, badWrite := range []string{
		"main.c",
		commonHdr,
		filepath.Join(modules, "sibling", "x.c"),
		outsideSecret,
		filepath.Join(escapeLink, "new.c"),
		danglingLink,
		loader,
	} {
		if _, _, err := trees.ResolveWritableAbs(badWrite); err == nil {
			t.Fatalf("ResolveWritableAbs(%q) was accepted", badWrite)
		}
	}
}

func TestSourceReadAliasesPaginationAndLargeFileStreaming(t *testing.T) {
	dir := t.TempDir()
	// Build a text file exceeding MaxSourceFileBytes (512 KiB).
	var big strings.Builder
	for i := 1; i <= 7000; i++ {
		big.WriteString("/* padding line for large header streaming test 0123456789abcdef0123456789 */\n")
	}
	bigPath := filepath.Join(dir, "certenroll.h")
	if err := os.WriteFile(bigPath, []byte(big.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(dir, "blob.bin")
	if err := os.WriteFile(binPath, []byte{'M', 'Z', 0x00, 0x90}, 0o600); err != nil {
		t.Fatal(err)
	}
	trees, err := NewSourceRoots("module", sourceRoot{Name: "module", Dir: dir, Writable: true})
	if err != nil {
		t.Fatal(err)
	}
	readTool := ModuleReadTool(trees, nil)

	// Streaming slice of >512 KiB file with truncation footer.
	raw, _ := json.Marshal(map[string]any{"path": bigPath, "start_line": 1, "end_line": 50})
	res, err := readTool.Call(context.Background(), raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("large SourceRead failed: err=%v out=%s", err, res.Flatten())
	}
	out := res.Flatten()
	if !strings.Contains(out, "(lines 1-50 of 7000)") || !strings.Contains(out, "start_line=51") {
		t.Fatalf("large SourceRead missing range/footer:\n%s", out)
	}

	// File alias + offset/limit + stringified ints.
	aliasRaw := `{"file":` + mustJSON(t, bigPath) + `,"offset":"100","limit":"5"}`
	aliasRes, err := readTool.Call(context.Background(), json.RawMessage(aliasRaw), nil)
	if err != nil || aliasRes.IsError {
		t.Fatalf("alias SourceRead failed: err=%v out=%s", err, aliasRes.Flatten())
	}
	if got := aliasRes.Flatten(); !strings.Contains(got, "(lines 100-104 of 7000)") || !strings.Contains(got, "104: ") {
		t.Fatalf("alias SourceRead output = %q", got)
	}

	// path:start-end suffix copied from SourceSearch / diagnostics.
	suffixRaw, _ := json.Marshal(map[string]any{"path": bigPath + ":200-202"})
	suffixRes, err := readTool.Call(context.Background(), suffixRaw, nil)
	if err != nil || suffixRes.IsError {
		t.Fatalf("suffix SourceRead failed: err=%v out=%s", err, suffixRes.Flatten())
	}
	if got := suffixRes.Flatten(); !strings.Contains(got, "(lines 200-202 of 7000)") {
		t.Fatalf("suffix SourceRead output = %q", got)
	}

	// Binary files remain rejected.
	binRaw, _ := json.Marshal(map[string]any{"path": binPath})
	if binRes, _ := readTool.Call(context.Background(), binRaw, nil); !binRes.IsError || !strings.Contains(binRes.Flatten(), "binary") {
		t.Fatalf("binary file was not rejected: %s", binRes.Flatten())
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

package sourcetree

import (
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

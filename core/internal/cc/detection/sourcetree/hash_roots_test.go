package sourcetree

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

func TestHashAndChangedWritableRootsDetectsNonModuleEdits(t *testing.T) {
	modDir := t.TempDir()
	agentDir := t.TempDir()
	roDir := t.TempDir()
	for _, item := range []struct {
		dir, file, body string
	}{
		{modDir, "loader.c", "int a = 1;\n"},
		{agentDir, "agent.c", "int b = 1;\n"},
		{roDir, "common.h", "#define X 1\n"},
	} {
		if err := os.WriteFile(filepath.Join(item.dir, item.file), []byte(item.body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	roots, err := NewSourceRoots("loader",
		model.SourceRoot{Name: "loader", Dir: modDir, Writable: true},
		model.SourceRoot{Name: "c_agent", Dir: agentDir, Writable: true},
		model.SourceRoot{Name: "common", Dir: roDir, Writable: false},
	)
	if err != nil {
		t.Fatal(err)
	}
	before := HashWritableRoots(roots)
	if len(before) != 2 {
		t.Fatalf("HashWritableRoots = %v, want 2 writable roots", before)
	}
	// Mutate only c_agent (leaving loader untouched).
	if err := os.WriteFile(filepath.Join(agentDir, "agent.c"), []byte("int b = 2;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	after := HashWritableRoots(roots)
	if WritableRootHashesEqual(before, after) {
		t.Fatal("WritableRootHashesEqual missed c_agent edit")
	}
	changed := ChangedWritableRoots(before, after)
	if !slices.Equal(changed, []string{"c_agent"}) {
		t.Fatalf("ChangedWritableRoots = %v, want [c_agent]", changed)
	}
}

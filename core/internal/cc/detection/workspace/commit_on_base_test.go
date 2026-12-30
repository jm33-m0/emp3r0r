package workspace

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	git "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

func TestCommitOnBaseUsesExplicitParentNotDriftedHead(t *testing.T) {
	ctx := context.Background()
	storeRoot := t.TempDir()
	modDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modDir, "loader.c"), []byte("int v = 1;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	root := model.SourceRoot{Name: "loader", Dir: modDir, Writable: true}
	rec, err := NewRecorder(storeRoot, "loop-commit-base", []model.SourceRoot{root}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.Init(ctx); err != nil {
		t.Fatal(err)
	}
	baseHash, err := rec.ResolveCommit(root, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	// Create a composed commit off base so champion advances while HEAD could drift.
	candDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(candDir, "loader.c"), []byte("int v = 2;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	champCommit, err := rec.CommitComposition(ctx, root, candDir, "round 1 champion", []string{baseHash.String()})
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.MoveRef(root, ChampionBranch, champCommit); err != nil {
		t.Fatal(err)
	}
	// Drift HEAD back to baseHash by committing a trait off baseHash.
	traitDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(traitDir, "loader.c"), []byte("int v = 99;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := rec.CommitTrait(ctx, root, "traits/drift", traitDir, baseHash.String(), "drift", []string{"loader.c"}); err != nil {
		t.Fatal(err)
	}

	// Now apply a crash fix on top of champion (v=2 -> v=3) in live modDir.
	if err := os.WriteFile(filepath.Join(modDir, "loader.c"), []byte("int v = 3;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fixCommit, changed, err := rec.CommitOnBase(ctx, root, modDir, champCommit, "debugger crash fix", false)
	if err != nil {
		t.Fatal(err)
	}
	if !changed || fixCommit == champCommit {
		t.Fatalf("CommitOnBase changed=%v commit=%s base=%s", changed, fixCommit, champCommit)
	}
	if err := rec.MoveRef(root, ChampionBranch, fixCommit); err != nil {
		t.Fatal(err)
	}
	repo, err := git.PlainOpen(rec.WorkTree(root))
	if err != nil {
		t.Fatal(err)
	}
	obj, err := repo.CommitObject(plumbing.NewHash(fixCommit))
	if err != nil {
		t.Fatal(err)
	}
	if obj.NumParents() != 1 || obj.ParentHashes[0].String() != champCommit {
		t.Fatalf("fix commit parents = %v, want [%s]", obj.ParentHashes, champCommit)
	}
	refHash, err := rec.ResolveCommit(root, ChampionBranch)
	if err != nil || refHash.String() != fixCommit {
		t.Fatalf("champion ref = %s err=%v, want %s", refHash, err, fixCommit)
	}

	// Unchanged tree with allowEmpty=false returns (fixCommit, false, nil).
	same, changed, err := rec.CommitOnBase(ctx, root, modDir, fixCommit, "no-op", false)
	if err != nil || changed || same != fixCommit {
		t.Fatalf("no-op CommitOnBase = (%s, %v, %v), want (%s, false, nil)", same, changed, err, fixCommit)
	}

	// Unchanged tree with allowEmpty=true advances commit SHA cleanly.
	metaCommit, changed, err := rec.CommitOnBase(ctx, root, modDir, fixCommit, "non-module crash fix", true)
	if err != nil || !changed || metaCommit == fixCommit {
		t.Fatalf("allowEmpty CommitOnBase = (%s, %v, %v)", metaCommit, changed, err)
	}
}

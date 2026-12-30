package workspace

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

func newTraitTestRecorder(t *testing.T) (*Recorder, sourceRoot) {
	t.Helper()
	store := t.TempDir()
	src := t.TempDir()
	for name, body := range map[string]string{"a.c": "a0\n", "b.c": "b0\n"} {
		if err := os.WriteFile(filepath.Join(src, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	root := model.SourceRoot{Name: "mod", Dir: src, Writable: true}
	rec, err := NewRecorder(store, "loop-test", []model.SourceRoot{root}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	return rec, root
}

func materializeTrait(t *testing.T, rec *Recorder, root sourceRoot, commit string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "worktree")
	if err := rec.MaterializeCommit(context.Background(), root, commit, dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

func writeTraitFile(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readTraitFile(t *testing.T, dir, name string) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func TestTraitCommitIsOneCommitOffTheChampion(t *testing.T) {
	ctx := context.Background()
	rec, root := newTraitTestRecorder(t)
	base, err := rec.ResolveCommit(root, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	dir := materializeTrait(t, rec, root, base.String())
	writeTraitFile(t, dir, "a.c", "a1\n")
	commit, err := rec.CommitTrait(ctx, root, "traits/alpha", dir, base.String(), traitCommitMessage("alpha", "first header change"), []string{"a.c"})
	if err != nil {
		t.Fatal(err)
	}
	repo, err := git.PlainOpen(rec.WorkTree(root))
	if err != nil {
		t.Fatal(err)
	}
	object, err := repo.CommitObject(plumbing.NewHash(commit))
	if err != nil {
		t.Fatal(err)
	}
	if object.NumParents() != 1 {
		t.Fatalf("trait commit has %d parents, want 1", object.NumParents())
	}
	parent, err := object.Parent(0)
	if err != nil {
		t.Fatal(err)
	}
	if parent.Hash != base {
		t.Fatalf("trait parent = %s, want the champion %s", parent.Hash, base)
	}
	if !strings.Contains(object.Message, "trait(alpha)") {
		t.Fatalf("trait commit message = %q", object.Message)
	}
	reference, err := repo.Reference(plumbing.NewBranchReferenceName("traits/alpha"), true)
	if err != nil {
		t.Fatal(err)
	}
	if reference.Hash().String() != commit {
		t.Fatalf("branch points at %s, want %s", reference.Hash(), commit)
	}
}

func TestLogShowsLiveChampionNotRejectedTrait(t *testing.T) {
	ctx := context.Background()
	rec, root := newTraitTestRecorder(t)
	base, err := rec.ResolveCommit(root, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.MoveRef(root, championBranch, base.String()); err != nil {
		t.Fatal(err)
	}
	dir := materializeTrait(t, rec, root, base.String())
	writeTraitFile(t, dir, "a.c", "a1\n")
	if _, err := rec.CommitTrait(ctx, root, "traits/rejected", dir, base.String(), traitCommitMessage("rejected", "rejected change"), []string{"a.c"}); err != nil {
		t.Fatal(err)
	}
	log, err := rec.Log(ctx, root, 10)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(log, "trait(rejected)") || !strings.Contains(log, base.String()) {
		t.Fatalf("Log included a rejected trait or lost the champion commit:\n%s", log)
	}
}

func TestTraitRejectsNoChangeAndUndeclaredFiles(t *testing.T) {
	ctx := context.Background()
	rec, root := newTraitTestRecorder(t)
	base, err := rec.ResolveCommit(root, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	clean := materializeTrait(t, rec, root, base.String())
	if _, err := rec.CommitTrait(ctx, root, "traits/noop", clean, base.String(), "noop", nil); err == nil {
		t.Fatal("a trait with no change was committed")
	}
	declared := materializeTrait(t, rec, root, base.String())
	writeTraitFile(t, declared, "b.c", "b1\n")
	if _, err := rec.CommitTrait(ctx, root, "traits/scope", declared, base.String(), "scope", []string{"a.c"}); err == nil || !strings.Contains(err.Error(), "b.c") {
		t.Fatalf("undeclared file was not rejected: %v", err)
	}
}

func TestTraitCommitsComposeIntoOneCandidate(t *testing.T) {
	ctx := context.Background()
	rec, root := newTraitTestRecorder(t)
	base, err := rec.ResolveCommit(root, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	dirA := materializeTrait(t, rec, root, base.String())
	writeTraitFile(t, dirA, "a.c", "a1\n")
	commitA, err := rec.CommitTrait(ctx, root, "traits/alpha", dirA, base.String(), traitCommitMessage("alpha", "a change"), []string{"a.c"})
	if err != nil {
		t.Fatal(err)
	}
	dirB := materializeTrait(t, rec, root, base.String())
	writeTraitFile(t, dirB, "b.c", "b1\n")
	commitB, err := rec.CommitTrait(ctx, root, "traits/beta", dirB, base.String(), traitCommitMessage("beta", "b change"), []string{"b.c"})
	if err != nil {
		t.Fatal(err)
	}
	candidate := filepath.Join(t.TempDir(), "candidate")
	conflicts, err := rec.ComposeCandidate(ctx, root, base.String(), []composedTrait{
		{Name: "alpha", Commit: commitA},
		{Name: "beta", Commit: commitB},
	}, candidate)
	if err != nil {
		t.Fatal(err)
	}
	if len(conflicts) != 0 {
		t.Fatalf("unexpected conflicts: %v", conflicts)
	}
	if got := readTraitFile(t, candidate, "a.c"); got != "a1\n" {
		t.Fatalf("a.c = %q", got)
	}
	if got := readTraitFile(t, candidate, "b.c"); got != "b1\n" {
		t.Fatalf("b.c = %q", got)
	}
	champion, err := rec.CommitComposition(ctx, root, candidate, "round 1: alpha+beta", []string{base.String(), commitA, commitB})
	if err != nil {
		t.Fatal(err)
	}
	repo, err := git.PlainOpen(rec.WorkTree(root))
	if err != nil {
		t.Fatal(err)
	}
	object, err := repo.CommitObject(plumbing.NewHash(champion))
	if err != nil {
		t.Fatal(err)
	}
	if object.NumParents() != 3 {
		t.Fatalf("composition commit has %d parents, want 3", object.NumParents())
	}
	if err := rec.MoveRef(root, championBranch, champion); err != nil {
		t.Fatal(err)
	}
	checkout := materializeTrait(t, rec, root, championBranch)
	if got := readTraitFile(t, checkout, "a.c"); got != "a1\n" {
		t.Fatalf("champion a.c = %q", got)
	}
	if got := readTraitFile(t, checkout, "b.c"); got != "b1\n" {
		t.Fatalf("champion b.c = %q", got)
	}
}

func TestTraitConflictNamesBothTraits(t *testing.T) {
	ctx := context.Background()
	rec, root := newTraitTestRecorder(t)
	base, err := rec.ResolveCommit(root, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	dirA := materializeTrait(t, rec, root, base.String())
	writeTraitFile(t, dirA, "a.c", "a1\n")
	commitA, err := rec.CommitTrait(ctx, root, "traits/alpha", dirA, base.String(), "alpha", []string{"a.c"})
	if err != nil {
		t.Fatal(err)
	}
	dirC := materializeTrait(t, rec, root, base.String())
	writeTraitFile(t, dirC, "a.c", "a2\n")
	commitC, err := rec.CommitTrait(ctx, root, "traits/gamma", dirC, base.String(), "gamma", []string{"a.c"})
	if err != nil {
		t.Fatal(err)
	}
	candidate := filepath.Join(t.TempDir(), "candidate")
	conflicts, err := rec.ComposeCandidate(ctx, root, base.String(), []composedTrait{
		{Name: "alpha", Commit: commitA},
		{Name: "gamma", Commit: commitC},
	}, candidate)
	if err != nil {
		t.Fatal(err)
	}
	if len(conflicts) != 1 {
		t.Fatalf("conflicts = %v, want one", conflicts)
	}
	conflict := conflicts[0]
	if conflict.Path != "a.c" || len(conflict.Traits) != 2 || conflict.Traits[0] != "alpha" || conflict.Traits[1] != "gamma" {
		t.Fatalf("conflict = %+v", conflict)
	}
}

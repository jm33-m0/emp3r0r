package gitstore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	git "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/object"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/pathutil"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
)

// The commit is the trait: one technique, one commit, on a branch created from
// the champion. Candidates are composed by applying each trait commit's file
// changes to a checkout of the champion, so no branch checkout is needed for a
// build and no revert ever rewrites source.

// composedTrait names one trait commit inside a candidate composition.
type composedTrait struct {
	Name   string
	Commit string
}

type traitConflict = model.TraitConflict

// treeFile is one file entry in a commit tree.
type treeFile struct {
	Mode filemode.FileMode
	Hash plumbing.Hash
}

const (
	commitAuthorName   = "detect-loop"
	commitAuthorEmail  = "detect-loop@localhost"
	commitMessageLimit = 240
)

// repo opens the recorder's shadow repository for one source root.
func (g *gitRecorder) repo(root sourceRoot) (*git.Repository, error) {
	repo, err := git.PlainOpen(g.workTree(root))
	if err != nil {
		return nil, fmt.Errorf("open git %s: %w", root.Name, err)
	}
	return repo, nil
}

// commitStaged records the staged tree with explicit parents.
func commitStaged(worktree *git.Worktree, parents []plumbing.Hash, message, fallback string) (plumbing.Hash, error) {
	msg := clip(sanitize.SanitizeOneLine(message), commitMessageLimit)
	if msg == "" {
		msg = fallback
	}
	return worktree.Commit(msg, &git.CommitOptions{
		Parents: parents,
		Author:  &object.Signature{Name: commitAuthorName, Email: commitAuthorEmail, When: time.Now()},
	})
}

// traitBranch returns the branch reference for a sanitized trait slug.
func traitBranch(slug string) plumbing.ReferenceName {
	return plumbing.NewBranchReferenceName("traits/" + strings.TrimPrefix(strings.TrimSpace(slug), "traits/"))
}

// championBranch is the retained branch every trait is created from.
const championBranch = "champion"

// roundTag returns the lightweight tag reference for a round record.
func roundTag(round int) plumbing.ReferenceName {
	return plumbing.NewTagReferenceName(fmt.Sprintf("rounds/%d", round))
}

// commitRef resolves a branch name, tag name, or full commit hash.
func commitRef(repo *git.Repository, ref string) (plumbing.Hash, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" || strings.EqualFold(ref, "HEAD") {
		head, err := repo.Head()
		if err != nil {
			return plumbing.ZeroHash, fmt.Errorf("head: %w", err)
		}
		return head.Hash(), nil
	}
	if pathutil.IsFullCommitSHA(ref) {
		hash := plumbing.NewHash(strings.ToLower(ref))
		if _, err := repo.CommitObject(hash); err != nil {
			return plumbing.ZeroHash, fmt.Errorf("commit %s: %w", ref, err)
		}
		return hash, nil
	}
	name := plumbing.ReferenceName(ref)
	if !strings.HasPrefix(string(name), "refs/") {
		name = plumbing.NewBranchReferenceName(ref)
	}
	reference, err := repo.Reference(name, true)
	if err != nil {
		return plumbing.ZeroHash, fmt.Errorf("ref %s: %w", ref, err)
	}
	return reference.Hash(), nil
}

// resolveCommit is the recorder-scoped form of commitRef.
func (g *gitRecorder) resolveCommit(root sourceRoot, ref string) (plumbing.Hash, error) {
	repo, err := g.repo(root)
	if err != nil {
		return plumbing.ZeroHash, err
	}
	return commitRef(repo, ref)
}

// prepareWorktree resets the shadow worktree to base and mirrors dir's source
// into it, so the next status is measured against that base.
func (g *gitRecorder) prepareWorktree(root sourceRoot, worktree *git.Worktree, base plumbing.Hash, dir string) error {
	if err := worktree.Checkout(&git.CheckoutOptions{Hash: base, Force: true}); err != nil {
		return fmt.Errorf("checkout %s at %s: %w", root.Name, base, err)
	}
	if err := syncSourceTree(dir, g.workTree(root)); err != nil {
		return fmt.Errorf("mirror %s: %w", root.Name, err)
	}
	return nil
}

// CommitTrait records one trait as one commit whose parent is the trait's base
// commit. The branch is re-pointed at the new commit. An unchanged tree is an
// error, and so is a commit that touches files outside the trait's declared
// set: one technique, one commit, and nothing else in it.
func (g *gitRecorder) CommitTrait(ctx context.Context, root sourceRoot, branch, dir, base, message string, declaredFiles []string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if strings.TrimSpace(dir) == "" {
		return "", fmt.Errorf("trait worktree is required")
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return "", fmt.Errorf("trait worktree %s is not a directory", dir)
	}
	repo, err := g.repo(root)
	if err != nil {
		return "", err
	}
	parent, err := commitRef(repo, base)
	if err != nil {
		return "", fmt.Errorf("trait base: %w", err)
	}
	worktree, err := repo.Worktree()
	if err != nil {
		return "", fmt.Errorf("worktree %s: %w", root.Name, err)
	}
	// Reset worktree and index to the parent so the trait diff is measured
	// against its base, not against whatever the previous commit left behind.
	if err := g.prepareWorktree(root, worktree, parent, dir); err != nil {
		return "", err
	}
	status, err := worktree.Status()
	if err != nil {
		return "", fmt.Errorf("status %s: %w", root.Name, err)
	}
	if status.IsClean() {
		return "", fmt.Errorf("trait %s changed nothing", strings.TrimSpace(branch))
	}
	if err := checkTraitFiles(status, declaredFiles); err != nil {
		return "", err
	}
	if err := worktree.AddWithOptions(&git.AddOptions{All: true}); err != nil {
		return "", fmt.Errorf("stage trait %s: %w", root.Name, err)
	}
	commit, err := commitStaged(worktree, []plumbing.Hash{parent}, message, "trait")
	if err != nil {
		return "", fmt.Errorf("commit trait %s: %w", root.Name, err)
	}
	if err := g.MoveRef(root, branch, commit.String()); err != nil {
		return "", err
	}
	return commit.String(), nil
}

// checkTraitFiles rejects a trait commit that touches a file outside the
// trait's declared set. An empty declared set means the trait is unscoped and
// the check is skipped.
func checkTraitFiles(status git.Status, declared []string) error {
	if len(declared) == 0 {
		return nil
	}
	allowed := make(map[string]struct{}, len(declared))
	for _, name := range declared {
		allowed[sourceRelPath(name)] = struct{}{}
	}
	var offending []string
	for name, file := range status {
		if file == nil {
			continue
		}
		if file.Staging == git.Unmodified && file.Worktree == git.Unmodified {
			continue
		}
		clean := sourceRelPath(name)
		if _, ok := allowed[clean]; !ok {
			offending = append(offending, clean)
		}
	}
	if len(offending) > 0 {
		slices.Sort(offending)
		return fmt.Errorf("trait commit touches undeclared files: %s", strings.Join(offending, ", "))
	}
	return nil
}

// CommitOnBase mirrors dir onto base in the shadow worktree and commits with
// base as its sole parent. When dir matches base and allowEmpty is false, it
// returns (base, false, nil) without creating a commit.
func (g *gitRecorder) CommitOnBase(ctx context.Context, root sourceRoot, dir, base, message string, allowEmpty bool) (string, bool, error) {
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	if strings.TrimSpace(dir) == "" {
		dir = root.Dir
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return "", false, fmt.Errorf("worktree %s is not a directory", dir)
	}
	repo, err := g.repo(root)
	if err != nil {
		return "", false, err
	}
	parent, err := commitRef(repo, base)
	if err != nil {
		return "", false, fmt.Errorf("commit base %s: %w", base, err)
	}
	worktree, err := repo.Worktree()
	if err != nil {
		return "", false, fmt.Errorf("worktree %s: %w", root.Name, err)
	}
	if err := g.prepareWorktree(root, worktree, parent, dir); err != nil {
		return "", false, err
	}
	status, err := worktree.Status()
	if err != nil {
		return "", false, fmt.Errorf("status %s: %w", root.Name, err)
	}
	if status.IsClean() && !allowEmpty {
		return parent.String(), false, nil
	}
	if err := worktree.AddWithOptions(&git.AddOptions{All: true}); err != nil {
		return "", false, fmt.Errorf("stage %s: %w", root.Name, err)
	}
	msg := clip(sanitize.SanitizeOneLine(message), commitMessageLimit)
	if msg == "" {
		msg = "fix"
	}
	commit, err := worktree.Commit(msg, &git.CommitOptions{
		Parents:           []plumbing.Hash{parent},
		AllowEmptyCommits: allowEmpty,
		Author:            &object.Signature{Name: commitAuthorName, Email: commitAuthorEmail, When: time.Now()},
	})
	if err != nil {
		return "", false, fmt.Errorf("commit %s: %w", root.Name, err)
	}
	return commit.String(), true, nil
}

// CommitComposition records a composed candidate as one commit whose first
// parent is the champion and whose remaining parents are the trait commits.
// This is how an accepted stack becomes a single retained tree.
func (g *gitRecorder) CommitComposition(ctx context.Context, root sourceRoot, dir, message string, parents []string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if len(parents) == 0 {
		return "", fmt.Errorf("composition needs at least one parent")
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return "", fmt.Errorf("composition worktree %s is not a directory", dir)
	}
	repo, err := g.repo(root)
	if err != nil {
		return "", err
	}
	hashes := make([]plumbing.Hash, 0, len(parents))
	for _, parent := range parents {
		hash, err := commitRef(repo, parent)
		if err != nil {
			return "", fmt.Errorf("composition parent %s: %w", parent, err)
		}
		hashes = append(hashes, hash)
	}
	worktree, err := repo.Worktree()
	if err != nil {
		return "", fmt.Errorf("worktree %s: %w", root.Name, err)
	}
	if err := g.prepareWorktree(root, worktree, hashes[0], dir); err != nil {
		return "", err
	}
	if err := worktree.AddWithOptions(&git.AddOptions{All: true}); err != nil {
		return "", fmt.Errorf("stage composition %s: %w", root.Name, err)
	}
	commit, err := commitStaged(worktree, hashes, message, "composition")
	if err != nil {
		return "", fmt.Errorf("commit composition %s: %w", root.Name, err)
	}
	return commit.String(), nil
}

// MoveRef points a branch or tag at a commit. It is how the champion moves and
// how a dropped trait is removed from the retained path; neither rewrites
// history.
func (g *gitRecorder) MoveRef(root sourceRoot, ref, commit string) error {
	repo, err := g.repo(root)
	if err != nil {
		return err
	}
	hash, err := commitRef(repo, commit)
	if err != nil {
		return err
	}
	name := plumbing.ReferenceName(strings.TrimSpace(ref))
	if !strings.HasPrefix(string(name), "refs/") {
		name = plumbing.NewBranchReferenceName(string(name))
	}
	if err := repo.Storer.SetReference(plumbing.NewHashReference(name, hash)); err != nil {
		return fmt.Errorf("set ref %s: %w", ref, err)
	}
	return nil
}

// DeleteRef removes a branch or tag reference from root's shadow repository.
// A missing reference is a no-op.
func (g *gitRecorder) DeleteRef(root sourceRoot, ref string) error {
	repo, err := g.repo(root)
	if err != nil {
		return err
	}
	name := plumbing.ReferenceName(strings.TrimSpace(ref))
	if name == "" {
		return nil
	}
	if !strings.HasPrefix(string(name), "refs/") {
		name = plumbing.NewBranchReferenceName(string(name))
	}
	if err := repo.Storer.RemoveReference(name); err != nil && !errors.Is(err, plumbing.ErrReferenceNotFound) {
		return fmt.Errorf("delete ref %s: %w", ref, err)
	}
	return nil
}

// TagRound records a round's metadata ref without touching source. The
// decision itself lives in the database; the tag only lets an operator find
// the evaluated commit.
func (g *gitRecorder) TagRound(root sourceRoot, round int, commit string) error {
	return g.MoveRef(root, string(roundTag(round)), commit)
}

// commitFiles lists every file in one commit's tree, recursively.
func (g *gitRecorder) commitFiles(repo *git.Repository, commit plumbing.Hash) (map[string]treeFile, error) {
	out := make(map[string]treeFile)
	commitObject, err := repo.CommitObject(commit)
	if err != nil {
		return nil, fmt.Errorf("commit %s: %w", commit, err)
	}
	tree, err := commitObject.Tree()
	if err != nil {
		return nil, fmt.Errorf("tree %s: %w", commit, err)
	}
	var walk func(prefix string, current *object.Tree) error
	walk = func(prefix string, current *object.Tree) error {
		for _, entry := range current.Entries {
			name := path.Join(prefix, entry.Name)
			if entry.Mode == filemode.Dir {
				subtree, err := repo.TreeObject(entry.Hash)
				if err != nil {
					return fmt.Errorf("tree %s: %w", entry.Hash, err)
				}
				if err := walk(name, subtree); err != nil {
					return err
				}
				continue
			}
			if entry.Mode == filemode.Symlink {
				return fmt.Errorf("commit %s contains a symlink at %s; source trees must be plain files", commit, name)
			}
			out[name] = treeFile{Mode: entry.Mode, Hash: entry.Hash}
		}
		return nil
	}
	if err := walk("", tree); err != nil {
		return nil, err
	}
	return out, nil
}

// traitChanges returns the files one trait commit changed relative to its
// parent. A deletion is reported with a zero hash.
func (g *gitRecorder) traitChanges(repo *git.Repository, commit plumbing.Hash) (map[string]treeFile, error) {
	changed := make(map[string]treeFile)
	commitObject, err := repo.CommitObject(commit)
	if err != nil {
		return nil, fmt.Errorf("commit %s: %w", commit, err)
	}
	current, err := g.commitFiles(repo, commit)
	if err != nil {
		return nil, err
	}
	parent := map[string]treeFile{}
	if commitObject.NumParents() > 0 {
		parentCommit, err := commitObject.Parent(0)
		if err != nil {
			return nil, fmt.Errorf("parent of %s: %w", commit, err)
		}
		parent, err = g.commitFiles(repo, parentCommit.Hash)
		if err != nil {
			return nil, err
		}
	}
	for name, file := range current {
		if old, ok := parent[name]; ok && old.Hash == file.Hash && old.Mode == file.Mode {
			continue
		}
		changed[name] = file
	}
	for name := range parent {
		if _, ok := current[name]; !ok {
			changed[name] = treeFile{}
		}
	}
	return changed, nil
}

// MaterializeCommit writes one commit's tree into dir, replacing its contents.
// Candidate builds read this directory, never the live module tree.
func (g *gitRecorder) MaterializeCommit(ctx context.Context, root sourceRoot, commit, dir string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	repo, err := g.repo(root)
	if err != nil {
		return err
	}
	hash, err := commitRef(repo, commit)
	if err != nil {
		return err
	}
	files, err := g.commitFiles(repo, hash)
	if err != nil {
		return err
	}
	if err := clearDir(dir); err != nil {
		return fmt.Errorf("clear %s: %w", dir, err)
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := g.writeFileFromTree(repo, dir, name, files[name]); err != nil {
			return err
		}
	}
	return nil
}

// ComposeCandidate materializes the champion commit into dir, then applies each
// trait commit's changes in order. Two traits changing the same path to
// different content is a conflict and invalidates only that candidate.
func (g *gitRecorder) ComposeCandidate(ctx context.Context, root sourceRoot, base string, traits []composedTrait, dir string) ([]traitConflict, error) {
	repo, err := g.repo(root)
	if err != nil {
		return nil, err
	}
	if err := g.MaterializeCommit(ctx, root, base, dir); err != nil {
		return nil, err
	}
	applied := make(map[string]treeFile)
	owner := make(map[string]string)
	var conflicts []traitConflict
	for _, trait := range traits {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		hash, err := commitRef(repo, trait.Commit)
		if err != nil {
			return nil, fmt.Errorf("trait %s: %w", trait.Name, err)
		}
		changes, err := g.traitChanges(repo, hash)
		if err != nil {
			return nil, err
		}
		names := make([]string, 0, len(changes))
		for name := range changes {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			file := changes[name]
			if prior, ok := applied[name]; ok && prior != file {
				conflicts = append(conflicts, traitConflict{Path: name, Traits: []string{owner[name], trait.Name}})
				continue
			}
			if err := g.writeFileFromTree(repo, dir, name, file); err != nil {
				return nil, err
			}
			applied[name] = file
			owner[name] = trait.Name
		}
	}
	return conflicts, nil
}

// writeFileFromTree writes one tree entry, or removes the path when the entry
// is a deletion (zero hash).
func (g *gitRecorder) writeFileFromTree(repo *git.Repository, dir, name string, file treeFile) error {
	target := filepath.Join(dir, filepath.FromSlash(name))
	if file.Hash == plumbing.ZeroHash {
		if err := os.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("delete %s: %w", name, err)
		}
		return nil
	}
	blob, err := repo.BlobObject(file.Hash)
	if err != nil {
		return fmt.Errorf("blob %s: %w", file.Hash, err)
	}
	reader, err := blob.Reader()
	if err != nil {
		return fmt.Errorf("read %s: %w", name, err)
	}
	defer func() { _ = reader.Close() }()
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return fmt.Errorf("create %s: %w", name, err)
	}
	perm := os.FileMode(0o644)
	if file.Mode == filemode.Executable {
		perm = 0o755
	}
	out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, perm)
	if err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}
	if _, err := io.Copy(out, reader); err != nil {
		_ = out.Close()
		return fmt.Errorf("write %s: %w", name, err)
	}
	return out.Close()
}

// clearDir removes every child of dir but keeps dir itself.
func clearDir(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return os.MkdirAll(dir, 0o700)
		}
		return err
	}
	for _, entry := range entries {
		if err := os.RemoveAll(filepath.Join(dir, entry.Name())); err != nil {
			return err
		}
	}
	return nil
}

// traitCommitMessage builds the one-line trait subject the history keeps.
func traitCommitMessage(slug, name string) string {
	slug = strings.TrimSpace(slug)
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Sprintf("trait(%s)", slug)
	}
	return fmt.Sprintf("trait(%s): %s", slug, name)
}

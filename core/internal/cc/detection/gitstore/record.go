package gitstore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	git "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/pathutil"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
)

const (
	gitMaxOutput  = 64 << 10
	gitMaxLogRows = 50
)

// gitRecorder keeps a shadow repository for every writable source root. The
// repositories live under the detection store, so the module's own checkout
// (and the operator's repository) is never touched. It uses go-git directly:
// no git binary, hooks, user config, or shell invocation.
type gitRecorder struct {
	baseDir string
	roots   []sourceRoot
	logf    func(logging.Class, string, ...any)
}

func newGitRecorder(storeRoot, baseLoopID string, roots []sourceRoot, logf func(logging.Class, string, ...any)) (*gitRecorder, error) {
	baseDir := filepath.Join(storeRoot, "git", sanitizeName(baseLoopID))
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		return nil, fmt.Errorf("create git directory: %w", err)
	}
	var writable []sourceRoot
	for _, root := range roots {
		if root.Writable {
			writable = append(writable, root)
		}
	}
	sort.Slice(writable, func(i, j int) bool { return writable[i].Name < writable[j].Name })
	if len(writable) == 0 {
		return nil, fmt.Errorf("no writable source root to version")
	}
	return &gitRecorder{baseDir: baseDir, roots: writable, logf: logf}, nil
}

// workTree is the shadow copy that go-git commits. The real module tree is
// never modified and never contains a nested repository.
func (g *gitRecorder) workTree(root sourceRoot) string {
	return filepath.Join(g.baseDir, root.Name)
}

// Init creates each shadow repository, mirrors the source tree, and records
// the baseline commit.
func (g *gitRecorder) Init(ctx context.Context) error {
	for _, root := range g.roots {
		if err := ctx.Err(); err != nil {
			return err
		}
		dir := g.workTree(root)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create git work tree %s: %w", root.Name, err)
		}
		if _, err := git.PlainOpen(dir); errors.Is(err, git.ErrRepositoryNotExists) {
			if _, err := git.PlainInit(dir, false); err != nil {
				return fmt.Errorf("init git %s: %w", root.Name, err)
			}
		} else if err != nil {
			return fmt.Errorf("open git %s: %w", root.Name, err)
		}
		head, err := g.Commit(ctx, root, "baseline")
		if err != nil {
			return fmt.Errorf("git baseline %s: %w", root.Name, err)
		}
		g.log(logging.ClassLine, "git %s: %s (baseline %s)", root.Name, dir, shortSHA(head))
	}
	return nil
}

// Commit mirrors the current source into the shadow tree and commits when it
// differs from HEAD. Only source-like files are copied, so build outputs never
// enter the history.
func (g *gitRecorder) Commit(ctx context.Context, root sourceRoot, message string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	dir := g.workTree(root)
	if err := syncSourceTree(root.Dir, dir); err != nil {
		return "", fmt.Errorf("sync %s: %w", root.Name, err)
	}
	repo, err := git.PlainOpen(dir)
	if err != nil {
		return "", fmt.Errorf("open git %s: %w", root.Name, err)
	}
	head, headErr := repo.Head()
	worktree, err := repo.Worktree()
	if err != nil {
		return "", fmt.Errorf("work tree %s: %w", root.Name, err)
	}
	status, err := worktree.Status()
	if err != nil {
		return "", fmt.Errorf("status %s: %w", root.Name, err)
	}
	if status.IsClean() {
		if headErr != nil {
			return "", nil
		}
		return head.Hash().String(), nil
	}
	if err := worktree.AddWithOptions(&git.AddOptions{All: true}); err != nil {
		return "", fmt.Errorf("stage %s: %w", root.Name, err)
	}
	msg := clip(sanitize.SanitizeOneLine(message), 240)
	if msg == "" {
		msg = "cycle"
	}
	commit, err := worktree.Commit(msg, &git.CommitOptions{
		Author: &object.Signature{
			Name: "detect-loop", Email: "detect-loop@localhost", When: time.Now(),
		},
	})
	if err != nil {
		if errors.Is(err, git.ErrEmptyCommit) && headErr == nil {
			return head.Hash().String(), nil
		}
		return "", fmt.Errorf("commit %s: %w", root.Name, err)
	}
	return commit.String(), nil
}

// CommitAll records every writable root and returns root -> commit.
func (g *gitRecorder) CommitAll(ctx context.Context, message string) (map[string]string, error) {
	out := make(map[string]string, len(g.roots))
	for _, root := range g.roots {
		commit, err := g.Commit(ctx, root, message+": "+root.Name)
		if err != nil {
			return out, fmt.Errorf("%s: %w", root.Name, err)
		}
		out[root.Name] = commit
	}
	return out, nil
}

// Log returns a bounded commit history for one root.
func (g *gitRecorder) Log(ctx context.Context, root sourceRoot, limit int) (string, error) {
	if limit <= 0 || limit > gitMaxLogRows {
		limit = 10
	}
	repo, err := git.PlainOpen(g.workTree(root))
	if err != nil {
		return "", fmt.Errorf("open git %s: %w", root.Name, err)
	}
	// Trait commits check out detached HEADs, so HEAD can be a rejected or
	// unmeasured trait. The live source is the champion branch; fall back to
	// HEAD only before the loop has created its first champion.
	start := plumbing.ZeroHash
	if champion, refErr := repo.Reference(plumbing.NewBranchReferenceName(championBranch), true); refErr == nil {
		start = champion.Hash()
	} else {
		head, headErr := repo.Head()
		if headErr != nil {
			if errors.Is(headErr, plumbing.ErrReferenceNotFound) {
				return "no commits recorded", nil
			}
			return "", fmt.Errorf("head %s: %w", root.Name, headErr)
		}
		start = head.Hash()
	}
	iter, err := repo.Log(&git.LogOptions{From: start})
	if err != nil {
		return "", fmt.Errorf("log %s: %w", root.Name, err)
	}
	defer iter.Close()
	var b strings.Builder
	for range limit {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		commit, err := iter.Next()
		if err != nil {
			break
		}
		writeCommitSummary(&b, commit)
	}
	if b.Len() == 0 {
		return "no commits recorded", nil
	}
	return clip(b.String(), gitMaxOutput), nil
}

// resolveCommitObject accepts a full object name or a unique 7-40 hex prefix.
// LoopMemory stores full hashes, while its compact briefs show short prefixes.
func resolveCommitObject(ctx context.Context, repo *git.Repository, value string) (*object.Commit, error) {
	value = pathutil.NormalizeCommitSHA(value)
	if value == "" {
		return nil, fmt.Errorf("commit must be a 7 to 40 character hex object prefix")
	}
	if pathutil.IsFullCommitSHA(value) {
		return repo.CommitObject(plumbing.NewHash(value))
	}
	iter, err := repo.CommitObjects()
	if err != nil {
		return nil, fmt.Errorf("commits: %w", err)
	}
	defer iter.Close()
	var match plumbing.Hash
	matches := 0
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		commit, err := iter.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("iterate commits: %w", err)
		}
		if strings.HasPrefix(commit.Hash.String(), value) {
			match = commit.Hash
			matches++
			if matches > 1 {
				return nil, fmt.Errorf("commit prefix %s is ambiguous", value)
			}
		}
	}
	if matches == 0 {
		return nil, fmt.Errorf("commit %s: %w", value, plumbing.ErrObjectNotFound)
	}
	return repo.CommitObject(match)
}

const maxReplaySourceBytes = 2 << 20

// commitFilesInLoop loads the source changes from a loop's baseline commit to
// the requested commit so the editor can replay a verified winning stack
// without retyping every file or overwriting unrelated baseline files. It
// returns the resolved full commit hash and sorted changes.
func (g *gitRecorder) commitFilesInLoop(ctx context.Context, root sourceRoot, loopID, commit string) (string, []CommitFile, error) {
	if err := ctx.Err(); err != nil {
		return "", nil, err
	}
	var repo *git.Repository
	var err error
	loopID = strings.TrimSpace(loopID)
	if loopID == "" {
		repo, err = git.PlainOpen(g.workTree(root))
		if err != nil {
			return "", nil, fmt.Errorf("open git %s: %w", root.Name, err)
		}
	} else {
		dir := filepath.Join(filepath.Dir(g.baseDir), sanitizeName(loopID), root.Name)
		repo, err = git.PlainOpen(dir)
		if err != nil {
			return "", nil, fmt.Errorf("commit %s belongs to loop %s, whose %s git tree is unavailable", commit, loopID, root.Name)
		}
	}
	objectCommit, err := resolveCommitObject(ctx, repo, commit)
	if err != nil {
		if loopID == "" && errors.Is(err, plumbing.ErrObjectNotFound) {
			repo, objectCommit, err = g.findHistoricalCommit(ctx, root, commit)
		}
		if err != nil {
			return "", nil, fmt.Errorf("commit %s: %w", commit, err)
		}
	}
	targetFiles, err := g.commitFiles(repo, objectCommit.Hash)
	if err != nil {
		return "", nil, err
	}
	rootCommit := objectCommit
	for rootCommit.NumParents() > 0 {
		parent, navErr := rootCommit.Parent(0)
		if navErr != nil {
			return "", nil, fmt.Errorf("parent of %s: %w", rootCommit.Hash, navErr)
		}
		rootCommit = parent
	}
	baseFiles, err := g.commitFiles(repo, rootCommit.Hash)
	if err != nil {
		return "", nil, err
	}
	names := make([]string, 0, len(targetFiles)+len(baseFiles))
	seen := make(map[string]struct{}, len(targetFiles))
	for name := range targetFiles {
		names = append(names, name)
		seen[name] = struct{}{}
	}
	for name := range baseFiles {
		if _, ok := seen[name]; !ok {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	out := make([]CommitFile, 0, len(names))
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return "", nil, err
		}
		rel := sourceRelPath(name)
		if rel == "" || strings.HasPrefix(rel, "../") || filepath.IsAbs(rel) || !pathutil.SourceTreeFile(rel) {
			continue
		}
		file, inTarget := targetFiles[name]
		base, inBase := baseFiles[name]
		if inTarget && inBase && base.Hash == file.Hash && base.Mode == file.Mode {
			continue
		}
		if !inTarget {
			out = append(out, CommitFile{File: rel, Deleted: true})
			continue
		}
		blob, err := repo.BlobObject(file.Hash)
		if err != nil {
			return "", nil, fmt.Errorf("blob %s: %w", name, err)
		}
		if blob.Size > maxReplaySourceBytes {
			return "", nil, fmt.Errorf("%s exceeds the %d byte replay bound", rel, maxReplaySourceBytes)
		}
		reader, err := blob.Reader()
		if err != nil {
			return "", nil, fmt.Errorf("read %s: %w", name, err)
		}
		data, readErr := io.ReadAll(io.LimitReader(reader, maxReplaySourceBytes+1))
		_ = reader.Close()
		if readErr != nil {
			return "", nil, fmt.Errorf("read %s: %w", name, readErr)
		}
		if len(data) > maxReplaySourceBytes {
			return "", nil, fmt.Errorf("%s exceeds the %d byte replay bound", rel, maxReplaySourceBytes)
		}
		out = append(out, CommitFile{File: rel, Content: string(data)})
	}
	return objectCommit.Hash.String(), out, nil
}

// findHistoricalCommit resolves a commit stored in another loop's shadow
// repository. Loop memory keeps commit pointers across loops, while each
// fresh loop has its own repository; historical commits remain in timestamps
// loop directories under storeRoot/git.
func (g *gitRecorder) findHistoricalCommit(ctx context.Context, root sourceRoot, value string) (*git.Repository, *object.Commit, error) {
	patterns := filepath.Join(filepath.Dir(g.baseDir), "*", root.Name)
	dirs, err := filepath.Glob(patterns)
	if err != nil {
		return nil, nil, fmt.Errorf("glob loop git repositories: %w", err)
	}
	current := g.workTree(root)
	var (
		foundRepo   *git.Repository
		foundCommit *object.Commit
	)
	for _, dir := range dirs {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		if filepath.Clean(dir) == filepath.Clean(current) {
			continue
		}
		repo, err := git.PlainOpen(dir)
		if err != nil {
			continue
		}
		commit, err := resolveCommitObject(ctx, repo, value)
		if errors.Is(err, plumbing.ErrObjectNotFound) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if foundCommit != nil && foundCommit.Hash != commit.Hash {
			return nil, nil, fmt.Errorf("commit prefix %s is ambiguous across loop histories", value)
		}
		foundRepo, foundCommit = repo, commit
	}
	if foundCommit == nil {
		return nil, nil, fmt.Errorf("commit %s: %w", value, plumbing.ErrObjectNotFound)
	}
	return foundRepo, foundCommit, nil
}

func (g *gitRecorder) showCommit(ctx context.Context, repo *git.Repository, objectCommit *object.Commit) (string, error) {
	var b strings.Builder
	writeCommitSummary(&b, objectCommit)
	if objectCommit.NumParents() > 0 {
		parent, parentErr := objectCommit.Parent(0)
		if parentErr != nil {
			return "", fmt.Errorf("parent of %s: %w", objectCommit.Hash, parentErr)
		}
		patch, patchErr := parent.PatchContext(ctx, objectCommit)
		if patchErr != nil {
			return "", fmt.Errorf("diff %s: %w", objectCommit.Hash, patchErr)
		}
		if text := patch.String(); text != "" {
			b.WriteByte('\n')
			b.WriteString(text)
		}
	}
	return clip(b.String(), gitMaxOutput), nil
}

// ShowInLoop reads a commit from the named loop's shadow repository, so a
// LoopMemory reference never accidentally resolves against the live loop tree.
func (g *gitRecorder) ShowInLoop(ctx context.Context, root sourceRoot, loopID, commit string) (string, error) {
	loopID = strings.TrimSpace(loopID)
	if loopID == "" {
		return g.Show(ctx, root, commit)
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	dir := filepath.Join(filepath.Dir(g.baseDir), sanitizeName(loopID), root.Name)
	repo, err := git.PlainOpen(dir)
	if err != nil {
		return "", fmt.Errorf("commit %s belongs to loop %s, whose %s git tree is unavailable", commit, loopID, root.Name)
	}
	objectCommit, err := resolveCommitObject(ctx, repo, commit)
	if err != nil {
		return "", fmt.Errorf("loop %s: commit %s: %w", loopID, commit, err)
	}
	return g.showCommit(ctx, repo, objectCommit)
}

// Show returns one commit's message, changed-file stats, and unified diff.
func (g *gitRecorder) Show(ctx context.Context, root sourceRoot, commit string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	repo, err := git.PlainOpen(g.workTree(root))
	if err != nil {
		return "", fmt.Errorf("open git %s: %w", root.Name, err)
	}
	objectCommit, err := resolveCommitObject(ctx, repo, commit)
	if errors.Is(err, plumbing.ErrObjectNotFound) {
		repo, objectCommit, err = g.findHistoricalCommit(ctx, root, commit)
	}
	if err != nil {
		return "", fmt.Errorf("commit %s: %w", commit, err)
	}
	return g.showCommit(ctx, repo, objectCommit)
}

func writeCommitSummary(b *strings.Builder, commit *object.Commit) {
	subject := strings.TrimSpace(strings.SplitN(commit.Message, "\n", 2)[0])
	fmt.Fprintf(b, "%s %s\n", commit.Hash.String(), subject)
	stats, err := commit.Stats()
	if err != nil {
		return
	}
	for _, stat := range stats {
		fmt.Fprintf(b, "  %s (+%d -%d)\n", stat.Name, stat.Addition, stat.Deletion)
	}
}

func (g *gitRecorder) rootByName(name string) (sourceRoot, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, root := range g.roots {
		if root.Name == name {
			return root, nil
		}
	}
	names := make([]string, 0, len(g.roots))
	for _, root := range g.roots {
		names = append(names, root.Name)
	}
	return sourceRoot{}, fmt.Errorf("root %q is not versioned; available: %s", name, strings.Join(names, ", "))
}

func (g *gitRecorder) log(class logging.Class, format string, args ...any) {
	if g.logf != nil {
		g.logf(class, format, args...)
	}
}

// syncSourceTree replaces the shadow work tree contents (except .git) with a
// copy of the current source files.
func syncSourceTree(sourceDir, destDir string) error {
	entries, err := os.ReadDir(destDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() == ".git" {
			continue
		}
		if err := os.RemoveAll(filepath.Join(destDir, entry.Name())); err != nil {
			return err
		}
	}
	files, err := collectSourceFiles(sourceDir)
	if err != nil {
		return err
	}
	for _, rel := range files {
		src := filepath.Join(sourceDir, filepath.FromSlash(rel))
		dst := filepath.Join(destDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		data, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		info, err := os.Stat(src)
		if err != nil {
			return err
		}
		if err := os.WriteFile(dst, data, info.Mode().Perm()); err != nil {
			return err
		}
	}
	return nil
}

// collectSourceFiles lists the files walkSourceFiles would hash.
func collectSourceFiles(dir string) ([]string, error) {
	var files []string
	err := walkSourceFiles(dir, func(rel, _ string) error {
		files = append(files, rel)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	return files, nil
}

// gitHistoryTool exposes the commit record to the workers. It is read-only and
// accepts only a versioned root, a row limit, and an object name.

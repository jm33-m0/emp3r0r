package gitstore

import (
	"context"

	"github.com/go-git/go-git/v5/plumbing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/pathutil"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

var clip = analysis.Clip

func sanitizeName(name string) string { return pathutil.SanitizeName(name) }
func shortSHA(sha string) string      { return pathutil.ShortSHA(sha) }
func walkSourceFiles(dir string, visit func(rel, path string) error) error {
	return pathutil.WalkSourceFiles(dir, visit)
}
func sourceRelPath(name string) string { return pathutil.SourceRelPath(name) }

const ChampionBranch = championBranch

func TraitBranch(slug string) plumbing.ReferenceName { return traitBranch(slug) }
func TraitCommitMessage(slug, name string) string {
	return traitCommitMessage(slug, name)
}

type sourceRoot = model.SourceRoot
type (
	ComposedTrait = composedTrait
	TraitConflict = traitConflict
)

// CommitFile is one source file from a recorded commit tree, read for replay
// into the live source root.
type CommitFile struct {
	File    string
	Content string
	Deleted bool
}

// Recorder is the public handle for the shadow source repository.
type Recorder struct {
	inner *gitRecorder
}

func NewRecorder(storeRoot, baseLoopID string, roots []model.SourceRoot, logf func(logging.Class, string, ...any)) (*Recorder, error) {
	rec, err := newGitRecorder(storeRoot, baseLoopID, roots, logf)
	if err != nil {
		return nil, err
	}
	return &Recorder{inner: rec}, nil
}

func (r *Recorder) BaseDir() string                       { return r.inner.baseDir }
func (r *Recorder) WorkTree(root model.SourceRoot) string { return r.inner.workTree(root) }
func (r *Recorder) RootByName(name string) (model.SourceRoot, error) {
	return r.inner.rootByName(name)
}

func (r *Recorder) ResolveCommit(root model.SourceRoot, ref string) (plumbing.Hash, error) {
	return r.inner.resolveCommit(root, ref)
}
func (r *Recorder) Init(ctx context.Context) error { return r.inner.Init(ctx) }
func (r *Recorder) Commit(ctx context.Context, root model.SourceRoot, message string) (string, error) {
	return r.inner.Commit(ctx, root, message)
}

func (r *Recorder) CommitAll(ctx context.Context, message string) (map[string]string, error) {
	return r.inner.CommitAll(ctx, message)
}

func (r *Recorder) Log(ctx context.Context, root model.SourceRoot, limit int) (string, error) {
	return r.inner.Log(ctx, root, limit)
}

func (r *Recorder) Show(ctx context.Context, root model.SourceRoot, commit string) (string, error) {
	return r.inner.Show(ctx, root, commit)
}

func (r *Recorder) ShowInLoop(ctx context.Context, root model.SourceRoot, loopID, commit string) (string, error) {
	return r.inner.ShowInLoop(ctx, root, loopID, commit)
}

func (r *Recorder) CommitFilesInLoop(ctx context.Context, root model.SourceRoot, loopID, commit string) (string, []CommitFile, error) {
	return r.inner.commitFilesInLoop(ctx, root, loopID, commit)
}

func (r *Recorder) CommitTrait(ctx context.Context, root model.SourceRoot, branch, dir, base, message string, declaredFiles []string) (string, error) {
	return r.inner.CommitTrait(ctx, root, branch, dir, base, message, declaredFiles)
}

func (r *Recorder) CommitOnBase(ctx context.Context, root model.SourceRoot, dir, base, message string, allowEmpty bool) (string, bool, error) {
	return r.inner.CommitOnBase(ctx, root, dir, base, message, allowEmpty)
}

func (r *Recorder) CommitComposition(ctx context.Context, root model.SourceRoot, dir, message string, parents []string) (string, error) {
	return r.inner.CommitComposition(ctx, root, dir, message, parents)
}

func (r *Recorder) MoveRef(root model.SourceRoot, ref, commit string) error {
	return r.inner.MoveRef(root, ref, commit)
}

func (r *Recorder) DeleteRef(root model.SourceRoot, ref string) error {
	return r.inner.DeleteRef(root, ref)
}

func (r *Recorder) TagRound(root model.SourceRoot, round int, commit string) error {
	return r.inner.TagRound(root, round, commit)
}

func (r *Recorder) MaterializeCommit(ctx context.Context, root model.SourceRoot, commit, dir string) error {
	return r.inner.MaterializeCommit(ctx, root, commit, dir)
}

func (r *Recorder) ComposeCandidate(ctx context.Context, root model.SourceRoot, base string, traits []ComposedTrait, dir string) ([]TraitConflict, error) {
	return r.inner.ComposeCandidate(ctx, root, base, traits, dir)
}

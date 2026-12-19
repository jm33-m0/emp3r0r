package rounds

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/gitstore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/pathutil"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/sourcetree"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/telemetry"
)

// Trait extraction: the editor edits the live tree once, declares which files
// belong to which trait, and the host records each trait as its own commit off
// the champion. Candidates are then built from compositions of those commits,
// never from the live tree, so an uncommitted edit cannot leak into a build.

// TraitSpec is one technique the editor claims, with the files it owns.
type TraitSpec struct {
	Name        string   `json:"name"`
	Kind        string   `json:"kind"`
	Files       []string `json:"files"`
	EffectClass string   `json:"effect_class"`
	Requires    []string `json:"requires"`
	Note        string   `json:"note"`
}

// LoopWorkDir is the scratch root for a loop's trait, candidate, and champion
// worktrees.
func LoopWorkDir(storeRoot, loopID string, parts ...string) string {
	return filepath.Join(append([]string{storeRoot, "worktrees", pathutil.SanitizeName(loopID)}, parts...)...)
}

// TraitExtraction commits the live tree's edits as one trait per declaration.
type TraitExtraction struct {
	Rec       *gitstore.Recorder
	Root      model.SourceRoot
	Store     *telemetry.TelemetryDB
	LoopID    string
	Round     int
	BaseSHA   string
	LiveDir   string
	StoreRoot string
	// buildOptions is the active option set the next build will pass as
	// explicit flags; a trait edit to a matching module default is shadowed.
	BuildOptions map[string]string
	// rootHint names another writable source root that holds rel, so the
	// error for an unmeasurable trait says where its file actually lives.
	RootHint func(rel string) string
}

// ValidateTraitSpecs checks that the declared traits are distinct, scoped, and
// disjoint: two traits that edit the same file cannot be composed or reverted
// independently.
func ValidateTraitSpecs(specs []TraitSpec) error {
	if len(specs) == 0 {
		return fmt.Errorf("a round needs at least one trait")
	}
	if len(specs) > model.MaxTraitsPerCandidate {
		return fmt.Errorf("%d traits exceeds the per-round limit of %d", len(specs), model.MaxTraitsPerCandidate)
	}
	names := map[string]struct{}{}
	owners := map[string]string{}
	for _, spec := range specs {
		name := strings.TrimSpace(spec.Name)
		if !sourcetree.SourceRootName.MatchString(name) {
			return fmt.Errorf("trait name %q must be a short lowercase slug", spec.Name)
		}
		if _, dup := names[name]; dup {
			return fmt.Errorf("trait %q is declared twice", name)
		}
		names[name] = struct{}{}
		switch spec.Kind {
		case "", model.TraitKindSourcePatch:
		default:
			return fmt.Errorf("trait %q has kind %q; only %s traits are implemented", name, spec.Kind, model.TraitKindSourcePatch)
		}
		switch spec.EffectClass {
		case "", model.TraitEffectDetection, model.TraitEffectHygiene:
		default:
			return fmt.Errorf("trait %q has unknown effect class %q", name, spec.EffectClass)
		}
		if len(spec.Files) == 0 {
			return fmt.Errorf("trait %q declares no files; a trait must name the files it owns", name)
		}
		if len(spec.Files) > model.MaxTraitFiles {
			return fmt.Errorf("trait %q declares %d files; the maximum is %d", name, len(spec.Files), model.MaxTraitFiles)
		}
		if len(spec.Note) > model.MaxTraitNote {
			return fmt.Errorf("trait %q note is %d bytes; the maximum is %d", name, len(spec.Note), model.MaxTraitNote)
		}
		for _, file := range spec.Files {
			rel := pathutil.SourceRelPath(file)
			if rel == "" || strings.HasPrefix(rel, "../") || filepath.IsAbs(rel) {
				return fmt.Errorf("trait %q declares unsafe path %q", name, file)
			}
			if len(rel) > model.MaxSourcePath {
				return fmt.Errorf("trait %q path is %d bytes; the maximum is %d", name, len(rel), model.MaxSourcePath)
			}
			if owner, taken := owners[rel]; taken {
				return fmt.Errorf("file %s is declared by both %q and %q; each file belongs to one trait", rel, owner, name)
			}
			owners[rel] = name
		}
	}
	for _, spec := range specs {
		name := strings.TrimSpace(spec.Name)
		for _, required := range spec.Requires {
			required = strings.TrimSpace(required)
			if required == name {
				return fmt.Errorf("trait %q requires itself", name)
			}
			if _, ok := names[required]; !ok {
				return fmt.Errorf("trait %q requires %q, which is not declared in this round", name, required)
			}
		}
	}
	return nil
}

// extract commits one trait per spec. It requires every file the live tree
// changed to be declared by exactly one trait, so the round's source is fully
// accounted for.
func (x TraitExtraction) Extract(ctx context.Context, specs []TraitSpec) ([]model.Trait, error) {
	if err := ValidateTraitSpecs(specs); err != nil {
		return nil, err
	}
	if x.Rec == nil {
		return nil, fmt.Errorf("trait extraction needs source versioning")
	}
	if x.Store == nil {
		return nil, fmt.Errorf("trait extraction needs a telemetry store")
	}
	changed, err := x.declaredChangedFiles(ctx, specs)
	if err != nil {
		return nil, err
	}
	if err := x.ensureTraitsOwnChanges(specs, changed); err != nil {
		return nil, err
	}
	if err := x.CheckShadowedBuildOptions(); err != nil {
		return nil, err
	}
	traits := make([]model.Trait, 0, len(specs))
	for _, spec := range specs {
		trait, err := x.extractTrait(ctx, spec)
		if err != nil {
			return nil, err
		}
		traits = append(traits, trait)
	}
	return traits, nil
}

// DeclaredChangedFiles returns the files modified in the live tree that are
// declared by specs.
func (x TraitExtraction) DeclaredChangedFiles(ctx context.Context, specs []TraitSpec) ([]string, error) {
	return x.declaredChangedFiles(ctx, specs)
}

func (x TraitExtraction) declaredChangedFiles(ctx context.Context, specs []TraitSpec) ([]string, error) {
	baseline := LoopWorkDir(x.StoreRoot, x.LoopID, "baseline")
	if err := x.Rec.MaterializeCommit(ctx, x.Root, x.BaseSHA, baseline); err != nil {
		return nil, err
	}
	changed, err := changedSourceFiles(baseline, x.LiveDir)
	if err != nil {
		return nil, err
	}
	declared := declaredTraitFileOwners(specs)
	var undeclared []string
	for _, file := range changed {
		if _, ok := declared[file]; !ok {
			undeclared = append(undeclared, file)
		}
	}
	if len(undeclared) > 0 {
		slices.Sort(undeclared)
		return nil, fmt.Errorf("live edits are not assigned to a trait: %s", strings.Join(undeclared, ", "))
	}
	return changed, nil
}

func declaredTraitFileOwners(specs []TraitSpec) map[string]string {
	declared := make(map[string]string, len(specs))
	for _, spec := range specs {
		for _, file := range spec.Files {
			declared[pathutil.SourceRelPath(file)] = spec.Name
		}
	}
	return declared
}

func (x TraitExtraction) ensureTraitsOwnChanges(specs []TraitSpec, changed []string) error {
	changedSet := make(map[string]struct{}, len(changed))
	for _, file := range changed {
		changedSet[file] = struct{}{}
	}
	for _, spec := range specs {
		if traitSpecOwnsChanged(spec, changedSet) {
			continue
		}
		hint := x.traitRootHint(spec)
		return fmt.Errorf("trait %q owns no changed file of this round; its file list (%s) matches no edit in the %s module%s",
			strings.TrimSpace(spec.Name), strings.Join(spec.Files, ", "), x.Root.Name, hint)
	}
	return nil
}

func traitSpecOwnsChanged(spec TraitSpec, changed map[string]struct{}) bool {
	for _, file := range spec.Files {
		if _, ok := changed[pathutil.SourceRelPath(file)]; ok {
			return true
		}
	}
	return false
}

// CheckShadowedBuildOptions rejects a trait whose edit changes a module
// default that the active BuildOptions still pass explicitly. Without this, a
// trait that sets config.json/build.sh smw=off builds with the host's
// --smw on and is recorded as a neutral test of a change that never applied.
func (x TraitExtraction) CheckShadowedBuildOptions() error {
	if len(x.BuildOptions) == 0 {
		return nil
	}
	baseline := LoopWorkDir(x.StoreRoot, x.LoopID, "baseline")
	before, errBeforeOpts := evolvecore.ModuleOptions(baseline, x.Root.Name)
	after, errAfterOpts := evolvecore.ModuleOptions(x.LiveDir, x.Root.Name)
	if errBeforeOpts == nil && errAfterOpts == nil {
		for name, active := range x.BuildOptions {
			key := strings.ToLower(strings.TrimSpace(name))
			active = strings.TrimSpace(active)
			if active == "" {
				continue
			}
			oldOpt, newOpt := before[key], after[key]
			if oldOpt == nil || newOpt == nil {
				continue
			}
			oldDefault := strings.TrimSpace(oldOpt.Val)
			newDefault := strings.TrimSpace(newOpt.Val)
			if strings.EqualFold(oldDefault, newDefault) || strings.EqualFold(newDefault, active) {
				continue
			}
			return fmt.Errorf("trait edits config.json default for %s to %q while the active build option passes %s=%q and shadows it; leave module option defaults unchanged or set %s=%q with BuildOptions", key, newDefault, key, active, key, newDefault)
		}
	}
	beforeScript, errBefore := os.ReadFile(filepath.Join(baseline, "build.sh"))
	afterScript, errAfter := os.ReadFile(filepath.Join(x.LiveDir, "build.sh"))
	if errBefore != nil || errAfter != nil || string(beforeScript) == string(afterScript) {
		return nil
	}
	for name, active := range x.BuildOptions {
		key := strings.ToLower(strings.TrimSpace(name))
		active = strings.TrimSpace(active)
		if active == "" || key == "shellcode" || key == "output" || key == "arch" {
			continue
		}
		varName := strings.ToUpper(strings.ReplaceAll(key, "-", "_"))
		oldDefault, oldOK := shellDefaultValue(beforeScript, varName)
		newDefault, newOK := shellDefaultValue(afterScript, varName)
		if !oldOK || !newOK || strings.EqualFold(oldDefault, newDefault) || strings.EqualFold(newDefault, active) {
			continue
		}
		return fmt.Errorf("trait edits build.sh default for %s to %q while the active build option passes %s=%q and shadows it; leave module option defaults unchanged or set %s=%q with BuildOptions", key, newDefault, key, active, key, newDefault)
	}
	return nil
}

func shellDefaultValue(script []byte, name string) (string, bool) {
	prefix := name + "="
	for _, rawLine := range strings.Split(string(script), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "export ") || strings.HasPrefix(line, "export\t") {
			line = strings.TrimSpace(line[len("export"):])
		}
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		rawVal := strings.TrimSpace(strings.TrimPrefix(line, prefix))
		value := stripShellComment(rawVal)
		value = strings.Trim(value, `"'`)
		if strings.HasPrefix(value, "$") && !strings.HasPrefix(value, "${") {
			continue
		}
		if expanded, ok := parseShellDefaultExpansion(value, name); ok {
			value = expanded
		}
		return value, true
	}
	return "", false
}

func stripShellComment(value string) string {
	var quote byte
	escaped := false
	for i := 0; i < len(value); i++ {
		ch := value[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' && quote != '\'' {
			escaped = true
			continue
		}
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			continue
		}
		if ch == '#' && (i == 0 || value[i-1] == ' ' || value[i-1] == '\t') {
			return strings.TrimSpace(value[:i])
		}
	}
	return strings.TrimSpace(value)
}

func parseShellDefaultExpansion(value, name string) (string, bool) {
	if !strings.HasPrefix(value, "${") || !strings.HasSuffix(value, "}") {
		return "", false
	}
	inner := value[2 : len(value)-1]
	if !strings.HasPrefix(inner, name) {
		return "", false
	}
	rest := inner[len(name):]
	for _, op := range []string{":-", "-", ":=", "="} {
		if strings.HasPrefix(rest, op) {
			return strings.Trim(strings.TrimSpace(rest[len(op):]), `"'`), true
		}
	}
	return "", false
}

func (x TraitExtraction) traitRootHint(spec TraitSpec) string {
	if x.RootHint == nil {
		return ""
	}
	for _, file := range spec.Files {
		rel := pathutil.SourceRelPath(file)
		if name := x.RootHint(rel); name != "" {
			return fmt.Sprintf("; %s lives in the %s source root, which a round cannot compose", rel, name)
		}
	}
	return ""
}

func (x TraitExtraction) extractTrait(ctx context.Context, spec TraitSpec) (model.Trait, error) {
	name := strings.TrimSpace(spec.Name)
	if existing, ok, err := x.Store.TraitByName(ctx, x.LoopID, name); err != nil {
		return model.Trait{}, err
	} else if ok && existing.Round != x.Round && existing.Status == model.TraitStatusAccepted {
		// An accepted trait is part of the retained champion. A new
		// technique needs a new name; a dropped or neutral trait may be
		// re-declared because its source was never merged.
		return model.Trait{}, fmt.Errorf("trait %q is part of the retained champion; pick a new name", name)
	}
	dir := LoopWorkDir(x.StoreRoot, x.LoopID, "traits", name, x.Root.Name)
	if err := x.Rec.MaterializeCommit(ctx, x.Root, x.BaseSHA, dir); err != nil {
		return model.Trait{}, err
	}
	if err := copyDeclaredFiles(x.LiveDir, dir, name, spec.Files); err != nil {
		return model.Trait{}, err
	}
	kind := spec.Kind
	if kind == "" {
		kind = model.TraitKindSourcePatch
	}
	commit, err := x.Rec.CommitTrait(ctx, x.Root, gitstore.TraitBranch(name).String(), dir, x.BaseSHA,
		gitstore.TraitCommitMessage(name, spec.Note), spec.Files)
	if err != nil {
		return model.Trait{}, fmt.Errorf("commit trait %s: %w", name, err)
	}
	effect := spec.EffectClass
	if effect == "" {
		effect = model.TraitEffectDetection
	}
	trait := model.Trait{
		LoopID:      x.LoopID,
		Name:        name,
		Kind:        kind,
		Module:      x.Root.Name,
		Files:       cleanTraitFiles(spec.Files),
		EffectClass: effect,
		Status:      model.TraitStatusCommitted,
		Note:        model.ClipUTF8(spec.Note, 300),
		Round:       x.Round,
		BaseCommit:  x.BaseSHA,
		CommitSHA:   commit,
		Branch:      gitstore.TraitBranch(name).String(),
	}
	id, err := x.Store.SaveTrait(ctx, trait)
	if err != nil {
		return model.Trait{}, err
	}
	trait.ID = id
	return trait, nil
}

// copyDeclaredFiles copies one trait's files from the live tree into its
// worktree. A declared file missing from the live tree is a deletion.
func copyDeclaredFiles(liveDir, traitDir, name string, files []string) error {
	for _, file := range files {
		rel := pathutil.SourceRelPath(file)
		source := filepath.Join(liveDir, filepath.FromSlash(rel))
		target := filepath.Join(traitDir, filepath.FromSlash(rel))
		if _, err := os.Stat(source); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("trait %s: stat %s: %w", name, rel, err)
			}
			if err := os.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("trait %s: remove %s: %w", name, rel, err)
			}
			continue
		}
		if err := sourcetree.CopySourceFile(source, target); err != nil {
			return fmt.Errorf("trait %s: copy %s: %w", name, rel, err)
		}
	}
	return nil
}

// TraitByName finds one extracted trait by name.
func TraitByName(traits []model.Trait, name string) (model.Trait, bool) {
	for _, trait := range traits {
		if trait.Name == name {
			return trait, true
		}
	}
	return model.Trait{}, false
}

// PlanRoundCandidates proposes every single trait and every pair. Single
// traits expose an effect on their own; pairs expose an effect that only
// appears when techniques are combined.
func PlanRoundCandidates(traits []model.Trait) []evolvecore.PlannedCandidate {
	var planned []evolvecore.PlannedCandidate
	for _, trait := range traits {
		planned = append(planned, evolvecore.PlannedCandidate{Name: trait.Name, Traits: []string{trait.Name}})
	}
	for i := 0; i < len(traits); i++ {
		for j := i + 1; j < len(traits); j++ {
			planned = append(planned, evolvecore.PlannedCandidate{
				Name:   traits[i].Name + "+" + traits[j].Name,
				Traits: []string{traits[i].Name, traits[j].Name},
			})
		}
	}
	return planned
}

func cleanTraitFiles(files []string) []string {
	out := make([]string, 0, len(files))
	for _, file := range files {
		if rel := pathutil.SourceRelPath(file); rel != "" {
			out = append(out, rel)
		}
	}
	return out
}

// changedSourceFiles lists files that differ between two trees, including
// deletions. Only files WalkSourceFiles considers source are compared.
func changedSourceFiles(baseDir, liveDir string) ([]string, error) {
	before := map[string]string{}
	err := pathutil.WalkSourceFiles(baseDir, func(rel, path string) error {
		digest, err := model.FileDigest(path)
		if err != nil {
			return fmt.Errorf("digest %s: %w", path, err)
		}
		before[rel] = digest
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("hash base tree: %w", err)
	}
	var changed []string
	err = pathutil.WalkSourceFiles(liveDir, func(rel, path string) error {
		digest, err := model.FileDigest(path)
		if err != nil {
			return fmt.Errorf("digest %s: %w", path, err)
		}
		if prior, ok := before[rel]; !ok || prior != digest {
			changed = append(changed, rel)
		}
		delete(before, rel)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("hash live tree: %w", err)
	}
	for rel := range before {
		changed = append(changed, rel)
	}
	slices.Sort(changed)
	return changed, nil
}

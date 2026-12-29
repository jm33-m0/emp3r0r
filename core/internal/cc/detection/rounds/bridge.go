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
	Rec  *gitstore.Recorder
	Root model.SourceRoot
	// Roots lists every writable source root this round may extract traits from
	// (including Root). When empty, extraction operates on Root alone.
	Roots []model.SourceRoot
	// BaseSHAs maps each writable source root name to its retained champion commit.
	BaseSHAs  map[string]string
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

type resolvedTraitSpec struct {
	spec    TraitSpec
	root    model.SourceRoot
	baseSHA string
	files   []string
}

func (x TraitExtraction) effectiveRoots() []model.SourceRoot {
	primary := x.Root
	if strings.TrimSpace(x.LiveDir) != "" {
		primary.Dir = x.LiveDir
	}
	if len(x.Roots) == 0 {
		return []model.SourceRoot{primary}
	}
	out := make([]model.SourceRoot, 0, len(x.Roots)+1)
	seen := map[string]bool{}
	if strings.TrimSpace(primary.Name) != "" {
		out = append(out, primary)
		seen[primary.Name] = true
	}
	for _, root := range x.Roots {
		if !root.Writable || strings.TrimSpace(root.Name) == "" || seen[root.Name] {
			continue
		}
		if root.Name == x.Root.Name && strings.TrimSpace(x.LiveDir) != "" {
			root.Dir = x.LiveDir
		}
		out = append(out, root)
		seen[root.Name] = true
	}
	if len(out) == 0 {
		return []model.SourceRoot{primary}
	}
	return out
}

func (x TraitExtraction) rootBaseSHA(root model.SourceRoot) (string, error) {
	if sha := strings.TrimSpace(x.BaseSHAs[root.Name]); sha != "" {
		return sha, nil
	}
	if root.Name == x.Root.Name && strings.TrimSpace(x.BaseSHA) != "" {
		return strings.TrimSpace(x.BaseSHA), nil
	}
	if x.Rec == nil {
		return "", fmt.Errorf("base commit unavailable for %s", root.Name)
	}
	if hash, err := x.Rec.ResolveCommit(root, gitstore.ChampionBranch); err == nil {
		return hash.String(), nil
	}
	hash, err := x.Rec.ResolveCommit(root, "HEAD")
	if err != nil {
		return "", fmt.Errorf("resolve base commit for %s: %w", root.Name, err)
	}
	return hash.String(), nil
}

func (x TraitExtraction) rootBaselineDir(root model.SourceRoot) string {
	if root.Name == x.Root.Name {
		return LoopWorkDir(x.StoreRoot, x.LoopID, "baseline")
	}
	return LoopWorkDir(x.StoreRoot, x.LoopID, "baseline-roots", root.Name)
}

func (x TraitExtraction) changedFilesByRoot(ctx context.Context, roots []model.SourceRoot) (map[string][]string, map[string]map[string]struct{}, map[string]string, error) {
	changedMap := make(map[string][]string, len(roots))
	changedSets := make(map[string]map[string]struct{}, len(roots))
	bases := make(map[string]string, len(roots))
	for _, root := range roots {
		baseSHA, err := x.rootBaseSHA(root)
		if err != nil {
			if root.Name == x.Root.Name {
				return nil, nil, nil, err
			}
			continue
		}
		bases[root.Name] = baseSHA
		baseline := x.rootBaselineDir(root)
		if err := x.Rec.MaterializeCommit(ctx, root, baseSHA, baseline); err != nil {
			return nil, nil, nil, err
		}
		changed, err := changedSourceFiles(baseline, root.Dir)
		if err != nil {
			return nil, nil, nil, err
		}
		changedMap[root.Name] = changed
		set := make(map[string]struct{}, len(changed))
		for _, f := range changed {
			set[f] = struct{}{}
		}
		changedSets[root.Name] = set
	}
	return changedMap, changedSets, bases, nil
}

func (x TraitExtraction) resolveTraitFile(raw string, roots []model.SourceRoot, changedSets map[string]map[string]struct{}) (model.SourceRoot, string, error) {
	rel := pathutil.SourceRelPath(raw)
	if len(roots) <= 1 {
		return roots[0], rel, nil
	}
	if prefix, rest, ok := strings.Cut(rel, "/"); ok && rest != "" {
		for _, root := range roots {
			if strings.EqualFold(prefix, root.Name) {
				if _, primaryChanged := changedSets[x.Root.Name][rel]; !primaryChanged || root.Name == x.Root.Name {
					return root, rest, nil
				}
			}
		}
	}
	var changedMatches []model.SourceRoot
	for _, root := range roots {
		if _, ok := changedSets[root.Name][rel]; ok {
			changedMatches = append(changedMatches, root)
		}
	}
	if len(changedMatches) == 1 {
		return changedMatches[0], rel, nil
	}
	if len(changedMatches) > 1 {
		names := make([]string, 0, len(changedMatches))
		for _, root := range changedMatches {
			names = append(names, root.Name)
		}
		return model.SourceRoot{}, "", fmt.Errorf("file %q changed in multiple source roots (%s); pass the exact absolute path or prefix with the root name (e.g. %s/%s)",
			rel, strings.Join(names, ", "), changedMatches[0].Name, rel)
	}
	if _, err := os.Stat(filepath.Join(roots[0].Dir, filepath.FromSlash(rel))); err == nil {
		return roots[0], rel, nil
	}
	for _, root := range roots[1:] {
		if _, err := os.Stat(filepath.Join(root.Dir, filepath.FromSlash(rel))); err == nil {
			return root, rel, nil
		}
	}
	return roots[0], rel, nil
}

func (x TraitExtraction) prepareResolvedTraits(ctx context.Context, specs []TraitSpec) ([]resolvedTraitSpec, error) {
	if err := ValidateTraitSpecs(specs); err != nil {
		return nil, err
	}
	if x.Rec == nil {
		return nil, fmt.Errorf("trait extraction needs source versioning")
	}
	roots := x.effectiveRoots()
	changedMap, changedSets, bases, err := x.changedFilesByRoot(ctx, roots)
	if err != nil {
		return nil, err
	}
	resolved := make([]resolvedTraitSpec, 0, len(specs))
	declaredByRoot := make(map[string]map[string]string, len(roots))
	for _, spec := range specs {
		name := strings.TrimSpace(spec.Name)
		var (
			traitRoot model.SourceRoot
			hasRoot   bool
			relFiles  = make([]string, 0, len(spec.Files))
		)
		for _, file := range spec.Files {
			root, rel, err := x.resolveTraitFile(file, roots, changedSets)
			if err != nil {
				return nil, fmt.Errorf("trait %q: %w", name, err)
			}
			if !hasRoot {
				traitRoot = root
				hasRoot = true
			} else if root.Name != traitRoot.Name {
				return nil, fmt.Errorf("trait %q mixes files from multiple source roots (%s and %s); declare one trait per source root and link them with requires",
					name, traitRoot.Name, root.Name)
			}
			if declaredByRoot[root.Name] == nil {
				declaredByRoot[root.Name] = map[string]string{}
			}
			if owner, taken := declaredByRoot[root.Name][rel]; taken && owner != name {
				return nil, fmt.Errorf("file %s in %s is declared by both %q and %q; each file belongs to one trait", rel, root.Name, owner, name)
			}
			declaredByRoot[root.Name][rel] = name
			relFiles = append(relFiles, rel)
		}
		resolved = append(resolved, resolvedTraitSpec{
			spec:    spec,
			root:    traitRoot,
			baseSHA: bases[traitRoot.Name],
			files:   relFiles,
		})
	}
	for _, root := range roots {
		var undeclared []string
		declared := declaredByRoot[root.Name]
		for _, file := range changedMap[root.Name] {
			if _, ok := declared[file]; !ok {
				undeclared = append(undeclared, file)
			}
		}
		if len(undeclared) > 0 {
			slices.Sort(undeclared)
			if root.Name == x.Root.Name {
				return nil, fmt.Errorf("live edits are not assigned to a trait: %s", strings.Join(undeclared, ", "))
			}
			return nil, fmt.Errorf("live edits in %s are not assigned to a trait: %s", root.Name, strings.Join(undeclared, ", "))
		}
	}
	for _, item := range resolved {
		if resolvedTraitOwnsChanged(item.files, changedSets[item.root.Name]) {
			continue
		}
		hint := ""
		if item.root.Name == x.Root.Name {
			hint = x.traitRootHint(item.spec)
		}
		return nil, fmt.Errorf("trait %q owns no changed file of this round; its file list (%s) matches no edit in the %s module%s",
			strings.TrimSpace(item.spec.Name), strings.Join(item.spec.Files, ", "), item.root.Name, hint)
	}
	if err := x.CheckShadowedBuildOptions(); err != nil {
		return nil, err
	}
	return resolved, nil
}

func resolvedTraitOwnsChanged(files []string, changed map[string]struct{}) bool {
	for _, file := range files {
		if _, ok := changed[file]; ok {
			return true
		}
	}
	return false
}

// ValidateLive verifies declared trait specs against live source trees across
// all writable roots without creating commits or writing to the database.
func (x TraitExtraction) ValidateLive(ctx context.Context, specs []TraitSpec) error {
	_, err := x.prepareResolvedTraits(ctx, specs)
	return err
}

// extract commits one trait per spec. It requires every file the live tree
// changed to be declared by exactly one trait, so the round's source is fully
// accounted for.
func (x TraitExtraction) Extract(ctx context.Context, specs []TraitSpec) ([]model.Trait, error) {
	if x.Store == nil {
		return nil, fmt.Errorf("trait extraction needs a telemetry store")
	}
	resolved, err := x.prepareResolvedTraits(ctx, specs)
	if err != nil {
		return nil, err
	}
	traits := make([]model.Trait, 0, len(resolved))
	for _, item := range resolved {
		trait, err := x.extractTrait(ctx, item)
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

// CheckShadowedBuildOptions rejects a trait whose edit changes a module
// default that the active BuildOptions still pass explicitly. Without this, a
// trait that sets config.json/build.sh smw=off builds with the host's
// --smw on and is recorded as a neutral test of a change that never applied.
func (x TraitExtraction) CheckShadowedBuildOptions() error {
	if len(x.BuildOptions) == 0 {
		return nil
	}
	liveDir := strings.TrimSpace(x.LiveDir)
	if liveDir == "" {
		liveDir = x.Root.Dir
	}
	baseline := LoopWorkDir(x.StoreRoot, x.LoopID, "baseline")
	before, errBeforeOpts := evolvecore.ModuleOptions(baseline, x.Root.Name)
	after, errAfterOpts := evolvecore.ModuleOptions(liveDir, x.Root.Name)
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

func (x TraitExtraction) extractTrait(ctx context.Context, item resolvedTraitSpec) (model.Trait, error) {
	spec := item.spec
	root := item.root
	baseSHA := item.baseSHA
	name := strings.TrimSpace(spec.Name)
	if existing, ok, err := x.Store.TraitByName(ctx, x.LoopID, name); err != nil {
		return model.Trait{}, err
	} else if ok && existing.Round != x.Round && existing.Status == model.TraitStatusAccepted {
		// An accepted trait is part of the retained champion. A new
		// technique needs a new name; a dropped or neutral trait may be
		// re-declared because its source was never merged.
		return model.Trait{}, fmt.Errorf("trait %q is part of the retained champion; pick a new name", name)
	}
	dir := LoopWorkDir(x.StoreRoot, x.LoopID, "traits", name, root.Name)
	if err := x.Rec.MaterializeCommit(ctx, root, baseSHA, dir); err != nil {
		return model.Trait{}, err
	}
	if err := copyDeclaredFiles(root.Dir, dir, name, item.files); err != nil {
		return model.Trait{}, err
	}
	kind := spec.Kind
	if kind == "" {
		kind = model.TraitKindSourcePatch
	}
	commit, err := x.Rec.CommitTrait(ctx, root, gitstore.TraitBranch(name).String(), dir, baseSHA,
		gitstore.TraitCommitMessage(name, spec.Note), item.files)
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
		Module:      root.Name,
		Files:       cleanTraitFiles(item.files),
		EffectClass: effect,
		Status:      model.TraitStatusCommitted,
		Note:        model.ClipUTF8(spec.Note, 300),
		Round:       x.Round,
		BaseCommit:  baseSHA,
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

package detection

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Trait extraction: the editor edits the live tree once, declares which files
// belong to which trait, and the host records each trait as its own commit off
// the champion. Candidates are then built from compositions of those commits,
// never from the live tree, so an uncommitted edit cannot leak into a build.

// traitSpec is one technique the editor claims, with the files it owns.
type traitSpec struct {
	Name        string   `json:"name"`
	Kind        string   `json:"kind"`
	Files       []string `json:"files"`
	EffectClass string   `json:"effect_class"`
	Requires    []string `json:"requires"`
	Note        string   `json:"note"`
}

// loopWorkDir is the scratch root for a loop's trait, candidate, and champion
// worktrees.
func loopWorkDir(storeRoot, loopID string, parts ...string) string {
	return filepath.Join(append([]string{storeRoot, "worktrees", sanitizeName(loopID)}, parts...)...)
}

// sourceRelPath normalizes a declared module-relative path to slash form.
func sourceRelPath(name string) string {
	return strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(name)), "./")
}

// traitExtraction commits the live tree's edits as one trait per declaration.
type traitExtraction struct {
	rec       *gitRecorder
	root      sourceRoot
	store     *TelemetryDB
	loopID    string
	round     int
	baseSHA   string
	liveDir   string
	storeRoot string
	// buildOptions is the active option set the next build will pass as
	// explicit flags; a trait edit to a matching module default is shadowed.
	buildOptions map[string]string
	// rootHint names another writable source root that holds rel, so the
	// error for an unmeasurable trait says where its file actually lives.
	rootHint func(rel string) string
}

// validateTraitSpecs checks that the declared traits are distinct, scoped, and
// disjoint: two traits that edit the same file cannot be composed or reverted
// independently.
func validateTraitSpecs(specs []traitSpec) error {
	if len(specs) == 0 {
		return fmt.Errorf("a round needs at least one trait")
	}
	if len(specs) > MaxTraitsPerCandidate {
		return fmt.Errorf("%d traits exceeds the per-round limit of %d", len(specs), MaxTraitsPerCandidate)
	}
	names := map[string]struct{}{}
	owners := map[string]string{}
	for _, spec := range specs {
		name := strings.TrimSpace(spec.Name)
		if !sourceRootName.MatchString(name) {
			return fmt.Errorf("trait name %q must be a short lowercase slug", spec.Name)
		}
		if _, dup := names[name]; dup {
			return fmt.Errorf("trait %q is declared twice", name)
		}
		names[name] = struct{}{}
		switch spec.Kind {
		case "", TraitKindSourcePatch:
		default:
			return fmt.Errorf("trait %q has kind %q; only %s traits are implemented", name, spec.Kind, TraitKindSourcePatch)
		}
		switch spec.EffectClass {
		case "", TraitEffectDetection, TraitEffectHygiene:
		default:
			return fmt.Errorf("trait %q has unknown effect class %q", name, spec.EffectClass)
		}
		if len(spec.Files) == 0 {
			return fmt.Errorf("trait %q declares no files; a trait must name the files it owns", name)
		}
		if len(spec.Files) > maxTraitFiles {
			return fmt.Errorf("trait %q declares %d files; the maximum is %d", name, len(spec.Files), maxTraitFiles)
		}
		if len(spec.Note) > maxTraitNote {
			return fmt.Errorf("trait %q note is %d bytes; the maximum is %d", name, len(spec.Note), maxTraitNote)
		}
		for _, file := range spec.Files {
			rel := sourceRelPath(file)
			if rel == "" || strings.HasPrefix(rel, "../") || filepath.IsAbs(rel) {
				return fmt.Errorf("trait %q declares unsafe path %q", name, file)
			}
			if len(rel) > maxSourcePath {
				return fmt.Errorf("trait %q path is %d bytes; the maximum is %d", name, len(rel), maxSourcePath)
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
func (x traitExtraction) extract(ctx context.Context, specs []traitSpec) ([]Trait, error) {
	if err := validateTraitSpecs(specs); err != nil {
		return nil, err
	}
	if x.rec == nil {
		return nil, fmt.Errorf("trait extraction needs source versioning")
	}
	if x.store == nil {
		return nil, fmt.Errorf("trait extraction needs a telemetry store")
	}
	changed, err := x.declaredChangedFiles(ctx, specs)
	if err != nil {
		return nil, err
	}
	if err := x.ensureTraitsOwnChanges(specs, changed); err != nil {
		return nil, err
	}
	if err := x.checkShadowedBuildOptions(); err != nil {
		return nil, err
	}
	traits := make([]Trait, 0, len(specs))
	for _, spec := range specs {
		trait, err := x.extractTrait(ctx, spec)
		if err != nil {
			return nil, err
		}
		traits = append(traits, trait)
	}
	return traits, nil
}

func (x traitExtraction) declaredChangedFiles(ctx context.Context, specs []traitSpec) ([]string, error) {
	baseline := loopWorkDir(x.storeRoot, x.loopID, "baseline")
	if err := x.rec.MaterializeCommit(ctx, x.root, x.baseSHA, baseline); err != nil {
		return nil, err
	}
	changed, err := changedSourceFiles(baseline, x.liveDir)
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

func declaredTraitFileOwners(specs []traitSpec) map[string]string {
	declared := make(map[string]string, len(specs))
	for _, spec := range specs {
		for _, file := range spec.Files {
			declared[sourceRelPath(file)] = spec.Name
		}
	}
	return declared
}

func (x traitExtraction) ensureTraitsOwnChanges(specs []traitSpec, changed []string) error {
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
			strings.TrimSpace(spec.Name), strings.Join(spec.Files, ", "), x.root.Name, hint)
	}
	return nil
}

func traitSpecOwnsChanged(spec traitSpec, changed map[string]struct{}) bool {
	for _, file := range spec.Files {
		if _, ok := changed[sourceRelPath(file)]; ok {
			return true
		}
	}
	return false
}

// checkShadowedBuildOptions rejects a trait whose edit changes a module
// default that the active BuildOptions still pass explicitly. Without this, a
// trait that sets config.json/build.sh smw=off builds with the host's
// --smw on and is recorded as a neutral test of a change that never applied.
func (x traitExtraction) checkShadowedBuildOptions() error {
	if len(x.buildOptions) == 0 {
		return nil
	}
	baseline := loopWorkDir(x.storeRoot, x.loopID, "baseline")
	before, errBeforeOpts := moduleOptions(baseline, x.root.Name)
	after, errAfterOpts := moduleOptions(x.liveDir, x.root.Name)
	if errBeforeOpts == nil && errAfterOpts == nil {
		for name, active := range x.buildOptions {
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
	afterScript, errAfter := os.ReadFile(filepath.Join(x.liveDir, "build.sh"))
	if errBefore != nil || errAfter != nil || string(beforeScript) == string(afterScript) {
		return nil
	}
	for name, active := range x.buildOptions {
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

func (x traitExtraction) traitRootHint(spec traitSpec) string {
	if x.rootHint == nil {
		return ""
	}
	for _, file := range spec.Files {
		rel := sourceRelPath(file)
		if name := x.rootHint(rel); name != "" {
			return fmt.Sprintf("; %s lives in the %s source root, which a round cannot compose", rel, name)
		}
	}
	return ""
}

func (x traitExtraction) extractTrait(ctx context.Context, spec traitSpec) (Trait, error) {
	name := strings.TrimSpace(spec.Name)
	if existing, ok, err := x.store.TraitByName(ctx, x.loopID, name); err != nil {
		return Trait{}, err
	} else if ok && existing.Round != x.round && existing.Status == TraitStatusAccepted {
		// An accepted trait is part of the retained champion. A new
		// technique needs a new name; a dropped or neutral trait may be
		// re-declared because its source was never merged.
		return Trait{}, fmt.Errorf("trait %q is part of the retained champion; pick a new name", name)
	}
	dir := loopWorkDir(x.storeRoot, x.loopID, "traits", name, x.root.Name)
	if err := x.rec.MaterializeCommit(ctx, x.root, x.baseSHA, dir); err != nil {
		return Trait{}, err
	}
	if err := copyDeclaredFiles(x.liveDir, dir, name, spec.Files); err != nil {
		return Trait{}, err
	}
	kind := spec.Kind
	if kind == "" {
		kind = TraitKindSourcePatch
	}
	commit, err := x.rec.CommitTrait(ctx, x.root, traitBranch(name).String(), dir, x.baseSHA,
		traitCommitMessage(name, spec.Note), spec.Files)
	if err != nil {
		return Trait{}, fmt.Errorf("commit trait %s: %w", name, err)
	}
	effect := spec.EffectClass
	if effect == "" {
		effect = TraitEffectDetection
	}
	trait := Trait{
		LoopID:      x.loopID,
		Name:        name,
		Kind:        kind,
		Module:      x.root.Name,
		Files:       cleanTraitFiles(spec.Files),
		EffectClass: effect,
		Status:      TraitStatusCommitted,
		Note:        clipUTF8(spec.Note, 300),
		Round:       x.round,
		BaseCommit:  x.baseSHA,
		CommitSHA:   commit,
		Branch:      traitBranch(name).String(),
	}
	id, err := x.store.SaveTrait(ctx, trait)
	if err != nil {
		return Trait{}, err
	}
	trait.ID = id
	return trait, nil
}

// copyDeclaredFiles copies one trait's files from the live tree into its
// worktree. A declared file missing from the live tree is a deletion.
func copyDeclaredFiles(liveDir, traitDir, name string, files []string) error {
	for _, file := range files {
		rel := sourceRelPath(file)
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
		if err := copySourceFile(source, target); err != nil {
			return fmt.Errorf("trait %s: copy %s: %w", name, rel, err)
		}
	}
	return nil
}

// traitByName finds one extracted trait by name.
func traitByName(traits []Trait, name string) (Trait, bool) {
	for _, trait := range traits {
		if trait.Name == name {
			return trait, true
		}
	}
	return Trait{}, false
}

// planRoundCandidates proposes every single trait and every pair. Single
// traits expose an effect on their own; pairs expose an effect that only
// appears when techniques are combined.
func planRoundCandidates(traits []Trait) []plannedCandidate {
	var planned []plannedCandidate
	for _, trait := range traits {
		planned = append(planned, plannedCandidate{Name: trait.Name, Traits: []string{trait.Name}})
	}
	for i := 0; i < len(traits); i++ {
		for j := i + 1; j < len(traits); j++ {
			planned = append(planned, plannedCandidate{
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
		if rel := sourceRelPath(file); rel != "" {
			out = append(out, rel)
		}
	}
	return out
}

// changedSourceFiles lists files that differ between two trees, including
// deletions. Only files walkSourceFiles considers source are compared.
func changedSourceFiles(baseDir, liveDir string) ([]string, error) {
	before := map[string]string{}
	err := walkSourceFiles(baseDir, func(rel, path string) error {
		digest, err := fileDigest(path)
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
	err = walkSourceFiles(liveDir, func(rel, path string) error {
		digest, err := fileDigest(path)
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

// fileDigest streams a file into a sha256 hex digest.
func fileDigest(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

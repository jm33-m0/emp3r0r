package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/telemetry"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
	"github.com/jm33-m0/emp3r0r/core/lib/modconfig"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
)

// Build options are module parameters consumed by the build script. They are
// part of the payload design, not harness knobs: the loader's inject path,
// container, sacrificial process, and call-stack spoofing, and a producer's
// wrapper or linker transforms all come from this surface. The state is kept in
// sync.Map because an editor tool goroutine may read it while another tool
// writes it; a snapshot is an immutable copy.
const (
	buildOptionOutput = "output"
	buildOptionArch   = "arch"

	// artifactNameLimit keeps a built artifact's basename under the length
	// RedEdr's driver and the sandbox accept. LitterBox prefixes a 32-character
	// digest to every upload, so a longer basename pushes the guest-side name
	// toward the 128-wide-character target limit.
	artifactNameLimit = 32
)

// optionView is one declared build option and its effective value.
type optionView struct {
	Name        string   `json:"name"`
	Value       string   `json:"value"`
	Default     string   `json:"default,omitempty"`
	Choices     []string `json:"choices,omitempty"`
	Description string   `json:"description,omitempty"`
	Origin      string   `json:"origin"`
	HostManaged bool     `json:"host_managed,omitempty"`
}

// initialBuildOptions copies the operator-supplied loader overrides. Empty
// values are omitted so the module's own default applies.
func initialBuildOptions(cfg EvolveConfig) map[string]string {
	out := map[string]string{}
	for name, value := range cfg.BuildOptions {
		key := strings.ToLower(strings.TrimSpace(name))
		val := strings.TrimSpace(value)
		if key != "" && val != "" {
			out[key] = val
		}
	}
	for name, value := range map[string]string{
		"format":  cfg.Format,
		"smw":     cfg.SMW,
		"inject":  cfg.Inject,
		"process": cfg.Process,
	} {
		if _, already := out[name]; !already && strings.TrimSpace(value) != "" {
			out[name] = strings.TrimSpace(value)
		}
	}
	return out
}

func (e *evolver) initBuildOptions(opts map[string]string) {
	for name, value := range opts {
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "shellcode", "agent-pic", "output", "arch":
			continue
		}
		e.buildOpts.Store(strings.ToLower(name), value)
	}
}

// moduleRequiresShellcode reports whether the payload module declares a
// shellcode (or Linux agent-pic) input option. Agent-only payload modules do
// not declare one and can be built without an active shellcode stage.
func (e *evolver) moduleRequiresShellcode() bool {
	return ModuleRequiresShellcode(e.cfg.Module, e.cfg.ModuleDir, e.platform())
}

// ModuleRequiresShellcode reports whether a payload module declares a
// shellcode (or Linux agent-pic) input. Agent-only modules do not.
func ModuleRequiresShellcode(module, dir, platform string) bool {
	return model.ModuleRequiresShellcode(module, dir, platform)
}

// payloadBuildFlags layers the model-chosen options over the host-owned
// shellcode, arch, and output values. Host values win so a restored or
// malformed option map cannot redirect a build.
func (e *evolver) payloadBuildFlags(shellcode string, iteration int) map[string]string {
	flags := map[string]string{}
	declared, _ := model.ModuleOptions(e.cfg.ModuleDir, e.cfg.Module)
	for name, value := range e.buildOptionsSnapshot() {
		if strings.TrimSpace(value) == "" {
			continue
		}
		key := strings.ToLower(name)
		switch key {
		case "shellcode", "output", "arch", "agent-pic":
			continue
		}
		// A resumed loop can carry options from a different payload design.
		// Never pass an option the module does not declare.
		if declared != nil {
			if opt, ok := declared[key]; !ok || opt == nil {
				continue
			}
		}
		flags[key] = value
	}
	// Host-owned flags are only passed to a module that declares them. A
	// payload module is not always a loader; an agent-only module has no
	// shellcode, arch, or agent-pic option, and passing one would break its
	// build.
	declares := func(name string) bool {
		if declared == nil {
			return true
		}
		opt, ok := declared[name]
		return ok && opt != nil
	}
	if e.platform() == platformLinux {
		if declares("agent-pic") {
			flags["agent-pic"] = shellcode
		}
		// The Linux detonation container executes an ELF; the stager's raw and
		// packed formats are shellcode for a loader that this loop does not
		// build, and a shared object has no entry point. The model can change
		// stager source and build options, not the artifact contract the
		// sandbox needs to run it.
		if declares("format") {
			flags["format"] = "executable"
		}
		return flags
	}
	if declares("shellcode") {
		flags["shellcode"] = shellcode
	}
	if declares("arch") {
		flags["arch"] = "x64"
	}
	if e.cfg.StoreRoot != "" && e.moduleHasOption(buildOptionOutput) {
		format := flags["format"]
		if strings.TrimSpace(format) == "" {
			format = e.cfg.Format
		}
		flags[buildOptionOutput] = e.detonationArtifactPath(iteration, format)
	}
	return flags
}

// payloadBuildFlagsFor layers the model-chosen options over the host-owned
// values and names the output after the build's source, so two candidates in
// one round never share a file. Round builds must use it: candidate 1's
// artifact was overwritten by candidate 2, and both uploads were recorded
// under the same SHA.
func (e *evolver) payloadBuildFlagsFor(shellcode string, iteration int, sourceID string) map[string]string {
	flags := e.payloadBuildFlags(shellcode, iteration)
	if _, ok := flags[buildOptionOutput]; ok && strings.TrimSpace(sourceID) != "" {
		format := strings.TrimSpace(flags["format"])
		if format == "" {
			format = e.cfg.Format
		}
		flags[buildOptionOutput] = e.detonationArtifactPathFor(iteration, format, sourceID)
	}
	return flags
}

// detonationArtifactPath returns the host-owned output path for a payload
// build. The module derives its default name from the shellcode basename, and
// the first cycle's shellcode carries the full agent artifact name. RedEdr's
// kernel driver rejects target filenames of 128 wide characters or more, and
// LitterBox prefixes the uploaded file with a 32-character digest, so that
// default name silently disables kernel and hook telemetry for the baseline
// only. The loop supplies a short, per-cycle name instead.
func (e *evolver) detonationArtifactPath(iteration int, format string) string {
	return e.detonationArtifactPathFor(iteration, format, "")
}

func (e *evolver) detonationArtifactPathFor(iteration int, format, sourceID string) string {
	ext := ".exe"
	if strings.EqualFold(strings.TrimSpace(format), "dll") {
		ext = ".dll"
	}
	root := e.cfg.StoreRoot
	if abs, err := filepath.Abs(root); err == nil {
		root = abs
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s/%d", e.cfg.LoopID, e.attempt)))
	dir := filepath.Join(root, "artifacts", model.SanitizeName(e.cfg.Module))
	name := fmt.Sprintf("sc-%s-%d", hex.EncodeToString(sum[:3]), iteration)
	if id := model.SanitizeName(strings.TrimSpace(sourceID)); id != "" && id != "module" {
		// The token is the candidate's own worktree, so two builds in one
		// round never share a file.
		if room := artifactNameLimit - len(name) - len(ext) - 1; room > 0 {
			if len(id) > room {
				// Clipping a long identity to a prefix would let two
				// candidates collide again; hash it instead.
				source := sha256.Sum256([]byte(id))
				id = hex.EncodeToString(source[:4])
				if len(id) > room {
					id = id[:room]
				}
			}
			name += "-" + id
		}
	}
	return filepath.Join(dir, name+ext)
}

func (e *evolver) buildOptionsSnapshot() map[string]string {
	out := map[string]string{}
	e.buildOpts.Range(func(key, value any) bool {
		name, _ := key.(string)
		text, _ := value.(string)
		if name != "" {
			out[name] = text
		}
		return true
	})
	return out
}

func (e *evolver) replaceBuildOptions(opts map[string]string) {
	e.buildOpts.Clear()
	e.initBuildOptions(opts)
}

func producerOptionKey(producer, name string) string {
	return strings.ToLower(strings.TrimSpace(producer)) + "\x00" + strings.ToLower(strings.TrimSpace(name))
}

func (e *evolver) producerOptionsSnapshot(producer string) map[string]string {
	producer = strings.ToLower(strings.TrimSpace(producer))
	out := map[string]string{}
	if producer == "" {
		return out
	}
	prefix := producer + "\x00"
	e.producerOpts.Range(func(key, value any) bool {
		text, _ := key.(string)
		if strings.HasPrefix(text, prefix) {
			if item, ok := value.(string); ok {
				out[strings.TrimPrefix(text, prefix)] = item
			}
		}
		return true
	})
	return out
}

func (e *evolver) replaceProducerOptions(producer string, opts map[string]string) {
	producer = strings.ToLower(strings.TrimSpace(producer))
	if producer == "" {
		return
	}
	prefix := producer + "\x00"
	e.producerOpts.Range(func(key, _ any) bool {
		if text, _ := key.(string); strings.HasPrefix(text, prefix) {
			e.producerOpts.Delete(key)
		}
		return true
	})
	for name, value := range opts {
		e.producerOpts.Store(producerOptionKey(producer, name), value)
	}
}

func (e *evolver) activeProducerOptions() map[string]string {
	return e.producerOptionsSnapshot(e.activeProducer)
}

// mergeProducerOptions layers a per-call option set over the values the active
// producer already uses, so an agent rotation rebuilds the same wrapper.
func (e *evolver) mergeProducerOptions(producer string, supplied map[string]string) map[string]string {
	merged := e.producerOptionsSnapshot(producer)
	for name, value := range supplied {
		merged[name] = value
	}
	return merged
}

// rememberProducerOptions stores the non-path options of a successful build.
// The host fills the input and output paths on every build, so they must not be
// replayed from a previous agent.
func (e *evolver) rememberProducerOptions(producer string, flags map[string]string, inputName string) {
	stored := make(map[string]string, len(flags))
	for name, value := range flags {
		name = strings.ToLower(name)
		if name == buildOptionOutput || name == inputName || name == "input" || name == "dll" {
			continue
		}
		stored[name] = value
	}
	e.replaceProducerOptions(producer, stored)
}

// validateOptionOnlyRound permits a round with no source trait only when it
// changes a build or producer option relative to the champion, or the champion
// has not been measured yet.
func (e *evolver) validateOptionOnlyRound(ctx context.Context) error {
	if e.db == nil {
		return fmt.Errorf("build-option rounds need the telemetry store")
	}
	champion, ok, err := e.db.Champion(ctx, e.roundLoopID())
	if err != nil {
		return fmt.Errorf("read champion for option round: %w", err)
	}
	buildOpts := e.buildOptionsSnapshot()
	producerOpts := e.activeProducerOptions()
	var primary model.SourceRoot
	if e.roots != nil {
		primary, _ = e.roots.Pick(e.cfg.Module)
	}
	externalUpdated := e.hasSessionForeignChange(ctx, primary) || e.sessionPayloadUpdated.Load()
	if !ok || !champion.Measured {
		changed := !model.OptionsEqual(buildOpts, initialBuildOptions(e.cfg)) || len(producerOpts) > 0
		if !externalUpdated && changed {
			if err := e.knownBadOptionSetError(ctx, buildOpts, producerOpts, ""); err != nil {
				return err
			}
		}
		return nil
	}
	buildChanged := !model.OptionsEqual(champion.BuildOptions, buildOpts)
	producerChanged := !model.OptionsEqual(champion.ProducerOptions, producerOpts)
	if !buildChanged && !producerChanged && !externalUpdated {
		return fmt.Errorf("a round needs source traits or a build/producer option change; Set BuildOptions (or reset an option) before calling RoundEvaluate")
	}
	if !externalUpdated && strings.TrimSpace(champion.CommitSHA) != "" {
		if round, dup := e.duplicateOptionRoundOnChampion(ctx, champion.CommitSHA, buildOpts, producerOpts); dup {
			return fmt.Errorf("build-options set (%s) was already measured on champion %s in round %d; choose an untested option set or a source change",
				model.FormatBuildOptions(buildOpts), model.ShortSHA(champion.CommitSHA), round)
		}
	}
	if !externalUpdated {
		if err := e.knownBadOptionSetError(ctx, buildOpts, producerOpts, ""); err != nil {
			return err
		}
	}
	if !externalUpdated && champion.Execution == executionBlocked && model.IsEndpointMLScoreModel(champion.ScoreModel) && runtimeOnlyBuildOptionChange(champion.BuildOptions, buildOpts) {
		return fmt.Errorf("champion is blocked pre-execution by a static ML verdict; runtime-only build options (%s) cannot change the file verdict — change the file shape with source traits or a container format option set",
			model.FormatBuildOptions(buildOpts))
	}
	return nil
}

// duplicateOptionRoundOnChampion reports whether the exact build/producer
// option set was already evaluated on commitSHA in this loop.
func (e *evolver) duplicateOptionRoundOnChampion(ctx context.Context, commitSHA string, buildOpts, producerOpts map[string]string) (int, bool) {
	if e == nil || e.db == nil || e.db.SQL() == nil {
		return 0, false
	}
	rows, err := e.db.SQL().QueryContext(ctx, `
		SELECT round, build_options, producer_options
		FROM loop_candidates
		WHERE loop_id = ? AND base_commit = ? AND state = 'evaluated'
		  AND (name = ? OR name = ?)
		ORDER BY id DESC`,
		e.roundLoopID(), commitSHA, model.BuildOptionsCandidateName, model.BaselineCandidateName)
	if err != nil {
		return 0, false
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var round int
		var rawBuild, rawProd string
		if err := rows.Scan(&round, &rawBuild, &rawProd); err != nil {
			return 0, false
		}
		if model.OptionsEqual(telemetry.DecodeStored[map[string]string](rawBuild), buildOpts) &&
			model.OptionsEqual(telemetry.DecodeStored[map[string]string](rawProd), producerOpts) {
			return round, true
		}
	}
	return 0, false
}

func (e *evolver) knownBadOptionSetError(ctx context.Context, buildOpts, producerOpts map[string]string, prefix string) error {
	outcome, bad := e.memory().KnownBadOptionOutcome(ctx, buildOpts, producerOpts)
	if !bad {
		return nil
	}
	return fmt.Errorf("%sbuild-options set (%s) was already measured as %s (score %.3f, %s) in %s round %d; choose an untested option set or a source change",
		prefix, model.FormatBuildOptions(buildOpts), model.HeaderOrNone(outcome.Verdict), outcome.Score,
		model.HeaderOrNone(outcome.Execution), outcome.LoopID, outcome.Round)
}

// runtimeOnlyBuildOptionChange reports an option change that leaves the
// pre-execution file shape untouched and only modifies runtime behavior
// (process, sleep mask, debug, verification) or swaps equivalent remote
// injection modes (apc/ct). A pre-execution file verdict is unaffected.
func runtimeOnlyBuildOptionChange(champion, target map[string]string) bool {
	if model.OptionsEqual(champion, target) {
		return false
	}
	return model.SameFileShape(champion, target)
}

// hostOwnedBuildOption reports options the loop fills on every build. They are
// visible for discovery but cannot be overridden by the model.
func (e *evolver) hostOwnedBuildOption(module string, declared def.ModOptions, name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == buildOptionOutput {
		return true
	}
	if strings.EqualFold(module, e.cfg.Module) {
		if e.platform() == platformLinux {
			return name == "shellcode" || name == "agent-pic" || name == "format" || name == buildOptionArch
		}
		return name == "shellcode" || name == buildOptionArch
	}
	input, err := producerInputName(module, declared)
	return err == nil && name == input
}

// buildOptionChoiceBrief lists the enumerated payload build options so the
// planner can name a value without a read tool.
func (e *evolver) buildOptionChoiceBrief() string {
	declared, err := model.ModuleOptions(e.cfg.ModuleDir, e.cfg.Module)
	if err != nil {
		return ""
	}
	names := make([]string, 0, len(declared))
	for name, opt := range declared {
		if opt == nil || opt.Internal || len(opt.Vals) == 0 || e.hostOwnedBuildOption(e.cfg.Module, declared, name) {
			continue
		}
		names = append(names, name)
	}
	slices.Sort(names)
	parts := make([]string, 0, len(names))
	for _, name := range names {
		parts = append(parts, name+"="+strings.Join(declared[name].Vals, "|"))
	}
	return strings.Join(parts, "; ")
}

func clipOptionText(text string, limit int) string {
	text = strings.TrimSpace(sanitize.SanitizeOneLine(text))
	if limit > 0 && len(text) > limit {
		text = text[:limit] + "…"
	}
	return text
}

// buildOptionsTool exposes and changes the build options for the payload
// module and the configured producers. A build-option change applies to the
// next round's candidate builds; it is not a trait, so a round cannot compose
// or score it, and the round restores the previous options when it ends.
func (e *evolver) buildOptionsTool() tool.CoreTool {
	description, moduleDescription := e.buildOptionsToolDescriptions()
	return tool.Build(tool.Spec{
		Name:        model.ToolBuildOptions,
		Description: description,
		Prompt:      "List or change build options.",
		Schema:      buildOptionsToolSchema(moduleDescription),
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			return e.runBuildOptionsTool(ctx, raw)
		},
	})
}

type buildOptionsRequest struct {
	Module  string            `json:"module"`
	Options map[string]string `json:"options"`
	Reset   []string          `json:"reset"`
}

func decodeBuildOptionsRequest(raw json.RawMessage) (buildOptionsRequest, error) {
	var args buildOptionsRequest
	if err := json.Unmarshal(raw, &args); err != nil {
		return buildOptionsRequest{}, err
	}
	return args, nil
}

func (e *evolver) resolveBuildOptionsTarget(moduleArg string) (string, def.ModOptions, bool, error) {
	moduleName := strings.ToLower(strings.TrimSpace(moduleArg))
	if moduleName == "" {
		moduleName = e.cfg.Module
	}
	root, err := e.root(moduleName)
	if err != nil {
		return "", nil, false, err
	}
	if !root.Writable {
		return "", nil, false, fmt.Errorf("source root %s is read-only", root.Name)
	}
	declared, err := model.ModuleOptions(root.Dir, moduleName)
	if err != nil {
		return "", nil, false, err
	}
	return moduleName, declared, !strings.EqualFold(moduleName, e.cfg.Module), nil
}

func (e *evolver) deleteBuildOption(moduleName, name string, isProducer bool) {
	if isProducer {
		e.producerOpts.Delete(producerOptionKey(moduleName, name))
		return
	}
	e.buildOpts.Delete(name)
}

func (e *evolver) storeBuildOption(moduleName, name, value string, isProducer bool) {
	if isProducer {
		e.producerOpts.Store(producerOptionKey(moduleName, name), value)
		return
	}
	e.buildOpts.Store(name, value)
}

func (e *evolver) validateBuildOptionSets(moduleName string, declared def.ModOptions, options map[string]string) (map[string]string, error) {
	validated := make(map[string]string, len(options))
	for _, rawName := range slices.Sorted(maps.Keys(options)) {
		name := strings.ToLower(strings.TrimSpace(rawName))
		if name == "" {
			continue
		}
		opt, ok := declared[name]
		if !ok || opt == nil {
			return nil, fmt.Errorf("%s has no build option %q; available: %s",
				moduleName, name, producerOptionNames(declared))
		}
		if opt.Internal {
			return nil, fmt.Errorf("%s option %q is filled in by the C2", moduleName, name)
		}
		if e.hostOwnedBuildOption(moduleName, declared, name) {
			return nil, fmt.Errorf("%s option %q is filled in by the host", moduleName, name)
		}
		value := strings.TrimSpace(options[rawName])
		if err := modconfig.ValidateOption(opt, value); err != nil {
			return nil, fmt.Errorf("%s option %q: %w", moduleName, name, err)
		}
		validated[name] = value
	}
	return validated, nil
}

func (e *evolver) applyBuildOptionSets(moduleName string, declared def.ModOptions, options map[string]string, isProducer bool, current map[string]string) (bool, error) {
	validated, err := e.validateBuildOptionSets(moduleName, declared, options)
	if err != nil {
		return false, err
	}
	changed := false
	for name, value := range validated {
		if value == "" {
			e.deleteBuildOption(moduleName, name, isProducer)
			delete(current, name)
		} else {
			e.storeBuildOption(moduleName, name, value, isProducer)
			current[name] = value
		}
		changed = true
	}
	return changed, nil
}

func (e *evolver) applyBuildOptionResets(moduleName string, declared def.ModOptions, resets []string, isProducer bool, current map[string]string) (bool, error) {
	changed := false
	for _, name := range resets {
		name = strings.ToLower(strings.TrimSpace(name))
		if _, ok := declared[name]; !ok {
			return false, fmt.Errorf("%s has no build option %q; available: %s",
				moduleName, name, producerOptionNames(declared))
		}
		e.deleteBuildOption(moduleName, name, isProducer)
		delete(current, name)
		changed = true
	}
	return changed, nil
}

func (e *evolver) buildOptionViews(moduleName string, declared def.ModOptions, current map[string]string, origin string) ([]optionView, []string) {
	views := make([]optionView, 0, len(declared))
	hostManaged := make([]string, 0, 3)
	names := make([]string, 0, len(declared))
	for name := range declared {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		opt := declared[name]
		if opt == nil || opt.Internal {
			continue
		}
		view := optionView{
			Name:        name,
			Default:     clipOptionText(opt.Val, 300),
			Choices:     opt.Vals,
			Description: clipOptionText(opt.Desc, 300),
			Origin:      origin,
		}
		if value, ok := current[name]; ok {
			view.Value = clipOptionText(value, 300)
		} else {
			view.Value = view.Default
			view.Origin = "module-default"
		}
		if e.hostOwnedBuildOption(moduleName, declared, name) {
			view.HostManaged = true
			view.Origin = "host"
			hostManaged = append(hostManaged, name)
		}
		views = append(views, view)
	}
	return views, hostManaged
}

func (e *evolver) buildOptionsToolDescriptions() (description, moduleDescription string) {
	description = "List or change build options for the next build. Options are the parameters declared in the module's config.json; " +
		"unknown names, invalid choices, and host-filled values are rejected. Module options change the host container, " +
		"injection path, sacrificial process, or call-stack spoofing; producer options change the wrapper, for example Crystal Palace " +
		"link options. Call with no options to list effective values and choices. `reset` removes an override so the module's own " +
		"default applies. Build options are not traits: they apply to the next round's candidate builds and are restored when the round ends."
	moduleDescription = "Writable source root: the payload module (default), donut, or crystal_pack."
	if e.platform() == platformLinux {
		description = "List or change stager_linux build options. The module's config.json declares transport, unpacker, sleep mask, " +
			"dynload mode, hash style, ECH, and supervision. format and agent-pic are host-owned: PenguinBox executes an ELF and the host " +
			"embeds the generated C agent PIC. Call with no options to list effective values and choices; `reset` restores one default. " +
			"Build options are not traits: they apply to the next round's candidate builds and are restored when the round ends."
		moduleDescription = "Writable source root: the payload module (default) or malasada."
	}
	return description, moduleDescription
}

func buildOptionsToolSchema(moduleDescription string) map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"module": map[string]any{
				"type":        "string",
				"description": moduleDescription,
			},
			"options": map[string]any{
				"type":                 "object",
				"description":          "Build options to set for the next build; values are strings.",
				"additionalProperties": map[string]any{"type": "string"},
			},
			"reset": map[string]any{
				"type":        "array",
				"description": "Option names to remove so the module's own default applies.",
				"items":       map[string]any{"type": "string"},
			},
		},
	}
}

func (e *evolver) runBuildOptionsTool(ctx context.Context, raw json.RawMessage) (tool.Result, error) {
	args, err := decodeBuildOptionsRequest(raw)
	if err != nil {
		return tool.Errorf("invalid arguments"), nil
	}
	moduleName, declared, isProducer, err := e.resolveBuildOptionsTarget(args.Module)
	if err != nil {
		return tool.Errorf(fmt.Sprintf("%v", err)), nil
	}
	current := e.buildOptionsSnapshot()
	origin := "override"
	if isProducer {
		current = e.producerOptionsSnapshot(moduleName)
	}
	optionsChanged, err := e.applyBuildOptionSets(moduleName, declared, args.Options, isProducer, current)
	if err != nil {
		return tool.Errorf(fmt.Sprintf("%v", err)), nil
	}
	resetsChanged, err := e.applyBuildOptionResets(moduleName, declared, args.Reset, isProducer, current)
	if err != nil {
		return tool.Errorf(fmt.Sprintf("%v", err)), nil
	}
	views, hostManaged := e.buildOptionViews(moduleName, declared, current, origin)
	message := "these are the build options the next round's candidates use"
	if optionsChanged || resetsChanged {
		e.logClass(logging.ClassEdit, "build options %s: %s", moduleName, model.FormatBuildOptions(current))
		message = "build options applied; the next round's candidates use them, and the round restores the previous values when it ends"
	}
	out := map[string]any{
		"module":       moduleName,
		"options":      current,
		"available":    views,
		"host_managed": hostManaged,
		"message":      message,
	}
	if !isProducer && (optionsChanged || resetsChanged) {
		if outcome, bad := e.memory().KnownBadOptionOutcome(ctx, e.buildOptionsSnapshot(), e.activeProducerOptions()); bad {
			out["warning"] = fmt.Sprintf("this build-options set was already measured as %s (score %.3f) in %s round %d; a build-option-only round using it will be rejected",
				model.HeaderOrNone(outcome.Verdict), outcome.Score, outcome.LoopID, outcome.Round)
		}
	}
	data, _ := json.Marshal(out)
	return tool.Text(string(data)), nil
}

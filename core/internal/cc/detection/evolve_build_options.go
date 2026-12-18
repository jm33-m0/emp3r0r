package detection

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/lib/modconfig"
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
	for name, value := range map[string]string{
		"format":  cfg.Format,
		"smw":     cfg.SMW,
		"inject":  cfg.Inject,
		"process": cfg.Process,
	} {
		if strings.TrimSpace(value) != "" {
			out[name] = strings.TrimSpace(value)
		}
	}
	return out
}

func (e *evolver) initBuildOptions(opts map[string]string) {
	for name, value := range opts {
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "shellcode", "output", "arch":
			continue
		}
		e.buildOpts.Store(strings.ToLower(name), value)
	}
}

// moduleRequiresShellcode reports whether the payload module declares a
// shellcode (or Linux agent-pic) input option. Agent-only payload modules do
// not declare one and can be built without an active shellcode stage.
func (e *evolver) moduleRequiresShellcode() bool {
	declared, err := moduleOptions(e.cfg.ModuleDir, e.cfg.Module)
	if err != nil {
		return true
	}
	if e.platform() == platformLinux {
		opt, ok := declared["agent-pic"]
		return ok && opt != nil
	}
	opt, ok := declared["shellcode"]
	return ok && opt != nil
}

// payloadBuildFlags layers the model-chosen options over the host-owned
// shellcode, arch, and output values. Host values win so a restored or
// malformed option map cannot redirect a build.
func (e *evolver) payloadBuildFlags(shellcode string, iteration int) map[string]string {
	flags := map[string]string{}
	declared, _ := moduleOptions(e.cfg.ModuleDir, e.cfg.Module)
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
		flags[buildOptionOutput] = e.detonationArtifactPathFor(iteration, flags["format"], sourceID)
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
	dir := filepath.Join(root, "artifacts", sanitizeName(e.cfg.Module))
	name := fmt.Sprintf("sc-%s-%d", hex.EncodeToString(sum[:3]), iteration)
	if id := sanitizeName(strings.TrimSpace(sourceID)); id != "" && id != "module" {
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

// moduleOptions reads the declared parameters for one module from its
// config.json. The source root already points at the directory the loop builds.
func moduleOptions(dir, name string) (def.ModOptions, error) {
	configs, err := modconfig.ReadConfigs(filepath.Join(dir, "config.json"))
	if err != nil {
		return nil, fmt.Errorf("read %s module config: %w", name, err)
	}
	for _, config := range configs {
		if config != nil && strings.EqualFold(config.Name, name) {
			return config.Options, nil
		}
	}
	return nil, fmt.Errorf("%s is not defined in %s/config.json", name, dir)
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
	if !ok || !champion.Measured {
		return nil
	}
	buildOpts := e.buildOptionsSnapshot()
	producerOpts := e.activeProducerOptions()
	buildChanged := !optionsEqual(champion.BuildOptions, buildOpts)
	producerChanged := !optionsEqual(champion.ProducerOptions, producerOpts)
	if !buildChanged && !producerChanged && !e.sessionPayloadUpdated.Load() && !e.agentSourceDirty.Load() {
		return fmt.Errorf("a round needs source traits or a build/producer option change; Set BuildOptions (or reset an option) before calling RoundEvaluate")
	}
	if !e.sessionPayloadUpdated.Load() && !e.agentSourceDirty.Load() && strings.TrimSpace(champion.CommitSHA) != "" {
		if round, dup := e.duplicateOptionRoundOnChampion(ctx, champion.CommitSHA, buildOpts, producerOpts); dup {
			return fmt.Errorf("build-options set (%s) was already measured on champion %s in round %d; choose an untested option set or a source change",
				formatBuildOptions(buildOpts), shortSHA(champion.CommitSHA), round)
		}
	}
	return nil
}

// duplicateOptionRoundOnChampion reports whether the exact build/producer
// option set was already evaluated on commitSHA in this loop.
func (e *evolver) duplicateOptionRoundOnChampion(ctx context.Context, commitSHA string, buildOpts, producerOpts map[string]string) (int, bool) {
	if e == nil || e.db == nil || e.db.db == nil {
		return 0, false
	}
	rows, err := e.db.db.QueryContext(ctx, `
		SELECT round, build_options, producer_options
		FROM loop_candidates
		WHERE loop_id = ? AND base_commit = ? AND state = 'evaluated'
		  AND (name = ? OR name = ?)
		ORDER BY id DESC`,
		e.roundLoopID(), commitSHA, buildOptionsCandidateName, baselineCandidateName)
	if err != nil {
		return 0, false
	}
	defer rows.Close()
	for rows.Next() {
		var round int
		var rawBuild, rawProd string
		if err := rows.Scan(&round, &rawBuild, &rawProd); err != nil {
			return 0, false
		}
		if optionsEqual(decodeStored[map[string]string](rawBuild), buildOpts) &&
			optionsEqual(decodeStored[map[string]string](rawProd), producerOpts) {
			return round, true
		}
	}
	return 0, false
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

func (e *evolver) summaryBuildOptions(summary *cycleSummary) {
	if summary == nil {
		return
	}
	if summary.BuildOptions != nil {
		e.replaceBuildOptions(summary.BuildOptions)
	}
	if producer := strings.TrimSpace(summary.Producer); producer != "" && summary.ProducerOptions != nil {
		// The host fills the input and output paths on every build. A stored
		// copy must never point a rotation at a superseded agent or artifact.
		opts := make(map[string]string, len(summary.ProducerOptions))
		for name, value := range summary.ProducerOptions {
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "input", "dll", "output":
				continue
			}
			opts[name] = value
		}
		e.replaceProducerOptions(producer, opts)
	}
}

// buildOptionsChangedFrom reports whether the current build state differs from
// the options recorded by a cycle. A nil field means the cycle predates option
// recording, so it is not compared.
func (e *evolver) buildOptionsChangedFrom(summary cycleSummary) bool {
	if summary.BuildOptions != nil && !mapsEqual(e.buildOptionsSnapshot(), summary.BuildOptions) {
		return true
	}
	if summary.ProducerOptions != nil {
		producer := strings.TrimSpace(summary.Producer)
		if producer == "" {
			producer = e.activeProducer
		}
		if !mapsEqual(e.producerOptionsSnapshot(producer), summary.ProducerOptions) {
			return true
		}
	}
	return false
}

func mapsEqual(left, right map[string]string) bool {
	if len(left) != len(right) {
		return false
	}
	for key, value := range left {
		if other, ok := right[key]; !ok || other != value {
			return false
		}
	}
	return true
}

func formatBuildOptions(opts map[string]string) string {
	if len(opts) == 0 {
		return "module defaults"
	}
	names := make([]string, 0, len(opts))
	for name := range opts {
		names = append(names, name)
	}
	slices.Sort(names)
	parts := make([]string, 0, len(names))
	for _, name := range names {
		value := strings.TrimSpace(opts[name])
		if value == "" {
			value = `""`
		}
		parts = append(parts, name+"="+value)
	}
	return strings.Join(parts, " ")
}

// buildOptionChoiceBrief lists the enumerated payload build options so the
// planner can name a value without a read tool.
func (e *evolver) buildOptionChoiceBrief() string {
	declared, err := moduleOptions(e.cfg.ModuleDir, e.cfg.Module)
	if err != nil {
		return ""
	}
	names := make([]string, 0, len(declared))
	for name, opt := range declared {
		if opt == nil || opt.Internal || len(opt.Vals) == 0 {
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
	text = strings.TrimSpace(sanitizeLine(text))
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
		Name:        toolBuildOptions,
		Description: description,
		Prompt:      "List or change build options.",
		Schema:      buildOptionsToolSchema(moduleDescription),
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			return e.runBuildOptionsTool(raw)
		},
	})
}

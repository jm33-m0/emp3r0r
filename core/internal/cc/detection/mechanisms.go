package detection

import (
	"fmt"
	"slices"
	"strings"
)

// mechanismSpec is the harness-side operational contract for one loading
// mechanism. The model chooses a mechanism; the host supplies what that choice
// changes, what it can and cannot fix, and how to verify it. This keeps the
// model from inferring module internals from telemetry alone.
type mechanismSpec struct {
	Name         string
	Layer        string
	Summary      string
	Constraints  []string
	Signals      []string
	Verification string
}

var mechanismSpecs = map[string]mechanismSpec{
	"self-load": {
		Name: "self-load", Layer: "loader",
		Summary: "The loader runs the payload in its own process; no child process or injection.",
		Constraints: []string{
			"Execution proof is the loader process reaching the payload and the agent checking in.",
			"A loader that exits before calling the payload is a loader bug, not a producer bug.",
			"Do not change the producer to fix a loader-side exit.",
		},
		Signals:      []string{"process creation", "loader exit status", "payload mapping/protect", "network/check-in"},
		Verification: "the expected agent UUID checks in and the trace shows a mapping/protect of the payload",
	},
	"section-map": {
		Name: "section-map", Layer: "loader",
		Summary: "Map the payload as a file/section view instead of a private allocation.",
		Constraints: []string{
			"The loader must keep a valid backing image; a malformed PE or missing relocation makes the section map fail.",
			"Fall back to the verified path when the image map fails; do not silently skip the payload.",
			"Windows image-section semantics only. On Linux do not translate this to memfd_create: a memfd is a named kernel object and an explicit detection signal.",
		},
		Signals:      []string{"NtCreateSection/NtMapViewOfSection", "image-backed vs private memory", "network/check-in"},
		Verification: "the payload runs from an image view, the private executable region disappears, and the agent checks in",
	},
	"module-stomp": {
		Name: "module-stomp", Layer: "loader",
		Summary: "Place the payload in the executable tail of a mapped signed image.",
		Constraints: []string{
			"The host image must be mapped and large enough for the payload.",
			"The payload entry and protection must be valid for the image layout.",
		},
		Signals:      []string{"image load", "section tail write", "protection change", "network/check-in"},
		Verification: "the payload executes from an image-backed region and the agent checks in",
	},
	"pe-image": {
		Name: "pe-image", Layer: "loader",
		Summary: "Map the payload as a PE image (SEC_IMAGE) and enter its entry point.",
		Constraints: []string{
			"The source must be a valid PE with a usable entry point and relocations.",
			"A minimal image without relocations must not advertise DYNAMIC_BASE.",
		},
		Signals:      []string{"image load", "relocation/entry", "network/check-in"},
		Verification: "the image maps, the entry runs, and the agent checks in",
	},
	"remote-apc": {
		Name: "remote-apc", Layer: "loader",
		Summary: "Early-bird QueueUserAPC into a parked sacrificial process.",
		Constraints: []string{
			"The sacrificial process must start suspended and stay alive long enough.",
			"The APC entry must preserve alignment and park the thread after the payload.",
		},
		Signals:      []string{"child process", "remote thread/APC", "network/check-in"},
		Verification: "the child process runs the payload and the expected agent checks in",
	},
	"remote-thread": {
		Name: "remote-thread", Layer: "loader",
		Summary: "CreateRemoteThread in a sacrificial process.",
		Constraints: []string{
			"The sacrificial process must stay alive; pair this with a long-lived host.",
			"The remote entry must be valid at the chosen base.",
		},
		Signals:      []string{"child process", "remote thread", "network/check-in"},
		Verification: "the remote thread runs the payload and the agent checks in",
	},
	"producer": {
		Name: "producer", Layer: "producer",
		Summary: "Change the shellcode producer's source and rebuild the artifact.",
		Constraints: []string{
			"The producer must stay compatible with the active agent type.",
			"Rebuild and inspect the generated artifact before the cycle.",
			"Producer edits cannot fix a loader that never reaches the producer artifact.",
			"Static container findings such as section entropy can be changed here; include the loader-side decoder and verify check-in.",
			"The producer's build options are part of a producer change. Use BuildOptions or BuildShellcode options; Crystal Palace link options add the linker's own evasion passes.",
		},
		Signals:      []string{"build log", "artifact type/size", "payload mapping", "network/check-in"},
		Verification: "the new artifact is the active shellcode and the agent checks in",
	},
	"producer-swap": {
		Name: "producer-swap", Layer: "producer",
		Summary: "Switch to a different shellcode producer and regenerate the agent for its input type.",
		Constraints: []string{
			"BuildBeacon for the new producer's required agent type first.",
			"BuildShellcode with the new producer and its declared input option.",
			"The swap is not a source edit of the old producer.",
		},
		Signals:      []string{"agent type", "producer input option", "active shellcode", "network/check-in"},
		Verification: "the new producer's artifact is active and the expected agent checks in",
	},
	"build-flags": {
		Name: "build-flags", Layer: "loader",
		Summary: "Change the payload module's declared build options instead of its C source.",
		Constraints: []string{
			"Use BuildOptions to list and set the loader's format, inject, process, process-args, smw, or verify-ms; the host fills shellcode, output, and arch.",
			"A changed inject value changes the loading path: self is self-load, apc is remote-apc, ct is remote-thread. Label the resulting path when that is the hypothesis.",
			"Use build-flags for a non-path option such as format, process, or smw; do not label a source redesign as a build option change.",
			"One build option per round unless the options are one combined design, and state the option values in the prediction.",
		},
		Signals:      []string{"build log options", "child process/thread/APC events", "ETW-TI call stack", "network/check-in"},
		Verification: "the cycle summary records the new options and the expected agent checks in",
	},
	"static-hygiene": {
		Name: "static-hygiene", Layer: "hygiene",
		Summary: "Remove strings, imports, section names, PE header hygiene, or other static surface.",
		Constraints: []string{
			"PE checksum, non-standard sections, and unnecessary imports are deterministic; use the source hint in the hygiene backlog and fix the build or source.",
			"Patch a PE checksum after the final link, not in a generated artifact, and rebuild from source.",
			"Static hygiene does not change the loading path and cannot fix dynamic execution failures.",
			"Do not add literals or code to chase an entropy finding; that adds new static findings.",
		},
		Signals:      []string{"static analyzers", "pe/checksum", "pe/sections", "pe/import", "section entropy", "imports/strings"},
		Verification: "the targeted static finding disappears without a new high finding or an execution regression",
	},
	"stager": {
		Name: "stager", Layer: "stager",
		Summary: "Change the Linux stager source or its build options: transport, packing, sleep mask, dynload, hash style, ECH, or supervision.",
		Constraints: []string{
			"The stager must produce an executable ELF because the Linux sandbox runs it directly; raw and packed shellcode need a loader this loop does not build.",
			"The embedded C agent PIC is host-filled; a stager change must keep the agent entry and its identity contract intact.",
			"`format` and `agent-pic` are host-managed build options; change the stager's transport, unpacker, mask, dynload-mode, hash-style, ECH, or supervision through BuildOptions or source.",
		},
		Signals:      []string{"ELF structure and strings", "process exec and file events", "network connect", "Falco exec/memfd/ptrace rules", "agent check-in"},
		Verification: "the stager builds an executable that starts the agent and the expected UUID checks in",
	},
	"agent": {
		Name: "agent", Layer: "agent",
		Summary: "Change the C agent source, then rebuild the PIC that stager_linux embeds.",
		Constraints: []string{
			"The C agent source tree is the writable c_agent root; the stager module does not contain the agent behavior.",
			"Call BuildBeacon after agent edits so the new PIC has a fresh UUID and is the payload under test.",
			"An agent change cannot fix a stager that never starts the PIC; use stager for that failure.",
		},
		Signals:      []string{"agent source diff", "runtime syscalls and strings", "Falco rules", "network/check-in"},
		Verification: "the rebuilt PIC is embedded, the stager runs, and the expected UUID checks in",
	},
	"other": {
		Name: "other", Layer: "other",
		Summary: "A mechanism not covered by the catalog.",
		Constraints: []string{
			"Name the concrete loading path and the component it changes.",
			"State one falsifiable prediction and the telemetry that would show it.",
		},
		Signals:      []string{"state the expected telemetry"},
		Verification: "state the exact observed result that would confirm the prediction",
	},
}

func mechanismNames() []string {
	names := make([]string, 0, len(mechanismSpecs))
	for name := range mechanismSpecs {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// mechanismAllowedOn is the single platform filter for the catalog, forced
// plans, methodology, and RoundEvaluate's schema.
func mechanismAllowedOn(platform, name string) bool {
	if platform == platformLinux {
		return linuxMechanism(name)
	}
	if platform == platformWindows {
		return !linuxOnlyMechanism(name)
	}
	return true
}

// mechanismsForPlatform is the ordered mechanism menu for one platform:
// baseline first, platform-specific mechanisms in catalog order, other last.
func mechanismsForPlatform(platform string) []string {
	names := []string{"baseline"}
	for _, name := range mechanismNames() {
		if name == "other" || !mechanismAllowedOn(platform, name) {
			continue
		}
		names = append(names, name)
	}
	return append(names, "other")
}

// mechanismPromptList is the planner's concrete-mechanism list. Baseline is
// not a hypothesis the model chooses; other remains the escape hatch.
func mechanismPromptList(platform string) string {
	return mechanismPromptListFor(platform, true)
}

// mechanismPromptListFor omits producer mechanisms when the loop has no
// producer stage, as with a self-contained PICO or raw shellcode.
func mechanismPromptListFor(platform string, hasProducer bool) string {
	names := mechanismsForPlatform(platform)
	out := make([]string, 0, len(names)-1)
	for _, name := range names {
		if name == "baseline" {
			continue
		}
		if !hasProducer && (name == "producer" || name == "producer-swap") {
			continue
		}
		out = append(out, name)
	}
	return strings.Join(out, ", ")
}

func normalizeMechanism(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if _, ok := mechanismSpecs[name]; ok {
		return name
	}
	return "other"
}

// mechanismAppliesSourceFix reports whether a planned mechanism edits source.
// A debugger source-fix requirement rejects option-only, hygiene-only, and
// producer-swap plans until the required source fix has been measured.
func mechanismAppliesSourceFix(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "baseline", "build-flags", "static-hygiene", "producer-swap":
		return false
	default:
		return true
	}
}

// mechanismSpecFor returns the catalog entry, specialized with the active
// producer's declared input option and agent type when the mechanism touches a
// producer. The specialization comes from the module's config.json, not from a
// hardcoded module list.
func (e *evolver) mechanismSpecFor(name string) mechanismSpec {
	spec := mechanismSpecs[normalizeMechanism(name)]
	if spec.Name != "producer" && spec.Name != "producer-swap" {
		return spec
	}
	cfg, err := LoadProducer(e.cfg.ProducerDirs, e.activeProducer)
	if err != nil {
		return spec
	}
	spec.Constraints = append(spec.Constraints, fmt.Sprintf("active producer %s declares input option %q", cfg.Name, cfg.InputName))
	if e.platform() == platformLinux {
		spec.Constraints = append(spec.Constraints, "this producer takes the C agent shared object and emits raw PIC for stager_linux")
	} else if cfg.InputName == "dll" {
		spec.Constraints = append(spec.Constraints, "this producer requires kind=dll")
	} else {
		spec.Constraints = append(spec.Constraints, "this producer takes a PE input; keep the agent kind compatible")
	}
	return spec
}

// mechanismCatalogBrief is the planner's menu. The operational limits live in
// methodology/mechanism-<name>; the host injects the selected contract for the
// editor instead of repeating every mechanism in the prompt.
func mechanismCatalogBrief() string {
	return mechanismCatalogBriefFor(platformWindows)
}

// mechanismCatalogBriefFor lists the mechanisms one platform can run and names
// which of them host several independent techniques. A broad mechanism still
// needs a concrete technique in the plan.
func mechanismCatalogBriefFor(platform string) string {
	return mechanismCatalogBriefForPipeline(platform, true)
}

func mechanismCatalogBriefForPipeline(platform string, hasProducer bool) string {
	var b strings.Builder
	b.WriteString("Mechanism catalog (name a technique under broad mechanisms; read methodology/mechanism-<name> for limits):\n")
	for _, name := range mechanismsForPlatform(platform) {
		if name == "baseline" || name == "other" {
			continue
		}
		if !hasProducer && (name == "producer" || name == "producer-swap") {
			continue
		}
		spec := mechanismSpecs[name]
		if mechanismNeedsTechnique(name) {
			fmt.Fprintf(&b, "- %s (%s, several techniques)\n", spec.Name, spec.Layer)
			continue
		}
		fmt.Fprintf(&b, "- %s (%s)\n", spec.Name, spec.Layer)
	}
	return b.String()
}

// mechanismNeedsTechnique reports a mechanism that hosts independent
// techniques. The progress and prediction budgets are counted per technique so
// one failed attempt under producer does not spend an unrelated one.
func mechanismNeedsTechnique(name string) bool {
	switch normalizeMechanism(name) {
	case "producer", "producer-swap", "agent", "stager", "build-flags", "static-hygiene", "other":
		return true
	}
	return false
}

func (e *evolver) mechanismCatalogBrief() string {
	return mechanismCatalogBriefForPipeline(e.platform(), e.hasProducerPipeline())
}

func linuxMechanism(name string) bool {
	switch name {
	case "stager", "agent", "producer", "build-flags", "static-hygiene", "other":
		return true
	}
	return false
}

func linuxOnlyMechanism(name string) bool {
	switch name {
	case "stager", "agent", "build-flags":
		return true
	}
	return false
}

// mechanismBrief is the selected mechanism's contract for the editor.
func (e *evolver) mechanismBrief(name string) string {
	if e.platform() == platformLinux {
		switch normalizeMechanism(name) {
		case "build-flags":
			return "Selected mechanism: build-flags (layer stager)\n" +
				"Change one declared stager_linux option set instead of its source.\n" +
				"Constraints: format and agent-pic are host-owned; transport, unpacker, mask, dynload-mode, hash-style, ECH, and supervision are design choices. Keep format=executable.\n" +
				"Signals to inspect: build log options, ELF structure/strings, process/file/network events, Falco rules, agent check-in.\n" +
				"Verification: the cycle summary records the new options and the expected UUID checks in."
		case "static-hygiene":
			return "Selected mechanism: static-hygiene (layer hygiene)\n" +
				"Remove ELF, YARA, string, or section surface the static analyzers report.\n" +
				"Constraints: fix the build or source; do not pad or add random bytes to dilute entropy. A static hygiene change does not fix an execution failure.\n" +
				"Signals to inspect: elf/* findings, YARA matches, suspicious strings, section/permission layout.\n" +
				"Verification: the targeted static finding disappears without a new high finding or an execution regression."
		}
	}
	spec := e.mechanismSpecFor(name)
	var b strings.Builder
	fmt.Fprintf(&b, "Selected mechanism: %s (layer %s)\n", spec.Name, spec.Layer)
	fmt.Fprintf(&b, "%s\n", spec.Summary)
	if len(spec.Constraints) > 0 {
		fmt.Fprintf(&b, "Constraints: %s\n", strings.Join(spec.Constraints, " "))
	}
	if len(spec.Signals) > 0 {
		fmt.Fprintf(&b, "Signals to inspect: %s\n", strings.Join(spec.Signals, ", "))
	}
	fmt.Fprintf(&b, "Verification: %s\n", spec.Verification)
	return b.String()
}

// producerSwapHelp describes the concrete BuildBeacon/BuildShellcode steps
// for a producer target, using that module's declared input option. It keeps
// the swap instructions general instead of assuming one producer's input.
func (e *evolver) producerSwapHelp(name string) string {
	if e.platform() == platformLinux {
		return "Linux uses the malasada producer; call BuildBeacon then BuildShellcode producer=malasada, then mechanism=producer"
	}
	cfg, err := LoadProducer(e.cfg.ProducerDirs, name)
	if err != nil {
		return err.Error()
	}
	name, input := cfg.Name, cfg.InputName
	if input == "dll" {
		return fmt.Sprintf("%s needs BuildBeacon kind=dll, then BuildShellcode producer=%s, then mechanism=producer-swap", name, name)
	}
	kind := "dll"
	if input == "exe" {
		kind = "exe"
	}
	return fmt.Sprintf("%s needs BuildBeacon kind=%s, then BuildShellcode producer=%s, then mechanism=producer-swap", name, kind, name)
}

// producerRequiresDLL reports whether a producer's declared input is a DLL.
func (e *evolver) producerRequiresDLL(name string) bool {
	return e.producerAgentType(name) == "windows_dll"
}

// producerAgentType derives the payload type a producer needs from its declared
// input option, so a new producer needs no host-side switch.
func (e *evolver) producerAgentType(name string) string {
	cfg, err := LoadProducer(e.cfg.ProducerDirs, name)
	if err != nil {
		return ""
	}
	return BeaconPayloadTypeForInput(e.platform(), cfg.InputName)
}

// BeaconPayloadTypeForInput maps a producer's declared input option to the
// beacon payload type it consumes.
func BeaconPayloadTypeForInput(platform, input string) string {
	switch strings.ToLower(strings.TrimSpace(input)) {
	case "dll":
		return "windows_dll"
	case "input":
		if platform == platformWindows {
			return "windows_executable"
		}
		return "linux_so"
	}
	return ""
}

package detection

import (
	"context"
	"fmt"
	"sort"
	"strings"
)

// methodologyEntry is one scenario playbook in the local methodology KB. It is
// versioned with the harness, so the model can search for what to do in a
// situation instead of relying on a long system prompt.
type methodologyEntry struct {
	ID           string
	Title        string
	Tags         []string
	Scenario     string
	Steps        []string
	Constraints  []string
	Verification string
}

var methodologyEntries = []methodologyEntry{
	{
		ID:       "offline-after-baseline",
		Title:    "An offline cycle after a verified baseline",
		Tags:     []string{"offline", "baseline", "execution", "verification", "agent"},
		Scenario: "The baseline checked in, but a later cycle did not. The cycle is not a detection result until execution is restored.",
		Steps: []string{
			"Check whether the baseline and the cycle had the same sandbox instrumentation (coverage.delivered and providers).",
			"If the coverage changed, stop editing source: stabilize the sandbox or use the debugger.",
			"Classify the failure layer from the trace: loader-start, payload-mapping, agent-network, or agent-checkin.",
			"Fix the layer that failed, not the layer that produced the last finding.",
			"Revert the previous edit if it did not execute; do not stack another hypothesis on an unverified change.",
		},
		Constraints: []string{
			"Do not compare findings from an offline cycle with a verified cycle.",
			"A loader that exits before calling the payload is a loader bug, not a producer bug.",
			"Do not edit the producer to fix a loader-side exit.",
		},
		Verification: "the expected agent UUID checks in and the execution gate reports verified",
	},
	{
		ID:       "instrumentation-changed",
		Title:    "Sandbox instrumentation changed since the baseline",
		Tags:     []string{"instrumentation", "coverage", "rededr", "hook", "kernel", "etwti", "baseline"},
		Scenario: "The current trace delivered different providers or hook injection than the baseline. The execution result is not attributable to the source edit.",
		Steps: []string{
			"Compare the baseline and current coverage: delivered features and provider names.",
			"Run the known-good baseline artifact and the candidate artifact under the same instrumentation, and measure the same signal (first TCP connection or check-in).",
			"If the baseline also fails under the instrumentation, treat it as a sandbox issue, not a payload defect.",
			"Stabilize the instrumentation or record the guest change; then run a fresh baseline.",
		},
		Constraints: []string{
			"A candidate that works only when instrumentation is absent proves an interaction, not that the baseline is safe.",
			"Do not attribute an offline cycle to source without a controlled baseline-vs-candidate test.",
		},
		Verification: "baseline and candidate behave the same under identical instrumentation, or the instrumentation is restored",
	},
	{
		ID:       "sandbox-rededr-hook-deadlock",
		Title:    "RedEdrDll injection deadlocks a self-loading payload",
		Tags:     []string{"sandbox", "instrumentation", "rededr", "hook", "loadlibrary", "deadlock", "loader-lock"},
		Scenario: "The payload starts and maps its PICO, but stalls when the PICO calls LoadLibraryA. RedEdr loaded RedEdrDll into the process and its DllMain calls OutputDebugStringA while the loader lock is held.",
		Steps: []string{
			"Compare coverage.delivered with the verified baseline; hook or kernel appearing after the baseline means the guest changed.",
			"Read the guest RedEdr log: dll_injection=1 with the target name confirms hook injection; a baseline line 'Target filename too long' means the long artifact name prevented kernel/hook on the baseline only.",
			"Reproduce outside LitterBox: run the same artifact manually and confirm it reaches the C2. If it checks in, the packer and loader are intact.",
			"Disable --hook in the LitterBox RedEdr command, restart LitterBox, and rerun. Remove --kernel too when the baseline did not deliver it.",
			"Confirm loaded_dlls has no RedEdrDll.dll and total_api_hooks=0 before treating the cycle as valid.",
		},
		Constraints: []string{
			"Do not edit loader or producer source for a guest instrumentation deadlock.",
			"A hook-stalled process is not a detection result; its telemetry describes RedEdrDll, not the payload.",
			"Baseline and candidate must use identical instrumentation; a long artifact name can silently disable kernel/hook for one side.",
		},
		Verification: "RedEdr loads without RedEdrDll.dll, the expected UUID checks in, and baseline and candidate have equal coverage",
	},
	{
		ID:       "agent-not-checking-in",
		Title:    "The payload executes but the agent does not check in",
		Tags:     []string{"agent", "checkin", "c2", "network", "preflight", "uuid", "tofu", "config"},
		Scenario: "The process and mapping exist, but the expected UUID never checks in or the C2 sees no connection.",
		Steps: []string{
			"Confirm the process is alive and whether it has a TCP connection to the configured C2.",
			"Test the C2 address, port, DNS, and TLS from inside the guest; do not test the operator host's loopback.",
			"Check preflight and operator presence: a closed preflight rejects check-in before the payload's network stage.",
			"Check the agent identity: expected UUID, signature, TOFU pin, and config magic must match this build.",
			"Run a fresh agent artifact manually in the guest to separate payload execution from the sandbox launch path.",
		},
		Constraints: []string{
			"A manual relaunch is remediation evidence, not a clean detection baseline.",
			"An agent that checked in once is pinned: a second process with the same UUID and a new key is rejected.",
			"A live AgentStatus is the health signal. Do not require a BOF result: LitterBox terminates the beacon at the capture boundary, so the BOF may never run.",
		},
		Verification: "the expected UUID checks in and AgentStatus reports it online",
	},
	{
		ID:       "packed-payload-entropy",
		Title:    "High entropy on a packed or encrypted payload",
		Tags:     []string{"entropy", "rdata", "static", "packing", "encryption", "yara", "stringnalyzer"},
		Scenario: "A static analyzer reports high entropy on a large section that holds an encrypted or compressed payload.",
		Steps: []string{
			"Identify the container and the transformation: encrypted blob, compressed blob, or embedded shellcode.",
			"Decide whether the finding is a residual (expected for a packed payload) or part of the planned mechanism.",
			"Change the container or encoding in the component that embeds the blob; do not edit an unrelated producer.",
			"Prefer moving the blob to an overlay, resource, or separate section over padding.",
			"If encoding, account for size and entropy: base64 is about 6 bits/byte and grows 33%; hex is about 4 bits/byte and doubles size. Include the decoder in the same change.",
			"Never embed the encoded blob as one long line. Break the encoded text into lines, or interleave random zero bytes and strip them in the loader; a single-line base64 blob is a packer tell.",
			"Encoding layout (line wrapping, padding, line endings) is part of the artifact shape; test another layout if the first does not change the detection result.",
			"Query LoopMemory for the exact measured layout of this rule before writing a new encoder, and reuse the best-scoring variant instead of re-deriving it.",
			"Compress before encrypting if size matters; encrypted-compressed data is still high entropy.",
			"Run a verified cycle after the change: the loader must decode the new container and the expected agent must check in.",
		},
		Constraints: []string{
			"Do not add literals, strings, or code to chase an entropy finding; a new static high is a regression.",
			"Static hygiene does not change the loading path and cannot fix dynamic execution.",
			"Base64/hex/compression is a producer container change, not a free static win: record the size increase, new findings, and check-in result. Do not pad solely to dilute entropy.",
			"A PE overlay or resource section is a container-shape change, not an entropy fix; the classifier can read the whole file, so measure the endpoint score.",
			"Add resource/version metadata only on top of the best-scoring container; metadata on a raw high-entropy blob can raise the score.",
			"Record the exact encoding layout, container layering, and measured score in the technique note so a later cycle can reproduce a winning combination.",
		},
		Verification: "the targeted static finding disappears without a new high finding or an execution regression",
	},
	{
		ID:       "static-high-regression",
		Title:    "An edit added a new high static finding",
		Tags:     []string{"high", "regression", "static", "entropy", "strings", "score"},
		Scenario: "The cycle's high findings grew compared with the baseline, or a new high string/section appeared.",
		Steps: []string{
			"Compare the high top-findings with the baseline, not just the total count.",
			"Revert the edit that introduced the new high before testing another hypothesis.",
			"Do not report a worse static surface as progress.",
		},
		Constraints: []string{
			"An offline cycle's findings are not comparable for detection, but a new static high is still a regression.",
		},
		Verification: "the new high is gone and the baseline high set is unchanged",
	},
	{
		ID:       "pe-checksum",
		Title:    "A PE checksum or header hygiene finding",
		Tags:     []string{"pe", "checksum", "hygiene", "static", "header", "loader", "sections", "imports"},
		Scenario: "The static info analyzer reports an invalid PE checksum, a non-standard section, or an injection-capable import that is not required by the design.",
		Steps: []string{
			"Read the Static hygiene backlog in the brief; pe/* findings are stable across builds and carry a source hint.",
			"For pe/checksum, edit the loader build script after the final link to compute and write the PE optional-header CheckSum field, then rebuild from source.",
			"For pe/sections, rename or merge the custom section while preserving the linker symbols and the loader's access to the data.",
			"For pe/import, remove the unnecessary import or resolve it at runtime; verify the loader still reaches the payload.",
			"Run one static-hygiene cycle and confirm the targeted rule disappears without a new high finding or an execution regression.",
		},
		Constraints: []string{
			"Do not edit generated artifacts or tests; fix the build or source and rebuild.",
			"Do not pre-patch the loader from the host; the model owns the source change.",
			"Do not add padding, random bytes, or dead code to change a score.",
			"A checksum fix must not change the loading path; verify the agent still checks in.",
		},
		Verification: "the targeted pe/* finding is absent and the expected agent still checks in",
	},
	{
		ID:       "producer-agent-compatibility",
		Title:    "Choosing the agent type for a shellcode producer",
		Tags:     []string{"producer", "agent", "dll", "exe", "shellcode", "build"},
		Scenario: "A producer wraps an agent artifact; the agent type must match the producer's declared input.",
		Steps: []string{
			"Read the producer's config.json and find its input parameter.",
			"If the input is a DLL, BuildBeacon must use kind=dll.",
			"If the input is a PE, choose the compatible agent type and keep it for the BuildShellcode call.",
			"Build the producer artifact, inspect its type and size, then run the cycle.",
		},
		Constraints: []string{
			"A source edit of the active producer is mechanism=producer; switching producer is mechanism=producer-swap.",
			"Neither producer nor agent can fix a loader that never reaches the payload.",
		},
		Verification: "the producer's artifact is active and the expected agent checks in",
	},
	{
		ID:       "build-failure",
		Title:    "A module build fails",
		Tags:     []string{"build", "compile", "link", "toolchain", "compiler", "nasm", "java"},
		Scenario: "The build log ends with a compiler, linker, or missing-tool error, and no new artifact exists.",
		Steps: []string{
			"Read the build log tail; fix the named compiler, linker, or tool, not an unrelated source file.",
			"Do not change the module contract or delete required resources to silence a build error.",
			"Rebuild and confirm the expected artifact path exists before calling RoundEvaluate.",
		},
		Constraints: []string{
			"A build failure is not a detection result and does not consume a cycle.",
		},
		Verification: "the build reports a generated payload at the expected path",
	},
	{
		ID:       "build-option-tuning",
		Title:    "A finding that a build option controls",
		Tags:     []string{"build", "options", "flags", "inject", "format", "process", "smw", "linker", "producer"},
		Scenario: "The finding depends on the loader's container, injection path, child process, or call-stack spoofing, or on a producer or linker option, not on a source-level behavior.",
		Steps: []string{
			"Call BuildOptions for the payload module and read the declared options, defaults, choices, and current values.",
			"Match the finding to the option: format changes the host container, inject selects where the payload runs (self, apc, or ct) without changing hardening, process and process-args change the child, smw changes call-stack spoofing on every path, and verify-ms changes the post-injection check.",
			"Set one option or one combined design with BuildOptions and predict the exact event or absence the cycle must show.",
			"The cycle summary records build_options and producer_options; the host restores the last executing values on a regression.",
			"If the prediction is not observed, call RevertToPayload or BuildOptions reset before trying the next option.",
			"Producer and linker options are build options too: pass them to BuildShellcode or persist them with BuildOptions; Crystal Palace link_options is the linker's own evasion surface.",
		},
		Constraints: []string{
			"Do not change Makefile or common.mk compile flags to chase a detection; those flags are correctness fixes.",
			"Do not drop or shrink the payload; the host rejects an artifact too small to contain the active shellcode.",
			"inject=self is only valid with format=exe or dll; inject=ct needs a sacrificial process that stays alive.",
			"inject selects where the payload runs, not whether it is hardened: smw applies to self, apc, and ct alike, so a callstack finding on a self path is fixed by spoofing or by the staging strategy, not by switching to injection.",
			"A build option change is not a source redesign. Report it as a build change, not as an EditSource result.",
		},
		Verification: "the cycle summary records the new options and the expected agent checks in",
	},
	{
		ID:       "container-host-dns",
		Title:    "Reach the operator host from a Podman or Docker sandbox",
		Tags:     []string{"container", "podman", "docker", "dns", "host", "network", "c2", "sandbox", "host.containers.internal", "host.docker.internal"},
		Scenario: "A payload runs inside a PenguinBox or LitterBox container. The operator host and the sandbox do not share a loopback address, so a C2 configured as 127.0.0.1 or 10.0.2.2 is unreachable from the guest.",
		Steps: []string{
			"From inside the sandbox, test name resolution and the C2 port. Do not test from the operator host.",
			"Use host.containers.internal for Podman and host.docker.internal for Docker. These names resolve to the host gateway from the sandbox; keep the C2 port that is bound on the host.",
			"If the name does not resolve, use the host gateway address reported by the container network and verify it with a TCP connect. Do not assume 10.0.2.2; that is a QEMU guest gateway, not the Podman/Docker host.",
			"Set the generated agent address to the guest-visible host name or address. A loopback address such as 127.0.0.1 is the sandbox itself, not the operator.",
			"Rebuild the agent after changing its C2 address; a config change alone does not repair an already embedded address.",
		},
		Constraints: []string{
			"host.containers.internal is Podman's name; host.docker.internal is Docker's name. They are not interchangeable on every installation.",
			"Do not scan or guess addresses. Try the container DNS name, then the default gateway from ip route; test one candidate and rebuild the agent with it.",
			"Reaching the host does not prove the C2 is listening; verify the port and TLS/HTTP settings from the guest.",
			"Do not weaken TLS or preflight checks to work around a DNS or routing mistake.",
		},
		Verification: "the guest resolves the container host name, opens a TCP connection to the C2 port, and the expected agent checks in",
	},
	{
		ID:       "linux-glibc-dynload",
		Title:    "Choose glibc and dynload compatibility for Linux payloads",
		Tags:     []string{"linux", "glibc", "dynload", "libc", "abi", "dlopen", "compatibility", "build-options", "c_agent", "stager_linux"},
		Scenario: "A Linux payload may run on an unknown distribution. Linking for glibc 2.34 and resolving only public dlopen can fail before the agent checks in on an older host.",
		Steps: []string{
			"Read the current compatibility values before changing anything: BuildOptions for stager_linux lists dynload-mode; BuildBeacon exposes glibc_version, dynload, and libc for the C agent.",
			"Prefer auto plus glibc 2.17 for glibc payloads. auto links against the 2.17 ABI, tries the internal libc_dl symbols first, then falls back to public dlopen/dlsym/dlclose at runtime. One artifact then works on old and current glibc.",
			"Choose libc_dl only when the target is known to be older than glibc 2.34; choose public only when the target is known to be 2.34 or newer. public forces the 2.34 target and is not portable to older hosts.",
			"For stager_linux, set BuildOptions dynload-mode=auto before rebuilding. The stager Makefile derives GLIBC_VERSION from that value; do not hand-edit the generated Makefile.",
			"For the C agent, call BuildBeacon with glibc_version=2.17, dynload=auto, and libc=glibc. Rebuild the PIC and embed it through malasada. musl exposes only public dl* names, and riscv64 must use musl.",
			"If a payload fails only on an older glibc, inspect its dynamic dependencies and the selected loader before changing source. A compatibility failure is not a detection result.",
		},
		Constraints: []string{
			"Never leave a public/2.34 pair in place when the target ABI is unknown; it silently drops older hosts.",
			"auto is not a runtime dependency on libc_dl; it must have the internal-symbol fallback compiled in.",
			"Do not edit build artifacts or the generated Makefile. Change the declared build option or the C agent builder argument.",
			"A compatibility fix must still produce a payload that checks in; verify both an old and a current glibc host when available.",
		},
		Verification: "the payload uses glibc 2.17 with dynload auto, resolves dlopen on old and new hosts, and the expected agent checks in",
	},
	{
		ID:       "crystal-palace-link-options",
		Title:    "Crystal Palace linker evasion",
		Tags:     []string{"crystal", "palace", "crystal_pack", "linker", "link_options", "mutate", "shatter", "blockparty", "regdance", "disco"},
		Scenario: "A PICO or loader needs linker-level evasive transforms without changing the C behavior or the Makefile.",
		Steps: []string{
			"Set link_options on crystal_pack through BuildOptions or the BuildShellcode options; it applies the BTF options to both PICOs before export.",
			"Choose transforms: +optimize removes unreferenced functions, +gofirst keeps go() first, +disco randomizes function order, +blockparty randomizes basic blocks within functions, +shatter randomizes basic blocks program wide, +regdance randomizes non-volatile registers, and +mutate rewrites instructions with constants from a fixed seed.",
			"The spec may also change its make pic/make object options and use linker verbs such as ised, rule, dfr, mask, encode, prepend, strip, linkpost, attach, preserve, and optout.",
			"Rebuild the PICO, then run a cycle; the loader must still reach the PICO and the expected agent must check in.",
		},
		Constraints: []string{
			"The marker names, section names, and resource bindings (_DLL_, _MASK_, _PICO_, _DLLARGS_) are the artifact contract; do not rename or remove them.",
			"+unwind and +shatter are not compatible; let the linker reject an incompatible combination rather than guessing.",
			"common.mk and Makefile flags are correctness fixes (-mno-sse2, -fno-jump-tables, -fno-builtin, -fno-sanitize, -fno-stack-protector); do not change them for evasion.",
			"Apply a linker transform set to both the inner PICO and the outer loader only when the change is meant to cover both; verify execution after each new set.",
		},
		Verification: "the rebuilt PICO is active, the loader reaches it, and the expected agent checks in",
	},
	{
		ID:       "memory-scanner-evasion",
		Title:    "Placing execution so memory scanners stop calling it unbacked",
		Tags:     []string{"moneta", "patriot", "pe-sieve", "pe_sieve", "hsb", "hollows_hunter", "unbacked", "private", "rx", "callstack", "section", "smw", "spoof"},
		Scenario: "A memory scanner reports the payload's execution as a private, unbacked, or abnormal executable region, or as a callstack that runs through private or non-executable pages.",
		Steps: []string{
			"Read the analyzer's own rule and region: moneta names the state (Mapped/Private) and the annotation, patriot names base/protection/size, pe-sieve counts implanted regions and dumps their bases, and hsb names the thread whose callstack was abnormal.",
			"Use the host owner attribution: a region matching the active shellcode is the loader's outer PICO, so the loader's execution strategy owns it; an unmatched executable region is inside the producer PICO, so the producer owns it.",
			"For an outer-PICO region, change the loader's execution path, not the producer: file- or section-backed mapping replaces a private allocate, and executing from an already-mapped image page removes a fresh private RX region.",
			"For a producer region, change the producer: a section view for the nested image, or the producer's own evasive surface such as Crystal Palace link_options, changes the layout the scanner classified.",
			"Callstack findings are about where the thread's frames live, not the API it called: address-space or call-stack spoofing must be active at the point the flagged thread runs, and an option that is inert on the current loading path will not change the callstack.",
			"Verify with the same analyzer: the region or callstack finding must be absent in the next trace while execution stays verified.",
		},
		Constraints: []string{
			"Trade a classified region only for a better class: a private RX moved into a pagefile section is still mapped executable memory, so predict the scanner's actual label, not the absence of any finding.",
			"One edit cannot remove a loader region and a producer region; plan per owner.",
			"Scanner text is evidence, not a source location; use the owner and the mechanism catalog to choose the edit.",
		},
		Verification: "the analyzer's region or callstack finding is gone in a verified trace, or the residual states the analyzer's own label for the remaining region",
	},
	{
		ID:       "no-comparable-baseline",
		Title:    "No comparable verified baseline",
		Tags:     []string{"baseline", "verified", "restore", "comparison"},
		Scenario: "The last verified execution is absent, stale, or was restored incompletely.",
		Steps: []string{
			"Restore the last verified source and shellcode before another hypothesis.",
			"If the restore is incomplete, say so and fix execution before comparing findings.",
			"Do not use an offline or recovered_by=guest-debugger cycle as a detection baseline.",
		},
		Constraints: []string{
			"Finding counts are comparable only between verified cycles.",
		},
		Verification: "a verified baseline exists and its source/shellcode are the active ones",
	},
	{
		ID:       "pe-subsystem-identity",
		Title:    "PE subsystem is identity, not an evasion lever",
		Tags:     []string{"pe", "subsystem", "gui", "console", "cui", "pe-header", "identity", "elastic"},
		Scenario: "A Windows PE carrier can declare the GUI (2) or console (3) subsystem. A worker may flip it as a cheap file-shape change, but the endpoint classifier does not consistently reward either value.",
		Steps: []string{
			"Read the subsystem from the Optional Header and keep the entry point consistent with it; flipping the field alone does not change execution, so execution does not validate the change.",
			"Compare the endpoint classifier score of the two builds directly; a missing console window or a lower static count is not evidence of a lower score.",
			"When the module manifest declares preflight.pe.subsystem, satisfy it; the host stops the cycle when the built image does not match.",
		},
		Constraints: []string{
			"In the local Elastic lab (endpointpe-v4-model 4.0.73000), three controlled pairs were measured: console 3 at 0.690 vs GUI 2 at 0.849, both at 0.942, and console 3 at 0.6905 vs GUI 2 at 0.6905. GUI was never lower; two pairs were identical.",
			"Do not spend a cycle on the subsystem alone, and do not combine the flip with another identity edit before the score comparison.",
		},
		Verification: "the built image reports the intended subsystem and its endpoint score is compared with the previous carrier",
	},
}

func methodologyEntriesAll() []methodologyEntry {
	return methodologyEntriesFor("")
}

// methodologyEntriesFor filters mechanism playbooks the active platform cannot
// use. A Linux loop must not receive Windows loader mechanics that read as a
// suggestion to translate them into a memfd.
func methodologyEntriesFor(platform string) []methodologyEntry {
	entries := append([]methodologyEntry{}, methodologyEntries...)
	for _, name := range mechanismsForPlatform(platform) {
		if name == "baseline" || name == "other" {
			continue
		}
		spec := mechanismSpecs[name]
		entries = append(entries, methodologyEntry{
			ID:           "mechanism-" + spec.Name,
			Title:        "Mechanism: " + spec.Name,
			Tags:         []string{"mechanism", spec.Name, spec.Layer},
			Scenario:     spec.Summary,
			Steps:        spec.Signals,
			Constraints:  spec.Constraints,
			Verification: spec.Verification,
		})
	}
	return entries
}

func methodologyTerms(query string) []string {
	return strings.FieldsFunc(strings.ToLower(query), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_')
	})
}

// methodologySearch ranks local scenario playbooks against a query. It runs
// without the external knowledge DB, so the harness always has methodology.
func methodologySearch(query string, limit int) []KnowledgeHit {
	return methodologySearchFor(query, limit, "")
}

func methodologySearchFor(query string, limit int, platform string) []KnowledgeHit {
	terms := methodologyTerms(query)
	if len(terms) == 0 {
		return nil
	}
	type scored struct {
		entry methodologyEntry
		score int
	}
	var candidates []scored
	for _, entry := range methodologyEntriesFor(platform) {
		text := strings.ToLower(strings.Join([]string{
			entry.ID, entry.Title, strings.Join(entry.Tags, " "), entry.Scenario,
			strings.Join(entry.Steps, " "), strings.Join(entry.Constraints, " "),
		}, " "))
		score := 0
		for _, term := range terms {
			if strings.Contains(text, term) {
				score++
			}
		}
		if score > 0 {
			candidates = append(candidates, scored{entry: entry, score: score})
		}
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].score != candidates[j].score {
			return candidates[i].score > candidates[j].score
		}
		return candidates[i].entry.ID < candidates[j].entry.ID
	})
	if limit <= 0 || limit > len(candidates) {
		limit = len(candidates)
	}
	hits := make([]KnowledgeHit, 0, limit)
	for _, candidate := range candidates[:limit] {
		hits = append(hits, KnowledgeHit{
			DocRef:   "methodology/" + candidate.entry.ID,
			Notebook: "methodology",
			Title:    candidate.entry.Title,
			Snippet:  candidate.entry.Scenario,
			Score:    float64(candidate.score),
		})
	}
	return hits
}

// methodologyDocInfos lists the local methodology entries for KnowledgeList
// and KnowledgeStats. Methodology is built in, so it is visible even when the
// external cache is empty or absent.
func methodologyDocInfos(platform string) []KnowledgeDocInfo {
	entries := methodologyEntriesFor(platform)
	out := make([]KnowledgeDocInfo, 0, len(entries))
	for _, entry := range entries {
		out = append(out, KnowledgeDocInfo{
			DocRef:   "methodology/" + entry.ID,
			Notebook: "methodology",
			Title:    entry.Title,
			Summary:  true,
			Content:  true,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DocRef < out[j].DocRef })
	return out
}

// methodologyDoc renders one local entry for KnowledgeRead.
func methodologyDoc(ref string) (KnowledgeDoc, bool) {
	return methodologyDocFor(ref, "")
}

func methodologyDocFor(ref, platform string) (KnowledgeDoc, bool) {
	id := strings.TrimPrefix(strings.TrimSpace(ref), "methodology/")
	for _, entry := range methodologyEntriesFor(platform) {
		if entry.ID != id {
			continue
		}
		var b strings.Builder
		fmt.Fprintf(&b, "# %s\n\n%s\n", entry.Title, entry.Scenario)
		if len(entry.Steps) > 0 {
			b.WriteString("\n## Steps\n")
			for _, step := range entry.Steps {
				fmt.Fprintf(&b, "- %s\n", step)
			}
		}
		if len(entry.Constraints) > 0 {
			b.WriteString("\n## Constraints\n")
			for _, constraint := range entry.Constraints {
				fmt.Fprintf(&b, "- %s\n", constraint)
			}
		}
		if entry.Verification != "" {
			fmt.Fprintf(&b, "\n## Verification\n%s\n", entry.Verification)
		}
		return KnowledgeDoc{
			DocRef:   ref,
			Notebook: "methodology",
			Title:    entry.Title,
			Artifact: "content",
			Content:  b.String(),
		}, true
	}
	return KnowledgeDoc{}, false
}

// searchKnowledge merges the local methodology entries with the external
// reference cache. Methodology is always available; the external cache is
// optional. Results are deduplicated by document reference.
func (e *evolver) searchKnowledge(ctx context.Context, query, notebook string, limit int) []KnowledgeHit {
	if limit <= 0 || limit > maxKnowledgeHits {
		limit = 10
	}
	notebook = strings.ToLower(strings.TrimSpace(notebook))
	var hits []KnowledgeHit
	if notebook == "" || notebook == "methodology" {
		hits = methodologySearchFor(query, limit, e.platform())
	}
	if e.knowledge != nil && notebook != "methodology" {
		external, err := e.knowledge.Search(ctx, query, notebook, limit)
		if err == nil {
			hits = append(hits, external...)
		}
	}
	seen := make(map[string]bool, len(hits))
	merged := hits[:0]
	for _, hit := range hits {
		if hit.DocRef == "" || seen[hit.DocRef] {
			continue
		}
		seen[hit.DocRef] = true
		merged = append(merged, hit)
		if len(merged) == limit {
			break
		}
	}
	return merged
}

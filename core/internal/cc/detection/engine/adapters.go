package engine

import (
	"context"
	"fmt"
	"os"
	"strings"

	buildkit "github.com/jm33-m0/emp3r0r/core/internal/cc/detection/buildkit"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/knowledge"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/loopmem"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/mechanisms"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

// memory returns a LoopMemory store bound to this evolver's telemetry database
// and live state callbacks.
func (e *evolver) memory() *loopmem.Store {
	if e == nil {
		return nil
	}
	return &loopmem.Store{
		DB:               e.db,
		Cfg:              e.cfg,
		RoundLoopIDFn:    e.roundLoopID,
		CurrentMechanism: e.currentRoundMechanism,
		EdrSelectedFn:    e.edrSelected,
		LogClassFn:       e.logClass,
		LastComparisonFn: func() *model.Cycle { return e.lastComparison },
		RetainedBaseFn:   func() *model.Cycle { return e.retainedBaseline },
		ComparisonForFn:  e.comparisonBaselineFor,
		MemoryBaseForFn:  e.memoryBaselineFor,
		LoadRoundStateFn: e.loadRoundState,
		RoundPlateauFn:   e.roundPlateauState,
	}
}

func (e *evolver) setDebugTargets(targets []evolvecore.DebugTarget) {
	if len(targets) == 0 {
		e.debugTargets.Store(nil)
		return
	}
	e.debugTargets.Store(&targets)
}

func (e *evolver) takeDebugTargets() []evolvecore.DebugTarget {
	pending := e.debugTargets.Swap(nil)
	if pending == nil {
		return nil
	}
	return *pending
}

func (e *evolver) recordProducerRead(module, rel string) {
	if e == nil {
		return
	}
	e.producerReads.Store(module+"|"+strings.ToLower(rel), struct{}{})
}

func (e *evolver) signatureArtifact(ctx context.Context) (string, error) {
	iteration := e.iteration()
	if iteration == 0 {
		if cycles := e.recentCycles(1); len(cycles) > 0 {
			iteration = cycles[0].Iteration
		}
	}
	if record, ok, err := e.db.BuildForIteration(ctx, e.cfg.LoopID, iteration); err == nil && ok && strings.TrimSpace(record.Artifact) != "" {
		return record.Artifact, nil
	}
	if artifact, err := e.db.LatestArtifactForLoop(ctx, e.roundLoopID(), iteration); err == nil && strings.TrimSpace(artifact) != "" {
		return artifact, nil
	}
	if artifact, _ := e.debugArtifact(); strings.TrimSpace(artifact) != "" {
		if info, err := os.Stat(artifact); err == nil && !info.IsDir() {
			return artifact, nil
		}
	}
	return "", fmt.Errorf("no build artifact for cycle %d", iteration)
}

func (e *evolver) mechanismCatalogBrief() string {
	return mechanisms.CatalogBriefForPipeline(e.platform(), e.hasProducerPipeline())
}

func (e *evolver) mechanismSpecFor(name string) mechanisms.Spec {
	spec := mechanisms.Specs[mechanisms.Normalize(name)]
	if spec.Name != "producer" && spec.Name != "producer-swap" {
		return spec
	}
	cfg, err := buildkit.LoadProducer(e.cfg.ProducerDirs, e.activeProducer)
	if err != nil {
		return spec
	}
	spec.Constraints = append(append([]string(nil), spec.Constraints...), fmt.Sprintf("active producer %s declares input option %q", cfg.Name, cfg.InputName))
	if e.platform() == platformLinux {
		spec.Constraints = append(spec.Constraints, "this producer takes the C agent shared object and emits raw PIC for stager_linux")
	} else if cfg.InputName == "dll" {
		spec.Constraints = append(spec.Constraints, "this producer requires kind=dll")
	} else {
		spec.Constraints = append(spec.Constraints, "this producer takes a PE input; keep the agent kind compatible")
	}
	return spec
}

func (e *evolver) mechanismBrief(name string) string {
	if e.platform() == platformLinux {
		switch mechanisms.Normalize(name) {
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

func (e *evolver) producerSwapHelp(name string) string {
	if e.platform() == platformLinux {
		return "Linux uses the malasada producer; call BuildBeacon then BuildShellcode producer=malasada, then mechanism=producer"
	}
	cfg, err := buildkit.LoadProducer(e.cfg.ProducerDirs, name)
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

func (e *evolver) producerRequiresDLL(name string) bool {
	return e.producerAgentType(name) == "windows_dll"
}

func (e *evolver) producerAgentType(name string) string {
	cfg, err := buildkit.LoadProducer(e.cfg.ProducerDirs, name)
	if err != nil {
		return ""
	}
	return mechanisms.BeaconPayloadTypeForInput(e.platform(), cfg.InputName)
}

func (e *evolver) searchKnowledge(ctx context.Context, query, notebook string, limit int) []knowledge.KnowledgeHit {
	if limit <= 0 || limit > knowledge.MaxKnowledgeHits {
		limit = 10
	}
	notebook = strings.ToLower(strings.TrimSpace(notebook))
	var hits []knowledge.KnowledgeHit
	if notebook == "" || notebook == "methodology" {
		hits = knowledge.MethodologySearchFor(query, limit, e.platform())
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

package detection

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/modules"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
	"github.com/jm33-m0/emp3r0r/core/lib/modconfig"
)

// producerBuildPlan is the validated input for one producer build.
type producerBuildPlan struct {
	cfg       ProducerConfig
	input     string
	inputName string
	flags     map[string]string
}

func validateProducerSuppliedOptions(producer string, declared def.ModOptions, supplied map[string]string) (map[string]string, error) {
	flags := map[string]string{}
	for name, value := range supplied {
		opt, ok := declared[name]
		if !ok || opt == nil {
			return nil, fmt.Errorf("%s has no option %q; available: %s", producer, name, producerOptionNames(declared))
		}
		if opt.Internal {
			return nil, fmt.Errorf("%s option %q is filled in by the C2", producer, name)
		}
		if err := modconfig.ValidateOption(opt, value); err != nil {
			return nil, fmt.Errorf("%s option %q: %w", producer, name, err)
		}
		flags[name] = value
	}
	return flags, nil
}

func validateProducerRequiredOptions(producer string, declared def.ModOptions, flags map[string]string, deferred string) error {
	for name, opt := range declared {
		if opt == nil || opt.Internal || !opt.Required {
			continue
		}
		// The input parameter is resolved by the host, not the model, so its
		// required check runs after producerInput fills it.
		if name == deferred {
			continue
		}
		if strings.TrimSpace(flags[name]) == "" {
			return fmt.Errorf("%s requires option %q", producer, name)
		}
	}
	return nil
}

func (e *evolver) planProducerBuild(producerName string, supplied map[string]string) (producerBuildPlan, error) {
	cfg, err := LoadProducer(e.cfg.ProducerDirs, producerName)
	if err != nil {
		return producerBuildPlan{}, err
	}
	producer, inputName := cfg.Name, cfg.InputName
	supplied = e.mergeProducerOptions(producer, supplied)
	if value, ok := supplied[inputName]; ok && strings.TrimSpace(value) != "" {
		return producerBuildPlan{}, fmt.Errorf("%s input is host-filled from the active beacon artifact; call BuildBeacon first", producer)
	}
	flags, err := validateProducerOptions(producer, cfg.Options, supplied, inputName)
	if err != nil {
		return producerBuildPlan{}, err
	}
	payloadDir, err := filepath.Abs(e.payloadDir())
	if err != nil {
		return producerBuildPlan{}, fmt.Errorf("resolve payload directory: %w", err)
	}
	for name, value := range flags {
		if err := validateProducerPathOption(name, value, payloadDir); err != nil {
			return producerBuildPlan{}, err
		}
	}
	input, err := e.producerInput(producer, inputName, flags[inputName])
	if err != nil {
		return producerBuildPlan{}, err
	}
	if _, err := producerInputKind(producer, input); err != nil {
		return producerBuildPlan{}, err
	}
	flags[inputName] = input
	return producerBuildPlan{cfg: cfg, input: input, inputName: inputName, flags: flags}, nil
}

func (e *evolver) nextProducerOutputPath(producer string) (string, error) {
	e.shellSeq++
	outDir := filepath.Join(e.cfg.StoreRoot, "shellcode", sanitizeName(e.cfg.LoopID))
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return "", fmt.Errorf("create shellcode directory: %w", err)
	}
	return filepath.Join(outDir, fmt.Sprintf("%s-%d.bin", producer, e.shellSeq)), nil
}

func (e *evolver) runProducerBuild(cfg ProducerConfig, flags map[string]string) (string, error) {
	build := e.cfg.BuildProducer
	if build == nil {
		build = modules.BuildLocalModuleAt
	}
	buildLog, buildErr := build(cfg.Dir, cfg.Name, flags)
	if len(buildLog) > maxEvolveBuildLog {
		buildLog = buildLog[:maxEvolveBuildLog] + "\n[build log truncated]\n"
	}
	e.logClass(logging.ClassBuild, "%s", buildLog)
	if buildErr != nil {
		return buildLog, fmt.Errorf("%w: producer %s build failed: %w", errBuildFailed, cfg.Name, buildErr)
	}
	return buildLog, nil
}

func (e *evolver) validateProducerArtifact(producer, output, buildLog string) (Artifact, error) {
	artifact, err := producerArtifact(buildLog, output)
	if err != nil {
		return Artifact{}, fmt.Errorf("%w: producer %s: %w", errBuildFailed, producer, err)
	}
	if artifact.Size < minAgentShellcodeBytes {
		return Artifact{}, fmt.Errorf("%w: producer output is only %d bytes; a real agent shellcode is larger", errBuildFailed, artifact.Size)
	}
	if err := ensureWithin(filepath.Join(e.cfg.StoreRoot, "shellcode"), artifact.Path); err != nil {
		return Artifact{}, fmt.Errorf("%w: producer output escapes the detection store", errBuildFailed)
	}
	return artifact, nil
}

func (e *evolver) activateProducerShellcode(producer, inputName string, flags map[string]string, input, artifactPath string) {
	e.rememberProducerOptions(producer, flags, inputName)
	oldShellcode := e.shellcode
	e.shellcode = artifactPath
	e.shellcodeGenerated = true
	e.cleanupShellcode(oldShellcode)
	e.activeProducer = producer
	e.sessionPayloadUpdated.Store(true)
	if e.agentArtifact != "" && sameSourceDir(input, e.agentArtifact) {
		e.agentNeedsWrap.Store(false)
	}
}

func (e *evolver) revertTargetID(ctx context.Context, payloadKey string) (int64, error) {
	id, err := payloadIDByKey(ctx, e.db.db, payloadKey)
	if err != nil {
		return 0, err
	}
	if id == 0 {
		return 0, fmt.Errorf("payload %q is not recorded", payloadKey)
	}
	return id, nil
}

func (e *evolver) loadRevertEdits(ctx context.Context, payloadID int64) ([]revertEdit, error) {
	base, pattern := e.revertLoopFilter()
	rows, err := e.db.db.QueryContext(ctx, `
		SELECT id, COALESCE(module, ''), file, old, new, created FROM loop_edits
		WHERE (loop_id = ? OR loop_id LIKE ?) AND next_payload_id IS NOT NULL AND next_payload_id > ? AND reverted = 0
		ORDER BY id DESC LIMIT ?`, base, pattern, payloadID, maxRevertEdits+1)
	if err != nil {
		return nil, fmt.Errorf("read edit history: %w", err)
	}
	edits, err := scanRevertEdits(rows)
	if err != nil {
		return nil, err
	}
	return edits, nil
}

func (e *evolver) revertWithoutEdits(target *cycleSummary, optionsChanged bool, payloadKey string) (int, bool, error) {
	if optionsChanged {
		e.summaryBuildOptions(target)
		e.logClass(logging.ClassEdit, "restored build options from payload %s", payloadKey)
		return 0, true, nil
	}
	return 0, false, fmt.Errorf("no recorded edits or build option changes were made after payload %q", payloadKey)
}

func revertEditWrite(root sourceRoot, item revertEdit) (sourceWrite, error) {
	switch {
	case item.created:
		path, err := removeCreatedSourceFile(root, item.file, item.new)
		if err != nil {
			return sourceWrite{}, fmt.Errorf("revert %s/%s: %w", root.Name, item.file, err)
		}
		return sourceWrite{Path: path}, nil
	case item.old != "" && item.new == "":
		write, err := createSourceFile(root, item.file, item.old)
		if err != nil {
			return sourceWrite{}, fmt.Errorf("revert %s/%s: %w", root.Name, item.file, err)
		}
		return write, nil
	default:
		write, err := writeSourceFile(root, item.file, item.new, item.old)
		if err != nil {
			return sourceWrite{}, fmt.Errorf("revert %s/%s: %w", root.Name, item.file, err)
		}
		return write, nil
	}
}

func rollbackRevertWrite(item revertEdit, write sourceWrite) error {
	switch {
	case item.created:
		if restoreErr := os.WriteFile(write.Path, []byte(item.new), 0o644); restoreErr != nil {
			return fmt.Errorf("recreate %s failed: %v", item.file, restoreErr)
		}
	case item.old != "" && item.new == "":
		if removeErr := os.Remove(write.Path); removeErr != nil {
			return fmt.Errorf("remove %s failed: %v", item.file, removeErr)
		}
	default:
		if restoreErr := restoreSourceFile(write.Path, write.Original); restoreErr != nil {
			return fmt.Errorf("restore %s failed: %v", item.file, restoreErr)
		}
	}
	return nil
}

func (e *evolver) saveRevertEdit(ctx context.Context, root sourceRoot, item revertEdit, write sourceWrite, label string) error {
	if err := e.db.SaveEdit(ctx, EditRecord{
		LoopID: e.cfg.LoopID, Iteration: e.iteration(),
		Module: root.Name, File: item.file, Old: item.new, New: item.old,
		Reason: "revert to payload " + label, Kind: EditKindRestore,
	}); err != nil {
		if rollbackErr := rollbackRevertWrite(item, write); rollbackErr != nil {
			return fmt.Errorf("save revert: %w (%v)", err, rollbackErr)
		}
		return fmt.Errorf("save revert: %w", err)
	}
	return nil
}

package engine

import (
	"context"
	"database/sql"
	"debug/elf"
	"debug/pe"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/knowledge"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/telemetry"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/workspace"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/modules"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
	"github.com/jm33-m0/emp3r0r/core/lib/modconfig"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
)

const (
	// maxProducerShellcodeBytes bounds one producer module artifact.
	maxProducerShellcodeBytes = 32 << 20
	// maxRevertEdits bounds one revert operation.
	maxRevertEdits = 60
)

// buildShellcodeTool runs a configured shellcode producer module with validated
// options and makes its artifact the shellcode for the next loader build.
func (e *evolver) buildShellcodeTool() tool.CoreTool {
	description := "Run the configured shellcode producer on the active beacon artifact. " +
		"The host supplies the input, output path, and arch from the pipeline; pass producer and its declared options only. " +
		"The output becomes the shellcode later rounds load. " +
		"Call BuildBeacon first when a dynamic round needs a fresh UUID; reusing a shellcode violates TOFU. " +
		"Edit the producer module first (module=\"donut\") to change how the generator itself behaves; its build options, " +
		"including Crystal Palace link options, are changed with options or the BuildOptions tool. " +
		"Options persist for the active producer and survive agent rotation. " +
		"crystal_pack accepts only a dll beacon; the host rejects any other kind before the build."
	producerDescription := "Producer module name: donut or crystal_pack."
	if e.platform() == platformLinux {
		description = "Run the malasada producer on the active linux_so beacon. " +
			"The host supplies the input, output path, and arch; pass producer and its declared options only. " +
			"It writes a raw PIC blob that becomes the shellcode later rounds embed in stager_linux. " +
			"Call BuildBeacon first for a fresh UUID. Malasada source changes its ELF patching or stage0 behavior; options are call-export and compress."
		producerDescription = "Producer module name: malasada."
	}
	return tool.Build(tool.Spec{
		Name:        model.ToolBuildShellcode,
		Description: description,
		Prompt:      "Build shellcode with a producer module.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"producer": map[string]any{
					"type":        "string",
					"description": producerDescription,
				},
				"options": map[string]any{
					"type":                 "object",
					"description":          "Producer parameters declared in its config.json; values are strings.",
					"additionalProperties": map[string]any{"type": "string"},
				},
				"note": map[string]any{"type": "string", "description": "What this producer change is testing."},
			},
			"required": []string{"producer"},
		},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var args struct {
				Producer string            `json:"producer"`
				Options  map[string]string `json:"options"`
				Note     string            `json:"note"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return tool.Errorf("invalid arguments"), nil
			}
			artifact, flags, buildLog, err := e.buildShellcodeWithProducer(ctx, args.Producer, args.Options, args.Note)
			if err != nil {
				return tool.Errorf(fmt.Sprintf("%v", err)), nil
			}
			message := "the next round builds the payload module with this shellcode"
			if e.platform() == platformLinux {
				message = "the next round embeds this PIC in the payload module"
			}
			out := map[string]any{
				"producer":          e.activeProducer,
				"path":              artifact.Path,
				"sha256":            artifact.SHA256,
				"size":              artifact.Size,
				"active":            true,
				"message":           message,
				"options":           sanitizeProducerOptions(flags),
				"persisted_options": e.activeProducerOptions(),
				"build_tail":        lastLines(buildLog, 12),
			}
			data, _ := json.Marshal(out)
			return tool.Text(string(data)), nil
		},
	})
}

func validateProducerOptions(producer string, declared def.ModOptions, supplied map[string]string, deferred string) (map[string]string, error) {
	flags, err := validateProducerSuppliedOptions(producer, declared, supplied)
	if err != nil {
		return nil, err
	}
	if err := validateProducerRequiredOptions(producer, declared, flags, deferred); err != nil {
		return nil, err
	}
	return flags, nil
}

func producerOptionNames(declared def.ModOptions) string {
	names := make([]string, 0, len(declared))
	for name, opt := range declared {
		if opt == nil || opt.Internal {
			continue
		}
		names = append(names, name)
	}
	slices.Sort(names)
	return strings.Join(names, ", ")
}

// producerInputName finds the parameter that receives the input PE.
func producerInputName(producer string, declared def.ModOptions) (string, error) {
	if _, ok := declared["input"]; ok {
		return "input", nil
	}
	if _, ok := declared["dll"]; ok {
		return "dll", nil
	}
	names := producerOptionNames(declared)
	for name, opt := range declared {
		if opt != nil && opt.Required && !opt.Internal {
			return name, nil
		}
	}
	return "", fmt.Errorf("%s declares no input parameter (declared: %s)", producer, names)
}

// validateProducerPathOption keeps every file-path option a producer accepts
// inside the operator payload directory. An option such as donut's decoy is
// embedded into the generated shellcode, so it must not read arbitrary host
// files; symlinks and non-regular files are rejected.
func validateProducerPathOption(name, value, baseDir string) error {
	switch name {
	case "input", "dll", "decoy":
	default:
		return nil
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	abs, err := filepath.Abs(value)
	if err != nil {
		return fmt.Errorf("resolve %s %q: %w", name, value, err)
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return fmt.Errorf("inspect %s %q: %w", name, value, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s %q is a symlink", name, value)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s %q is not a regular file", name, value)
	}
	if err := model.EnsureWithin(baseDir, abs); err != nil {
		return fmt.Errorf("%s %q is outside the operator payload directory", name, value)
	}
	return nil
}

// producerInput validates the input PE. The host-built agent is the only
// default, so the model cannot point a producer at an arbitrary file.
func (e *evolver) producerInput(producer, inputName, value string) (string, error) {
	input := strings.TrimSpace(value)
	if input == "" {
		// Rotation and the default producer run use the beacon the host just
		// built. A producer that needs a DLL gets the same artifact.
		input = e.agentArtifact
	}
	if input == "" {
		return "", fmt.Errorf("%s requires %q", producer, inputName)
	}
	abs, err := filepath.Abs(input)
	if err != nil {
		return "", fmt.Errorf("resolve input: %w", err)
	}
	info, err := os.Stat(abs)
	if err != nil || !info.Mode().IsRegular() {
		return "", fmt.Errorf("input %q is not a regular file", input)
	}
	switch strings.ToLower(filepath.Ext(abs)) {
	case ".exe", ".dll", ".bin", ".so", ".elf":
	default:
		return "", fmt.Errorf("input %q must be a PE, ELF shared object, or shellcode file", input)
	}
	base, err := filepath.Abs(e.payloadDir())
	if err != nil {
		return "", fmt.Errorf("resolve payload directory: %w", err)
	}
	if err := model.EnsureWithin(base, abs); err != nil {
		return "", fmt.Errorf("input %q is outside the operator payload directory", input)
	}
	return abs, nil
}

func producerArtifact(buildLog, want string) (model.Artifact, error) {
	payloads := model.ParseGeneratedPayloads(buildLog)
	wantAbs, _ := filepath.Abs(want)
	reported := false
	for _, payload := range payloads {
		if abs, err := filepath.Abs(payload.Path); err == nil && abs == wantAbs {
			reported = true
			break
		}
	}
	if !reported {
		// Some producers print their own output line, for example
		// "[+] PICO shellcode written to ...", instead of the generated-payload
		// marker. The requested path still has to appear in the build log.
		reported = strings.Contains(buildLog, wantAbs)
	}
	if !reported {
		return model.Artifact{}, fmt.Errorf("producer did not report %s as its generated payload", want)
	}
	artifact, err := model.InspectArtifact(wantAbs)
	if err != nil {
		return model.Artifact{}, err
	}
	if artifact.Size <= 0 || artifact.Size > maxProducerShellcodeBytes {
		return model.Artifact{}, fmt.Errorf("producer output size %d is out of bounds", artifact.Size)
	}
	artifact.Kind = "shellcode"
	return artifact, nil
}

// producerInputKind enforces the artifact kind a producer can consume. The
// producer's own build script would otherwise fail late with a linker error,
// or silently produce a PICO that cannot execute, so the host rejects the
// combination before the build.
func producerInputKind(producer, path string) (string, error) {
	// The producer's manifest decides which beacon kinds it accepts. The
	// detection of the actual file kind is generic; only the declaration is
	// per-module.
	actual := beaconArtifactKind(path)
	accepted := producerAcceptsKinds(producer)
	if len(accepted) == 0 || actual == "" {
		return actual, nil
	}
	for _, kind := range accepted {
		if strings.EqualFold(strings.TrimSpace(kind), actual) {
			return actual, nil
		}
	}
	return "", fmt.Errorf("%s accepts beacon kinds %s; this artifact is %s",
		producer, strings.Join(accepted, ", "), actual)
}

// beaconArtifactKind names the beacon kind a file holds by its content, not its
// name.
func beaconArtifactKind(path string) string {
	if file, err := pe.Open(path); err == nil {
		defer func() { _ = file.Close() }()
		if file.Characteristics&pe.IMAGE_FILE_DLL != 0 {
			return "dll"
		}
		return "exe"
	}
	if file, err := elf.Open(path); err == nil {
		defer func() { _ = file.Close() }()
		if file.Type == elf.ET_DYN {
			return "so"
		}
		return "elf"
	}
	return "bin"
}

// producerAcceptsKinds reads the beacon kinds a producer module declares in
// its manifest. A producer without a declaration accepts any input.
func producerAcceptsKinds(producer string) []string {
	dir, ok := workspace.ProducerForName(producer)
	if !ok {
		return nil
	}
	configs, err := modconfig.ReadConfigs(filepath.Join(dir, "config.json"))
	if err != nil {
		return nil
	}
	for _, mod := range configs {
		if mod != nil && strings.EqualFold(mod.Name, producer) {
			return mod.BeaconKinds
		}
	}
	return nil
}

// ValidateProducerInput exposes the producer input contract to the operator
// and MCP build paths, which build the beacon before running the producer.
func ValidateProducerInput(producer, path string) error {
	_, err := producerInputKind(producer, path)
	return err
}

// buildShellcodeWithProducer validates the producer options, runs the
// producer, records the output, and makes it the active shellcode. The model
// tool and automatic agent rotation share this path.
func (e *evolver) buildShellcodeWithProducer(ctx context.Context, producerName string, supplied map[string]string, note string) (model.Artifact, map[string]string, string, error) {
	plan, err := e.planProducerBuild(producerName, supplied)
	if err != nil {
		return model.Artifact{}, nil, "", err
	}
	output, err := e.nextProducerOutputPath(plan.cfg.Name)
	if err != nil {
		return model.Artifact{}, nil, "", err
	}
	flags := plan.cfg.WrapFlags(plan.input, output, plan.flags)
	e.logClass(logging.ClassBuild, "producer %s: building %s -> %s", plan.cfg.Name, plan.input, output)
	buildLog, err := e.runProducerBuild(plan.cfg, flags)
	if err != nil {
		return model.Artifact{}, nil, buildLog, err
	}
	artifact, err := e.validateProducerArtifact(plan.cfg.Name, output, buildLog)
	if err != nil {
		return model.Artifact{}, nil, buildLog, err
	}
	if err := e.saveShellcode(ctx, plan.cfg.Name, artifact, flags, note); err != nil {
		return model.Artifact{}, nil, buildLog, fmt.Errorf("record shellcode: %w", err)
	}
	e.activateProducerShellcode(plan.cfg.Name, plan.inputName, flags, plan.input, artifact.Path)
	return artifact, flags, buildLog, nil
}

func (e *evolver) saveShellcode(ctx context.Context, producer string, artifact model.Artifact, options map[string]string, note string) error {
	encoded, _ := json.Marshal(sanitizeProducerOptions(options))
	if e.db != nil && e.db.SQL() != nil {
		if _, err := e.db.SQL().ExecContext(ctx, `
			INSERT INTO loop_shellcodes(loop_id, iteration, producer, path, sha256, size, options, created_at)
			VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
			e.cfg.LoopID, e.iteration()+1, producer, artifact.Path, artifact.SHA256, artifact.Size,
			string(encoded), time.Now().UTC().UnixMilli()); err != nil {
			return err
		}
	}
	e.logClass(logging.ClassEdit, "shellcode: %s %s (%d bytes) note=%s", producer, model.ShortSHA(artifact.SHA256), artifact.Size, analysis.Clip(sanitize.SanitizeOneLine(note), 200))
	return nil
}

func sanitizeProducerOptions(options map[string]string) map[string]string {
	out := make(map[string]string, len(options))
	for key, value := range options {
		if key == "output" {
			continue
		}
		out[key] = analysis.Clip(value, 300)
	}
	return out
}

func lastLines(text string, n int) []string {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines
}

// revertPayloadTool undoes every source edit that produced payloads newer than
// the selected one. It is the rollback path when a redesign regresses.
func (e *evolver) revertPayloadTool() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: model.ToolRevertPayload,
		Description: "Undo every recorded source edit made after the selected payload, restoring the source and producer " +
			"state that produced it, including that payload's build and producer options. Use it after a round regresses before trying another hypothesis. Then plan the next round.",
		Prompt: "Revert source edits to an earlier payload.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"payload_key": map[string]any{"type": "string", "description": "Payload key (sha256:...) to restore."},
			},
			"required": []string{"payload_key"},
		},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var args struct {
				PayloadKey string `json:"payload_key"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return tool.Errorf("invalid arguments"), nil
			}
			reverted, optionsRestored, err := e.revertToPayload(ctx, args.PayloadKey)
			if err != nil {
				return tool.Errorf(fmt.Sprintf("%v", err)), nil
			}
			message := "source restored; the next round starts from it"
			if optionsRestored {
				if reverted == 0 {
					message = "build options restored to the selected payload; the next round starts from them"
				} else {
					message = "source and build options restored; the next round starts from them"
				}
			}
			data, _ := json.Marshal(map[string]any{
				"payload":          args.PayloadKey,
				"reverted":         reverted,
				"options_restored": optionsRestored,
				"message":          message,
			})
			return tool.Text(string(data)), nil
		},
	})
}

type revertEdit struct {
	id      int64
	module  string
	file    string
	old     string
	new     string
	created bool
}

// revertLoopFilter selects every attempt of the logical loop. A resumed
// attempt must be able to undo an edit recorded by an earlier attempt.
func (e *evolver) revertLoopFilter() (string, string) {
	base := strings.TrimSpace(e.baseLoopID)
	if base == "" {
		base = strings.TrimSpace(e.cfg.LoopID)
	}
	return base, base + "-%"
}

func (e *evolver) revertToPayload(ctx context.Context, payloadKey string) (int, bool, error) {
	payload, err := e.resolveRevertPayload(ctx, strings.TrimSpace(payloadKey))
	if err != nil {
		return 0, false, err
	}
	payloadKey = payload.Key
	edits, err := e.loadRevertEdits(ctx, payload.ID)
	if err != nil {
		return 0, false, err
	}
	if len(edits) == 0 {
		return 0, false, fmt.Errorf("no recorded edits were made after payload %q", payloadKey)
	}
	if len(edits) > maxRevertEdits {
		return 0, false, fmt.Errorf("more than %d edits were made after payload %q; revert in smaller steps", maxRevertEdits, payloadKey)
	}
	reverted, err := e.applyRevertEdits(ctx, edits, payloadKey)
	if err != nil {
		return 0, false, err
	}
	return reverted, false, nil
}

func scanRevertEdits(rows *sql.Rows) ([]revertEdit, error) {
	defer func() { _ = rows.Close() }()
	var edits []revertEdit
	for rows.Next() {
		var item revertEdit
		var created int
		if err := rows.Scan(&item.id, &item.module, &item.file, &item.old, &item.new, &created); err != nil {
			return nil, err
		}
		item.created = created != 0
		edits = append(edits, item)
	}
	return edits, rows.Err()
}

func (e *evolver) applyRevertEdits(ctx context.Context, edits []revertEdit, label string) (int, error) {
	for _, item := range edits {
		root, err := e.roots.Pick(item.module)
		if err != nil {
			return 0, err
		}
		if !root.Writable {
			return 0, fmt.Errorf("source root %s is read-only", root.Name)
		}
		write, err := revertEditWrite(root, item)
		if err != nil {
			return 0, err
		}
		if err := e.saveRevertEdit(ctx, root, item, write, label); err != nil {
			return 0, err
		}
		if _, err := e.db.SQL().ExecContext(ctx, `UPDATE loop_edits SET reverted = 1 WHERE id = ?`, item.id); err != nil {
			return 0, fmt.Errorf("mark %s/%s reverted: %w", root.Name, item.file, err)
		}
		e.logClass(logging.ClassEdit, "revert %s/%s", root.Name, item.file)
	}
	return len(edits), nil
}

// ------------------------------------------------------------------ knowledge

func (e *evolver) knowledgeSearchTool() tool.CoreTool {
	nbHint := "call KnowledgeStats to list synced notebooks"
	if e != nil && e.knowledge != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		stats, err := e.knowledge.Stats(ctx)
		cancel()
		if err == nil && len(stats.Notebooks) > 0 {
			names := make([]string, 0, len(stats.Notebooks))
			for _, nb := range stats.Notebooks {
				if nb.Notebook != "" {
					names = append(names, nb.Notebook)
				}
			}
			if len(names) > 0 {
				nbHint = "synced notebooks: " + strings.Join(names, ", ")
			}
		}
	}
	return tool.Build(tool.Spec{
		Name: model.ToolKnowledgeSearch,
		Description: "Search the offline offensive-security reference cache (" + nbHint + "). Query with two or " +
			"three concrete tokens: the mechanism plus the exact detector, API, event, or analyzer. Title and " +
			"summary rank above content. A hit locates a document; its snippet is not evidence of detection " +
			"behavior. Hits are deduplicated by URL across notebooks. Trusted reference; verify each technique " +
			"against this payload's telemetry.",
		Prompt: "Search the reference cache before choosing or editing a mechanism.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"query":    map[string]any{"type": "string", "description": "Two or three concrete tokens, for example module stomping pe-sieve."},
				"notebook": map[string]any{"type": "string", "description": "Optional exact notebook filter; omit it unless the surface is ambiguous."},
				"limit":    map[string]any{"type": "integer", "description": "Maximum hits, default 10, at most 20; start with 5."},
			},
			"required": []string{"query"},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var args struct {
				Query    string `json:"query"`
				Notebook string `json:"notebook"`
				Limit    int    `json:"limit"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return tool.Errorf("invalid arguments"), nil
			}
			hits := e.searchKnowledge(ctx, args.Query, args.Notebook, args.Limit)
			if producer := e.producerForQuery(args.Query); producer != "" {
				e.producerQueries.Store(producer, struct{}{})
			}
			var playbooks []knowledge.KnowledgeHit
			if strings.TrimSpace(args.Notebook) == "" && e.knowledge != nil {
				playbooks = knowledge.MethodologySearchFor(args.Query, 2, e.platform())
			}
			if len(hits) == 0 && len(playbooks) == 0 {
				return tool.Text("no cached document or methodology entry matched"), nil
			}
			resp := map[string]any{
				"query": args.Query, "hits": hits,
				"note": "reference material; verify against the module before relying on it",
			}
			if len(playbooks) > 0 {
				resp["playbooks"] = playbooks
			}
			data, _ := json.Marshal(resp)
			return tool.Text(string(data)), nil
		},
	})
}

func (e *evolver) elasticRuleSearchTool() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: model.ToolElasticRule,
		Description: "Search the offline cache of public Elastic detection and endpoint-protection rules: SIEM rules, " +
			"Elastic Defend behavior prevention rules, YARA signatures, and ransomware artifacts. Use the EDR alert's rule_id, title, " +
			"process, image, or API when an alert fires. The result gives the rule kind, name, severity, MITRE " +
			"technique, description, and query. The rule explains the behavior Elastic matches; it does not " +
			"explain the opaque endpoint malware-classification score.",
		Prompt: "Look up the public rule behind an EDR alert before choosing an evasion change.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"query":   map[string]any{"type": "string", "description": "Alert title, rule name, process, image, API, or MITRE technique."},
				"rule_id": map[string]any{"type": "string", "description": "Exact Elastic rule UUID from the alert, when present."},
				"limit":   map[string]any{"type": "integer", "description": "Maximum hits, default 5, at most 20."},
			},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var args struct {
				Query  string `json:"query"`
				RuleID string `json:"rule_id"`
				Limit  int    `json:"limit"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return tool.Errorf("invalid arguments"), nil
			}
			if e.rules == nil {
				return tool.Errorf("Elastic rule cache is empty; ask the operator to run detect_loop elastic-rules-sync"), nil
			}
			if strings.TrimSpace(args.Query) == "" && strings.TrimSpace(args.RuleID) == "" {
				return tool.Errorf("query or rule_id is required"), nil
			}
			hits, err := e.rules.Search(ctx, args.Query, args.RuleID, args.Limit)
			if err != nil {
				return tool.Errorf(fmt.Sprintf("search Elastic rules: %v", err)), nil
			}
			if len(hits) == 0 {
				return tool.Text("no public Elastic rule matched; continue with the alert evidence"), nil
			}
			for i := range hits {
				hits[i].Description = analysis.Clip(hits[i].Description, 1200)
				hits[i].Query = analysis.Clip(hits[i].Query, 1500)
				hits[i].Threats = analysis.Clip(hits[i].Threats, 800)
			}
			data, _ := json.Marshal(map[string]any{
				"query": args.Query, "rule_id": args.RuleID, "hits": hits,
				"note": "public Elastic detection and endpoint-protection rules (Elastic License 2.0); rule text is reference, not payload telemetry",
			})
			return tool.Text(string(data)), nil
		},
	})
}

func (e *evolver) knowledgeReadTool() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: model.ToolKnowledgeRead,
		Description: "Read one cached document by document_ref from KnowledgeSearch. Start with summary. When the " +
			"summary names the detector or API under test, read content for implementation and telemetry detail; " +
			"content is cached only for documents synced with --content. If content is not cached, the summary is " +
			"returned with fallback=true. Page with offset and next_offset, request only what is needed, and stop " +
			"when the mechanism is clear.",
		Prompt: "Read the summary, then the content only for the detail the edit needs.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"document_ref": map[string]any{"type": "string", "description": "document_ref from KnowledgeSearch."},
				"artifact":     map[string]any{"type": "string", "description": "summary (default) or content; content may be uncached."},
				"offset":       map[string]any{"type": "integer", "description": "Byte offset into the artifact."},
				"limit":        map[string]any{"type": "integer", "description": "Maximum bytes, at most 512 KiB; default 8 KiB."},
			},
			"required": []string{"document_ref"},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var args struct {
				DocumentRef string `json:"document_ref"`
				Artifact    string `json:"artifact"`
				Offset      int    `json:"offset"`
				Limit       int    `json:"limit"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return tool.Errorf("invalid arguments"), nil
			}
			if doc, ok := knowledge.MethodologyDocFor(args.DocumentRef, e.platform()); ok {
				data, _ := json.Marshal(doc)
				return tool.Text(string(data)), nil
			}
			if e.knowledge == nil {
				return tool.Errorf("knowledge cache is empty; methodology entries are available by methodology/ reference"), nil
			}
			doc, err := e.knowledge.Read(ctx, args.DocumentRef, args.Artifact, args.Offset, args.Limit)
			if err != nil {
				return tool.Errorf(fmt.Sprintf("%v", err)), nil
			}
			data, _ := json.Marshal(doc)
			return tool.Text(string(data)), nil
		},
	})
}

func (e *evolver) knowledgeStatsTool() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: model.ToolKnowledgeStats,
		Description: "Return cache coverage by notebook: document counts, summaries, and full-content counts. " +
			"Use it before searching when the right notebook or content coverage is unclear.",
		Prompt:     "Check which notebooks and content are cached.",
		Schema:     map[string]any{"type": "object", "properties": map[string]any{}},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, _ json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			stats := knowledge.KnowledgeStats{}
			if e.knowledge != nil {
				var err error
				stats, err = e.knowledge.Stats(ctx)
				if err != nil {
					return tool.Errorf(fmt.Sprintf("%v", err)), nil
				}
			}
			docs := knowledge.MethodologyDocInfos(e.platform())
			existingRefs := make(map[string]struct{})
			if e.knowledge != nil {
				if existing, err := e.knowledge.List(ctx, "methodology", 200); err == nil {
					for _, doc := range existing {
						existingRefs[doc.DocRef] = struct{}{}
					}
				}
			}
			added := 0
			for _, doc := range docs {
				if _, dup := existingRefs[doc.DocRef]; !dup {
					added++
				}
			}
			if added > 0 {
				found := false
				for i := range stats.Notebooks {
					if stats.Notebooks[i].Notebook == "methodology" {
						stats.Notebooks[i].Documents += added
						stats.Notebooks[i].Summaries += added
						stats.Notebooks[i].Contents += added
						found = true
						break
					}
				}
				if !found {
					stats.Notebooks = append(stats.Notebooks, knowledge.KnowledgeNotebook{
						Notebook: "methodology", Documents: added, Summaries: added, Contents: added,
					})
				}
				stats.Documents += added
				stats.Summaries += added
				stats.Contents += added
			}
			slices.SortFunc(stats.Notebooks, func(a, b knowledge.KnowledgeNotebook) int {
				return strings.Compare(a.Notebook, b.Notebook)
			})
			data, _ := json.Marshal(stats)
			return tool.Text(string(data)), nil
		},
	})
}

func (e *evolver) knowledgeListTool() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: model.ToolKnowledgeList,
		Description: "List cached document references, titles, URLs, and whether summary or content is available. " +
			"Optionally filter by notebook. Use KnowledgeRead only on the selected documents.",
		Prompt: "List cached documents when search terms are not yet clear.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"notebook": map[string]any{"type": "string", "description": "Optional exact notebook filter."},
				"limit":    map[string]any{"type": "integer", "description": "Maximum documents, default 100, at most 200."},
			},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var args struct {
				Notebook string `json:"notebook"`
				Limit    int    `json:"limit"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return tool.Errorf("invalid arguments"), nil
			}
			notebook := strings.ToLower(strings.TrimSpace(args.Notebook))
			limit := args.Limit
			if limit <= 0 || limit > 200 {
				limit = 100
			}
			var docs []knowledge.KnowledgeDocInfo
			if e.knowledge != nil {
				var err error
				docs, err = e.knowledge.List(ctx, notebook, limit)
				if err != nil {
					return tool.Errorf(fmt.Sprintf("%v", err)), nil
				}
			} else if notebook != "" && notebook != "methodology" {
				return tool.Errorf("knowledge cache is empty; methodology entries are available under notebook methodology"), nil
			}
			if notebook == "" || notebook == "methodology" {
				docs = append(docs, knowledge.MethodologyDocInfos(e.platform())...)
			}
			seen := make(map[string]struct{}, len(docs))
			merged := make([]knowledge.KnowledgeDocInfo, 0, len(docs))
			for _, doc := range docs {
				if _, dup := seen[doc.DocRef]; dup {
					continue
				}
				seen[doc.DocRef] = struct{}{}
				merged = append(merged, doc)
			}
			slices.SortFunc(merged, func(a, b knowledge.KnowledgeDocInfo) int {
				if c := strings.Compare(a.Notebook, b.Notebook); c != 0 {
					return c
				}
				return strings.Compare(a.DocRef, b.DocRef)
			})
			if len(merged) > limit {
				merged = merged[:limit]
			}
			data, _ := json.Marshal(map[string]any{"documents": merged, "count": len(merged)})
			return tool.Text(string(data)), nil
		},
	})
}

// producerBuildPlan is the validated input for one producer build.
type producerBuildPlan struct {
	cfg       workspace.ProducerConfig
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
	cfg, err := workspace.LoadProducer(e.cfg.ProducerDirs, producerName)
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
	outDir := filepath.Join(e.cfg.StoreRoot, "shellcode", model.SanitizeName(e.cfg.LoopID))
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return "", fmt.Errorf("create shellcode directory: %w", err)
	}
	return filepath.Join(outDir, fmt.Sprintf("%s-%d.bin", producer, e.shellSeq)), nil
}

func (e *evolver) runProducerBuild(cfg workspace.ProducerConfig, flags map[string]string) (string, error) {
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
		return buildLog, fmt.Errorf("%w: producer %s build failed: %w", model.ErrBuildFailed, cfg.Name, buildErr)
	}
	return buildLog, nil
}

func (e *evolver) validateProducerArtifact(producer, output, buildLog string) (model.Artifact, error) {
	artifact, err := producerArtifact(buildLog, output)
	if err != nil {
		return model.Artifact{}, fmt.Errorf("%w: producer %s: %w", model.ErrBuildFailed, producer, err)
	}
	if artifact.Size < minAgentShellcodeBytes {
		return model.Artifact{}, fmt.Errorf("%w: producer output is only %d bytes; a real agent shellcode is larger", model.ErrBuildFailed, artifact.Size)
	}
	if err := model.EnsureWithin(filepath.Join(e.cfg.StoreRoot, "shellcode"), artifact.Path); err != nil {
		return model.Artifact{}, fmt.Errorf("%w: producer output escapes the detection store", model.ErrBuildFailed)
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
	e.recordBuiltProducerTreeHash(producer)
	e.sessionPayloadUpdated.Store(true)
	e.setDebugBuiltArtifact(artifactPath)
	if e.agentArtifact != "" && workspace.SameSourceDir(input, e.agentArtifact) {
		e.agentNeedsWrap.Store(false)
	}
}

// resolveRevertPayload accepts the same identifiers as InspectFeedback and
// ComparePayloads: payload key, artifact SHA, git commit SHA, candidate ID, or
// candidate name.
func (e *evolver) resolveRevertPayload(ctx context.Context, ref string) (telemetry.Payload, error) {
	if e == nil || e.db == nil {
		return telemetry.Payload{}, fmt.Errorf("telemetry store is unavailable")
	}
	p, err := e.db.ResolvePayload(ctx, e.roundLoopID(), ref)
	if err != nil {
		return telemetry.Payload{}, err
	}
	if p.ID == 0 {
		return telemetry.Payload{}, fmt.Errorf("payload %q is not recorded", ref)
	}
	return p, nil
}

func (e *evolver) loadRevertEdits(ctx context.Context, payloadID int64) ([]revertEdit, error) {
	base, pattern := e.revertLoopFilter()
	rows, err := e.db.SQL().QueryContext(ctx, `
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

func revertEditWrite(root model.SourceRoot, item revertEdit) (sourceWrite, error) {
	switch {
	case item.created:
		path, err := workspace.RemoveCreatedSourceFile(root, item.file, item.new)
		if err != nil {
			return sourceWrite{}, fmt.Errorf("revert %s/%s: %w", root.Name, item.file, err)
		}
		return sourceWrite{Path: path}, nil
	case item.old != "" && item.new == "":
		write, err := workspace.CreateSourceFile(root, item.file, item.old)
		if err != nil {
			return sourceWrite{}, fmt.Errorf("revert %s/%s: %w", root.Name, item.file, err)
		}
		return write, nil
	default:
		write, err := workspace.WriteSourceFile(root, item.file, item.new, item.old)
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
		if restoreErr := workspace.RestoreSourceFile(write.Path, write.Original); restoreErr != nil {
			return fmt.Errorf("restore %s failed: %v", item.file, restoreErr)
		}
	}
	return nil
}

func (e *evolver) saveRevertEdit(ctx context.Context, root model.SourceRoot, item revertEdit, write sourceWrite, label string) error {
	if err := e.db.SaveEdit(ctx, model.EditRecord{
		LoopID: e.cfg.LoopID, Iteration: e.iteration(),
		Module: root.Name, File: item.file, Old: item.new, New: item.old,
		Reason: "revert to payload " + label, Kind: model.EditKindRestore,
	}); err != nil {
		if rollbackErr := rollbackRevertWrite(item, write); rollbackErr != nil {
			return fmt.Errorf("save revert: %w (%v)", err, rollbackErr)
		}
		return fmt.Errorf("save revert: %w", err)
	}
	return nil
}

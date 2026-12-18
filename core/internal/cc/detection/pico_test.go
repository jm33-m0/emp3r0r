package detection

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/builder"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

func writePayloadFile(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(strings.Repeat("P", 40000)), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestBuildBeaconPICOSetsActiveShellcode(t *testing.T) {
	dir := t.TempDir()
	oldShellcode := filepath.Join(dir, "old.bin")
	pico := filepath.Join(dir, "agent.pico.bin")
	writePayloadFile(t, oldShellcode)
	writePayloadFile(t, pico)

	e := &evolver{
		shellcode: oldShellcode,
		cfg: EvolveConfig{
			LoopID: "loop", Module: "loader_windows", ModuleDir: dir,
			AgentType: builder.PayloadTypeWindowsPICO, AgentKind: builder.BeaconKindPICO,
			AgentRuntime: "c", AgentArch: "amd64",
			BuildAgent: func(opts AgentBuildOptions) (*AgentBuildResult, error) {
				if opts.Type != builder.PayloadTypeWindowsPICO || opts.Kind != builder.BeaconKindPICO || opts.Runtime != "c" || opts.Spoof != "smw" {
					return nil, os.ErrInvalid
				}
				return &AgentBuildResult{
					ArtifactPath: pico, ShellcodePath: pico,
					Type: opts.Type, Kind: opts.Kind, Runtime: opts.Runtime,
					Platform: opts.Platform, Arch: opts.Arch, AgentUUID: "new-uuid",
				}, nil
			},
		},
		logf: func(logging.Class, string, ...any) {},
	}

	result, err := e.buildBeaconTool().Call(context.Background(),
		json.RawMessage(`{"runtime":"c","kind":"pico"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError {
		t.Fatalf("tool error: %s", result.Flatten())
	}
	if e.shellcode != pico || !e.shellcodeGenerated {
		t.Fatalf("PICO shellcode = %q generated=%v", e.shellcode, e.shellcodeGenerated)
	}
	if e.agentArtifact != pico || e.agentNeedsWrap.Load() {
		t.Fatalf("artifact = %q needs-wrap=%v", e.agentArtifact, e.agentNeedsWrap.Load())
	}
	if e.activeProducer != "" {
		t.Fatalf("active producer = %q, want none", e.activeProducer)
	}
	if !strings.Contains(result.Flatten(), "no producer runs") {
		t.Fatalf("result does not explain the producerless build: %s", result.Flatten())
	}
}

func TestAgentSpoofProviderFollowsSMWBuildOption(t *testing.T) {
	e := &evolver{
		cfg:  EvolveConfig{Platform: platformWindows, AgentArch: "amd64"},
		logf: func(logging.Class, string, ...any) {},
	}
	e.buildOpts.Store("smw", "off")
	if got := e.agentSpoofProvider(); got != "none" {
		t.Fatalf("spoof provider with smw=off = %q, want none", got)
	}
	e.buildOpts.Store("smw", "on")
	if got := e.agentSpoofProvider(); got != "smw" {
		t.Fatalf("spoof provider with smw=on = %q, want smw", got)
	}
	e.cfg.Platform = platformLinux
	if got := e.agentSpoofProvider(); got != "" {
		t.Fatalf("linux spoof provider = %q, want empty", got)
	}
}

func TestRotateAgentBuildPassesSpoofProvider(t *testing.T) {
	var got []string
	e := &evolver{
		cfg: EvolveConfig{
			Platform: platformWindows, AgentArch: "amd64", AgentRuntime: "c",
			AgentType: builder.PayloadTypeWindowsPICO,
			BuildAgent: func(opts AgentBuildOptions) (*AgentBuildResult, error) {
				got = append(got, opts.Spoof)
				return &AgentBuildResult{ArtifactPath: "/tmp/agent.pico", AgentUUID: "uuid"}, nil
			},
		},
		logf: func(logging.Class, string, ...any) {},
	}
	e.buildOpts.Store("smw", "off")
	if _, err := e.rotateAgentBuild(builder.PayloadTypeWindowsPICO, "amd64"); err != nil {
		t.Fatal(err)
	}
	e.buildOpts.Store("smw", "on")
	if _, err := e.rotateAgentBuild(builder.PayloadTypeWindowsPICO, "amd64"); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "none" || got[1] != "smw" {
		t.Fatalf("BuildAgent spoof providers = %v, want [none smw]", got)
	}
}

func TestRotateAgentPICOWithoutProducer(t *testing.T) {
	base := t.TempDir()
	storeRoot := filepath.Join(base, "detection")
	oldArtifact := filepath.Join(base, "old.pico.bin")
	oldShellcode := filepath.Join(base, "old-shellcode.bin")
	newPico := filepath.Join(base, "new.pico.bin")
	writePayloadFile(t, oldArtifact)
	writePayloadFile(t, oldShellcode)
	writePayloadFile(t, newPico)

	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop", Module: "loader_windows", ModuleDir: base,
			StoreRoot: storeRoot, AgentType: builder.PayloadTypeWindowsPICO,
			AgentKind: builder.BeaconKindPICO, AgentRuntime: "c", AgentArch: "amd64",
			BuildAgent: func(opts AgentBuildOptions) (*AgentBuildResult, error) {
				if opts.Type != builder.PayloadTypeWindowsPICO || opts.Kind != builder.BeaconKindPICO || opts.Runtime != "c" || opts.Spoof != "smw" {
					return nil, os.ErrInvalid
				}
				return &AgentBuildResult{
					ArtifactPath: newPico, ShellcodePath: newPico,
					Type: opts.Type, Kind: opts.Kind, Runtime: opts.Runtime,
					Platform: opts.Platform, Arch: opts.Arch, AgentUUID: "new-uuid",
				}, nil
			},
		},
		logf:                      func(logging.Class, string, ...any) {},
		shellcode:                 oldShellcode,
		shellcodeGenerated:        true,
		initialShellcodeGenerated: true,
		agentArtifact:             oldArtifact,
		expectedAgentUUID:         "old-uuid",
	}
	e.testedShellcodes.Store(oldShellcode, struct{}{})
	e.testedAgentUUIDs.Store("old-uuid", struct{}{})

	if err := e.ensureFreshAgent(context.Background()); err != nil {
		t.Fatal(err)
	}
	if e.agentArtifact != newPico || e.shellcode != newPico {
		t.Fatalf("rotation did not activate the new PICO: artifact=%q shellcode=%q", e.agentArtifact, e.shellcode)
	}
	if e.expectedAgentUUID != "new-uuid" || e.cfg.AgentRuntime != "c" {
		t.Fatalf("rotation state = uuid %q runtime %q", e.expectedAgentUUID, e.cfg.AgentRuntime)
	}
	if e.activeProducer != "" || e.agentNeedsWrap.Load() {
		t.Fatalf("PICO rotation left producer=%q needs-wrap=%v", e.activeProducer, e.agentNeedsWrap.Load())
	}
	if _, err := os.Stat(oldArtifact); !os.IsNotExist(err) {
		t.Fatalf("old PICO artifact still exists: %v", err)
	}
}

func TestEnsureFreshAgentReusesOperatorShellcode(t *testing.T) {
	raw := filepath.Join(t.TempDir(), "raw.bin")
	writePayloadFile(t, raw)
	e := &evolver{
		shellcode: raw,
		cfg:       EvolveConfig{LoopID: "loop", Module: "loader_windows"},
		logf:      func(logging.Class, string, ...any) {},
	}
	e.testedShellcodes.Store(raw, struct{}{})
	if err := e.ensureFreshAgent(context.Background()); err != nil {
		t.Fatalf("raw shellcode was not reusable: %v", err)
	}
	if e.shellcode != raw {
		t.Fatalf("raw shellcode changed: %q", e.shellcode)
	}
}

func TestBuildBeaconPICOValidatesBeforeMutation(t *testing.T) {
	dir := t.TempDir()
	oldShellcode := filepath.Join(dir, "old.bin")
	oldArtifact := filepath.Join(dir, "old.dll")
	pico := filepath.Join(dir, "agent.pico.bin")
	outside := filepath.Join(t.TempDir(), "outside.bin")
	writePayloadFile(t, oldShellcode)
	writePayloadFile(t, oldArtifact)
	writePayloadFile(t, pico)
	writePayloadFile(t, outside)

	e := &evolver{
		shellcode:     oldShellcode,
		agentArtifact: oldArtifact,
		cfg: EvolveConfig{
			LoopID: "loop", Module: "loader_windows", ModuleDir: dir,
			AgentType: builder.PayloadTypeWindowsDLL, AgentKind: builder.BeaconKindDLL,
			AgentRuntime: "c", AgentArch: "amd64",
			BuildAgent: func(opts AgentBuildOptions) (*AgentBuildResult, error) {
				return &AgentBuildResult{
					ArtifactPath: pico, ShellcodePath: outside,
					Type: opts.Type, Kind: opts.Kind, Runtime: opts.Runtime,
					Platform: opts.Platform, Arch: opts.Arch, AgentUUID: "new-uuid",
				}, nil
			},
		},
		logf: func(logging.Class, string, ...any) {},
	}

	result, err := e.buildBeaconTool().Call(context.Background(),
		json.RawMessage(`{"runtime":"c","kind":"pico"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !result.IsError || !strings.Contains(result.Flatten(), "outside the active payload directory") {
		t.Fatalf("expected containment error, got %q", result.Flatten())
	}
	if e.agentArtifact != oldArtifact || e.shellcode != oldShellcode {
		t.Fatalf("state mutated on failed validation: artifact=%q shellcode=%q", e.agentArtifact, e.shellcode)
	}
	if e.cfg.AgentType != builder.PayloadTypeWindowsDLL || e.cfg.AgentKind != builder.BeaconKindDLL {
		t.Fatalf("config mutated on failed validation: type=%q kind=%q", e.cfg.AgentType, e.cfg.AgentKind)
	}
}

func TestCleanupAgentArtifactPreservesBaselineShellcode(t *testing.T) {
	dir := t.TempDir()
	payload := filepath.Join(dir, "pico.bin")
	writePayloadFile(t, payload)
	summary, err := json.Marshal(cycleSummary{Shellcode: payload})
	if err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg:           EvolveConfig{StoreRoot: filepath.Join(dir, "detection")},
		agentArtifact: filepath.Join(dir, "other.pico.bin"),
		bestEDR:       &Cycle{Summary: string(summary)},
		logf:          func(logging.Class, string, ...any) {},
	}
	e.cleanupAgentArtifact(payload)
	if _, err := os.Stat(payload); err != nil {
		t.Fatalf("baseline shellcode was deleted: %v", err)
	}
}

func registerTestProducer(t *testing.T) string {
	t.Helper()
	name := "test_pico_producer"
	dir := t.TempDir()
	def.Modules.Store(name, &def.ModuleConfig{
		Name: name, IsLocal: true, Producer: true,
		Platform: "Windows", Path: dir,
	})
	t.Cleanup(func() { def.Modules.Delete(name) })
	return name
}

func TestNormalizeEvolveConfigSkipsProducerDefaultsWithoutProducerStage(t *testing.T) {
	producer := registerTestProducer(t)
	dir := t.TempDir()
	shell := filepath.Join(dir, "agent.bin")
	if err := os.WriteFile(shell, []byte("shellcode"), 0o600); err != nil {
		t.Fatal(err)
	}
	base := EvolveConfig{
		Module: "loader_windows", ModuleDir: dir, Platform: platformWindows,
		Shellcode: shell, StoreRoot: dir, Stages: []string{"dynamic"},
		AgentRuntime: "c", AgentSourceDir: dir,
	}
	pico := base
	pico.AgentType = builder.PayloadTypeWindowsPICO
	pico.AgentKind = builder.BeaconKindPICO
	pico.InitialShellcodeGenerated = true
	if err := normalizeEvolveConfig(&pico); err != nil {
		t.Fatal(err)
	}
	if len(pico.ProducerDirs) != 0 {
		t.Fatalf("PICO loop kept producer dirs: %v", pico.ProducerDirs)
	}
	raw := base
	raw.AgentType = builder.PayloadTypeWindowsDLL
	raw.AgentKind = builder.BeaconKindDLL
	if err := normalizeEvolveConfig(&raw); err != nil {
		t.Fatal(err)
	}
	if len(raw.ProducerDirs) != 0 {
		t.Fatalf("raw-shellcode loop kept producer dirs: %v", raw.ProducerDirs)
	}
	generated := base
	generated.AgentType = builder.PayloadTypeWindowsDLL
	generated.AgentKind = builder.BeaconKindDLL
	generated.AgentRuntime = "go"
	generated.InitialShellcodeGenerated = true
	generated.InitialProducer = producer
	if err := normalizeEvolveConfig(&generated); err != nil {
		t.Fatal(err)
	}
	if _, ok := generated.ProducerDirs[producer]; !ok {
		t.Fatalf("generated beacon lost producer defaults: %v", generated.ProducerDirs)
	}
}

func TestNoProducerPipelineOmitsProducerMechanisms(t *testing.T) {
	e := &evolver{cfg: EvolveConfig{Module: "loader_windows", Platform: platformWindows}}
	if e.hasProducerPipeline() {
		t.Fatal("empty config reported a producer pipeline")
	}
	if strings.Contains(mechanismPromptListFor(platformWindows, false), "producer") {
		t.Fatalf("prompt list offered producer: %s", mechanismPromptListFor(platformWindows, false))
	}
	if strings.Contains(mechanismCatalogBriefForPipeline(platformWindows, false), "producer") {
		t.Fatalf("catalog offered producer: %s", mechanismCatalogBriefForPipeline(platformWindows, false))
	}
	planner := plannerSystemPromptFor([]string{"dynamic"}, false)
	if !strings.Contains(planner, "no shellcode producer") {
		t.Fatalf("planner prompt did not state the missing producer stage")
	}
	editor := editorSystemPromptFor([]string{"dynamic"}, false)
	if strings.Contains(editor, "Producer contract") {
		t.Fatalf("editor prompt kept the producer contract")
	}
}

func TestEnsureFreshAgentRejectsEmptyShellcode(t *testing.T) {
	e := &evolver{
		cfg:  EvolveConfig{LoopID: "loop", Module: "loader_windows"},
		logf: func(logging.Class, string, ...any) {},
	}
	if err := e.ensureFreshAgent(context.Background()); err == nil {
		t.Fatal("empty shellcode was accepted without a builder")
	}
}

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/tool"
	"github.com/fxamacker/cbor/v2"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/builder"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/gitstore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
	"github.com/jm33-m0/emp3r0r/core/lib/util"
)

// --- agent_dirty_test.go ---
func TestAgentSourceEditMarksDirty(t *testing.T) {
	base := t.TempDir()
	agentDir := filepath.Join(base, "go_agent")
	moduleDir := filepath.Join(base, "modules", "loader_windows")
	for _, dir := range []string{agentDir, moduleDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{filepath.Join(agentDir, "agent.go"), filepath.Join(moduleDir, "loader.c")} {
		if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	roots, err := newSourceRoots("loader_windows",
		sourceRoot{Name: "loader_windows", Dir: moduleDir, Writable: true},
		sourceRoot{Name: "go_agent", Dir: agentDir, Writable: true})
	if err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop", Module: "loader_windows", ModuleDir: moduleDir,
			AgentSourceDir: agentDir, Platform: platformWindows, Iterations: 20,
		},
		db: db, roots: roots, logf: func(logging.Class, string, ...any) {},
	}
	if got := callTool(t, e, "EditSource", map[string]any{
		"file": filepath.Join(agentDir, "agent.go"), "old_string": "old", "new_string": "new",
	}); got.isError {
		t.Fatalf("agent edit failed: %s", got.text)
	}
	if !e.agentSourceDirty.Load() {
		t.Fatal("agent source edit did not mark the agent dirty")
	}
	e.agentSourceDirty.Store(false)
	if got := callTool(t, e, "EditSource", map[string]any{
		"file": filepath.Join(moduleDir, "loader.c"), "old_string": "old", "new_string": "new",
	}); got.isError {
		t.Fatalf("module edit failed: %s", got.text)
	}
	if e.agentSourceDirty.Load() {
		t.Fatal("module edit marked the agent dirty")
	}
}

func TestPendingAgentStateForcesRotation(t *testing.T) {
	cases := []struct {
		name  string
		setup func(*evolver)
	}{
		{name: "dirty source", setup: func(e *evolver) { e.agentSourceDirty.Store(true) }},
		{name: "unwrapped agent", setup: func(e *evolver) { e.agentNeedsWrap.Store(true) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			e := &evolver{
				shellcode: "fresh.bin",
				cfg: EvolveConfig{
					LoopID: "loop", Module: "loader_windows",
					BuildAgent: func(AgentBuildOptions) (*AgentBuildResult, error) {
						called = true
						return nil, errors.New("stop after rotation")
					},
				},
				logf: func(logging.Class, string, ...any) {},
			}
			tc.setup(e)
			if err := e.ensureFreshAgent(context.Background()); err == nil {
				t.Fatal("ensureFreshAgent returned nil instead of attempting rotation")
			}
			if !called {
				t.Fatal("ensureFreshAgent did not attempt an agent rebuild")
			}
		})
	}
}

// --- agent_source_brief_test.go ---
func TestAgentSourceBriefNamesCustomRoot(t *testing.T) {
	root := t.TempDir()
	moduleDir := filepath.Join(root, "modules", "stager_linux")
	agentDir := filepath.Join(root, "custom-agent")
	for _, dir := range []string{moduleDir, agentDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	e := &evolver{cfg: EvolveConfig{
		Module: "stager_linux", ModuleDir: moduleDir,
		AgentSourceDir: agentDir, Platform: platformLinux,
	}}
	e.roots = e.sourceRoots()
	brief := e.agentSourceBrief()
	if !strings.Contains(brief, "custom-agent=") || !strings.Contains(brief, "(edit)") {
		t.Fatalf("agent source brief = %q", brief)
	}
}

// --- pico_test.go ---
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

func TestModuleRequiresShellcodeFromManifest(t *testing.T) {
	writeManifest := func(t *testing.T, name, options string) string {
		t.Helper()
		dir := t.TempDir()
		manifest := fmt.Sprintf(`[{"name":%q,"build":"bash ./build.sh","is_local":true,"detection":true,"parameters":%s}]`, name, options)
		if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(manifest), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	withShellcode := writeManifest(t, "loader_windows", `[{"name":"shellcode","type":"string"}]`)
	if !ModuleRequiresShellcode("loader_windows", withShellcode, platformWindows) {
		t.Fatal("loader module with shellcode option did not require shellcode")
	}
	agentOnly := writeManifest(t, "agent_dll_test", `[{"name":"output","type":"string"}]`)
	if ModuleRequiresShellcode("agent_dll_test", agentOnly, platformWindows) {
		t.Fatal("agent-only Windows module reported a shellcode requirement")
	}
	if ModuleRequiresShellcode("agent_dll_test", agentOnly, platformLinux) {
		t.Fatal("agent-only Linux module reported an agent-pic requirement")
	}
	withPIC := writeManifest(t, "stager_linux", `[{"name":"agent-pic","type":"string"}]`)
	if !ModuleRequiresShellcode("stager_linux", withPIC, platformLinux) {
		t.Fatal("Linux stager module with agent-pic option did not require PIC")
	}
}

func TestRotateAgentAgentOnlyModuleWithoutProducer(t *testing.T) {
	base := t.TempDir()
	moduleDir := filepath.Join(base, "module")
	if err := os.MkdirAll(moduleDir, 0o700); err != nil {
		t.Fatal(err)
	}
	manifest := `[{"name":"agent_dll_test","build":"bash ./build.sh","is_local":true,"detection":true,"platform":"Windows","parameters":[{"name":"output","type":"string"}]}]`
	if err := os.WriteFile(filepath.Join(moduleDir, "config.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	storeRoot := filepath.Join(base, "detection")
	oldArtifact := filepath.Join(base, "old.dll")
	newDLL := filepath.Join(base, "new.dll")
	writePayloadFile(t, oldArtifact)
	writePayloadFile(t, newDLL)
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop", Module: "agent_dll_test", ModuleDir: moduleDir,
			Platform: platformWindows, StoreRoot: storeRoot,
			AgentType: builder.PayloadTypeWindowsDLL, AgentKind: builder.BeaconKindDLL,
			AgentRuntime: "go", AgentArch: "amd64",
			BuildAgent: func(opts AgentBuildOptions) (*AgentBuildResult, error) {
				if opts.Type != builder.PayloadTypeWindowsDLL || opts.Platform != platformWindows {
					return nil, os.ErrInvalid
				}
				return &AgentBuildResult{
					ArtifactPath: newDLL, ShellcodePath: newDLL,
					Type: opts.Type, Kind: opts.Kind, Runtime: opts.Runtime,
					Platform: opts.Platform, Arch: opts.Arch, AgentUUID: "new-uuid",
				}, nil
			},
		},
		logf:          func(logging.Class, string, ...any) {},
		agentArtifact: oldArtifact,
	}
	if err := e.ensureFreshAgent(context.Background()); err != nil {
		t.Fatalf("agent-only rotation failed without producer: %v", err)
	}
	if e.agentArtifact != newDLL || e.shellcode != "" {
		t.Fatalf("rotation state = artifact %q shellcode %q, want pure %q", e.agentArtifact, e.shellcode, newDLL)
	}
	if e.expectedAgentUUID != "new-uuid" || e.activeProducer != "" || e.agentNeedsWrap.Load() {
		t.Fatalf("rotation state = uuid %q producer %q needs-wrap %v",
			e.expectedAgentUUID, e.activeProducer, e.agentNeedsWrap.Load())
	}
	if _, err := os.Stat(oldArtifact); !os.IsNotExist(err) {
		t.Fatalf("old agent artifact still exists: %v", err)
	}
}

func TestRestoreLiveChampionUsesBaselineBeforeFirstRound(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	moduleDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(moduleDir, "a.c"), []byte("baseline\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	root := sourceRoot{Name: "loader_windows", Dir: moduleDir, Writable: true}
	rec, err := gitstore.NewRecorder(dir, "loop", []sourceRoot{root}, func(logging.Class, string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.Init(ctx); err != nil {
		t.Fatal(err)
	}
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	e := &evolver{
		cfg: EvolveConfig{LoopID: "loop", Module: "loader_windows", ModuleDir: moduleDir, StoreRoot: dir},
		db:  db, git: rec,
		roots: &sourceRoots{Roots: map[string]sourceRoot{"loader_windows": root}, Names: []string{"loader_windows"}},
		logf:  func(logging.Class, string, ...any) {},
	}
	if err := os.WriteFile(filepath.Join(moduleDir, "a.c"), []byte("broken-edit\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.restoreLiveChampion(ctx); err != nil {
		t.Fatalf("restore before first round failed: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(moduleDir, "a.c"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "baseline\n" {
		t.Fatalf("restored source = %q, want baseline", got)
	}
}

func TestPayloadBuildFlagsForAgentOnlyKeepsDLLExtension(t *testing.T) {
	dir := t.TempDir()
	manifest := `[{"name":"agent_dll_test","build":"bash ./build.sh","is_local":true,"detection":true,"platform":"Windows","parameters":[{"name":"output","type":"string"}]}]`
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	e := &evolver{cfg: EvolveConfig{
		LoopID: "loop-dll", Module: "agent_dll_test", ModuleDir: dir,
		Platform: platformWindows, StoreRoot: filepath.Join(t.TempDir(), "detection"),
		Format: "dll", AgentType: builder.PayloadTypeWindowsDLL,
	}}
	flags := e.payloadBuildFlagsFor("", 1, "candidate")
	if got := flags[buildOptionOutput]; !strings.HasSuffix(got, ".dll") {
		t.Fatalf("agent-only output path = %q, want .dll extension", got)
	}
}

func TestPayloadDirAllowsAgentOnlyBuildBeacon(t *testing.T) {
	base := t.TempDir()
	moduleDir := filepath.Join(base, "module")
	if err := os.MkdirAll(moduleDir, 0o700); err != nil {
		t.Fatal(err)
	}
	manifest := `[{"name":"agent_dll_test","build":"bash ./build.sh","is_local":true,"detection":true,"platform":"Windows","parameters":[{"name":"output","type":"string"}]}]`
	if err := os.WriteFile(filepath.Join(moduleDir, "config.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	e := &evolver{cfg: EvolveConfig{
		Module: "agent_dll_test", ModuleDir: moduleDir, Platform: platformWindows,
		StoreRoot: filepath.Join(base, "detection"),
	}}
	if got := e.payloadDir(); got != base {
		t.Fatalf("agent-only payloadDir = %q, want artifact root %q", got, base)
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

// --- go_agent_source_test.go ---
func TestWindowsLoopExposesGoAgentSource(t *testing.T) {
	root := t.TempDir()
	moduleDir := filepath.Join(root, "modules", "loader_windows")
	goAgentDir := filepath.Join(root, "go_agent")
	for _, dir := range []string{moduleDir, goAgentDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	e := &evolver{cfg: EvolveConfig{Module: "loader_windows", ModuleDir: moduleDir, Platform: platformWindows}}
	e.roots = e.sourceRoots()
	rootInfo, err := e.roots.Pick("go_agent")
	if err != nil {
		t.Fatal(err)
	}
	if !rootInfo.Writable || rootInfo.Dir != goAgentDir {
		t.Fatalf("go_agent root = %+v", rootInfo)
	}
}

// --- guest_ssh_test.go ---
type fakeGuestRunner struct {
	commands []string
	excluded bool
}

func (f *fakeGuestRunner) Exec(_ context.Context, command string, _ time.Duration) (GuestExecResult, error) {
	f.commands = append(f.commands, command)
	return GuestExecResult{Stdout: `{"ok":true}`, ExitCode: 0}, nil
}

func (f *fakeGuestRunner) ReadFile(_ context.Context, _ string, _, _ int64) ([]byte, error) {
	return []byte("guest-bytes"), nil
}

func (f *fakeGuestRunner) EnsureExclusion(_ context.Context) (GuestExclusionStatus, error) {
	f.excluded = true
	return GuestExclusionStatus{Path: guestStageDir, Present: true, Added: true}, nil
}

func (f *fakeGuestRunner) Close() error { return nil }

func (f *fakeGuestRunner) DebugRun(_ context.Context, localPath string) (GuestDebugRun, error) {
	f.commands = append(f.commands, "DebugRun "+localPath)
	return GuestDebugRun{
		Artifact: localPath, GuestPath: guestStageDir + `\sample.exe`,
		SHA256: "fakesha", Command: "DebugRun", Started: true, Exited: false,
	}, nil
}

func newGuestToolTestEvolver(t *testing.T, guest GuestRunner) *evolver {
	t.Helper()
	store := t.TempDir()
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop", StoreRoot: store,
			Guest: &GuestSSHConfig{Host: "127.0.0.1", Port: 2222, User: "litterbox", ExcludePath: guestStageDir},
		},
		guest: guest,
		logf:  func(logging.Class, string, ...any) {},
	}
	return e
}

func TestGuestSSHToolActions(t *testing.T) {
	fake := &fakeGuestRunner{}
	e := newGuestToolTestEvolver(t, fake)
	toolUnderTest := e.guestSSHTool()

	res, err := toolUnderTest.Call(context.Background(), json.RawMessage(`{"action":"ensure_exclusion"}`), nil)
	if err != nil || res.IsError || !fake.excluded {
		t.Fatalf("ensure_exclusion: err=%v result=%+v", err, res)
	}

	res, err = toolUnderTest.Call(context.Background(), json.RawMessage(`{"action":"exec","command":"Get-Process"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("exec: err=%v result=%+v", err, res)
	}
	if len(fake.commands) != 1 || fake.commands[0] != "Get-Process" {
		t.Fatalf("commands = %v", fake.commands)
	}

	res, err = toolUnderTest.Call(context.Background(),
		json.RawMessage(`{"action":"read","path":"C:\\LitterBox\\Results\\x\\dynamic.json"}`), nil)
	if err != nil || res.IsError || res.Flatten() != "guest-bytes" {
		t.Fatalf("read: err=%v result=%+v", err, res)
	}
}

func TestGuestSSHToolRequiresConfig(t *testing.T) {
	e := &evolver{cfg: EvolveConfig{LoopID: "loop", StoreRoot: t.TempDir()}, logf: func(logging.Class, string, ...any) {}}
	res, err := e.guestSSHTool().Call(context.Background(), json.RawMessage(`{"action":"exec","command":"Get-Process"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("GuestSSH worked without a configured guest: %+v", res)
	}
	if !strings.Contains(res.Flatten(), "not configured") {
		t.Fatalf("result = %s", res.Flatten())
	}
}

// --- verify_tools_test.go ---
type stubVerifyOps struct {
	offline      bool
	failName     string
	statusCalls  []string
	builtinCalls []string
	moduleCalls  []string
	forgetCalls  []string
}

func (s *stubVerifyOps) AgentStatus(_ context.Context, agentUUID string) (*VerifyAgentStatus, error) {
	s.statusCalls = append(s.statusCalls, agentUUID)
	return &VerifyAgentStatus{
		ExpectedAgent: agentUUID,
		Online:        !s.offline,
		Agent:         map[string]any{"uuid": agentUUID, "tag": "agent-tag", "goos": "windows"},
	}, nil
}

func (s *stubVerifyOps) RunVerifyCommand(_ context.Context, agentUUID string, command VerifyCommand) (*VerifyResult, error) {
	if command.Name == s.failName {
		return &VerifyResult{Kind: command.Kind, Name: command.Name, JobID: "job-1"}, fmt.Errorf("%s failed", command.Name)
	}
	result := &VerifyResult{
		Kind: command.Kind, Name: command.Name, Flags: command.Flags,
		JobID: "job-1", Output: "ok",
	}
	if command.Kind == model.RuntimeCheckModule {
		s.moduleCalls = append(s.moduleCalls, agentUUID+":"+command.Name)
		switch command.Name {
		case "reg_query":
			result.Output = "ProductName REG_SZ Windows 11 Pro"
		case "sha256":
			result.Output = strings.Repeat("a", 64)
		default:
			result.Output = "ok"
		}
		return result, nil
	}
	s.builtinCalls = append(s.builtinCalls, command.Name)
	switch command.Name {
	case "pwd":
		result.Output = `current working directory: C:\LitterBox`
	case "ls":
		raw, err := cbor.Marshal([]util.Dentry{{Name: "hosts", Ftype: "file"}})
		if err != nil {
			return nil, err
		}
		result.Output = string(raw)
	case "mkdir":
		result.Output = `Mkdir C:\Windows\Temp\rt`
	case "cp":
		result.Output = `C:\Windows\win.ini has been copied to C:\Windows\Temp\rt\probe.txt`
	case "cat":
		result.Output = "[fonts]"
	case "ps":
		result.Output = "System Idle Process 0"
	case "rm":
		result.Output = `Deleted C:\Windows\Temp\rt`
	}
	return result, nil
}

func (s *stubVerifyOps) ForgetAgent(_ context.Context, agentUUID string) error {
	s.forgetCalls = append(s.forgetCalls, agentUUID)
	return nil
}

func TestFindAgentMatchesUUIDOnly(t *testing.T) {
	agents := []*def.Emp3r0rAgent{
		{UUID: "uuid-one", Tag: "tag-one"},
		{UUID: "uuid-two", Tag: "tag-two"},
	}
	if got := FindAgentByUUID(agents, "UUID-ONE"); got == nil || got.UUID != "uuid-one" {
		t.Fatalf("FindAgentByUUID by UUID = %+v", got)
	}
	if got := FindAgentByUUID(agents, "tag-two"); got != nil {
		t.Fatalf("FindAgentByUUID matched a tag: %+v", got)
	}
	if got := FindAgentByUUID(agents, "missing"); got != nil {
		t.Fatalf("FindAgentByUUID missing = %+v", got)
	}
}

func TestVerificationToolsRejectUntrustedTargets(t *testing.T) {
	audits := make([]string, 0, 2)
	e := &evolver{
		expectedAgentUUID: "loop-uuid",
		cfg: EvolveConfig{
			Verify: &stubVerifyOps{},
			Audit: func(action, target, detail string) {
				audits = append(audits, action+" "+target+" "+detail)
			},
		},
		logf: func(logging.Class, string, ...any) {},
	}

	result, err := e.runModuleTool().Call(context.Background(),
		json.RawMessage(`{"module":"shell","agent":"production-uuid"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !result.IsError {
		t.Fatalf("RunModule accepted a non-verification module: %+v", result)
	}
	if len(audits) != 1 || !strings.Contains(audits[0], "run_module_denied") {
		t.Fatalf("denial was not audited: %v", audits)
	}

	for _, candidate := range []tool.CoreTool{e.agentStatusTool(), e.cleanupAgentTool()} {
		properties, _ := candidate.InputSchema()["properties"].(map[string]any)
		if _, ok := properties["agent"]; ok {
			t.Fatalf("%s still accepts an agent override", candidate.Name())
		}
	}
}

func TestVerificationToolsGatedWhenUnconfigured(t *testing.T) {
	audits := make([]string, 0, 3)
	e := &evolver{
		expectedAgentUUID: "should-not-run",
		cfg: EvolveConfig{
			Module:    "loader_windows",
			ModuleDir: t.TempDir(),
			Audit: func(action, target, detail string) {
				audits = append(audits, action+" "+target+" "+detail)
			},
		},
		logf: func(logging.Class, string, ...any) {},
	}
	e.roots = e.sourceRoots()

	registered := make(map[string]bool)
	for _, tl := range e.tools() {
		registered[tl.Name()] = true
	}
	for _, forbidden := range []string{"AgentStatus", "RunModule", "CleanupAgent", "BuildBeacon"} {
		if registered[forbidden] {
			t.Fatalf("tool %s registered even though unconfigured", forbidden)
		}
	}

	hooks := e.hooks()
	for _, blocked := range []string{"AgentStatus", "RunModule", "CleanupAgent", "BuildBeacon"} {
		if res := e.allowToolHook(blocked); res.Decision != "block" {
			t.Fatalf("allowToolHook allowed unconfigured tool %s: %+v", blocked, res)
		}
		if isBlocked, _, _ := hooks.PreToolUse(context.Background(), blocked, nil); !isBlocked {
			t.Fatalf("PreToolUse hook allowed unconfigured tool %s", blocked)
		}
	}

	r1, _ := e.agentStatusTool().Call(context.Background(), json.RawMessage(`{}`), nil)
	r2, _ := e.runModuleTool().Call(context.Background(), json.RawMessage(`{"module":"whoami"}`), nil)
	r3, _ := e.cleanupAgentTool().Call(context.Background(), json.RawMessage(`{}`), nil)
	for idx, res := range []tool.Result{r1, r2, r3} {
		if !res.IsError {
			t.Fatalf("tool call #%d succeeded without VerifyOps: %+v", idx, res)
		}
	}
	if len(audits) != 3 {
		t.Fatalf("expected 3 denied audit entries, got %d: %v", len(audits), audits)
	}
}

func TestVerificationToolsDelegateWhenConfigured(t *testing.T) {
	ops := &stubVerifyOps{}
	audits := make([]string, 0, 3)
	e := &evolver{
		expectedAgentUUID: "owned-uuid-1",
		cfg: EvolveConfig{
			Module:    "loader_windows",
			ModuleDir: t.TempDir(),
			Verify:    ops,
			BuildAgent: func(AgentBuildOptions) (*AgentBuildResult, error) {
				return &AgentBuildResult{}, nil
			},
			Audit: func(action, target, detail string) {
				audits = append(audits, action+" "+target+" "+detail)
			},
		},
		logf: func(logging.Class, string, ...any) {},
	}
	e.roots = e.sourceRoots()

	registered := make(map[string]bool)
	for _, tl := range e.tools() {
		registered[tl.Name()] = true
	}
	for _, expected := range []string{"AgentStatus", "RunModule", "CleanupAgent", "BuildBeacon"} {
		if !registered[expected] {
			t.Fatalf("expected configured tool %s to be registered", expected)
		}
	}

	if res, err := e.agentStatusTool().Call(context.Background(), json.RawMessage(`{}`), nil); err != nil || res.IsError {
		t.Fatalf("AgentStatus failed: err=%v res=%+v", err, res)
	}
	if res, err := e.runModuleTool().Call(context.Background(), json.RawMessage(`{"module":"whoami"}`), nil); err != nil || res.IsError {
		t.Fatalf("RunModule failed: err=%v res=%+v", err, res)
	}
	if res, err := e.cleanupAgentTool().Call(context.Background(), json.RawMessage(`{}`), nil); err != nil || res.IsError {
		t.Fatalf("CleanupAgent failed: err=%v res=%+v", err, res)
	}

	if len(ops.statusCalls) != 1 || ops.statusCalls[0] != "owned-uuid-1" {
		t.Fatalf("statusCalls = %v", ops.statusCalls)
	}
	if len(ops.moduleCalls) != 1 || ops.moduleCalls[0] != "owned-uuid-1:whoami" {
		t.Fatalf("moduleCalls = %v", ops.moduleCalls)
	}
	if len(ops.forgetCalls) != 1 || ops.forgetCalls[0] != "owned-uuid-1" {
		t.Fatalf("forgetCalls = %v", ops.forgetCalls)
	}
	if len(audits) != 3 {
		t.Fatalf("audits = %v", audits)
	}
}

// --- producer_contract_test.go ---
func TestCrystalPackPICOEditRequiresContract(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"README.md", "postex-loader/loader.spec", "postex-loader/src/loader.c"} {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		body := "old\n"
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	roots, err := newSourceRoots("loader_windows",
		sourceRoot{Name: "crystal_pack", Dir: dir, Writable: true})
	if err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg:   EvolveConfig{LoopID: "loop", Module: "loader_windows", Iterations: 10},
		db:    db,
		roots: roots,
		logf:  func(logging.Class, string, ...any) {},
	}
	raw, err := json.Marshal(map[string]any{
		"file":       filepath.Join(dir, "postex-loader", "src", "loader.c"),
		"old_string": "old", "new_string": "new",
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := e.editSourceTool().Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !result.IsError {
		t.Fatal("a PICO edit was accepted before the contract was read")
	}
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	wantReadme := "SourceRead path=" + filepath.Join(realDir, "README.md")
	wantSpec := filepath.Join(realDir, "postex-loader", "loader.spec")
	if got := result.Flatten(); !strings.Contains(got, wantReadme) ||
		!strings.Contains(got, wantSpec) {
		t.Fatalf("missing prerequisite was not named: %s (want %q and %q)", got, wantReadme, wantSpec)
	}

	e.producerReads.Store("crystal_pack|readme.md", struct{}{})
	e.producerReads.Store("crystal_pack|postex-loader/loader.spec", struct{}{})
	result, err = e.editSourceTool().Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError {
		t.Fatalf("edit failed after the contract was read: %s", result.Flatten())
	}
}

func TestCrystalPalaceQuery(t *testing.T) {
	for _, query := range []string{
		"Crystal Palace PICO postex loader resource markers",
		"crystal_pack pico resources",
	} {
		if !producerContractQuery("crystal_pack", query) {
			t.Fatalf("query %q was not recognised", query)
		}
	}
	for _, query := range []string{"module stomping pe-sieve", "crystal clear EDR"} {
		if producerContractQuery("crystal_pack", query) {
			t.Fatalf("query %q was wrongly recognised", query)
		}
	}
}

// --- producer_input_test.go ---
func TestProducerInputKindEnforcesCrystalDLL(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "agent.exe")
	if err := os.WriteFile(exe, []byte("MZ not a real PE"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := producerInputKind("crystal_pack", exe)
	if err == nil || !strings.Contains(err.Error(), "dll") {
		t.Fatalf("crystal_pack accepted a non-DLL input: %v", err)
	}
}

func TestProducerInputKindAcceptsDonutShellcode(t *testing.T) {
	blob := filepath.Join(t.TempDir(), "agent.bin")
	if err := os.WriteFile(blob, []byte{0x90, 0x90}, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := producerInputKind("donut", blob); err != nil {
		t.Fatalf("donut rejected a shellcode file: %v", err)
	}
}

func TestProducerInputKindEnforcesMalasadaELF(t *testing.T) {
	blob := filepath.Join(t.TempDir(), "agent.bin")
	if err := os.WriteFile(blob, []byte{0x7f, 'E', 'L', 'F'}, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := producerInputKind("malasada", blob)
	if err == nil || !strings.Contains(err.Error(), "so") {
		t.Fatalf("malasada accepted a non-ELF input: %v", err)
	}
}

// --- evolve_build_options_test.go ---
const loaderBuildOptionConfig = `[
  {
    "name": "loader_windows",
    "build": "bash ./build.sh",
    "is_local": true,
    "parameters": [
      {"name": "shellcode", "type": "string", "required": true},
      {"name": "format", "type": "string", "default": "service", "choices": ["service", "exe", "dll"]},
      {"name": "inject", "type": "string", "default": "apc", "choices": ["apc", "ct", "self"]},
      {"name": "smw", "type": "string", "default": "on", "choices": ["on", "off"]},
      {"name": "process", "type": "string", "default": "dllhost.exe"},
      {"name": "arch", "type": "string", "default": "x64", "choices": ["x64", "x86"]},
      {"name": "output", "type": "string"}
    ]
  }
]`

const crystalPackBuildOptionConfig = `[
  {
    "name": "crystal_pack",
    "build": "bash ./build.sh",
    "is_local": true,
    "parameters": [
      {"name": "dll", "type": "string", "required": true},
      {"name": "output", "type": "string"},
      {"name": "link_options", "type": "string", "default": ""}
    ]
  }
]`

func newBuildOptionTestEvolver(t *testing.T) *evolver {
	t.Helper()
	moduleDir := t.TempDir()
	producerDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(moduleDir, "config.json"), []byte(loaderBuildOptionConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(producerDir, "config.json"), []byte(crystalPackBuildOptionConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop", Module: "loader_windows", ModuleDir: moduleDir,
			StoreRoot:    t.TempDir(),
			ProducerDirs: map[string]string{"crystal_pack": producerDir},
		},
		logf: func(logging.Class, string, ...any) {},
	}
	e.roots = e.sourceRoots()
	e.initBuildOptions(initialBuildOptions(e.cfg))
	return e
}

func callBuildOptions(t *testing.T, e *evolver, args string) toolResult {
	t.Helper()
	result, err := e.buildOptionsTool().Call(context.Background(), json.RawMessage(args), nil)
	if err != nil {
		t.Fatal(err)
	}
	return toolResult{isError: result.IsError, text: result.Flatten()}
}

type toolResult struct {
	isError bool
	text    string
}

func TestBuildOptionsListsAndSetsPayloadFlags(t *testing.T) {
	e := newBuildOptionTestEvolver(t)
	listed := callBuildOptions(t, e, `{}`)
	if listed.isError {
		t.Fatalf("list failed: %s", listed.text)
	}
	var view struct {
		Module    string            `json:"module"`
		Options   map[string]string `json:"options"`
		Available []optionView      `json:"available"`
	}
	if err := json.Unmarshal([]byte(listed.text), &view); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if view.Module != "loader_windows" || len(view.Available) != 7 {
		t.Fatalf("unexpected list: %+v", view)
	}
	for _, opt := range view.Available {
		if opt.Name == "format" && opt.Default != "service" {
			t.Fatalf("format default = %q", opt.Default)
		}
	}

	set := callBuildOptions(t, e, `{"options":{"format":"exe","inject":"self","smw":"off"}}`)
	if set.isError {
		t.Fatalf("set failed: %s", set.text)
	}
	got := e.buildOptionsSnapshot()
	if got["format"] != "exe" || got["inject"] != "self" || got["smw"] != "off" {
		t.Fatalf("options = %+v", got)
	}

	reset := callBuildOptions(t, e, `{"reset":["format"]}`)
	if reset.isError {
		t.Fatalf("reset failed: %s", reset.text)
	}
	if _, ok := e.buildOptionsSnapshot()["format"]; ok {
		t.Fatal("reset did not remove format")
	}

	empty := callBuildOptions(t, e, `{"options":{"process":""}}`)
	if empty.isError {
		t.Fatalf("empty option failed: %s", empty.text)
	}
	if _, ok := e.buildOptionsSnapshot()["process"]; ok {
		t.Fatal("empty value was not treated as a reset")
	}

	hostOwned := callBuildOptions(t, e, `{"options":{"shellcode":"/tmp/x"}}`)
	if !hostOwned.isError {
		t.Fatal("host-filled shellcode was accepted")
	}
	unknown := callBuildOptions(t, e, `{"options":{"nope":"x"}}`)
	if !unknown.isError {
		t.Fatal("unknown option was accepted")
	}
	badChoice := callBuildOptions(t, e, `{"options":{"inject":"thread"}}`)
	if !badChoice.isError {
		t.Fatal("invalid choice was accepted")
	}
}

func TestBuildOptionsAllowsDLLFormatForDynamicRun(t *testing.T) {
	e := newBuildOptionTestEvolver(t)
	e.cfg.Stages = []string{"edr"}
	set := callBuildOptions(t, e, `{"options":{"format":"dll","inject":"self"}}`)
	if set.isError {
		t.Fatalf("format=dll was rejected: %s", set.text)
	}
	if got := e.buildOptionsSnapshot(); got["format"] != "dll" || got["inject"] != "self" {
		t.Fatalf("options = %+v, want format=dll inject=self", got)
	}
}

func TestBuildOptionsProducerPersistence(t *testing.T) {
	e := newBuildOptionTestEvolver(t)
	set := callBuildOptions(t, e, `{"module":"crystal_pack","options":{"link_options":"+shatter +regdance"}}`)
	if set.isError {
		t.Fatalf("producer set failed: %s", set.text)
	}
	if got := e.producerOptionsSnapshot("crystal_pack")["link_options"]; got != "+shatter +regdance" {
		t.Fatalf("link_options = %q", got)
	}
	if input := callBuildOptions(t, e, `{"module":"crystal_pack","options":{"dll":"/tmp/a.dll"}}`); !input.isError {
		t.Fatal("host-filled dll input was accepted")
	}
	e.replaceProducerOptions("crystal_pack", map[string]string{"link_options": "+mutate"})
	merged := e.mergeProducerOptions("crystal_pack", map[string]string{"link_options": "+shatter"})
	if merged["link_options"] != "+shatter" {
		t.Fatalf("per-call option did not override: %+v", merged)
	}
}

func TestSummaryBuildOptionsRestoresState(t *testing.T) {
	e := newBuildOptionTestEvolver(t)
	e.replaceBuildOptions(map[string]string{"format": "dll"})
	e.replaceProducerOptions("crystal_pack", map[string]string{"link_options": "+shatter"})
	e.activeProducer = "crystal_pack"
	summary := cycleSummary{
		BuildOptions:    map[string]string{"format": "exe", "smw": "off"},
		Producer:        "crystal_pack",
		ProducerOptions: map[string]string{"link_options": "+mutate"},
	}
	e.summaryBuildOptions(&summary)
	if got := e.buildOptionsSnapshot(); got["format"] != "exe" || got["smw"] != "off" {
		t.Fatalf("build options = %+v", got)
	}
	if got := e.activeProducerOptions()["link_options"]; got != "+mutate" {
		t.Fatalf("producer options = %q", got)
	}
}

func TestPayloadBuildFlagsSkipUndeclaredLoaderOptions(t *testing.T) {
	moduleDir := t.TempDir()
	config := `[
  {
    "name": "agent_windows",
    "build": "bash ./build.sh",
    "is_local": true,
    "parameters": [
      {"name": "format", "type": "string", "default": "exe"},
      {"name": "output", "type": "string"}
    ]
  }
]`
	if err := os.WriteFile(filepath.Join(moduleDir, "config.json"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop", Module: "agent_windows", ModuleDir: moduleDir,
			StoreRoot: t.TempDir(), Platform: "windows",
		},
		logf: func(logging.Class, string, ...any) {},
	}
	e.initBuildOptions(nil)
	flags := e.payloadBuildFlags("agent.bin", 1)
	for _, key := range []string{"shellcode", "arch"} {
		if _, ok := flags[key]; ok {
			t.Fatalf("undeclared %s flag was passed to an agent-only module: %v", key, flags)
		}
	}
	if _, ok := flags["output"]; !ok {
		t.Fatalf("declared output flag was dropped: %v", flags)
	}
}

func TestPayloadBuildFlagsProtectHostValues(t *testing.T) {
	e := newBuildOptionTestEvolver(t)
	e.replaceBuildOptions(map[string]string{
		"format": "exe", "inject": "self", "shellcode": "/tmp/evil.bin",
		"output": "/tmp/evil.exe", "arch": "x86",
	})
	flags := e.payloadBuildFlags("agent.bin", 1)
	if flags["shellcode"] != "agent.bin" || flags["arch"] != "x64" {
		t.Fatalf("host values overwritten: %+v", flags)
	}
	if flags["output"] == "/tmp/evil.exe" {
		t.Fatalf("model output override leaked: %+v", flags)
	}
	if !strings.HasPrefix(flags["output"], filepath.Join(e.cfg.StoreRoot, "artifacts")) {
		t.Fatalf("host output is not inside the store: %+v", flags)
	}
	if flags["format"] != "exe" || flags["inject"] != "self" {
		t.Fatalf("model options missing: %+v", flags)
	}
}

func TestDetonationArtifactPathIsShortAndUnique(t *testing.T) {
	e := newBuildOptionTestEvolver(t)
	e.cfg.LoopID = "loop-20261120-025101"
	first := e.detonationArtifactPath(1, "exe")
	second := e.detonationArtifactPath(2, "exe")
	dll := e.detonationArtifactPath(1, "dll")
	if first == second {
		t.Fatalf("cycles share artifact path %q", first)
	}
	if filepath.Ext(first) != ".exe" || filepath.Ext(dll) != ".dll" {
		t.Fatalf("wrong extension: exe=%q dll=%q", first, dll)
	}
	for _, path := range []string{first, second, dll} {
		if base := filepath.Base(path); len(base) > 32 {
			t.Fatalf("artifact name %q is too long for RedEdr's 128-character target limit", base)
		}
		if !strings.HasPrefix(path, filepath.Join(e.cfg.StoreRoot, "artifacts")) {
			t.Fatalf("artifact %q escapes the store", path)
		}
	}
}

func TestRoundBuildsNameArtifactsAfterTheirSource(t *testing.T) {
	e := newBuildOptionTestEvolver(t)
	e.cfg.LoopID = "loop-20261210-102314"
	first := e.payloadBuildFlagsFor("agent.bin", 2, "r1-c0")
	second := e.payloadBuildFlagsFor("agent.bin", 2, "r1-c1")
	if first["output"] == second["output"] {
		t.Fatalf("two candidates in one round share artifact path %q", first["output"])
	}
	if first["output"] == e.payloadBuildFlags("agent.bin", 2)["output"] {
		t.Fatal("a round candidate reused the cycle artifact path")
	}
	// A long identity must be folded, not clipped into a shared prefix.
	longA := e.payloadBuildFlagsFor("agent.bin", 2, strings.Repeat("a", 40))["output"]
	longB := e.payloadBuildFlagsFor("agent.bin", 2, strings.Repeat("a", 39)+"b")["output"]
	if longA == longB {
		t.Fatalf("long candidate identities collapsed onto %q", longA)
	}
	for _, path := range []string{first["output"], second["output"], longA, longB} {
		base := filepath.Base(path)
		if !strings.Contains(base, "-2-") {
			t.Fatalf("round artifact %q does not carry the iteration and source", base)
		}
		if len(base) > artifactNameLimit {
			t.Fatalf("round artifact name %q exceeds the %d-byte budget", base, artifactNameLimit)
		}
	}
}

func TestProducerOptionsPersistForNextBuild(t *testing.T) {
	producerDir := t.TempDir()
	config := `[{"name":"donut","build":"true","is_local":true,"parameters":[
		{"name":"input","type":"string","required":true},
		{"name":"output","type":"string"},
		{"name":"args","type":"string"}]}]`
	if err := os.WriteFile(filepath.Join(producerDir, "config.json"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	payloadDir := t.TempDir()
	seedExe := filepath.Join(payloadDir, "agent.exe")
	if err := os.WriteFile(seedExe, []byte("MZagent"), 0o600); err != nil {
		t.Fatal(err)
	}
	shellcode := filepath.Join(payloadDir, "agent.exe.bin")
	if err := os.WriteFile(shellcode, []byte("seed"), 0o600); err != nil {
		t.Fatal(err)
	}
	var captured []map[string]string
	e := &evolver{
		cfg: EvolveConfig{
			LoopID: "loop", Module: "loader_windows", ModuleDir: t.TempDir(),
			Shellcode: shellcode, StoreRoot: t.TempDir(),
			ProducerDirs: map[string]string{"donut": producerDir},
			BuildProducer: func(_ string, _ string, flags map[string]string) (string, error) {
				snapshot := map[string]string{}
				for key, value := range flags {
					snapshot[key] = value
				}
				captured = append(captured, snapshot)
				out := flags["output"]
				body := strings.Repeat("X", 40000)
				if err := os.WriteFile(out, []byte(body), 0o600); err != nil {
					return "", err
				}
				return "[+] generated payload: " + out + " (40000 bytes)\n", nil
			},
		},
		logf: func(logging.Class, string, ...any) {},
	}
	e.roots = e.sourceRoots()
	e.agentArtifact = seedExe
	if _, _, _, err := e.buildShellcodeWithProducer(context.Background(), "donut", map[string]string{"args": "--test"}, "first"); err != nil {
		t.Fatal(err)
	}
	if len(captured) != 1 || captured[0]["args"] != "--test" {
		t.Fatalf("first build flags = %+v", captured)
	}
	if _, _, _, err := e.buildShellcodeWithProducer(context.Background(), "donut", nil, "rotation"); err != nil {
		t.Fatal(err)
	}
	if len(captured) != 2 || captured[1]["args"] != "--test" {
		t.Fatalf("rotation lost the producer options: %+v", captured)
	}
	if got := e.activeProducerOptions()["args"]; got != "--test" {
		t.Fatalf("persisted args = %q", got)
	}
}

// --- inspect_feedback_test.go ---
func TestInspectFeedbackDoesNotStopTheSession(t *testing.T) {
	db, err := OpenTelemetryDB(t.TempDir() + "/telemetry.db")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	res, err := db.SQL().Exec(`INSERT INTO payloads(payload_key, sha256, module, table_name)
		VALUES('sha256:feedback', 'feedback', 'loader_windows', 'payload_feedback')`)
	if err != nil {
		t.Fatal(err)
	}
	payloadID, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveFeedback(context.Background(), FeedbackRecord{
		LoopID: "loop", Iteration: 1, PayloadID: payloadID, RunID: "run-1", Body: json.RawMessage(`{}`),
	}); err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		db:   db,
		logf: func(logging.Class, string, ...any) {},
	}
	result, err := e.inspectFeedbackTool().Call(context.Background(), json.RawMessage(`{"run_id":"run-1"}`), nil)
	if err != nil || result.IsError {
		t.Fatalf("InspectFeedback failed: err=%v result=%+v", err, result)
	}
}

func TestPipelineToolReportsNextCall(t *testing.T) {
	e := &evolver{
		cfg: EvolveConfig{
			Module: "loader_windows", ModuleDir: t.TempDir(),
			AgentType: "windows_dll", AgentKind: "dll", AgentRuntime: "go",
			AgentSourceDir: "/nonexistent-beacon",
			BuildAgent:     func(AgentBuildOptions) (*AgentBuildResult, error) { return nil, nil },
		},
		logf: func(logging.Class, string, ...any) {},
	}
	result, err := e.pipelineTool().Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError {
		t.Fatalf("pipeline error: %s", result.Flatten())
	}
	var out struct {
		Next      map[string]any `json:"next"`
		Beacon    map[string]any `json:"beacon"`
		Objective string         `json:"objective"`
	}
	if err := json.Unmarshal([]byte(result.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	if out.Next["tool"] != "BuildBeacon" {
		t.Fatalf("next = %v, want BuildBeacon", out.Next)
	}
	if out.Beacon["kind"] != "dll" || out.Beacon["runtime"] != "go" {
		t.Fatalf("beacon = %v", out.Beacon)
	}
	if out.Objective == "" {
		t.Fatal("pipeline report has no current objective")
	}

	e.agentArtifact = "/tmp/beacon.dll"
	result, err = e.pipelineTool().Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(result.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	if out.Next["tool"] != "BuildShellcode" {
		t.Fatalf("next = %v, want BuildShellcode", out.Next)
	}
}

func TestSourceRootsSkipsReadRootMatchingWritableRoot(t *testing.T) {
	root := t.TempDir()
	modules := filepath.Join(root, "modules")
	moduleDir := filepath.Join(modules, "loader_windows")
	common := filepath.Join(modules, "common")
	agentDir := filepath.Join(root, "c_agent")
	for _, dir := range []string{moduleDir, common, agentDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	agentLink := filepath.Join(root, "c_agent_link")
	if err := os.Symlink(agentDir, agentLink); err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg: EvolveConfig{
			Module:         "loader_windows",
			ModuleDir:      moduleDir,
			AgentSourceDir: agentDir,
			ReadRoots:      []string{modules, common, agentDir, agentLink},
		},
		logf: func(logging.Class, string, ...any) {},
	}
	trees := e.sourceRoots()
	if _, err := trees.Pick("c_agent2"); err == nil {
		t.Fatalf("duplicate read root c_agent2 was registered: %v", trees.Names)
	}
	if _, err := trees.Pick("c_agent_link"); err == nil {
		t.Fatalf("symlink duplicate read root c_agent_link was registered: %v", trees.Names)
	}
	for _, want := range []struct {
		name     string
		writable bool
	}{
		{name: "loader_windows", writable: true},
		{name: "c_agent", writable: true},
		{name: "modules", writable: false},
		{name: "common", writable: false},
	} {
		got, err := trees.Pick(want.name)
		if err != nil {
			t.Fatalf("missing root %q in %v: %v", want.name, trees.Names, err)
		}
		if got.Writable != want.writable {
			t.Fatalf("root %q writable = %v, want %v", want.name, got.Writable, want.writable)
		}
	}
}

package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/builder"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"

	buildkit "github.com/jm33-m0/emp3r0r/core/internal/cc/detection/buildkit"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/pathutil"
)

// artifactRoot is the operator workspace that contains the detection store.
// Agent executables and DSOs are written there; logs and reports live in the
// detection store and are never deleted by rotation.
func (e *evolver) artifactRoot() string {
	store := strings.TrimSpace(e.cfg.StoreRoot)
	if store == "" {
		return ""
	}
	root, err := filepath.Abs(filepath.Dir(store))
	if err != nil {
		return ""
	}
	return root
}

// cleanupGeneratedFile removes one loop-generated agent or shellcode file. It
// refuses paths outside the workspace and the detection shellcode directory.
func (e *evolver) cleanupGeneratedFile(path string) {
	path = strings.TrimSpace(path)
	if path == "" {
		return
	}
	allowed := false
	if root := strings.TrimSpace(e.cfg.StoreRoot); root != "" {
		if pathutil.EnsureWithin(filepath.Join(root, "shellcode"), path) == nil {
			allowed = true
		}
	}
	if !allowed {
		if root := e.artifactRoot(); root != "" && pathutil.EnsureWithin(root, path) == nil {
			allowed = true
		}
	}
	if !allowed {
		return
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		e.logClass(logging.ClassWarning, "remove old agent file %s: %v", path, err)
	}
}

// cycleShellcode returns the shellcode path recorded with a cycle.
func cycleShellcode(cycle *model.Cycle) string {
	if cycle == nil {
		return ""
	}
	var summary cycleSummary
	if json.Unmarshal([]byte(cycle.Summary), &summary) != nil {
		return ""
	}
	return strings.TrimSpace(summary.Shellcode)
}

// protectedPayloadPath reports whether a file is an operator input, an active
// payload, or a restore baseline. A PICO artifact and its shellcode share one
// path, so artifact cleanup must honor the same protections as shellcode cleanup.
func (e *evolver) protectedPayloadPath(path string) bool {
	path = strings.TrimSpace(path)
	if path == "" {
		return true
	}
	if path == strings.TrimSpace(e.agentArtifact) || path == strings.TrimSpace(e.shellcode) {
		return true
	}
	if path == strings.TrimSpace(e.preservedShellcode) {
		return true
	}
	for _, baseline := range []*model.Cycle{e.lastExecuting, e.bestEDR, e.retainedBaseline, e.lastComparison} {
		if cycleShellcode(baseline) == path {
			return true
		}
	}
	return path == strings.TrimSpace(e.cfg.Shellcode) && !e.initialShellcodeGenerated
}

// cleanupShellcode removes a superseded shellcode unless the operator supplied
// it explicitly or it belongs to a payload a gate can restore. Both the last
// executing payload and the best endpoint score are restore targets; a blocked
// score baseline is not an executing payload, so it needs the same protection.
func (e *evolver) cleanupShellcode(path string) {
	path = strings.TrimSpace(path)
	if path == "" || path == strings.TrimSpace(e.shellcode) {
		return
	}
	if e.protectedPayloadPath(path) {
		return
	}
	e.cleanupGeneratedFile(path)
}

func (e *evolver) cleanupAgentArtifact(path string) {
	path = strings.TrimSpace(path)
	if path == "" || path == strings.TrimSpace(e.agentArtifact) {
		return
	}
	if e.protectedPayloadPath(path) {
		return
	}
	e.cleanupGeneratedFile(path)
}

// markActiveAgentUsed records the shellcode and UUID before a detonation, so a
// failed run still forces the next cycle to rotate the agent.
func (e *evolver) markActiveAgentUsed() {
	if shellcode := strings.TrimSpace(e.activeShellcode()); shellcode != "" {
		e.testedShellcodes.Store(shellcode, struct{}{})
	}
	if uuid := strings.TrimSpace(e.expectedAgentUUID); uuid != "" {
		e.testedAgentUUIDs.Store(uuid, struct{}{})
	}
}

// ensureFreshAgent rotates the test agent when the active shellcode or UUID has
// already been detonated. The C2 pins the first key per UUID (TOFU), so a
// reused agent is rejected before it can check in.
func (e *evolver) ensureFreshAgent(ctx context.Context) error {
	shellcode := strings.TrimSpace(e.activeShellcode())
	uuid := strings.TrimSpace(e.expectedAgentUUID)
	_, shellUsed := e.testedShellcodes.Load(shellcode)
	_, uuidUsed := e.testedAgentUUIDs.Load(uuid)
	fresh := shellcode != "" && !shellUsed && !uuidUsed && !e.agentSourceDirty.Load() && !e.agentNeedsWrap.Load() && !e.agentSpoofStale()
	// An operator-supplied raw shellcode has no loop-owned agent identity to
	// rotate. Reuse it instead of requiring a producer the operator does not
	// have; a generated beacon still rotates through the configured builder.
	if !fresh && shellcode != "" && !e.shellcodeGenerated && !e.initialShellcodeGenerated &&
		strings.TrimSpace(e.expectedAgentUUID) == "" &&
		!e.agentSourceDirty.Load() && !e.agentNeedsWrap.Load() {
		if e.logf != nil {
			e.logClass(logging.ClassCycle, "reusing operator-supplied shellcode %s", shellcode)
		}
		return nil
	}
	if e.cfg.BuildAgent == nil {
		if fresh {
			return nil
		}
		return fmt.Errorf("agent identity %s was already detonated and no agent builder is configured to rotate it", evolvecore.HeaderOrNone(uuid))
	}
	if fresh {
		return nil
	}
	return e.rotateAgent(ctx)
}

// rotationAgentType keeps the agent format compatible with the active
// producer. The producer's declared input option decides whether the agent
// must be an EXE or a DLL, so a producer swap does not keep a stale format.
func (e *evolver) rotationAgentType() string {
	if e.platform() == platformLinux {
		return "linux_so"
	}
	if e.picoBeacon() {
		return builder.PayloadTypeWindowsPICO
	}
	if e.producerRequiresDLL(e.activeProducer) {
		return "windows_dll"
	}
	agentType := strings.ToLower(strings.TrimSpace(e.cfg.AgentType))
	if agentType == "" || agentType == "auto" {
		return "windows_dll"
	}
	return agentType
}

// picoBeacon reports whether the active beacon is a self-contained Windows PICO
// whose artifact is already shellcode.
func (e *evolver) picoBeacon() bool {
	return e != nil &&
		(strings.EqualFold(strings.TrimSpace(e.cfg.AgentKind), builder.BeaconKindPICO) ||
			strings.EqualFold(strings.TrimSpace(e.cfg.AgentType), builder.PayloadTypeWindowsPICO))
}

// hasProducerPipeline reports whether a shellcode producer is part of the
// active pipeline. A PICO or operator-supplied shellcode has none.
func (e *evolver) hasProducerPipeline() bool {
	return e != nil && (strings.TrimSpace(e.activeProducer) != "" || len(e.producerNames()) > 0)
}

func (e *evolver) rotationProducer(agentType string) string {
	if e.picoBeacon() {
		return ""
	}
	if e.platform() == platformLinux {
		if names := e.producerNames(); len(names) > 0 {
			return names[0]
		}
		return ""
	}
	configured := func(name string) bool {
		_, ok := e.cfg.ProducerDirs[name]
		return ok
	}
	if active := strings.ToLower(strings.TrimSpace(e.activeProducer)); active != "" && configured(active) {
		return active
	}
	wantDLL := strings.EqualFold(agentType, "windows_dll")
	for _, name := range e.producerNames() {
		if wantDLL == e.producerRequiresDLL(name) {
			return name
		}
	}
	return ""
}

func rotateAgentArch(e *evolver) string {
	arch := strings.ToLower(strings.TrimSpace(e.cfg.AgentArch))
	if arch == "" {
		return "amd64"
	}
	return arch
}

func (e *evolver) rotateAgentIsPico(agentType string) bool {
	return e.picoBeacon() || strings.EqualFold(agentType, builder.PayloadTypeWindowsPICO)
}

func (e *evolver) agentSpoofProviderFor(platform, arch string) string {
	return buildkit.AgentSpoofProvider(platform, arch, e.buildOptionsSnapshot()["smw"])
}

func (e *evolver) evolverAgentSpoofProvider() string {
	return e.agentSpoofProviderFor(e.platform(), rotateAgentArch(e))
}

func (e *evolver) setActiveAgentSpoof(spoof string) {
	e.activeAgentSpoof.Store(strings.ToLower(strings.TrimSpace(spoof)))
}

func (e *evolver) activeAgentSpoofValue() string {
	if value := e.activeAgentSpoof.Load(); value != nil {
		if spoof, ok := value.(string); ok {
			return spoof
		}
	}
	return ""
}

// agentSpoofStale reports whether the active C/PICO beacon was built with a
// different spoof provider than the current smw build option requests.
func (e *evolver) agentSpoofStale() bool {
	if !e.picoBeacon() && !strings.EqualFold(strings.TrimSpace(e.cfg.AgentRuntime), "c") {
		return false
	}
	if !e.shellcodeGenerated && !e.initialShellcodeGenerated && strings.TrimSpace(e.expectedAgentUUID) == "" {
		return false
	}
	want := e.evolverAgentSpoofProvider()
	if want == "" {
		return false
	}
	built := e.activeAgentSpoofValue()
	if built == "" {
		return strings.TrimSpace(e.buildOptionsSnapshot()["smw"]) != ""
	}
	return built != want
}

func (e *evolver) activeAgentResolver() string {
	if r := strings.ToLower(strings.TrimSpace(e.agentResolver)); r != "" {
		return r
	}
	if r := strings.ToLower(strings.TrimSpace(e.cfg.AgentResolver)); r != "" {
		return r
	}
	return buildkit.EffectiveAgentResolver(e.cfg.AgentCC, e.cfg.AgentRuntime, "")
}

func (e *evolver) rotateAgentBuild(agentType, arch string) (*buildkit.AgentBuildResult, error) {
	result, err := e.cfg.BuildAgent(buildkit.AgentBuildOptions{
		Type: agentType, Runtime: e.cfg.AgentRuntime, Kind: buildkit.BeaconKindFromType(agentType),
		Arch: arch, Platform: e.platform(), SourceDir: e.cfg.AgentSourceDir,
		Glibc: e.agentGlibc, Dynload: e.agentDynload, Libc: e.agentLibc,
		Resolver: e.activeAgentResolver(), BuildTags: e.cfg.AgentTags, Spoof: e.agentSpoofProviderFor(e.platform(), arch),
	})
	if err != nil {
		return nil, fmt.Errorf("rotate agent: %w", err)
	}
	return result, nil
}

func (e *evolver) rotateAgentValidateResult(result *buildkit.AgentBuildResult, oldUUID string) (string, error) {
	if result == nil || strings.TrimSpace(result.ArtifactPath) == "" {
		return "", fmt.Errorf("rotate agent: build returned no artifact")
	}
	newUUID := strings.TrimSpace(result.AgentUUID)
	if newUUID == "" {
		return "", fmt.Errorf("rotate agent: build returned no UUID")
	}
	if oldUUID != "" && strings.EqualFold(oldUUID, newUUID) {
		e.cleanupAgentArtifact(strings.TrimSpace(result.ArtifactPath))
		return "", fmt.Errorf("rotate agent: build reused UUID %s; TOFU would reject it", newUUID)
	}
	return newUUID, nil
}

func (e *evolver) rotateAgentValidateArtifact(result *buildkit.AgentBuildResult, agentType string) (string, error) {
	artifactPath, err := filepath.Abs(strings.TrimSpace(result.ArtifactPath))
	if err != nil {
		return "", fmt.Errorf("rotate agent: resolve artifact: %w", err)
	}
	info, err := os.Stat(artifactPath)
	if err != nil || !info.Mode().IsRegular() {
		return "", fmt.Errorf("rotate agent: artifact %s is not a regular file", artifactPath)
	}
	if info.Size() < minAgentShellcodeBytes {
		e.cleanupAgentArtifact(artifactPath)
		return "", fmt.Errorf("rotate agent: artifact is only %d bytes; the agent payload is missing", info.Size())
	}
	if e.rotateAgentIsPico(agentType) && info.Size() > maxProducerShellcodeBytes {
		e.cleanupAgentArtifact(artifactPath)
		return "", fmt.Errorf("rotate agent: PICO artifact is %d bytes; limit is %d", info.Size(), maxProducerShellcodeBytes)
	}
	if root := e.artifactRoot(); root != "" {
		if err := pathutil.EnsureWithin(root, artifactPath); err != nil {
			e.cleanupAgentArtifact(artifactPath)
			return "", fmt.Errorf("rotate agent: artifact is outside the operator workspace")
		}
	}
	return artifactPath, nil
}

func (e *evolver) rotateAgentPicoShellcode(artifactPath string, result *buildkit.AgentBuildResult) (string, error) {
	shellcodePath := strings.TrimSpace(result.ShellcodePath)
	if shellcodePath == "" {
		shellcodePath = artifactPath
	}
	shellcodePath, err := filepath.Abs(shellcodePath)
	if err != nil {
		e.cleanupAgentArtifact(artifactPath)
		return "", fmt.Errorf("rotate agent: resolve PICO shellcode: %w", err)
	}
	shellInfo, statErr := os.Stat(shellcodePath)
	if statErr != nil || !shellInfo.Mode().IsRegular() {
		e.cleanupAgentArtifact(artifactPath)
		return "", fmt.Errorf("rotate agent: PICO shellcode %s is not a regular file", shellcodePath)
	}
	if shellInfo.Size() < minAgentShellcodeBytes {
		e.cleanupAgentArtifact(artifactPath)
		return "", fmt.Errorf("rotate agent: PICO shellcode is only %d bytes; the agent payload is missing", shellInfo.Size())
	}
	if shellInfo.Size() > maxProducerShellcodeBytes {
		e.cleanupAgentArtifact(artifactPath)
		return "", fmt.Errorf("rotate agent: PICO shellcode is %d bytes; limit is %d", shellInfo.Size(), maxProducerShellcodeBytes)
	}
	if root := e.artifactRoot(); root != "" {
		if err := pathutil.EnsureWithin(root, shellcodePath); err != nil {
			e.cleanupAgentArtifact(artifactPath)
			return "", fmt.Errorf("rotate agent: PICO shellcode is outside the operator workspace")
		}
	}
	return shellcodePath, nil
}

func (e *evolver) rotateAgentActivatePico(artifactPath, shellcodePath string) {
	e.agentArtifact = artifactPath
	e.shellcode = shellcodePath
	e.shellcodeGenerated = true
	e.activeProducer = ""
	e.agentNeedsWrap.Store(false)
}

func (e *evolver) rotateAgentBuildProducer(ctx context.Context, agentType, artifactPath, oldArtifact string) (string, error) {
	producer := e.rotationProducer(agentType)
	if producer == "" {
		e.cleanupAgentArtifact(artifactPath)
		return "", fmt.Errorf("rotate agent: no shellcode producer is configured")
	}
	e.agentArtifact = artifactPath
	if _, _, _, err := e.buildShellcodeWithProducer(ctx, producer, nil, "agent rotation"); err != nil {
		e.agentArtifact = oldArtifact
		e.cleanupAgentArtifact(artifactPath)
		return "", fmt.Errorf("rotate agent shellcode: %w", err)
	}
	return producer, nil
}

func (e *evolver) rotateAgentCommit(agentType, arch, newUUID string) {
	e.agentSourceDirty.Store(false)
	e.recordBuiltAgentTreeHash()
	e.setActiveAgentSpoof(e.agentSpoofProviderFor(e.platform(), arch))
	e.expectedAgentUUID = newUUID
	e.payloadSeenOnline.Store(false)
	e.cfg.AgentType = agentType
	e.cfg.AgentKind = buildkit.BeaconKindFromType(agentType)
	e.cfg.AgentArch = arch
	if e.picoBeacon() {
		e.cfg.AgentRuntime = "c"
	}
}

func (e *evolver) rotateAgentForgetAndCleanup(ctx context.Context, oldUUID, oldArtifact, oldShellcode string) {
	if oldUUID != "" {
		if err := e.forgetAgent(ctx, oldUUID); err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "agent not found") {
				// A payload blocked before check-in never reached the agent DB;
				// absence is the expected state, not a failed cleanup.
				e.audit("cleanup_agent", oldUUID, "agent rotation (not registered)")
			} else {
				e.logClass(logging.ClassWarning, "rotate agent: forget %s: %v", oldUUID, err)
				e.audit("cleanup_agent_denied", oldUUID, err.Error())
			}
		} else {
			e.audit("cleanup_agent", oldUUID, "agent rotation")
		}
	}
	e.cleanupAgentArtifact(oldArtifact)
	e.cleanupShellcode(oldShellcode)
}

func (e *evolver) rotateAgentLogSuccess(agentType, arch, artifactPath, producer, newUUID string) {
	e.audit("generate_agent", newUUID,
		fmt.Sprintf("rotation type=%s arch=%s artifact=%s", agentType, arch, artifactPath))
	if producer != "" {
		e.logClass(logging.ClassCycle, "rotated test agent to %s (producer %s)", newUUID, producer)
	} else if e.picoBeacon() {
		e.logClass(logging.ClassCycle, "rotated test agent to %s (PICO shellcode)", newUUID)
	} else {
		e.logClass(logging.ClassCycle, "rotated test agent to %s", newUUID)
	}
}

// rotateAgent builds a new Go agent, wraps it with the active producer, forgets
// the previous UUID, and deletes the superseded agent and shellcode files.
// Logs, reports, and telemetry rows are kept.
func (e *evolver) rotateAgent(ctx context.Context) error {
	if e.cfg.BuildAgent == nil {
		return fmt.Errorf("agent rotation is not configured")
	}
	agentType := e.rotationAgentType()
	arch := rotateAgentArch(e)
	oldArtifact := e.agentArtifact
	oldShellcode := e.shellcode
	oldUUID := strings.TrimSpace(e.expectedAgentUUID)
	e.logClass(logging.ClassCycle, "rotating test agent: building a fresh %s/%s agent (previous %s)",
		agentType, arch, evolvecore.HeaderOrNone(oldUUID))
	result, err := e.rotateAgentBuild(agentType, arch)
	if err != nil {
		return err
	}
	newUUID, err := e.rotateAgentValidateResult(result, oldUUID)
	if err != nil {
		return err
	}
	artifactPath, err := e.rotateAgentValidateArtifact(result, agentType)
	if err != nil {
		return err
	}
	producer := ""
	switch {
	case !e.moduleRequiresShellcode():
		// Agent-only payload modules detonate the beacon artifact directly;
		// there is no shellcode stage or producer to wrap it.
		e.agentArtifact = artifactPath
		e.shellcode = ""
		e.shellcodeGenerated = false
		e.activeProducer = ""
		e.agentNeedsWrap.Store(false)
	case e.rotateAgentIsPico(agentType):
		shellcodePath, err := e.rotateAgentPicoShellcode(artifactPath, result)
		if err != nil {
			return err
		}
		e.rotateAgentActivatePico(artifactPath, shellcodePath)
	default:
		producer, err = e.rotateAgentBuildProducer(ctx, agentType, artifactPath, oldArtifact)
		if err != nil {
			return err
		}
	}
	e.rotateAgentCommit(agentType, arch, newUUID)
	e.rotateAgentForgetAndCleanup(ctx, oldUUID, oldArtifact, oldShellcode)
	e.rotateAgentLogSuccess(agentType, arch, artifactPath, producer, newUUID)
	return nil
}

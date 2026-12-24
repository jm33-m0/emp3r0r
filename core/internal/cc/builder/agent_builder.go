package builder

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/google/uuid"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/internal/live"
	"github.com/jm33-m0/emp3r0r/core/internal/transport"
	"github.com/jm33-m0/emp3r0r/core/lib/crypto"
	"github.com/jm33-m0/emp3r0r/core/lib/util"
)

const (
	PayloadTypeLinuxExecutable   = "linux_executable"
	PayloadTypeWindowsExecutable = "windows_executable"
	PayloadTypeWindowsDLL        = "windows_dll"
	PayloadTypeWindowsPICO       = "windows_pico"
	PayloadTypeLinuxSO           = "linux_so"
)

var PayloadTypeList = []string{
	PayloadTypeLinuxExecutable,
	PayloadTypeLinuxSO,
	PayloadTypeWindowsExecutable,
	PayloadTypeWindowsDLL,
}

// PayloadGOOS returns the target GOOS for a payload type. It is the single place
// that maps a payload type to its OS, used to validate platform-specific
// features (e.g. the SMB transport) at generation time.
func PayloadGOOS(payloadType string) string {
	switch payloadType {
	case PayloadTypeWindowsExecutable, PayloadTypeWindowsDLL, PayloadTypeWindowsPICO:
		return "windows"
	default:
		return "linux"
	}
}

var ArchListWindows = []string{
	"386",
	"amd64",
	"arm64",
}

var ArchListWindowsDLL = []string{
	"386",
	"amd64",
	"arm64",
}

var ArchListLinuxSO = []string{
	"amd64",
	"386",
	"arm",
	"riscv64",
}

var ArchListAll = []string{
	"386",
	"amd64",
	"arm",
	"arm64",
	"mips",
	"mips64",
	"riscv64",
}

// IsArchValid validates if target arch choice is compatible with payload type
func IsArchValid(payloadType, archChoice string) bool {
	var list []string
	switch payloadType {
	case PayloadTypeWindowsExecutable:
		list = ArchListWindows
	case PayloadTypeWindowsDLL:
		list = ArchListWindowsDLL
	case PayloadTypeWindowsPICO:
		list = []string{"amd64"}
	case PayloadTypeLinuxSO:
		list = ArchListLinuxSO
	default:
		list = ArchListAll
	}
	return slices.Contains(list, archChoice)
}

// AgentBuildConfig contains parameters for agent generation
type AgentBuildConfig struct {
	PayloadType  string
	Arch         string
	WorkSpace    string
	AgentUUID    string   // Provided by operator (generated locally)
	AgentUUIDSig string   // Provided by operator (signed by server)
	BuildTags    []string // Optional Go build tags selected from the agent config
	SourceDir    string   // Editable Go agent source; empty uses GoAgentSourceDir
	// ConfigPassword overrides the config encryption password. It is empty
	// for Go agents (MagicString) and a fresh per-build key for the C agent.
	ConfigPassword []byte
}

// GenerateFilePaths determines stub and output file paths. The output name is
// derived from the agent's target and runtime config, not from a timestamp, so
// a build can be identified from its filename alone.
func GenerateFilePaths(cfg AgentBuildConfig, runtimeConfig *def.Config) (stubFile, outFile string) {
	switch cfg.PayloadType {
	case PayloadTypeLinuxExecutable:
		stubFile = fmt.Sprintf("stub-%s", cfg.Arch)
	case PayloadTypeWindowsExecutable:
		stubFile = fmt.Sprintf("stub-win-%s", cfg.Arch)
	case PayloadTypeWindowsDLL:
		stubFile = fmt.Sprintf("stub-win-%s.dll", cfg.Arch)
	case PayloadTypeLinuxSO:
		stubFile = fmt.Sprintf("stub-%s.so", cfg.Arch)
	}
	return filepath.Join(cfg.WorkSpace, stubFile), filepath.Join(cfg.WorkSpace, agentArtifactName(cfg, runtimeConfig))
}

// EncryptAgentConfig generates UUID, signs it, marshals config to CBOR, and encrypts
func EncryptAgentConfig(cfg AgentBuildConfig) ([]byte, string, error) {
	configStruct := *live.RuntimeConfig
	if configStruct.KillDate == 0 && !configStruct.KillDateSet {
		configStruct.KillDate = DefaultKillDate(time.Now())
	}

	// use provided UUID and signature
	configStruct.AgentUUID = cfg.AgentUUID
	sig, err := base64.URLEncoding.DecodeString(cfg.AgentUUIDSig)
	if err != nil {
		return nil, "", fmt.Errorf("decode agent UUID signature: %w", err)
	}
	configStruct.AgentUUIDSig = sig

	// Marshal to CBOR
	cborBytes, err := cbor.Marshal(configStruct)
	if err != nil {
		return nil, "", fmt.Errorf("marshal config to CBOR: %w", err)
	}

	// Encrypt. The C agent passes its own per-build key so the batch-wide
	// MagicString never doubles as a config password.
	password := cfg.ConfigPassword
	if len(password) == 0 {
		password = []byte(def.MagicString)
	}
	encryptedBytes, err := crypto.AES_GCM_Encrypt(password, cborBytes)
	if err != nil {
		return nil, "", fmt.Errorf("encrypt config: %w", err)
	}

	return encryptedBytes, configStruct.AgentUUID, nil
}

// PatchAgentBinary reads stub, patches with config, writes output
func PatchAgentBinary(stubFile, outFile string, configPayload []byte) error {
	// Read stub
	toWrite, err := os.ReadFile(stubFile)
	if err != nil {
		return fmt.Errorf("read stub: %w", err)
	}

	// Store the ciphertext in the length-prefixed slot. Padding with zeros
	// alone is ambiguous because the ciphertext may end in zero bytes.
	configSlot, err := def.PackAgentConfig(configPayload)
	if err != nil {
		return fmt.Errorf("pack agent config: %w", err)
	}

	// Replace placeholder with config
	toWrite = bytes.Replace(toWrite,
		bytes.Repeat([]byte{0xff}, len(configSlot)),
		configSlot,
		1)

	// Write output
	if err := os.WriteFile(outFile, toWrite, 0o755); err != nil {
		return fmt.Errorf("write agent binary: %w", err)
	}

	return nil
}

// BuildAgentResult contains the results of agent building
type BuildAgentResult struct {
	StubFile   string
	OutputFile string
	AgentUUID  string
	ConfigSize int
}

// BuildAgent performs the complete agent generation workflow
// This is the main entry point for agent generation business logic
func BuildAgent(cfg AgentBuildConfig, runtimeConfig *def.Config) (*BuildAgentResult, error) {
	// 1. Generate file paths
	stubFile, outFile := GenerateFilePaths(cfg, runtimeConfig)

	// 2. Build the stub from the selected editable source. The prebuilt stub is
	// only a fallback for an operator kit that predates the dynamic builder.
	sourceDir := strings.TrimSpace(cfg.SourceDir)
	if sourceDir == "" {
		resolved, err := GoAgentSourceDir()
		if err == nil {
			sourceDir = resolved
		}
	}
	if sourceDir != "" {
		if !util.IsFileExist(filepath.Join(sourceDir, "go.mod")) || !util.IsFileExist(filepath.Join(sourceDir, GoAgentBuildScript)) {
			return nil, fmt.Errorf("invalid Go agent source directory: %s", sourceDir)
		}
		if err := BuildGoAgentStub(cfg, sourceDir, stubFile); err != nil {
			return nil, fmt.Errorf("build Go agent: %w", err)
		}
	} else if !util.IsExist(stubFile) {
		return nil, fmt.Errorf("stub file not found: %s", stubFile)
	}

	// 3. Encrypt agent config
	configPayload, agentUUID, err := EncryptAgentConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("encrypt config: %w", err)
	}

	// 4. Patch binary
	if err := PatchAgentBinary(stubFile, outFile, configPayload); err != nil {
		return nil, fmt.Errorf("patch binary: %w", err)
	}

	return &BuildAgentResult{
		StubFile:   stubFile,
		OutputFile: outFile,
		AgentUUID:  agentUUID,
		ConfigSize: len(configPayload),
	}, nil
}

// GenerateAgentWorkflowResult contains complete build and post-processing results
type GenerateAgentWorkflowResult struct {
	BuildResult *BuildAgentResult
}

// GenerateAgentArtifact builds the agent PE/DLL/SO and stops there. Shellcode
// conversion belongs to the donut and malasada producer modules so callers can
// choose the wrapper explicitly.
func GenerateAgentArtifact(opts AgentConfig, payloadType, archChoice string, signAgentFn func(uuid string) (string, error)) (*BuildAgentResult, error) {
	return GenerateAgentArtifactFromSource(opts, payloadType, archChoice, "", signAgentFn)
}

// GenerateAgentArtifactFromSource builds an agent from the selected editable Go
// source tree. An empty sourceDir uses the workspace/installed default.
func GenerateAgentArtifactFromSource(opts AgentConfig, payloadType, archChoice, sourceDir string, signAgentFn func(uuid string) (string, error)) (*BuildAgentResult, error) {
	if !IsArchValid(payloadType, archChoice) {
		return nil, fmt.Errorf("invalid arch choice '%s' for payload type '%s'", archChoice, payloadType)
	}
	explicitTags := opts.BuildTags
	if explicitTags != nil {
		normalized, err := NormalizeAgentTags(explicitTags)
		if err != nil {
			return nil, err
		}
		explicitTags = normalized
	}

	// 1. Pass config to controller
	if err := MakeConfig(opts); err != nil {
		return nil, fmt.Errorf("configure agent: %w", err)
	}
	tags := AgentBuildTags(live.RuntimeConfig)
	if explicitTags != nil {
		if err := ValidateAgentTagsForConfig(explicitTags, live.RuntimeConfig); err != nil {
			return nil, err
		}
		tags = explicitTags
	}

	// Reject transport/target-OS combinations that can never work (e.g. SMB on a
	// Linux payload): a relay listener that cannot start would silently disable
	// the mesh transport on the target.
	if live.RuntimeConfig.IsP2PEnabled {
		goos := PayloadGOOS(payloadType)
		if !transport.TransportSupportedOn(live.RuntimeConfig.P2PTransport, goos) {
			return nil, fmt.Errorf("p2p-transport %q is not supported on %s payloads", live.RuntimeConfig.P2PTransport, goos)
		}
	}

	// 2. Generate UUID and Sign
	agentUUID := uuid.NewString()
	var sig string
	var err error
	if signAgentFn != nil {
		sig, err = signAgentFn(agentUUID)
		if err != nil {
			return nil, fmt.Errorf("sign agent UUID: %w", err)
		}
	}

	// 3. Build Agent
	buildCfg := AgentBuildConfig{
		PayloadType:  payloadType,
		Arch:         archChoice,
		WorkSpace:    live.EmpWorkSpace,
		AgentUUID:    agentUUID,
		AgentUUIDSig: sig,
		BuildTags:    tags,
		SourceDir:    strings.TrimSpace(sourceDir),
	}

	result, err := BuildAgent(buildCfg, live.RuntimeConfig)
	if err != nil {
		return nil, fmt.Errorf("build agent: %w", err)
	}
	return result, nil
}

// GenerateAgentWorkflow builds an agent artifact. Shellcode wrapping belongs
// to the producer modules: donut for Windows PE and malasada for a Linux SO.
func GenerateAgentWorkflow(opts AgentConfig, payloadType, archChoice string, signAgentFn func(uuid string) (string, error)) (*GenerateAgentWorkflowResult, error) {
	result, err := GenerateAgentArtifact(opts, payloadType, archChoice, signAgentFn)
	if err != nil {
		return nil, err
	}
	return &GenerateAgentWorkflowResult{BuildResult: result}, nil
}

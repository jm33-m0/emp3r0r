package builder

import (
	"fmt"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

// Beacon kinds. They describe the artefact shape, not the runtime: both the Go
// and the C agent can build an EXE, a DLL, or a shared object.
const (
	BeaconKindEXE  = "exe"
	BeaconKindDLL  = "dll"
	BeaconKindSO   = "so"
	BeaconKindPICO = "pico"
)

// BeaconRuntimes lists the agent implementations a beacon stage can use.
var BeaconRuntimes = []string{"go", "c"}

// BeaconPayloadType maps a beacon kind and platform to the builder payload
// type used by the Go agent.
func BeaconPayloadType(platform, kind string) (string, error) {
	switch strings.ToLower(platform) + "|" + strings.ToLower(kind) {
	case "windows|" + BeaconKindEXE:
		return PayloadTypeWindowsExecutable, nil
	case "windows|" + BeaconKindDLL:
		return PayloadTypeWindowsDLL, nil
	case "windows|" + BeaconKindPICO:
		return PayloadTypeWindowsPICO, nil
	case "linux|" + BeaconKindEXE:
		return PayloadTypeLinuxExecutable, nil
	case "linux|" + BeaconKindSO:
		return PayloadTypeLinuxSO, nil
	}
	return "", fmt.Errorf("unsupported beacon %s/%s (Windows: exe, dll, pico; Linux: exe, so)", platform, kind)
}

// BeaconKindForPayloadType is the inverse of BeaconPayloadType.
func BeaconKindForPayloadType(payloadType string) string {
	switch payloadType {
	case PayloadTypeWindowsDLL:
		return BeaconKindDLL
	case PayloadTypeWindowsPICO:
		return BeaconKindPICO
	case PayloadTypeLinuxSO:
		return BeaconKindSO
	case PayloadTypeWindowsExecutable, PayloadTypeLinuxExecutable:
		return BeaconKindEXE
	}
	return ""
}

// BeaconBuildOptions selects one beacon build. Runtime decides which compiler
// pipeline runs; Kind decides the artefact shape. Neither is inferred from the
// other.
type BeaconBuildOptions struct {
	Runtime   string // go|c
	Platform  string // windows|linux
	Kind      string // exe|dll|so|pico
	Arch      string
	SourceDir string
	Config    AgentConfig
	Providers CAgentProviders
	// Sign signs the generated UUID. A signing failure falls back to an
	// unsigned build so an offline console can still test the artifact.
	Sign func(uuid string) (string, error)
}

// BuildBeacon compiles one beacon and applies the signed-then-unsigned
// fallback once, for both runtimes. Callers pass the runtime explicitly; the
// platform never selects it.
func BuildBeacon(opts BeaconBuildOptions) (*BuildAgentResult, error) {
	runtime := strings.ToLower(strings.TrimSpace(opts.Runtime))
	platform := strings.ToLower(strings.TrimSpace(opts.Platform))
	kind := strings.ToLower(strings.TrimSpace(opts.Kind))
	arch := strings.ToLower(strings.TrimSpace(opts.Arch))
	if arch == "" {
		arch = "amd64"
	}
	payloadType, err := BeaconPayloadType(platform, kind)
	if err != nil {
		return nil, err
	}
	if kind == BeaconKindPICO {
		if runtime != "c" {
			return nil, fmt.Errorf("beacon kind %s is C-only", BeaconKindPICO)
		}
		if arch != "amd64" {
			return nil, fmt.Errorf("beacon kind %s is amd64-only", BeaconKindPICO)
		}
	}

	var result *BuildAgentResult
	switch runtime {
	case "go":
		result, err = GenerateAgentArtifactFromSource(opts.Config, payloadType, arch, opts.SourceDir, opts.Sign)
	case "c":
		providers := opts.Providers
		providers.Platform = platform
		providers.Format = kind
		providers.Arch = arch
		cfg := opts.Config
		// A Linux shared object is started by stager_linux (or malasada's
		// stage0), so it advertises the stager contract. Windows DLLs are
		// loaded by a producer host instead.
		cfg.IsStager = platform == "linux"
		result, err = GenerateCAgentWorkflowAt(opts.SourceDir, cfg, providers, opts.Sign)
	default:
		return nil, fmt.Errorf("unknown beacon runtime %q (available: %s)", runtime, strings.Join(BeaconRuntimes, ", "))
	}
	if err == nil {
		return result, nil
	}
	if opts.Sign == nil {
		return nil, err
	}
	logging.Warningf("beacon: signed %s/%s/%s build failed (%v); building without a C2 signature", runtime, platform, kind, err)
	signedErr := err
	if runtime == "go" {
		result, err = GenerateAgentArtifactFromSource(opts.Config, payloadType, arch, opts.SourceDir, nil)
	} else {
		providers := opts.Providers
		providers.Platform = platform
		providers.Format = kind
		providers.Arch = arch
		cfg := opts.Config
		cfg.IsStager = platform == "linux"
		result, err = GenerateCAgentWorkflowAt(opts.SourceDir, cfg, providers, nil)
	}
	if err != nil {
		return nil, fmt.Errorf("%w (unsigned retry: %v)", signedErr, err)
	}
	return result, nil
}

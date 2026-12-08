package detection

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/builder"
)

// BeaconPlan is the resolved beacon stage: which implementation builds the
// agent, on which platform, and which artefact shape it produces. Runtime and
// kind are independent; neither is inferred from the other or from the loader.
type BeaconPlan struct {
	Runtime   string
	Platform  string
	Kind      string
	Arch      string
	SourceDir string
}

// AgentType is the legacy payload-type name used by builder and manifests.
func (p BeaconPlan) AgentType() string {
	payloadType, err := builder.BeaconPayloadType(p.Platform, p.Kind)
	if err != nil {
		return ""
	}
	return payloadType
}

// BeaconKindFromType accepts both the builder payload type and a bare kind.
func BeaconKindFromType(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "auto":
		return ""
	case builder.BeaconKindEXE, builder.BeaconKindDLL, builder.BeaconKindSO:
		return strings.ToLower(strings.TrimSpace(value))
	}
	return builder.BeaconKindForPayloadType(strings.ToLower(strings.TrimSpace(value)))
}

// ResolveBeacon validates the beacon stage before a loop or a build starts. It
// reads the source tree to pick the runtime when the operator left it on auto,
// then checks that the tree is what the runtime expects. A C tree passed to a
// Go build is rejected here with the tree names, not later inside a compiler.
func ResolveBeacon(platform, runtime, kind, sourceDir, moduleDir string) (BeaconPlan, error) {
	platform = strings.ToLower(strings.TrimSpace(platform))
	if platform != platformWindows && platform != platformLinux {
		return BeaconPlan{}, fmt.Errorf("beacon platform must be windows or linux, got %q", platform)
	}
	runtime = strings.ToLower(strings.TrimSpace(runtime))
	if runtime == "auto" {
		runtime = ""
	}
	kind = BeaconKindFromType(kind)
	sourceDir = strings.TrimSpace(sourceDir)

	detected := detectBeaconRuntime(sourceDir)
	if runtime == "" {
		runtime = detected
	}
	if runtime == "" {
		if platform == platformWindows {
			runtime = "go"
		} else {
			runtime = "c"
		}
	}
	switch runtime {
	case "go", "c":
	default:
		return BeaconPlan{}, fmt.Errorf("unknown beacon runtime %q (available: %s)", runtime, strings.Join(builder.BeaconRuntimes, ", "))
	}
	if detected != "" && detected != runtime {
		return BeaconPlan{}, fmt.Errorf("beacon source %q is a %s tree, not %s; pass --agent-runtime %s or the matching source directory",
			sourceDir, detected, runtime, detected)
	}

	if sourceDir == "" {
		switch runtime {
		case "go":
			if moduleDir != "" {
				if dir := DefaultGoAgentSourceDir(moduleDir); isDir(dir) {
					sourceDir = dir
				}
			}
			if sourceDir == "" {
				if dir, err := builder.GoAgentSourceDir(); err == nil {
					sourceDir = dir
				}
			}
			// A Go build may also use the installed source or the prebuilt
			// stub; an empty directory is valid and decided by the builder.
		case "c":
			if moduleDir == "" {
				return BeaconPlan{}, fmt.Errorf("a C beacon needs --agent-source-dir")
			}
			sourceDir = DefaultAgentSourceDir(moduleDir)
			if !isDir(sourceDir) {
				return BeaconPlan{}, fmt.Errorf("C beacon source %q is not readable", sourceDir)
			}
		}
	}
	sourceDir = ExpandHomePath(sourceDir)
	if sourceDir != "" && !isDir(sourceDir) {
		return BeaconPlan{}, fmt.Errorf("beacon source directory %q is not readable", sourceDir)
	}

	if kind == "" {
		if platform == platformWindows {
			kind = builder.BeaconKindDLL
		} else {
			kind = builder.BeaconKindSO
		}
	}
	if _, err := builder.BeaconPayloadType(platform, kind); err != nil {
		return BeaconPlan{}, err
	}
	if kind == builder.BeaconKindSO && platform == platformWindows {
		return BeaconPlan{}, fmt.Errorf("a Windows beacon cannot be an SO; use dll or exe")
	}
	if kind == builder.BeaconKindDLL && platform == platformLinux {
		return BeaconPlan{}, fmt.Errorf("a Linux beacon cannot be a DLL; use so or exe")
	}

	return BeaconPlan{
		Runtime: runtime, Platform: platform, Kind: kind,
		Arch: "amd64", SourceDir: sourceDir,
	}, nil
}

func detectBeaconRuntime(dir string) string {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return ""
	}
	if isRegularFile(filepath.Join(dir, "go.mod")) && isRegularFile(filepath.Join(dir, "build.py")) {
		return "go"
	}
	if isRegularFile(filepath.Join(dir, "Makefile")) {
		return "c"
	}
	return ""
}

func isRegularFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// BuildBeaconArtifact builds one beacon from the resolved stage. The operator
// console, the MCP server, and the loop's rotation all call this function, so
// runtime selection and the signed fallback live in one place.
func BuildBeaconArtifact(ccAddress string, opts AgentBuildOptions, sign func(uuid string) (string, error)) (*AgentBuildResult, error) {
	plan, err := ResolveBeacon(opts.Platform, opts.Runtime, opts.Kind, opts.SourceDir, "")
	if err != nil {
		return nil, err
	}
	arch := strings.TrimSpace(opts.Arch)
	if arch == "" {
		arch = plan.Arch
	}

	agentCfg := builder.AgentConfig{BuildTags: opts.BuildTags}
	if strings.TrimSpace(ccAddress) != "" {
		cc := strings.TrimSpace(ccAddress)
		agentCfg.CCAddress = &cc
	}
	libc := strings.TrimSpace(opts.Libc)
	if libc == "" {
		libc = "glibc"
	}
	glibc := strings.TrimSpace(opts.Glibc)
	if glibc == "" {
		glibc = "2.17"
	}
	dynload := strings.TrimSpace(opts.Dynload)
	if dynload == "" {
		dynload = "auto"
	}
	providers := builder.CAgentProviders{Arch: arch}
	if plan.Platform == platformLinux {
		dynload = builder.CAgentDynloadForLibc(libc, dynload, false)
		providers.Libc = libc
		providers.Glibc = glibc
		providers.Dynload = dynload
	}

	result, err := builder.BuildBeacon(builder.BeaconBuildOptions{
		Runtime: plan.Runtime, Platform: plan.Platform, Kind: plan.Kind,
		Arch: arch, SourceDir: plan.SourceDir,
		Config: agentCfg, Providers: providers, Sign: sign,
	})
	if err != nil {
		return nil, err
	}
	if result == nil || strings.TrimSpace(result.OutputFile) == "" {
		return nil, fmt.Errorf("%s beacon build produced no artifact", plan.Runtime)
	}
	artifact, err := InspectArtifact(result.OutputFile)
	if err != nil {
		return nil, err
	}
	built := &AgentBuildResult{
		ArtifactPath: result.OutputFile, ShellcodePath: result.OutputFile,
		Type: plan.AgentType(), Runtime: plan.Runtime, Kind: plan.Kind,
		Arch: arch, Platform: plan.Platform,
		AgentUUID: result.AgentUUID, SHA256: artifact.SHA256, Size: artifact.Size,
	}
	if plan.Platform == platformWindows {
		built.ShellcodePath = ""
	}
	return built, nil
}

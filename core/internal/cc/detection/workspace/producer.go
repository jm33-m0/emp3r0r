package workspace

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/modules"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/lib/modconfig"
)

// ProducerConfig is one module's declared options, read once per build.
type ProducerConfig struct {
	Name    string
	Dir     string
	Options def.ModOptions
	// InputName is the declared option that receives the beacon artifact.
	InputName string
}

// LoadProducer resolves a configured producer and its declared options. The
// producer name decides nothing on its own: its input kind comes from the
// config.json declaration, so a new producer needs no host-side switch.
func LoadProducer(producerDirs map[string]string, name string) (ProducerConfig, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	dir := strings.TrimSpace(producerDirs[name])
	if name == "" || dir == "" {
		return ProducerConfig{}, fmt.Errorf("producer %q is not configured", name)
	}
	configs, err := modconfig.ReadConfigs(filepath.Join(dir, "config.json"))
	if err != nil {
		return ProducerConfig{}, fmt.Errorf("read %s module config: %w", name, err)
	}
	var options def.ModOptions
	for _, cfg := range configs {
		if cfg != nil && strings.EqualFold(cfg.Name, name) {
			options = cfg.Options
			break
		}
	}
	if options == nil {
		return ProducerConfig{}, fmt.Errorf("%s is not defined in %s/config.json", name, dir)
	}
	inputName, err := producerInputName(name, options)
	if err != nil {
		return ProducerConfig{}, err
	}
	return ProducerConfig{Name: name, Dir: dir, Options: options, InputName: inputName}, nil
}

// WrapFlags builds the producer's build flags for one beacon artifact. The
// declared input option is filled from the beacon, the output path is
// host-owned, and every other flag stays caller-supplied.
func (p ProducerConfig) WrapFlags(input, output string, supplied map[string]string) map[string]string {
	flags := make(map[string]string, len(supplied)+2)
	for name, value := range supplied {
		if name == p.InputName || name == "output" {
			continue
		}
		flags[name] = value
	}
	flags[p.InputName] = input
	flags["output"] = output
	return flags
}

// WrapWithProducer builds one producer module over an input artifact and
// returns the generated shellcode path plus the build log. The producer's own
// manifest decides the input option, its declared defaults fill the rest, and
// nothing about the producer is hardcoded here.
func WrapWithProducer(producerDirs map[string]string, producer, input, output string, options map[string]string) (string, string, error) {
	config, err := LoadProducer(producerDirs, producer)
	if err != nil {
		return "", "", err
	}
	flags := config.WrapFlags(input, output, options)
	for name, opt := range config.Options {
		if opt == nil || flags[name] != "" || name == config.InputName || name == "output" {
			continue
		}
		if opt.Val != "" {
			flags[name] = opt.Val
		}
	}
	buildLog, err := modules.BuildLocalModuleAt(config.Dir, config.Name, flags)
	if err != nil {
		return "", buildLog, fmt.Errorf("%s: %w", config.Name, err)
	}
	payloads := ParseGeneratedPayloads(buildLog)
	if len(payloads) == 0 {
		return "", buildLog, fmt.Errorf("%s did not report a generated payload", config.Name)
	}
	return payloads[len(payloads)-1].Path, buildLog, nil
}

// ProducerAccepts reports whether a producer manifest declares a beacon kind.
func ProducerAccepts(producerDirs map[string]string, producer, kind string) bool {
	dir := strings.TrimSpace(producerDirs[strings.ToLower(strings.TrimSpace(producer))])
	if dir == "" {
		return false
	}
	configs, err := modconfig.ReadConfigs(filepath.Join(dir, "config.json"))
	if err != nil {
		return false
	}
	for _, mod := range configs {
		if mod == nil || !strings.EqualFold(mod.Name, producer) {
			continue
		}
		for _, accepted := range mod.BeaconKinds {
			if strings.EqualFold(strings.TrimSpace(accepted), kind) {
				return true
			}
		}
	}
	return false
}

// ProducerAvailable reports whether the files and tools a producer manifest
// requires are present.
func ProducerAvailable(dir string) bool {
	configs, err := modconfig.ReadConfigs(filepath.Join(dir, "config.json"))
	if err != nil {
		return false
	}
	for _, mod := range configs {
		if mod == nil || !mod.Producer {
			continue
		}
		for _, rel := range mod.RequiresFiles {
			if info, err := os.Stat(filepath.Join(dir, filepath.FromSlash(rel))); err != nil || !info.Mode().IsRegular() {
				return false
			}
		}
		for _, tool := range mod.RequiresTools {
			if _, err := exec.LookPath(tool); err != nil {
				return false
			}
		}
		return true
	}
	return true
}

// ProducerNames returns the sorted names of a configured producer map.
func ProducerNames(dirs map[string]string) []string { return producerNames(dirs) }

// producerNames returns the sorted names of a configured producer map.
func producerNames(dirs map[string]string) []string {
	names := make([]string, 0, len(dirs))
	for name := range dirs {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// ProducerShellcodeExt returns the artifact suffix the producer module in dir
// declares. A producer that does not declare one writes a plain ".bin".
func ProducerShellcodeExt(producerDir string) string {
	configs, err := modconfig.ReadConfigs(filepath.Join(producerDir, "config.json"))
	if err != nil {
		return "bin"
	}
	for _, mod := range configs {
		if mod != nil && strings.TrimSpace(mod.ShellcodeExt) != "" {
			return strings.TrimPrefix(strings.TrimSpace(mod.ShellcodeExt), ".")
		}
	}
	return "bin"
}

// ResolveProducerDirs validates the producer set for one platform. The
// platform's installed producer modules are the allowed set; a Linux loop
// accepts only its shipped set, while Windows accepts installed names and
// explicit source directories.
func ResolveProducerDirs(platform, moduleDir string, requested map[string]string) (map[string]string, error) {
	if platform == platformLinux {
		allowed := producerDirsForPlatform(platformLinux)
		if len(allowed) == 0 {
			if dir := ProducerForPlatform(platformLinux, moduleDir); dir != "" {
				allowed = map[string]string{filepath.Base(dir): dir}
			}
		}
		if len(allowed) == 0 {
			return nil, nil
		}
		selected := map[string]string{}
		for name, dir := range requested {
			name = strings.ToLower(strings.TrimSpace(name))
			expected, ok := allowed[name]
			if !ok {
				return nil, fmt.Errorf("producer %q is not available for this platform; installed: %s",
					name, strings.Join(producerNames(allowed), ", "))
			}
			if !strings.EqualFold(filepath.Clean(strings.TrimSpace(dir)), filepath.Clean(expected)) {
				return nil, fmt.Errorf("%s is installed with the operator kit; remove the custom producer path", name)
			}
			selected[name] = expected
		}
		if len(selected) == 0 {
			return allowed, nil
		}
		return selected, nil
	}
	if len(requested) == 0 {
		return DefaultProducerDirs(platformWindows), nil
	}
	producers := make(map[string]string, len(requested))
	for name, dir := range requested {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" {
			return nil, fmt.Errorf("producer names cannot be empty")
		}
		dir = strings.TrimSpace(dir)
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			return nil, fmt.Errorf("producer %s directory %q is not readable", name, dir)
		}
		producers[name] = dir
	}
	return producers, nil
}

// ParseProducerDirs turns repeated name=dir entries into a producer map.
func ParseProducerDirs(entries []string) (map[string]string, error) {
	out := make(map[string]string, len(entries))
	for _, item := range entries {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		name, dir, ok := strings.Cut(item, "=")
		name = strings.ToLower(strings.TrimSpace(name))
		dir = strings.TrimSpace(dir)
		if !ok {
			// A bare name selects the installed producer module.
			installed, exists := ProducerForName(name)
			if !exists {
				return nil, fmt.Errorf("producer %q is not installed; pass name=dir", name)
			}
			out[name] = installed
			continue
		}
		if name == "" || dir == "" {
			return nil, fmt.Errorf("producer entries must be name=dir, got %q", item)
		}
		out[name] = dir
	}
	return out, nil
}

// ProducerForName returns the installed directory of a producer module by
// name. Any local module that declares an output option is a producer.
func ProducerForName(name string) (string, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	var dir string
	def.ForEachModule(func(moduleName string, mod *def.ModuleConfig) {
		if dir != "" || mod == nil || !mod.IsLocal || strings.TrimSpace(mod.Path) == "" {
			return
		}
		if !strings.EqualFold(moduleName, name) {
			return
		}
		if !mod.Producer {
			return
		}
		dir = mod.Path
	})
	return dir, dir != ""
}

// SoleProducer returns the name and directory of the single producer module a
// platform uses. More than one returns empty so the caller offers a choice.
func SoleProducer(platform string) (string, string) {
	dirs := producerDirsForPlatform(platform)
	if len(dirs) != 1 {
		return "", ""
	}
	for name, dir := range dirs {
		return name, dir
	}
	return "", ""
}

// DefaultProducerDirs returns the installed shellcode-producer modules for a
// platform. A module opts in by declaring is_local and listing the agent kind
// it accepts in its manifest, so a new producer needs no host-side name.
func DefaultProducerDirs(platform string) map[string]string {
	return producerDirsForPlatform(platform)
}

// LinuxProducerDir returns the producer directory a Linux loop wraps with.
func LinuxProducerDir(moduleDir string) string {
	return ProducerForPlatform(platformLinux, moduleDir)
}

// ProducerForPlatform returns the sole producer module for a platform, whether
// installed or kept as a sibling of the module in a source checkout. An
// ambiguous set returns empty so the caller keeps the full list.
func ProducerForPlatform(platform, moduleDir string) string {
	dirs := producerDirsForPlatform(platform)
	if len(dirs) == 1 {
		for _, dir := range dirs {
			return dir
		}
	}
	if len(dirs) > 1 {
		return ""
	}
	parent := filepath.Dir(filepath.Clean(moduleDir))
	entries, err := os.ReadDir(parent)
	if err != nil {
		return ""
	}
	var found []string
	for _, entry := range entries {
		if !entry.IsDir() || strings.EqualFold(entry.Name(), filepath.Base(moduleDir)) {
			continue
		}
		dir := filepath.Join(parent, entry.Name())
		configs, err := modconfig.ReadConfigs(filepath.Join(dir, "config.json"))
		if err != nil {
			continue
		}
		for _, mod := range configs {
			if mod == nil || !mod.Producer || !mod.IsLocal {
				continue
			}
			if !strings.EqualFold(mod.Platform, platform) {
				continue
			}
			found = append(found, dir)
			break
		}
	}
	if len(found) == 1 {
		return found[0]
	}
	return ""
}

// producerDirsForPlatform lists installed local modules that declare a
// producer contract for a platform.
func producerDirsForPlatform(platform string) map[string]string {
	out := map[string]string{}
	def.ForEachModule(func(name string, mod *def.ModuleConfig) {
		if mod == nil || !mod.IsLocal || strings.TrimSpace(mod.Path) == "" {
			return
		}
		declared := strings.ToLower(strings.TrimSpace(mod.Platform))
		if !strings.EqualFold(declared, platform) &&
			(platform != platformWindows || declared != "generic") {
			return
		}
		if !mod.Producer {
			return
		}
		out[strings.ToLower(name)] = mod.Path
	})
	return out
}

func ProducerOptionNames(declared def.ModOptions) string {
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

func ProducerInputName(producer string, declared def.ModOptions) (string, error) {
	if _, ok := declared["input"]; ok {
		return "input", nil
	}
	if _, ok := declared["dll"]; ok {
		return "dll", nil
	}
	names := ProducerOptionNames(declared)
	for name, opt := range declared {
		if opt != nil && opt.Required && !opt.Internal {
			return name, nil
		}
	}
	return "", fmt.Errorf("%s declares no input parameter (declared: %s)", producer, names)
}

const (
	platformWindows = model.PlatformWindows
	platformLinux   = model.PlatformLinux
)

var (
	ExpandHomePath          = model.ExpandHomePath
	DefaultAgentSourceDir   = model.DefaultAgentSourceDir
	DefaultGoAgentSourceDir = model.DefaultGoAgentSourceDir
)

type GeneratedPayload = model.GeneratedPayload

const (
	LabPollInterval    = labPollInterval
	LabPollJitter      = labPollJitter
	LabMaxInitialDelay = labMaxInitialDelay
)

func InspectArtifact(path string) (model.Artifact, error) {
	return model.InspectArtifact(path)
}

func ParseGeneratedPayloads(log string) []GeneratedPayload {
	return model.ParseGeneratedPayloads(log)
}

func producerInputName(producer string, declared def.ModOptions) (string, error) {
	return ProducerInputName(producer, declared)
}

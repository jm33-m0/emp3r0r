package build

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/lib/modconfig"
)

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
			!(platform == platformWindows && declared == "generic") {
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

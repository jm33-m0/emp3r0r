package detection

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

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

// ProducerShellcodeExt is the artifact suffix the producer writes.
func ProducerShellcodeExt(producer string) string {
	if strings.EqualFold(strings.TrimSpace(producer), "crystal_pack") {
		return "pico.bin"
	}
	return "bin"
}

// ResolveProducerDirs validates the producer set for one platform. Linux has a
// single shipped producer; Windows accepts the installed modules and explicit
// source directories.
func ResolveProducerDirs(platform, moduleDir string, requested map[string]string) (map[string]string, error) {
	if platform == platformLinux {
		malasadaDir := LinuxProducerDir(moduleDir)
		for name, dir := range requested {
			name = strings.ToLower(strings.TrimSpace(name))
			if name != "malasada" {
				return nil, fmt.Errorf("producer %q is not supported for stager_linux; use the shipped malasada module", name)
			}
			if malasadaDir == "" {
				return nil, fmt.Errorf("stager_linux requires the shipped malasada producer")
			}
			if !strings.EqualFold(filepath.Clean(strings.TrimSpace(dir)), filepath.Clean(malasadaDir)) {
				return nil, fmt.Errorf("malasada is shipped with emp3r0r; remove the custom producer path")
			}
		}
		if malasadaDir == "" {
			return nil, nil
		}
		return map[string]string{"malasada": malasadaDir}, nil
	}
	if len(requested) == 0 {
		return DefaultProducerDirs(), nil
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

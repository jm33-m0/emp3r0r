package modules

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
	"github.com/jm33-m0/emp3r0r/core/lib/util"
)

// moduleFilesMissing reports whether any payload the module declares is not
// present in its (workspace) directory.
func moduleFilesMissing(config *def.ModuleConfig) bool {
	for _, file := range config.AgentConfig.Files {
		if !util.IsFileExist(filepath.Join(config.Path, file)) {
			return true
		}
	}
	return false
}

// moduleFilesStale reports whether any existing declared payload is older than
// the newest source or build input, so a previously installed artifact cannot
// shadow a newer build script or source tree.
func moduleFilesStale(config *def.ModuleConfig) bool {
	newest, err := newestModuleInputTime(config)
	if err != nil || newest.IsZero() {
		return false
	}
	for _, file := range config.AgentConfig.Files {
		path, err := moduleFilePath(config.Path, file)
		if err != nil {
			continue
		}
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if info.ModTime().Before(newest) {
			return true
		}
	}
	return false
}

func newestModuleInputTime(config *def.ModuleConfig) (time.Time, error) {
	payloads := make(map[string]struct{}, len(config.AgentConfig.Files))
	for _, file := range config.AgentConfig.Files {
		path, err := moduleFilePath(config.Path, file)
		if err == nil {
			payloads[filepath.Clean(path)] = struct{}{}
		}
	}
	var newest time.Time
	err := filepath.Walk(config.Path, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() {
			if info.Name() == ".git" || info.Name() == ".module-toolchain" {
				return filepath.SkipDir
			}
			return nil
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		if _, ok := payloads[filepath.Clean(path)]; ok {
			return nil
		}
		if !isModuleBuildInput(info.Name()) {
			return nil
		}
		if info.ModTime().After(newest) {
			newest = info.ModTime()
		}
		return nil
	})
	return newest, err
}

func isModuleBuildInput(name string) bool {
	switch strings.ToLower(name) {
	case "config.json", "make_all.sh", "makefile", "gnumakefile":
		return true
	}
	switch strings.ToLower(filepath.Ext(name)) {
	case ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".s", ".asm", ".def", ".rc", ".sh":
		return true
	}
	return false
}

// removeStalePayloads deletes existing declared payloads before a stale
// make_all.sh build so make cannot keep the old outputs when only config or
// build inputs changed.
func removeStalePayloads(config *def.ModuleConfig) {
	for _, file := range config.AgentConfig.Files {
		path, err := moduleFilePath(config.Path, file)
		if err != nil {
			continue
		}
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			logging.Warningf("%s: remove stale payload %s: %v", config.Name, file, err)
		}
	}
}

// rebuildMakeAllSuite removes stale declared payloads and rebuilds a
// make_all.sh suite. It is used both when a module runs and when a dependency
// is hosted, so a stale loader cannot shadow newer source.
func rebuildMakeAllSuite(config *def.ModuleConfig) ([]byte, error) {
	if moduleFilesStale(config) {
		logging.Infof("Rebuilding stale payloads for %s...", config.Name)
		removeStalePayloads(config)
	} else {
		logging.Infof("Building missing payloads for %s...", config.Name)
	}
	return build_make_all(config)
}

// build_make_all builds a module suite on demand. Multi-BOF suites ship a
// make_all.sh that compiles both the x86 and x64 payloads; the module builder
// runs it when the declared payloads are missing, with the zig shims first on
// PATH so no host compiler is required.
func build_make_all(config *def.ModuleConfig) (out []byte, err error) {
	makeAll := filepath.Join(config.Path, "make_all.sh")
	if !util.IsFileExist(makeAll) {
		return nil, fmt.Errorf("module %s has no make_all.sh to build its payloads", config.Name)
	}
	buildEnv, err := moduleBuildEnv()
	if err != nil {
		return nil, fmt.Errorf("prepare module toolchain: %w", err)
	}

	cmd := exec.Command("bash", "./make_all.sh")
	cmd.Dir = config.Path
	cmd.Env = buildEnv
	out, err = cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%s (%v)", out, err)
	}
	return out, nil
}

// build_module builds a local module using `build.sh`, passing flags as args to `./build.sh`
func build_module(config *def.ModuleConfig, flags map[string]string) (out []byte, err error) {
	// Sort flag names so the generated command is deterministic, and shell-quote
	// every value so paths with spaces/backslashes and empty defaults survive
	// interpolation into the `sh -c` command line.
	keys := make([]string, 0, len(flags))
	for name := range flags {
		keys = append(keys, name)
	}
	sort.Strings(keys)

	invoc_args := ""
	for _, name := range keys {
		invoc_args += " --" + name + " " + shellQuote(flags[name])
	}
	build_cmd := fmt.Sprintf("%s%s", config.Build, invoc_args)

	// Every module build uses the zig toolchain shipped with emp3r0r. The
	// shims also pin generic Linux C builds to glibc 2.17 and route the
	// Makefiles' hardcoded mingw compiler names through zig.
	buildEnv, err := moduleBuildEnv()
	if err != nil {
		return out, fmt.Errorf("prepare module toolchain: %w", err)
	}

	// build module
	cmd := exec.Command("sh", "-c", build_cmd)
	cmd.Dir = config.Path
	cmd.Env = buildEnv
	out, err = cmd.CombinedOutput()
	if err != nil {
		err = fmt.Errorf("%s (%v)", out, err)
		return out, err
	}

	return out, err
}

// generatedPayloadMarker is the stable line module build scripts use to report
// the artifact they produced. The path and byte count are included verbatim so
// the operator sees exactly what was written.
const generatedPayloadMarker = "[+] generated payload: "

// generatedPayloadLines extracts the payload summaries from a module build log.
func generatedPayloadLines(out []byte) []string {
	var payloads []string
	for _, line := range strings.Split(string(out), "\n") {
		if payload, ok := strings.CutPrefix(strings.TrimSpace(line), generatedPayloadMarker); ok && payload != "" {
			payloads = append(payloads, payload)
		}
	}
	return payloads
}

// logGeneratedPayloads highlights the artifact paths and sizes reported by a
// module build. The raw build output above it remains available for details.
func logGeneratedPayloads(out []byte) {
	for _, payload := range generatedPayloadLines(out) {
		logging.Successf("Generated payload: %s", payload)
	}
}

// shellQuote quotes a value for safe interpolation into a POSIX shell command.
// Empty values are quoted as ” so they survive `sh -c` word splitting.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// shouldUseRiscv determines whether a module run uses the RV32 interpreter.
// Linux COFF modules on C agents default to RVVM; explicit --riscv=false opts
// back into native BOF execution, and explicit --riscv=true triggers validation.
func shouldUseRiscv(target *def.Emp3r0rAgent, config *def.ModuleConfig, flags map[string]string) (useRiscv bool, explicit bool) {
	if raw, ok := flags["riscv"]; ok && strings.TrimSpace(raw) != "" {
		if flagEnabled(raw) {
			return true, true
		}
		if flagDisabled(raw) {
			return false, true
		}
	}
	if config == nil || !strings.EqualFold(strings.TrimSpace(config.AgentConfig.Type), "coff") {
		return false, false
	}
	if !isCAgent(target) {
		return false, false
	}
	if target.GOOS != "" {
		return strings.EqualFold(target.GOOS, "linux"), false
	}
	return def.IsLinuxPlatform(config.Platform), false
}

// riscvPayloadStale reports whether an existing .rv guest binary is older than
// the module's source or build inputs.
func riscvPayloadStale(config *def.ModuleConfig, rvPath string) bool {
	info, err := os.Stat(rvPath)
	if err != nil || !info.Mode().IsRegular() {
		return true
	}
	newest, err := newestModuleInputTime(config)
	if err != nil || newest.IsZero() {
		return false
	}
	return info.ModTime().Before(newest)
}

var bofArchObject = regexp.MustCompile(`(?i)\.(x64|x86|x86_64|amd64|386|aarch64|arm64)\.o$`)

// riscvPayloadPath derives the RV32 guest path from a native BOF path:
// pwd.o -> pwd.rv, whoami.x64.o -> whoami.rv.
func riscvPayloadPath(native string) string {
	if bofArchObject.MatchString(native) {
		return bofArchObject.ReplaceAllString(native, ".rv")
	}
	if strings.HasSuffix(strings.ToLower(native), ".o") {
		return native[:len(native)-2] + ".rv"
	}
	return native + ".rv"
}

// buildRiscvPayload runs the module's RISC-V build. Modules can provide an
// rv_build.sh; otherwise the normal build/make_all.sh runs with
// EMP3R0R_BOF_ARCH=riscv32 so existing Makefiles can branch on it.
func buildRiscvPayload(config *def.ModuleConfig, flags map[string]string) error {
	env, err := moduleBuildEnvRiscv()
	if err != nil {
		return err
	}

	var command string
	switch {
	case util.IsFileExist(filepath.Join(config.Path, "rv_build.sh")):
		command = "sh rv_build.sh"
	case config.Build != "":
		keys := make([]string, 0, len(flags))
		for name := range flags {
			keys = append(keys, name)
		}
		sort.Strings(keys)
		for _, name := range keys {
			command += " --" + name + " " + shellQuote(flags[name])
		}
		command = config.Build + command
	case util.IsFileExist(filepath.Join(config.Path, "make_all.sh")):
		command = "bash ./make_all.sh"
	default:
		return fmt.Errorf("module has no RISC-V build (add rv_build.sh)")
	}

	cmd := exec.Command("sh", "-c", command)
	cmd.Dir = config.Path
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	logging.Infof("RISC-V build of %s:\n%s", config.Name, out)
	if err != nil {
		return fmt.Errorf("RISC-V build: %w", err)
	}
	if err := linkRiscvPayloads(config, env); err != nil {
		return err
	}
	return nil
}

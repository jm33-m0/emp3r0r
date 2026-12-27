package modules

import (
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/google/uuid"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/base/ftp"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/base/paths"
	c2context "github.com/jm33-m0/emp3r0r/core/internal/cc/context"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/jobs"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/internal/live"
	"github.com/jm33-m0/emp3r0r/core/lib/crypto"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
	"github.com/jm33-m0/emp3r0r/core/lib/modconfig"
	"github.com/jm33-m0/emp3r0r/core/lib/util"
)

// dependencyHostMu serializes dependency builds and hosting so concurrent
// module runs cannot race in the shared module directory or WWWRoot.
var dependencyHostMu sync.Mutex

// moduleCustom runs a custom module as a console command; the dispatched job ID
// is not needed by the console, which tracks output through the job system.
func moduleCustom(ctx *c2context.C2Context) {
	_ = moduleCustomWithJob(ctx)
}

// moduleCustomWithJob dispatches a custom module and returns the job ID that
// carries the payload command, or "" when nothing was dispatched.
func moduleCustomWithJob(ctx *c2context.C2Context) string {
	return moduleCustomWithJobID(ctx, "")
}

// moduleCustomWithJobID dispatches a custom module under a caller-chosen job ID.
// An empty jobID generates a fresh one; a caller that supplies one (the SOCKS5
// listener uses the proxy stream token) keys the result stream itself.
func moduleCustomWithJobID(ctx *c2context.C2Context, jobID string) string {
	// We might still need live.ActiveModule for metadata like Name
	// But Options come from ctx.Flags
	if live.ActiveModule == nil {
		logging.Warningf("No module selected")
		return ""
	}
	config, ok := def.GetModule(live.ActiveModule.Name)
	if !ok {
		logging.Errorf("Config of %s does not exist", live.ActiveModule.Name)
		return ""
	}

	// Only require target for non-local modules
	if ctx.Target == nil && !config.IsLocal {
		logging.Errorf("No active agent")
		return ""
	}

	// Local C2 modules build and run on the C2; they have no agent dispatch
	// and no dependencies.
	if config.IsLocal {
		if config.Build != "" {
			logging.Infof("Building %s...", config.Name)
			out, err := build_module(config, ctx.Flags)
			if err != nil {
				logging.Errorf("Build module %s: %v", config.Name, err)
				return ""
			}
			logging.Infof("Module output:\n%s", out)
			logGeneratedPayloads(out)
		}
		logging.Infof("%s will run as a plugin on C2, no files will be executed on target", config.Name)
		return ""
	}

	// Select the payload prepared for this agent implementation: a module may
	// ship a Starlark version for Go agents and a COFF/BOF version for C agents.
	config = config.ForAgent(ctx.Target.AgentImpl)

	// where to download the module, can be from C2 or peer agents
	peerIP := getPeerIP(ctx.Flags)

	// Parameters the C2 owns (an upload stream token, a hosted file name) are
	// resolved before the invocation is packed.
	done, err := prepareModuleParameters(config, ctx.Target, ctx.Flags)
	if err != nil {
		logging.Errorf("Running %s on %s: %v", config.Name, ctx.Target.Tag, err)
		return ""
	}
	if done {
		return ""
	}

	// agent side configs
	payload_type := config.AgentConfig.Type
	invocation, err := resolveInvocation(config, ctx.Flags)
	if err != nil {
		logging.Errorf("Parsing module invocation: %v", err)
		return ""
	}

	// RVVM is the default execution path for Linux COFF modules on C agents.
	// Explicit --riscv=true is validated; explicit --riscv=false opts back
	// into native COFF execution (for BOF=1 C agents).
	useRiscv, explicitRiscv := shouldUseRiscv(ctx.Target, config, ctx.Flags)
	if useRiscv {
		if explicitRiscv {
			if !strings.EqualFold(payload_type, "coff") {
				logging.Errorf("--riscv is only supported for coff modules")
				return ""
			}
			if ctx.Target == nil {
				logging.Errorf("--riscv requires an active agent")
				return ""
			}
			if agentOS := ctx.Target.GOOS; (agentOS != "" && !strings.EqualFold(agentOS, "linux")) ||
				(agentOS == "" && def.IsWindowsPlatform(config.Platform)) {
				logging.Errorf("--riscv requires a Linux agent")
				return ""
			}
			if !isCAgent(ctx.Target) {
				logging.Errorf("--riscv requires a C agent")
				return ""
			}
		}
		if len(config.AgentConfig.Files) == 0 {
			logging.Errorf("Running %s as RISC-V: module has no payload files", config.Name)
			return ""
		}
		native := config.AgentConfig.Files[0]
		archVariants := false
		for _, f := range config.AgentConfig.Files {
			if payloadArch(f) != "" {
				archVariants = true
				break
			}
		}
		if archVariants {
			native = selectArchPayload(config.AgentConfig.Files, agentArch(ctx))
		}
		rvFile := riscvPayloadPath(native)
		rvPath := filepath.Join(config.Path, rvFile)
		needBuild := !util.IsFileExist(rvPath)
		if !needBuild && !flagEnabled(ctx.Flags["skip_rv_build"]) {
			needBuild = riscvPayloadStale(config, rvPath)
		}
		if needBuild {
			if err := buildRiscvPayload(config, ctx.Flags); err != nil {
				logging.Errorf("Running %s as RISC-V: %v", config.Name, err)
				return ""
			}
		}
		if !util.IsFileExist(rvPath) {
			logging.Errorf("Running %s as RISC-V: %s was not produced by the build (add rv_build.sh or make the Makefile emit it)", config.Name, rvFile)
			return ""
		}
		logging.Infof("Running %s as a RISC-V guest (%s)", config.Name, rvFile)
		return handleInMemoryModule(ctx, *config, "rv", invocation, peerIP, jobID, &payloadOverride{
			file:   rvFile,
			hosted: strings.ToLower(config.Name) + ".rv",
			typ:    "rv",
		}, nil)
	}

	// A previous --riscv run compiled this module's sources for RV32 in place.
	// Native execution must never reuse those objects: drop them and rebuild
	// with the host toolchain.
	repairNativePayloads(config)

	// Pre-flight every dependency this module declares before building or
	// dispatching it: each dependency is built (when it has a build step) and
	// hosted for the target agent's arch first, so a dependency failure is
	// reported for what it is instead of surfacing later as a missing payload
	// on the agent. Dependency modules are ordinary modules — today they are
	// DLL loaders and shared-library backends, but nothing here assumes that.
	var loaderDep *hostedDependency
	loaderDepName := ""
	if ctx.Target != nil && strings.EqualFold(payload_type, "coff") {
		loaderDepName = coffLoaderDependency(ctx, config.Platform)
		dep, err := ensureModuleDependencyHosted(ctx, loaderDepName)
		if err != nil {
			logging.Errorf("Running %s on %s: %v", config.Name, ctx.Target.Tag, err)
			return ""
		}
		loaderDep = &dep
	}
	if ctx.Target != nil && len(config.Dependencies) > 0 {
		for _, dep := range config.Dependencies {
			if loaderDepName != "" && strings.EqualFold(dep, loaderDepName) {
				continue
			}
			if _, err := ensureModuleDependencyHosted(ctx, dep); err != nil {
				logging.Errorf("Running %s on %s: %v", config.Name, ctx.Target.Tag, err)
				return ""
			}
		}
	}

	// Build the module on the C2. A module with a build command always rebuilds
	// before use; a precompiled suite (for example a Windows BOF collection)
	// builds its x86/x64 payloads on first use when they are missing.
	if config.Build != "" {
		logging.Infof("Building %s...", config.Name)
		out, err := build_module(config, ctx.Flags)
		if err != nil {
			logging.Errorf("Build module %s: %v", config.Name, err)
			return ""
		}
		logging.Infof("Module output:\n%s", out)
		logGeneratedPayloads(out)
	} else if util.IsFileExist(filepath.Join(config.Path, "make_all.sh")) && (moduleFilesMissing(config) || moduleFilesStale(config)) {
		out, err := rebuildMakeAllSuite(config)
		if err != nil {
			logging.Errorf("Build module %s: %v", config.Name, err)
			return ""
		}
		logging.Infof("Module output:\n%s", out)
		logGeneratedPayloads(out)
	}

	// Every agent module runs in memory; there is no on-disk/fork-and-run
	// path. handleInMemoryModule re-encodes the invocation for the agent.
	return handleInMemoryModule(ctx, *config, payload_type, invocation, peerIP, jobID, nil, loaderDep)
}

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

func getPeerIP(flags map[string]string) string {
	if val, ok := flags["peer"]; ok {
		return val
	}
	if val, ok := flags["download_addr"]; ok {
		return val
	}
	return ""
}

// payloadOverride replaces the payload selected from the manifest. It is used
// by the --riscv path, where the C2 hosts a recompiled RV32 object instead of
// the native BOF.
type payloadOverride struct {
	file   string
	hosted string
	typ    string
}

// flagEnabled reports whether an injected boolean option is on.
func flagEnabled(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// flagDisabled reports whether a boolean option was explicitly set to false.
func flagDisabled(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "0", "false", "no", "off":
		return true
	}
	return false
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

func handleInMemoryModule(ctx *c2context.C2Context, config def.ModuleConfig, payload_type string, invocation def.ResolvedInvocation, peerIP, jobID string, override *payloadOverride, dep *hostedDependency) string {
	if len(config.AgentConfig.Files) == 0 {
		logging.Errorf("No files found for module %s in %s", config.Name, config.Path)
		return ""
	}

	// DLL loader modules (COFFLoader.x64.dll / COFFLoader.x86.dll) and
	// COFF/BOF modules (asktgt.x64.o / asktgt.x86.o) ship per-arch payloads.
	// Pick the file matching the target agent's own binary arch
	// (runtime.GOARCH). Prefer GOArch over the OS kernel Arch: a 386 agent
	// running under WoW64 on x64 Windows reports Arch "x64".
	payloadFile := config.AgentConfig.Files[0]
	moduleName, err := safeComponent(strings.ToLower(live.ActiveModule.Name))
	if err != nil {
		logging.Errorf("Module %s: %v", live.ActiveModule.Name, err)
		return ""
	}
	hostedName := moduleName
	if override != nil {
		payloadFile = override.file
		hostedName = override.hosted
		payload_type = override.typ
	} else {
		archVariants := false
		for _, f := range config.AgentConfig.Files {
			if payloadArch(f) != "" {
				archVariants = true
				break
			}
		}
		if ctx.Target != nil && archVariants &&
			(strings.EqualFold(payload_type, "dll") || strings.EqualFold(payload_type, "coff") || strings.EqualFold(payload_type, "so")) {
			arch := agentArch(ctx)
			payloadFile = selectArchPayload(config.AgentConfig.Files, arch)
			hostedName = fmt.Sprintf("%s.%s", strings.ToLower(live.ActiveModule.Name), arch)
		}
	}

	safeName, err := safeComponent(hostedName)
	if err != nil {
		logging.Errorf("Module %s: %v", config.Name, err)
		return ""
	}
	hostedName = safeName

	// Multi-file modules: host every companion file (all entries except the
	// selected payload) and tell the agent where to cache them in memfs.
	// Gated by the module's own config.json (module_files_memfs). DLL and COFF
	// modules are excluded — their extra files are per-arch alternatives, not
	// companions.
	if config.ModuleFilesMemFS && !strings.EqualFold(payload_type, "dll") && !strings.EqualFold(payload_type, "coff") {
		for _, file := range config.AgentConfig.Files {
			if file == payloadFile {
				continue
			}
			path, err := moduleFilePath(config.Path, file)
			if err != nil {
				logging.Errorf("Module %s: %v", config.Name, err)
				return ""
			}
			companion, err := hostModuleFile(live.ActiveModule.Name, file, path)
			if err != nil {
				logging.Errorf("Hosting companion file %s: %v", file, err)
				return ""
			}
			companionSize := util.FileSize(filepath.Join(paths.WWWRoot, companion.Name))
			if err := ftp.RegisterWWWDownload(companion.Name, ctx.Target.UUID, companionSize, companion.Checksum, true); err != nil {
				logging.Errorf("Module %s: companion %s: %v", config.Name, file, err)
				return ""
			}
			invocation.ModuleFiles = append(invocation.ModuleFiles, companion)
		}
	}

	invBytes, err := cbor.Marshal(invocation)
	if err != nil {
		logging.Errorf("Encoding invocation: %v", err)
		return ""
	}
	invB64 := base64.StdEncoding.EncodeToString(invBytes)

	// The agent fetches the payload by a random name that is registered for this
	// agent only, so module payloads are not addressable by name.
	hosted_file := filepath.Join(paths.WWWRoot, fmt.Sprintf("%s.gz", util.RandHexString()))
	logging.Infof("Compressing %s with gzip...", payloadFile)

	path, err := moduleFilePath(config.Path, payloadFile)
	if err != nil {
		logging.Errorf("Module %s: %v", config.Name, err)
		return ""
	}
	data, err := os.ReadFile(path)
	if err != nil {
		logging.Errorf("Reading %s: %v", path, err)
		return ""
	}
	compressedBytes, err := util.Compress(data)
	if err != nil {
		logging.Errorf("Compressing %s: %v", path, err)
		return ""
	}
	logging.Infof("Created %s archive (%s) for module '%s'", util.FormatBytes(int64(len(compressedBytes))), hosted_file, live.ActiveModule.Name)
	err = os.WriteFile(hosted_file, compressedBytes, 0o600)
	if err != nil {
		logging.Errorf("Writing %s: %v", hosted_file, err)
		return ""
	}
	fileToDownload := filepath.Base(hosted_file)
	if err := ftp.RegisterWWWDownload(fileToDownload, ctx.Target.UUID, int64(len(compressedBytes)), crypto.SHA256SumFile(hosted_file), true); err != nil {
		logging.Errorf("Module %s: %v", config.Name, err)
		return ""
	}
	cmd := fmt.Sprintf("%s --mod_name %s --type %s --file_to_download %s --checksum %s --invocation %s",
		def.C2CmdCustomModule, moduleName, payload_type, fileToDownload, crypto.SHA256SumFile(hosted_file), strconv.Quote(invB64))
	if dep != nil && dep.Checksum != "" {
		cmd += fmt.Sprintf(" --dep_checksum %s", dep.Checksum)
	}
	if peerIP != "" {
		cmd += fmt.Sprintf(" --peer %s", strconv.Quote(peerIP))
	}
	if jobID == "" {
		// Register the module run as a job so the console can list it and read
		// its output. Callers that key their own stream (the SOCKS5 listener)
		// pass a job ID and stay untouched.
		job := jobs.CreateJob(config.Name, config.Name, ctx.Target.Tag)
		if job != nil {
			jobID = job.ID
		} else {
			jobID = uuid.NewString()
		}
	}
	logging.Debugf("Sending command %s to %s", cmd, ctx.Target.Tag)
	if CmdSender == nil {
		logging.Errorf("No command sender for module %s", config.Name)
		return ""
	}
	if err := CmdSender(cmd, jobID, ctx.Target.Tag); err != nil {
		logging.Errorf("Sending command %s to %s: %v", cmd, ctx.Target.Tag, err)
		return ""
	}
	return jobID
}

// safeComponent rejects a module or payload name that could escape the
// directory it is hosted under. Module metadata is operator-controlled, but a
// name such as "../../etc/cron.d/x" must never become a WWWRoot path.
func safeComponent(name string) (string, error) {
	if name == "" || name == "." || name == ".." || strings.HasPrefix(name, "-") ||
		filepath.Base(name) != name || strings.ContainsAny(name, "/\\") ||
		strings.ContainsRune(name, 0) {
		return "", fmt.Errorf("invalid module path component %q", name)
	}
	for _, r := range name {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') &&
			(r < '0' || r > '9') && r != '.' && r != '_' && r != '-' {
			return "", fmt.Errorf("invalid character in module path component %q", name)
		}
	}
	return name, nil
}

// hostModuleFile compresses a companion file, hosts it in WWWRoot under a
// module-unique name, and returns the ResolvedModuleFile the agent needs to
// fetch and cache it in memfs.
func hostModuleFile(moduleName, fileName, path string) (def.ResolvedModuleFile, error) {
	moduleName, err := safeComponent(strings.ToLower(moduleName))
	if err != nil {
		return def.ResolvedModuleFile{}, err
	}
	base, err := safeComponent(filepath.Base(fileName))
	if err != nil {
		return def.ResolvedModuleFile{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return def.ResolvedModuleFile{}, fmt.Errorf("reading %s: %w", path, err)
	}
	compressed, err := util.Compress(data)
	if err != nil {
		return def.ResolvedModuleFile{}, fmt.Errorf("compressing %s: %w", path, err)
	}

	// Random per transfer: the agent fetches the companion by this name, which is
	// registered for that agent only.
	hostedBase := fmt.Sprintf("%s.gz", util.RandHexString())
	hostedPath := filepath.Join(paths.WWWRoot, hostedBase)
	if err := os.WriteFile(hostedPath, compressed, 0o600); err != nil {
		return def.ResolvedModuleFile{}, fmt.Errorf("writing %s: %w", hostedPath, err)
	}
	logging.Infof("Hosted module companion %s as %s (%s)",
		path, hostedPath, util.FormatBytes(int64(len(compressed))))

	return def.ResolvedModuleFile{
		Name:     hostedBase,
		MemPath:  fmt.Sprintf("memfs:///%s/%s", moduleName, base),
		Checksum: crypto.SHA256SumFile(hostedPath),
	}, nil
}

// hostDeclaredDependencies pre-hosts the payload of every module that another
// module declares in its config.json `dependencies` (for example coffloader,
// libbpf and coffloader_linux). Modules receive their loader dependency while
// their manifest is parsed, so this covers automatic (BOF) and explicit
// dependencies alike without guessing a payload type. Hosting here lets a
// dependent fetch the right arch from the C2 file endpoint even if the
// operator never ran the dependency directly.
func hostDeclaredDependencies() {
	needed := make(map[string]struct{})
	def.ForEachModule(func(_ string, config *def.ModuleConfig) {
		for _, dep := range config.Dependencies {
			if name := strings.ToLower(strings.TrimSpace(dep)); name != "" {
				needed[name] = struct{}{}
			}
		}
	})
	if len(needed) == 0 {
		return
	}

	def.ForEachModule(func(_ string, config *def.ModuleConfig) {
		if _, ok := needed[strings.ToLower(config.Name)]; !ok {
			return
		}
		if len(config.AgentConfig.Files) == 0 || config.Path == "" {
			return
		}
		for _, file := range config.AgentConfig.Files {
			arch := payloadArch(file)
			if arch == "" {
				arch = "amd64"
			}
			if _, err := hostModulePayload(config, file, arch); err != nil {
				logging.Warningf("hostDeclaredDependencies: %v", err)
			}
		}
	})
}

// hostModulePayload compresses payload file of module config into
// <module>.<arch>.gz under WWWRoot and returns the hosted path. The archive is
// rewritten on every call so a rebuilt payload never hides behind an old copy.
// The module is not required to be a DLL module; any module with payload files
// can be hosted this way.
func hostModulePayload(config *def.ModuleConfig, file, arch string) (string, error) {
	name, err := safeComponent(strings.ToLower(config.Name))
	if err != nil {
		return "", err
	}
	arch, err = safeComponent(arch)
	if err != nil {
		return "", err
	}
	hosted := filepath.Join(paths.WWWRoot, fmt.Sprintf("%s.%s.gz", name, arch))
	if err := os.MkdirAll(paths.WWWRoot, 0o700); err != nil {
		return "", fmt.Errorf("create %s: %w", paths.WWWRoot, err)
	}
	path, err := moduleFilePath(config.Path, file)
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", path, err)
	}
	compressed, err := util.Compress(data)
	if err != nil {
		return "", fmt.Errorf("compress %s: %w", path, err)
	}
	if err := os.WriteFile(hosted, compressed, 0o600); err != nil {
		return "", fmt.Errorf("write %s: %w", hosted, err)
	}
	logging.Infof("Hosted module %s as %s", config.Name, hosted)
	return hosted, nil
}

// hostedDependency is a dependency archive that the C2 has just built and
// hosted, together with the identity the agent must verify before mapping it.
type hostedDependency struct {
	// Checksum is the SHA-256 of the uncompressed dependency image. The agent
	// compares it against its cached copy and refetches only on a mismatch.
	Checksum string
}

// coffLoaderDependency names the COFF loader for the target's OS: the Linux
// shared object or the Windows COFFLoader DLL module. Older agents may not
// report GOOS, so the module's own platform is the fallback.
func coffLoaderDependency(ctx *c2context.C2Context, modulePlatform string) string {
	if ctx != nil && ctx.Target != nil {
		if strings.EqualFold(ctx.Target.GOOS, "windows") {
			return "coffloader"
		}
		if ctx.Target.GOOS == "" && def.IsWindowsPlatform(modulePlatform) {
			return "coffloader"
		}
	}
	return "coffloader_linux"
}

// ensureModuleDependencyHosted makes sure the payload of dependency depName
// is hosted and downloadable from the C2 file endpoint for the target agent's
// arch before a module that depends on it is dispatched. hostDeclaredDependencies()
// pre-hosts every declared dependency at startup, but hosting can fail
// silently (payload not built yet, module directory added after startup,
// WWWRoot recreated), so we host on demand and fail fast instead of letting
// the agent download a 404.
//
// A dependency is an ordinary module with payload files: today BOF
// dependencies are DLL loader modules ("coffloader"), but nothing in this
// path assumes a particular payload type.
func ensureModuleDependencyHosted(ctx *c2context.C2Context, depName string) (hostedDependency, error) {
	if ctx == nil || ctx.Target == nil {
		return hostedDependency{}, fmt.Errorf("no target selected")
	}
	arch := agentArch(ctx)
	if arch == "" {
		return hostedDependency{}, fmt.Errorf("cannot determine target arch (GOArch=%q Arch=%q)", ctx.Target.GOArch, ctx.Target.Arch)
	}
	depName = strings.ToLower(depName)

	// Locate the dependency module config (case-insensitive, module names are
	// not guaranteed to be lowercase).
	var config *def.ModuleConfig
	def.ForEachModule(func(_ string, c *def.ModuleConfig) {
		if config != nil {
			return // first match wins
		}
		if strings.EqualFold(c.Name, depName) {
			config = c
		}
	})
	if config == nil {
		return hostedDependency{}, fmt.Errorf("dependency module %q is not loaded; install it so dependent modules can fetch it", depName)
	}
	if len(config.AgentConfig.Files) == 0 || config.Path == "" {
		return hostedDependency{}, fmt.Errorf("dependency module %q has no payload files", depName)
	}

	// Pick the payload for the target arch. Modules may ship per-arch
	// payloads (COFFLoader.x64.dll / COFFLoader.x86.dll) or a single
	// arch-agnostic file. selectArchPayload falls back to the first file when
	// nothing matches, so make sure a mismatched per-arch payload is not
	// silently served under the wrong arch name.
	payloadFile := selectArchPayload(config.AgentConfig.Files, arch)
	if fileArch := payloadArch(payloadFile); fileArch != "" && fileArch != arch {
		return hostedDependency{}, fmt.Errorf("dependency module %q ships no %s payload (found %s)", depName, arch, fileArch)
	}

	// Build a buildable dependency on every use. Reusing a previously built
	// interpreter/loader would keep serving an image from before a source or
	// build change; the hosted archive is refreshed below with the new bytes.
	// Serialize dependency builds so concurrent module runs cannot race in the
	// shared module directory.
	dependencyHostMu.Lock()
	defer dependencyHostMu.Unlock()
	if config.Build != "" {
		if _, err := build_module(config, nil); err != nil {
			return hostedDependency{}, fmt.Errorf("building dependency %q: %w", depName, err)
		}
	} else if util.IsFileExist(filepath.Join(config.Path, "make_all.sh")) &&
		(moduleFilesMissing(config) || moduleFilesStale(config)) {
		if _, err := rebuildMakeAllSuite(config); err != nil {
			return hostedDependency{}, fmt.Errorf("building dependency %q: %w", depName, err)
		}
	}

	payloadPath, err := moduleFilePath(config.Path, payloadFile)
	if err != nil {
		return hostedDependency{}, fmt.Errorf("dependency module %q: %w", depName, err)
	}
	checksum := crypto.SHA256SumFile(payloadPath)
	if checksum == "" {
		return hostedDependency{}, fmt.Errorf("dependency module %q has no readable payload file", depName)
	}
	hostedPath, err := hostModulePayload(config, payloadFile, arch)
	if err != nil {
		return hostedDependency{}, err
	}
	// The agent derives this name from the dependency module, so register exactly
	// it for the target agent.
	if err := ftp.RegisterWWWDownload(filepath.Base(hostedPath), ctx.Target.UUID, util.FileSize(hostedPath), checksum, false); err != nil {
		return hostedDependency{}, err
	}
	return hostedDependency{Checksum: checksum}, nil
}

// agentArch returns the canonical agent arch ("amd64"/"386") of ctx.Target,
// preferring the agent binary's own GOArch over the OS kernel Arch (a 386
// agent under WoW64 on x64 Windows reports kernel Arch "x64").
func agentArch(ctx *c2context.C2Context) string {
	if ctx == nil || ctx.Target == nil {
		return ""
	}
	agentArch := ctx.Target.GOArch
	if agentArch == "" {
		agentArch = ctx.Target.Arch // older agents don't report GOArch yet
	}
	return normalizeAgentArch(agentArch)
}

// payloadArch derives the canonical arch ("amd64" or "386") from a payload
// file name. It handles DLL loader payloads (COFFLoader.x64.dll) and BOF
// object files (asktgt.x86.o) alike; returns "" when the name carries no
// arch marker.
func payloadArch(file string) string {
	lower := strings.ToLower(file)
	switch {
	case strings.Contains(lower, "x64"), strings.Contains(lower, "amd64"):
		return "amd64"
	case strings.Contains(lower, "x86"), strings.Contains(lower, "386"):
		return "386"
	}
	return ""
}

// normalizeAgentArch maps agent-reported arch strings to the canonical
// amd64/386 names used by the module system.
func normalizeAgentArch(arch string) string {
	switch strings.ToLower(arch) {
	case "x64", "amd64", "x86_64":
		return "amd64"
	case "x32", "x86", "386", "i386", "i686":
		return "386"
	}
	return strings.ToLower(arch)
}

// selectArchPayload picks the payload file (DLL loader payload or BOF object)
// matching the given canonical arch, falling back to the first file when no
// match is found.
func selectArchPayload(files []string, arch string) string {
	for _, file := range files {
		if payloadArch(file) == arch {
			return file
		}
	}
	return files[0]
}

// sourceManifestName records the install-tree hashes that were copied into a
// workspace module. It lets the C2 distinguish an untouched auto-created copy
// (safe to refresh after an install update) from an operator-edited file.
const sourceManifestName = ".source-manifest"

func readSourceManifest(dir string) (map[string]string, bool) {
	manifest := make(map[string]string)
	data, err := os.ReadFile(filepath.Join(dir, sourceManifestName))
	if err != nil {
		return manifest, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" {
			continue
		}
		rel, hash, ok := strings.Cut(line, "\t")
		if ok && rel != "" && hash != "" {
			manifest[rel] = hash
		}
	}
	return manifest, true
}

func writeSourceManifest(src, dst string, entries map[string]string) error {
	var b strings.Builder
	for rel, hash := range entries {
		if rel == sourceManifestName {
			continue
		}
		b.WriteString(rel)
		b.WriteByte('\t')
		b.WriteString(hash)
		b.WriteByte('\n')
	}
	return os.WriteFile(filepath.Join(dst, sourceManifestName), []byte(b.String()), 0o600)
}

// recordSourceManifest snapshots the install tree after a fresh workspace copy.
func recordSourceManifest(src, dst string) error {
	entries := make(map[string]string)
	err := filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if rel == "." || info.IsDir() {
			if info.IsDir() && info.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !info.Mode().IsRegular() || rel == sourceManifestName {
			return nil
		}
		hash := crypto.SHA256SumFile(path)
		if hash == "" {
			return nil
		}
		entries[rel] = hash
		return nil
	})
	if err != nil {
		return err
	}
	return writeSourceManifest(src, dst, entries)
}

// syncModuleSources keeps a workspace module in step with the installed tree.
// A file is refreshed when it matches the hash recorded in the manifest; a file
// the operator changed keeps its content and its old baseline, so later
// installs do not overwrite it. Workspaces created before the manifest existed
// are migrated by refreshing every differing file once.
func syncModuleSources(src, dst string) error {
	manifest, managed := readSourceManifest(dst)
	err := filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		if info.IsDir() {
			if info.Name() == ".git" {
				return filepath.SkipDir
			}
			return os.MkdirAll(filepath.Join(dst, rel), 0o700)
		}
		if !info.Mode().IsRegular() || rel == sourceManifestName {
			return nil
		}
		target := filepath.Join(dst, rel)
		srcHash := crypto.SHA256SumFile(path)
		if srcHash == "" {
			return nil
		}
		if targetHash := crypto.SHA256SumFile(target); targetHash == srcHash {
			manifest[rel] = srcHash
			return nil
		} else if managed && targetHash != "" && manifest[rel] != "" && targetHash != manifest[rel] {
			// Operator edit: keep the file and its old baseline.
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(target, data, info.Mode().Perm()); err != nil {
			return err
		}
		if err := os.Chtimes(target, info.ModTime(), info.ModTime()); err != nil {
			return err
		}
		manifest[rel] = srcHash
		return nil
	})
	if err != nil {
		return err
	}
	return writeSourceManifest(src, dst, manifest)
}

// scan custom modules in ModuleDir,
// and update ModuleHelpers, ModuleDocs
func InitModules() {
	if !util.IsExist(paths.WWWRoot) {
		if err := os.MkdirAll(paths.WWWRoot, 0o700); err != nil {
			logging.Warningf("create module hosting root: %v", err)
		}
	}

	// build the module registries from the same scan, so every loaded config
	// has a runner and a console command
	loadModFromDirs()

	// Pre-host every declared module dependency (coffloader, libbpf,
	// coffloader_linux, ...) so it can be downloaded on demand even if the
	// operator never ran the dependency directly.
	hostDeclaredDependencies()

	count := def.CountModules()
	logging.Infof("Loaded %d modules", count)
}

// scanModuleDirs walks every directory in live.ModuleDirs (in order) and
// calls handleModuleConfig for each module config found. Modules are loaded
// from later dirs (the operator workspace) over earlier ones (the install
// prefix).
func scanModuleDirs(handleModuleConfig func(dir string) error) {
	for _, mod_search_dir := range live.ModuleDirs {
		// don't bother if module dir not found
		if !util.IsExist(mod_search_dir) {
			continue
		}
		logging.Debugf("Scanning %s for modules", mod_search_dir)
		dirs, readdirErr := os.ReadDir(mod_search_dir)
		if readdirErr != nil {
			logging.Errorf("Failed to scan custom modules in %s: %v", mod_search_dir, readdirErr)
			continue
		}
		for _, dir := range dirs {
			if !dir.IsDir() {
				continue
			}
			modDir := filepath.Join(mod_search_dir, dir.Name())
			configFile := filepath.Join(modDir, "config.json")
			if !util.IsFileExist(configFile) {
				continue
			}
			if err := handleModuleConfig(modDir); err != nil {
				logging.Warningf("Loading module from %s: %v", modDir, err)
			}
		}
	}
}

// loadModFromDirs registers every module config found in live.ModuleDirs.
// It also mirrors shared payload directories into the operator workspace, where
// buildable/local modules reference them via relative paths: bof_common (BOF
// headers) and common (cross-platform C sources) as ../<name>, and c_agent (the
// reusable C agent library) as ../../c_agent because it lives outside the
// modules tree.
func loadModFromDirs() {
	// Ensure the shared module directories exist in the workspace if they are
	// present in a search dir.
	sharedDirs := []string{"bof_common", "common"}
	for _, shared := range sharedDirs {
		for _, mod_search_dir := range live.ModuleDirs {
			src := filepath.Join(mod_search_dir, shared)
			dst := filepath.Join(live.EmpWorkSpace, "modules", shared)
			// Keep an operator-owned workspace copy instead of refreshing it
			// from the read-only install prefix on every startup.
			if util.IsExist(src) && src != dst && !util.IsExist(dst) {
				_ = os.MkdirAll(filepath.Dir(dst), 0o700)
				_ = util.Copy(src, dst)
			}
		}
	}
	// c_agent and go_agent are referenced from a module dir as ../../<name>,
	// so they are mirrored next to the workspace's modules/ directory, not
	// inside it. An existing workspace copy wins so loop edits survive restarts.
	for _, shared := range []string{"c_agent", "go_agent"} {
		for _, mod_search_dir := range live.ModuleDirs {
			src := filepath.Clean(filepath.Join(mod_search_dir, "..", shared))
			dst := filepath.Join(live.EmpWorkSpace, shared)
			if util.IsExist(src) && src != dst && !util.IsExist(dst) {
				_ = os.MkdirAll(filepath.Dir(dst), 0o700)
				_ = util.Copy(src, dst)
			}
		}
	}

	scanModuleDirs(func(dir string) error {
		_, err := loadModuleDir(dir)
		return err
	})
}

// loadModuleDir parses config.json inside moduleDir and (re)registers the
// modules it declares, copying the sources of local/buildable modules into
// the operator workspace first. It returns the parsed module names on
// success, and an error when the config is unusable (in which case the dir's
// modules are unregistered so a broken config is never exposed).
func loadModuleDir(moduleDir string) ([]string, error) {
	// An operator-owned workspace copy wins over the installed tree: it may
	// contain edits or local build fixes, and the installed tree is read-only.
	wsDir := filepath.Join(live.EmpWorkSpace, "modules", filepath.Base(moduleDir))
	absDir, _ := filepath.Abs(moduleDir)
	absWsDir, _ := filepath.Abs(wsDir)
	if absDir != absWsDir && util.IsFileExist(filepath.Join(wsDir, "config.json")) {
		if err := syncModuleSources(absDir, wsDir); err != nil {
			logging.Warningf("Refreshing workspace module %s from %s: %v", wsDir, absDir, err)
		}
		return loadModuleDir(wsDir)
	}

	configFile := filepath.Join(moduleDir, "config.json")
	configs, readConfigErr := readModConfigs(configFile)
	if readConfigErr != nil {
		unregisterModuleConfigs(moduleDir)
		return nil, readConfigErr
	}

	// Keep the currently registered module names for this directory so any
	// entries removed or renamed in the updated config can be dropped after
	// the surviving entries are re-registered in place.
	prevNames := make(map[string]struct{})
	absModuleDir, _ := filepath.Abs(moduleDir)
	def.ForEachModule(func(name string, cfg *def.ModuleConfig) {
		absPath, _ := filepath.Abs(cfg.Path)
		if absPath == absModuleDir || absPath == absWsDir {
			prevNames[name] = struct{}{}
		}
	})

	names := make([]string, 0, len(configs))
	var copiedPath string
	var hasCopied bool
	for _, config := range configs {
		if err := registerModuleConfig(moduleDir, config, &copiedPath, &hasCopied); err != nil {
			// the module is broken: unregister it so it is not exposed
			unregisterModuleConfigs(moduleDir)
			return nil, err
		}
		if config != nil && config.Name != "" {
			names = append(names, config.Name)
			delete(prevNames, config.Name)
		}
	}
	for stale := range prevNames {
		def.Modules.Delete(stale)
		deleteModuleRunner(stale)
	}
	return names, nil
}

// registerModuleConfig loads a single module config: resolves its Path
// (copying local/buildable module sources into the workspace when needed),
// registers its runner and validates its help text, then stores it.
// It returns an error when the config is unusable, after rolling back any
// partial registration.
func registerModuleConfig(moduleDir string, config *def.ModuleConfig, copiedPath *string, hasCopied *bool) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic while loading module %s: %v", config.Name, r)
		}
	}()

	// module path, eg. ~/.emp3r0r/modules/foo. The installed prefix is
	// root-owned and read-only to the operator, so an existing workspace copy
	// is authoritative: operators can edit it and keep the changes. Local
	// modules, modules with a build command, and buildable suites with a
	// make_all.sh are copied when no workspace copy exists yet.
	config.Path = moduleDir
	wsDir := filepath.Join(live.EmpWorkSpace, "modules", filepath.Base(moduleDir))
	absConfigPath, _ := filepath.Abs(config.Path)
	absWsDir, _ := filepath.Abs(wsDir)
	if absConfigPath != absWsDir && util.IsFileExist(filepath.Join(wsDir, "config.json")) {
		logging.Debugf("Module %s: preferring workspace copy %s", config.Name, wsDir)
		config.Path = wsDir
		*copiedPath = wsDir
		*hasCopied = true
	} else if config.IsLocal || config.Build != "" || util.IsFileExist(filepath.Join(moduleDir, "make_all.sh")) {
		if *hasCopied {
			config.Path = *copiedPath
		} else if absConfigPath == absWsDir {
			logging.Debugf("Module %s is already in workspace, skipping copy", config.Name)
			*copiedPath = wsDir
			*hasCopied = true
		} else {
			err := os.MkdirAll(wsDir, 0o700)
			if err != nil {
				return fmt.Errorf("failed to create %s: %v", wsDir, err)
			}
			err = util.Copy(config.Path, wsDir)
			if err != nil {
				return fmt.Errorf("copying %s to %s: %v", config.Path, wsDir, err)
			}
			if err := recordSourceManifest(moduleDir, wsDir); err != nil {
				logging.Warningf("Recording source manifest for %s: %v", wsDir, err)
			}
			config.Path = wsDir
			*copiedPath = wsDir
			*hasCopied = true
		}
	}

	// add to module helpers
	registerModuleRunner(config.Name, moduleCustom)

	// Check for conflicting module names. A plain overwrite (the same module
	// being (re)loaded — e.g. a workspace shadow of an install-prefix module,
	// or a hot reload of an edited config) is silent: def.Modules is a
	// map-like store and the new definition wins by design. Only definitions
	// that actually differ are worth a warning.
	if existing, exists := def.Modules.Load(config.Name); exists {
		if old, ok := existing.(*def.ModuleConfig); ok && !sameModuleDef(old, config) {
			logging.Warningf("Conflicting module name: module '%s' is already registered/loaded with a different definition. The new definition will overwrite it.", config.Name)
		}
	}

	// Store FIRST so that updateModuleHelp can Load and patch the Options map.
	// Without this, the Load inside updateModuleHelp always misses and the
	// validated options are silently discarded.
	def.InjectTokenOption(config)
	def.InjectRiscvOption(config)
	def.Modules.Store(config.Name, config)
	if helpErr := updateModuleHelp(config); helpErr != nil {
		def.Modules.Delete(config.Name) // rollback — don't expose a broken entry
		deleteModuleRunner(config.Name)
		return fmt.Errorf("%s config error: %v", config.Name, helpErr)
	}
	return nil
}

// sameModuleDef reports whether two configs for the same module name describe
// the same module (comparing the fields that make a definition unique). It is
// used to decide whether an overwrite is a reload of the same module (silent)
// or a genuine name conflict (worth a warning).
func sameModuleDef(a, b *def.ModuleConfig) bool {
	if a == nil || b == nil {
		return false
	}
	return a.IsLocal == b.IsLocal &&
		a.Build == b.Build &&
		a.Platform == b.Platform &&
		a.AgentConfig.Type == b.AgentConfig.Type &&
		a.AgentConfig.Exec == b.AgentConfig.Exec
}

// unregisterModuleConfigs removes every module whose config lives in moduleDir
// from def.Modules and from ModuleRunners, and returns the names it removed.
// It never touches modules that were declared by a later (higher-priority)
// module dir: the authoritative module dir is read back from the registry
// itself, so a module that a workspace copy overrides is left alone.
func unregisterModuleConfigs(moduleDir string) []string {
	absDir, _ := filepath.Abs(moduleDir)
	wsDir := filepath.Join(live.EmpWorkSpace, "modules", filepath.Base(moduleDir))
	absWsDir, _ := filepath.Abs(wsDir)
	unregister := make([]string, 0)
	def.ForEachModule(func(name string, config *def.ModuleConfig) {
		absPath, _ := filepath.Abs(config.Path)
		if absPath == absDir || (absPath == absWsDir && !util.IsFileExist(filepath.Join(wsDir, "config.json"))) {
			unregister = append(unregister, name)
		}
	})
	for _, name := range unregister {
		def.Modules.Delete(name)
		deleteModuleRunner(name)
	}
	return unregister
}

// readModCondig read config.json of a module
func readModCondig(file string) (pconfig *def.ModuleConfig, err error) {
	configs, err := readModConfigs(file)
	if err != nil {
		return nil, err
	}
	if len(configs) == 0 {
		return nil, fmt.Errorf("no configurations found in %s", file)
	}
	return configs[0], nil
}

// readModConfigs parses a module manifest. The implementation lives in
// lib/modconfig so cmd/bofrunner can reuse the exact same parameter typing
// and COFF packing rules; this wrapper keeps the package-local call sites.
func readModConfigs(file string) ([]*def.ModuleConfig, error) {
	return modconfig.ReadConfigs(file)
}

func updateModuleHelp(config *def.ModuleConfig) error {
	help_map := make(map[string]*def.ModOption)
	for opt, modOption := range config.Options {
		if modOption.Desc == "" {
			return fmt.Errorf("%s config error: %s incomplete", config.Name, opt)
		}
		help_map[opt] = modOption
		if mod, ok := def.GetModule(config.Name); ok {
			// Modules map values are shared snapshots: copy, change, publish.
			cp := *mod
			cp.Options = help_map
			def.Modules.Store(config.Name, &cp)
		}
	}
	return nil
}

// resolveInvocation turns operator-supplied flag values into a fully
// resolved invocation. The implementation lives in lib/modconfig (shared
// with cmd/bofrunner); this wrapper keeps the package-local call sites.
func resolveInvocation(config *def.ModuleConfig, flags map[string]string) (def.ResolvedInvocation, error) {
	return modconfig.ResolveInvocation(config, flags)
}

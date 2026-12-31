package modules

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/base/ftp"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/base/paths"
	c2context "github.com/jm33-m0/emp3r0r/core/internal/cc/context"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/lib/crypto"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
	"github.com/jm33-m0/emp3r0r/core/lib/util"
)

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

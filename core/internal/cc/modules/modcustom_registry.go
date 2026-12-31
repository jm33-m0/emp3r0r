package modules

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/base/paths"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/internal/live"
	"github.com/jm33-m0/emp3r0r/core/lib/crypto"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
	"github.com/jm33-m0/emp3r0r/core/lib/modconfig"
	"github.com/jm33-m0/emp3r0r/core/lib/util"
)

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

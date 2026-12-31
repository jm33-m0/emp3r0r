//go:build linux && !android && (386 || amd64 || arm64)

/* SPDX-License-Identifier: MIT
 *
 * ELF in-memory shared-library loader ported from sliverarmory/reflektor
 * (itself a fork of WireGuard LLC's memmod).
 */

package memmod

import (
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"
)

func newSymbolResolver(f *elf.File) *symbolResolver {
	resolver := &symbolResolver{
		resolved: make(map[string]uintptr),
		misses:   make(map[string]error),
		opened:   make(map[string]uintptr),
	}
	if modules, err := runtimeModules(); err == nil {
		resolver.modules = modules
	}
	if api, err := getLinuxDynAPI(); err == nil {
		resolver.api = api
	}
	if f != nil {
		resolver.primeDependencies(f)
	}
	return resolver
}

func (resolver *symbolResolver) primeDependencies(f *elf.File) {
	libs := collectNeededLibraries(f)
	libs = append(libs, commonLinuxDependencies()...)
	for _, lib := range libs {
		_ = resolver.ensureLibraryLoaded(lib)
	}
}

func collectNeededLibraries(f *elf.File) []string {
	if f == nil {
		return nil
	}
	imports, err := f.ImportedLibraries()
	if err != nil || len(imports) == 0 {
		return nil
	}
	out := make([]string, 0, len(imports))
	seen := make(map[string]struct{}, len(imports))
	for _, lib := range imports {
		lib = strings.TrimSpace(lib)
		if lib == "" {
			continue
		}
		if _, exists := seen[lib]; exists {
			continue
		}
		seen[lib] = struct{}{}
		out = append(out, lib)
	}
	return out
}

func commonLinuxDependencies() []string {
	if runtime.GOOS == "freebsd" {
		return []string{
			"libc.so.7",
			"libthr.so.3",
		}
	}

	// libdl.so.2 is deliberately absent: the dl* entry points are resolved
	// either from libc (public since glibc 2.34) or from the glibc-internal
	// __libc_* set, never by loading libdl.
	deps := []string{
		"libc.so.6",
		"libpthread.so.0",
	}
	switch runtime.GOARCH {
	case "amd64":
		deps = append(deps, "ld-linux-x86-64.so.2", "ld-musl-x86_64.so.1")
	case "386":
		deps = append(deps, "ld-linux.so.2", "ld-musl-i386.so.1")
	case "arm64":
		deps = append(deps, "ld-linux-aarch64.so.1", "ld-musl-aarch64.so.1")
	case "arm":
		deps = append(deps, "ld-linux-armhf.so.3", "ld-linux.so.3", "ld-musl-armhf.so.1")
	case "riscv64":
		deps = append(deps, "ld-linux-riscv64-lp64d.so.1", "ld-musl-riscv64.so.1")
	case "ppc64le":
		deps = append(deps, "ld64.so.2", "ld-musl-powerpc64le.so.1")
	}
	return deps
}

func (resolver *symbolResolver) ensureLibraryLoaded(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil
	}
	if resolver.hasModule(name) {
		return nil
	}
	if runtime.GOOS == "freebsd" {
		if handle, opened := resolver.opened[name]; opened && handle != 0 {
			return nil
		}
	}
	if resolver.api == nil || resolver.api.dlopen == 0 {
		return errors.New("dlopen is unavailable")
	}

	var lastErr error
	for _, candidate := range dlopenCandidates(name) {
		if candidate == "" {
			continue
		}
		if resolver.hasModule(candidate) {
			return nil
		}
		if handle, opened := resolver.opened[candidate]; opened {
			if runtime.GOOS == "freebsd" && handle != 0 {
				return nil
			}
			continue
		}

		handle, err := openWithDlopen(resolver.api, candidate)
		if err != nil {
			lastErr = err
			continue
		}
		if handle == 0 {
			continue
		}
		resolver.opened[candidate] = handle
		resolver.opened[name] = handle
		if runtime.GOOS == "freebsd" {
			// FreeBSD does not mount procfs by default, so a successful dlopen
			// cannot be confirmed by refreshing /proc/self/maps. The nonzero
			// handle is the authoritative success result.
			return nil
		}
		resolver.refreshModules()
		if resolver.hasModule(name) || resolver.hasModule(candidate) {
			return nil
		}
	}
	if resolver.hasModule(name) {
		return nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("dlopen(%s): returned nil handle", name)
	}
	return lastErr
}

func (resolver *symbolResolver) refreshModules() {
	if modules, err := runtimeModules(); err == nil {
		resolver.modules = modules
	}
}

func (resolver *symbolResolver) hasModule(name string) bool {
	name = strings.TrimSpace(name)
	if name == "" {
		return false
	}
	base := filepath.Base(name)
	for _, module := range resolver.modules {
		if module.path == name {
			return true
		}
		if base != "" && filepath.Base(module.path) == base {
			return true
		}
	}
	return false
}

func dlopenCandidates(name string) []string {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil
	}
	out := make([]string, 0, 8)
	seen := make(map[string]struct{}, 8)
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" {
			return
		}
		if _, exists := seen[v]; exists {
			return
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}

	add(name)
	base := filepath.Base(name)
	add(base)

	if runtime.GOOS == "freebsd" {
		switch base {
		case "libc.so":
			add("libc.so.7")
		case "libm.so":
			add("libm.so.5")
		case "libpthread.so", "libthr.so":
			add("libthr.so.3")
		}
	} else {
		switch base {
		case "libc.so":
			add("libc.so.6")
		case "libdl.so":
			add("libdl.so.2")
		case "libpthread.so":
			add("libpthread.so.0")
		}
	}
	if idx := strings.Index(base, ".so."); idx > 0 {
		add(base[:idx+3])
	}

	for _, dir := range linuxLibrarySearchDirs() {
		add(filepath.Join(dir, base))
	}
	return out
}

func linuxLibrarySearchDirs() []string {
	if runtime.GOOS == "freebsd" {
		return []string{
			"/lib",
			"/usr/lib",
			"/usr/local/lib",
			"/usr/local/lib/compat",
			"/libexec",
			"/usr/libexec",
		}
	}

	dirs := []string{"/lib", "/lib64", "/usr/lib", "/usr/lib64"}
	switch runtime.GOARCH {
	case "amd64":
		dirs = append(dirs, "/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu")
	case "386":
		dirs = append(dirs, "/lib/i386-linux-gnu", "/usr/lib/i386-linux-gnu")
	case "arm64":
		dirs = append(dirs, "/lib/aarch64-linux-gnu", "/usr/lib/aarch64-linux-gnu")
	case "arm":
		dirs = append(dirs, "/lib/arm-linux-gnueabihf", "/usr/lib/arm-linux-gnueabihf")
	case "riscv64":
		dirs = append(dirs, "/lib/riscv64-linux-gnu", "/usr/lib/riscv64-linux-gnu")
	case "ppc64le":
		dirs = append(dirs, "/lib/powerpc64le-linux-gnu", "/usr/lib/powerpc64le-linux-gnu")
	}
	return dirs
}

func (resolver *symbolResolver) Resolve(name string) (uintptr, error) {
	if addr, ok := resolver.resolved[name]; ok {
		return addr, nil
	}
	if err, ok := resolver.misses[name]; ok {
		return 0, err
	}

	addr, err := resolver.resolveDirect(name)
	if err == nil && addr != 0 {
		resolver.resolved[name] = addr
		return addr, nil
	}

	// A module built against one glibc era can import the other era's
	// dynamic-loader names. glibc hid __libc_* in 2.34, when the public dl*
	// names moved from libdl.so.2 into libc.so.6. Bind the equivalent name
	// that this host actually exports.
	if alias, ok := linuxDynSymbolAlias(name); ok {
		if aliasAddr, aliasErr := resolver.resolveDirect(alias); aliasErr == nil && aliasAddr != 0 {
			resolver.resolved[name] = aliasAddr
			return aliasAddr, nil
		}
	}

	if at := strings.IndexByte(name, '@'); at > 0 {
		base := name[:at]
		if base != "" && base != name {
			if addr, err := resolver.Resolve(base); err == nil && addr != 0 {
				resolver.resolved[name] = addr
				return addr, nil
			}
		}
	}

	err = fmt.Errorf("unresolved external symbol %q", name)
	resolver.misses[name] = err
	return 0, err
}

// resolveDirect looks a name up in the loaded modules and through the native
// loader without applying the glibc symbol aliases.
func (resolver *symbolResolver) resolveDirect(name string) (uintptr, error) {
	if resolver.api != nil {
		// Prefer the native loader once dlsym has been bootstrapped. In addition
		// to honoring loader scope and interposition, the public dlsym evaluates
		// GNU IFUNC resolvers. The glibc-internal __libc_dlsym does not, so
		// resolveWithLoader finishes that resolution when needed.
		if addr, err := resolver.resolveWithLoader(name); err == nil && addr != 0 {
			return addr, nil
		}
	}

	if addr, err := resolveFromRuntimeModules(resolver.modules, name); err == nil && addr != 0 {
		return addr, nil
	}

	if resolver.api != nil && resolver.api.dlopen != 0 {
		for _, dep := range commonLinuxDependencies() {
			_ = resolver.ensureLibraryLoaded(dep)
		}
		if addr, err := resolver.resolveWithLoader(name); err == nil && addr != 0 {
			return addr, nil
		}
		if addr, err := resolveFromRuntimeModules(resolver.modules, name); err == nil && addr != 0 {
			return addr, nil
		}
	}

	return 0, fmt.Errorf("unresolved external symbol %q", name)
}

// linuxDynSymbolAlias returns the equivalent dynamic-loader symbol from the
// other glibc era. Both sets take the same arguments, so an import of one can
// bind to the other when that is what the host exports.
func linuxDynSymbolAlias(name string) (string, bool) {
	switch name {
	case "dlopen":
		return "__libc_dlopen_mode", true
	case "__libc_dlopen_mode":
		return "dlopen", true
	case "dlsym":
		return "__libc_dlsym", true
	case "__libc_dlsym":
		return "dlsym", true
	case "dlclose":
		return "__libc_dlclose", true
	case "__libc_dlclose":
		return "dlclose", true
	default:
		return "", false
	}
}

func (resolver *symbolResolver) ResolveSymbol(sym elf.Symbol) (uintptr, error) {
	if resolver.resolveSymbol != nil {
		return resolver.resolveSymbol(sym)
	}
	return resolver.resolveDynamicSymbol(sym, runtime.GOOS == "freebsd")
}

func (resolver *symbolResolver) resolveDynamicSymbol(sym elf.Symbol, requireExactVersion bool) (uintptr, error) {
	if requireExactVersion && sym.Version != "" {
		if resolver.api == nil {
			return 0, fmt.Errorf("resolve versioned external symbol %s@%s: dynamic loader API is unavailable", sym.Name, sym.Version)
		}
		addr, err := resolveWithLinuxHandle(resolver.api, resolver.api.defaultHandle, sym.Name, sym.Version)
		if err != nil {
			return 0, fmt.Errorf("resolve versioned external symbol %s@%s: %w", sym.Name, sym.Version, err)
		}
		return addr, nil
	}
	if sym.Section == elf.SHN_UNDEF && elf.ST_BIND(sym.Info) == elf.STB_WEAK {
		// Preserve the legacy loader's weak-import behavior. Recursive loads use
		// resolveSymbol above and attempt graph lookup before resolving to zero.
		return 0, nil
	}
	return resolver.Resolve(sym.Name)
}

func resolveFromRuntimeModules(modules []runtimeELFModule, name string) (uintptr, error) {
	for _, module := range modules {
		off, err := findELFSymbolOffset(module.path, name)
		if err != nil || off == 0 {
			continue
		}
		return module.base + off, nil
	}
	return 0, fmt.Errorf("symbol %q not found in loaded ELF modules", name)
}

// LinuxLibcMapped reports whether the process has a libc shared object mapped.
// In-memory Linux ELF modules normally depend on libc, so a statically linked
// agent cannot load them: there is no libc for the resolver to bind against.
func LinuxLibcMapped() bool {
	modules, err := runtimeModules()
	if err != nil {
		return false
	}
	for _, module := range modules {
		if libcPathScore(module.path) >= 90 {
			return true
		}
	}
	return false
}

func runtimeModules() ([]runtimeELFModule, error) {
	if runtime.GOOS != "linux" {
		// The Linux implementation uses procfs only as a symbol/bootstrap
		// optimization. FreeBSD normally runs without procfs mounted and uses
		// its native dlfcn entrypoints instead.
		return nil, nil
	}

	entries, err := readProcMaps()
	if err != nil {
		return nil, err
	}

	byPath := make(map[string]runtimeELFModule)
	for _, entry := range entries {
		if entry.path == "" || !strings.HasPrefix(entry.path, "/") {
			continue
		}
		if entry.start < entry.offset {
			continue
		}
		base := entry.start - entry.offset
		current, exists := byPath[entry.path]
		if !exists || base < current.base {
			byPath[entry.path] = runtimeELFModule{
				path:  entry.path,
				base:  base,
				score: libcPathScore(entry.path),
			}
		}
	}

	modules := make([]runtimeELFModule, 0, len(byPath))
	for _, module := range byPath {
		modules = append(modules, module)
	}
	sort.Slice(modules, func(i, j int) bool {
		if modules[i].score != modules[j].score {
			return modules[i].score > modules[j].score
		}
		return modules[i].path < modules[j].path
	})
	return modules, nil
}

// resolveWithLoader resolves name through the native loader and, in
// glibc-internal mode, finishes IFUNC resolution that __libc_dlsym leaves
// half-done (it returns the resolver, not the selected implementation).
func (resolver *symbolResolver) resolveWithLoader(name string) (uintptr, error) {
	addr, err := resolveWithDLSym(resolver.api, name)
	if err != nil || addr == 0 {
		return addr, err
	}
	if resolver.api.internal {
		addr = finishInternalIFUNC(resolver.modules, name, addr)
	}
	return addr, nil
}

// ifuncOffsets caches, per module path, the link-time st_value of every
// STT_GNU_IFUNC dynamic symbol. Parsing each module once keeps the per-import
// IFUNC check to a map lookup; the stored map is an immutable snapshot.
var ifuncOffsets sync.Map // map[string]map[string]uintptr

func loadIFUNCOffsets(path string) map[string]uintptr {
	if cached, ok := ifuncOffsets.Load(path); ok {
		return cached.(map[string]uintptr)
	}
	offsets := make(map[string]uintptr)
	f, err := elf.Open(path)
	if err != nil {
		// Do not cache an open failure: the module might be readable later.
		return offsets
	}
	defer f.Close()
	if syms, err := f.DynamicSymbols(); err == nil {
		for _, s := range syms {
			if s.Value == 0 || elf.ST_TYPE(s.Info) != elf.STT_GNU_IFUNC {
				continue
			}
			offsets[s.Name] = uintptr(s.Value)
			if at := strings.IndexByte(s.Name, '@'); at > 0 {
				offsets[s.Name[:at]] = uintptr(s.Value)
			}
		}
	}
	ifuncOffsets.Store(path, offsets)
	return offsets
}

// finishInternalIFUNC works around __libc_dlsym's lack of IFUNC support: when
// name resolves to the resolver of a GNU IFUNC in one of the loaded modules,
// invoke that resolver to obtain the callable implementation. The public dlsym
// does exactly this internally (elf_ifunc_invoke).
func finishInternalIFUNC(modules []runtimeELFModule, name string, addr uintptr) uintptr {
	for _, module := range modules {
		off, ok := loadIFUNCOffsets(module.path)[name]
		if ok && module.base+off == addr {
			return callExportFunction(addr)
		}
	}
	return addr
}

func resolveWithDLSym(api *linuxDynAPI, name string) (uintptr, error) {
	if api == nil || api.dlsym == 0 {
		return 0, errors.New("dlsym is unavailable")
	}
	cName, err := cStringBytes(name)
	if err != nil {
		return 0, err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if api.dlerror != 0 {
		_ = callExportFunction(api.dlerror)
	}
	sym := callExportFunction(api.dlsym, api.defaultHandle, cStringPtr(cName))
	runtime.KeepAlive(cName)
	if api.dlerror != 0 {
		if err := lastDLErrorLocked(api); err != nil {
			return 0, fmt.Errorf("dlsym(%s): %w", name, err)
		}
	}
	if sym == 0 {
		return 0, fmt.Errorf("dlsym(%s): symbol address is nil", name)
	}
	return sym, nil
}

func openWithDlopen(api *linuxDynAPI, name string) (uintptr, error) {
	if api == nil || api.dlopen == 0 {
		return 0, errors.New("dlopen is unavailable")
	}
	cName, err := cStringBytes(name)
	if err != nil {
		return 0, err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if api.dlerror != 0 {
		_ = callExportFunction(api.dlerror)
	}
	handle := callExportFunction(api.dlopen, cStringPtr(cName), uintptr(rtldNow|rtldGlobal))
	runtime.KeepAlive(cName)
	if api.dlerror != 0 {
		if err := lastDLErrorLocked(api); err != nil {
			return 0, fmt.Errorf("dlopen(%s): %w", name, err)
		}
	}
	if handle == 0 {
		return 0, fmt.Errorf("dlopen(%s): symbol handle is nil", name)
	}
	return handle, nil
}

func mappedAddressInRange(mapping []byte, addr uintptr, size int) bool {
	if len(mapping) == 0 || size < 0 {
		return false
	}
	start := uintptr(unsafe.Pointer(&mapping[0]))
	end := start + uintptr(len(mapping))
	if addr < start {
		return false
	}
	if uintptr(size) > end-addr {
		return false
	}
	return true
}

func progFlagsToProt(flags elf.ProgFlag) int {
	prot := 0
	if flags&elf.PF_R != 0 {
		prot |= unix.PROT_READ
	}
	if flags&elf.PF_W != 0 {
		prot |= unix.PROT_WRITE
	}
	if flags&elf.PF_X != 0 {
		prot |= unix.PROT_EXEC
	}
	return prot
}

func alignDown64(v, a uint64) uint64 {
	if a == 0 {
		return v
	}
	return v &^ (a - 1)
}

func alignUp64(v, a uint64) uint64 {
	if a == 0 {
		return v
	}
	return (v + (a - 1)) &^ (a - 1)
}

func u64ToInt(v uint64) (int, error) {
	max := ^uint(0) >> 1
	if v > uint64(max) {
		return 0, fmt.Errorf("value %d does not fit in int", v)
	}
	return int(v), nil
}

func readU32(addr uintptr) uint32 {
	b := unsafe.Slice((*byte)(unsafe.Pointer(addr)), 4)
	return binary.LittleEndian.Uint32(b)
}

func writeU32(addr uintptr, v uint32) {
	b := unsafe.Slice((*byte)(unsafe.Pointer(addr)), 4)
	binary.LittleEndian.PutUint32(b, v)
}

func readU64(addr uintptr) uint64 {
	b := unsafe.Slice((*byte)(unsafe.Pointer(addr)), 8)
	return binary.LittleEndian.Uint64(b)
}

func writeU64(addr uintptr, v uint64) {
	b := unsafe.Slice((*byte)(unsafe.Pointer(addr)), 8)
	binary.LittleEndian.PutUint64(b, v)
}

func cStringBytes(s string) ([]byte, error) {
	if strings.ContainsRune(s, '\x00') {
		return nil, errors.New("string contains NUL")
	}
	b := make([]byte, len(s)+1)
	copy(b, s)
	return b, nil
}

func cStringPtr(b []byte) uintptr {
	if len(b) == 0 {
		return 0
	}
	return uintptr(unsafe.Pointer(&b[0]))
}

func cStringFromPtr(ptr uintptr) string {
	if ptr == 0 {
		return ""
	}
	const maxLen = 1 << 20
	buf := make([]byte, 0, 64)
	for i := 0; i < maxLen; i++ {
		ch := *(*byte)(unsafe.Pointer(ptr + uintptr(i)))
		if ch == 0 {
			return string(buf)
		}
		buf = append(buf, ch)
	}
	return string(buf)
}

// lastDLErrorLocked must be called on the same locked OS thread as the loader
// operation whose error it reads.
func lastDLErrorLocked(api *linuxDynAPI) error {
	if api == nil || api.dlerror == 0 {
		return nil
	}
	msg := cStringFromPtr(callExportFunction(api.dlerror))
	if msg == "" {
		return nil
	}
	return errors.New(msg)
}

func getLinuxDynAPI() (*linuxDynAPI, error) {
	linuxAPIOnce.Do(func() {
		linuxAPIErr = initLinuxDynAPI()
	})
	if linuxAPIErr != nil {
		return nil, linuxAPIErr
	}
	return &linuxAPI, nil
}

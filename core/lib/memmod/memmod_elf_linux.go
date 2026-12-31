//go:build linux && !android && (386 || amd64 || arm64)

/* SPDX-License-Identifier: MIT
 *
 * ELF in-memory shared-library loader ported from sliverarmory/reflektor
 * (itself a fork of WireGuard LLC's memmod).
 */

package memmod

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"
)

type linuxDynAPI struct {
	dlopen        uintptr
	dlsym         uintptr
	dlvsym        uintptr
	dlclose       uintptr
	dlerror       uintptr
	defaultHandle uintptr
	// internal is true when the entry points are the glibc-internal
	// __libc_* set rather than the public dl* set. See memmod_elf_dynapi_linux.go.
	internal bool
}

var (
	linuxAPIOnce sync.Once
	linuxAPI     linuxDynAPI
	linuxAPIErr  error
)

const (
	rtldNow    = 0x2
	rtldGlobal = 0x100

	// ELF dynamic tags used for runtime initialization hooks.
	dynTagNull        = 0
	dynTagInit        = 12
	dynTagInitArray   = 25
	dynTagInitArraySz = 27
	dynTagPreinitArr  = 32
	dynTagPreinitSz   = 33
)

type Module struct {
	mu        sync.RWMutex
	mapping   []byte
	loadBias  uintptr
	symbols   map[string]uintptr
	goRuntime bool
	closed    bool
}

// BaseAddr returns the address at which the ELF image was mapped.
func (module *Module) BaseAddr() uintptr {
	return module.loadBias
}

type mappedELF struct {
	mapping   []byte
	loadBias  uintptr
	progs     []*elf.Prog
	tlsOffset int64
	hasTLS    bool
}

type dynamicInitInfo struct {
	init        uint64
	initArray   uint64
	initArraySz uint64
	preinitArr  uint64
	preinitSz   uint64
}

type runtimeELFModule struct {
	path  string
	base  uintptr
	score int
}

type symbolResolver struct {
	api           *linuxDynAPI
	modules       []runtimeELFModule
	resolved      map[string]uintptr
	misses        map[string]error
	opened        map[string]uintptr
	resolveSymbol func(elf.Symbol) (uintptr, error)
}

var linuxGoTLSSlots = struct {
	sync.Mutex
	used [linuxGoTLSSlotCount]bool
}{}

const linuxGoTLSSlotCount = 64

func LoadLibrary(data []byte) (*Module, error) {
	if len(data) == 0 {
		return nil, errors.New("empty ELF image")
	}

	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("invalid ELF image: %w", err)
	}
	defer f.Close()

	if err := validateELFHeaders(f, data); err != nil {
		return nil, err
	}
	initInfo, err := parseDynamicInitInfo(f)
	if err != nil {
		return nil, err
	}
	goRuntime, tlsSlot, tlsOffset, err := prepareLinuxGoRuntimeTLS(f)
	if err != nil {
		return nil, err
	}
	tlsSlotReserved := goRuntime
	defer func() {
		if tlsSlotReserved {
			releaseLinuxGoTLSSlot(tlsSlot)
		}
	}()

	mapped, err := mapELFImage(data, f)
	if err != nil {
		return nil, err
	}
	mapped.tlsOffset = tlsOffset
	mapped.hasTLS = goRuntime
	cleanup := true
	defer func() {
		if cleanup && len(mapped.mapping) != 0 {
			_ = unix.Munmap(mapped.mapping)
		}
	}()

	resolver := newSymbolResolver(f)
	if err := applyDynamicRelocations(mapped, f, resolver); err != nil {
		return nil, err
	}
	if err := flushELFInstructionCache(mapped); err != nil {
		return nil, err
	}

	if err := applySegmentProtections(mapped); err != nil {
		return nil, err
	}
	initializers, err := collectELFInitializers(mapped, f.Class, initInfo)
	if err != nil {
		return nil, err
	}
	argc, argv, envp := linuxInitCallArgs(goRuntime)
	if goRuntime && argv == 0 {
		return nil, errors.New("failed to allocate Go runtime argv/environment vector")
	}
	// Once a Go constructor starts, its runtime may retain this TLS slot for
	// process-lifetime threads even if a later initializer reports an error.
	tlsSlotReserved = false
	for _, initializer := range initializers {
		cCallVoid3(initializer, argc, argv, envp)
	}

	module := &Module{
		mapping:   mapped.mapping,
		loadBias:  mapped.loadBias,
		symbols:   buildExportedSymbolTable(f, mapped.loadBias),
		goRuntime: goRuntime,
	}
	cleanup = false
	return module, nil
}

func prepareLinuxGoRuntimeTLS(f *elf.File) (bool, uintptr, int64, error) {
	if f == nil || f.Section(".go.buildinfo") == nil {
		return false, 0, 0, nil
	}

	var tls *elf.Prog
	for _, prog := range f.Progs {
		if prog.Type != elf.PT_TLS {
			continue
		}
		if tls != nil {
			return false, 0, 0, errors.New("Go ELF image has multiple PT_TLS segments")
		}
		tls = prog
	}
	if tls == nil || tls.Memsz == 0 {
		return false, 0, 0, errors.New("Go ELF image is missing its runtime PT_TLS segment")
	}
	if tls.Filesz != 0 {
		return false, 0, 0, fmt.Errorf("Go ELF PT_TLS has unsupported initialized data size %#x", tls.Filesz)
	}
	wordSize := uint64(8)
	if f.Class == elf.ELFCLASS32 {
		wordSize = 4
	}
	if tls.Memsz > 2*wordSize {
		return false, 0, 0, fmt.Errorf("Go ELF PT_TLS size %#x exceeds the reserved size %#x", tls.Memsz, 2*wordSize)
	}

	linuxGoTLSSlots.Lock()
	defer linuxGoTLSSlots.Unlock()
	slot := uintptr(linuxGoTLSSlotCount)
	for i := range linuxGoTLSSlots.used {
		if !linuxGoTLSSlots.used[i] {
			slot = uintptr(i)
			break
		}
	}
	if slot == linuxGoTLSSlotCount {
		return false, 0, 0, fmt.Errorf("Go ELF TLS slot limit reached (%d)", linuxGoTLSSlotCount)
	}
	offset, err := linuxGoTLSSlotOffset(slot)
	if err != nil {
		return false, 0, 0, err
	}
	linuxGoTLSSlots.used[slot] = true
	return true, slot, offset, nil
}

func releaseLinuxGoTLSSlot(slot uintptr) {
	if slot >= linuxGoTLSSlotCount {
		return
	}
	linuxGoTLSSlots.Lock()
	linuxGoTLSSlots.used[slot] = false
	linuxGoTLSSlots.Unlock()
}

func (module *Module) Free() {
	module.mu.Lock()
	defer module.mu.Unlock()

	if module.closed {
		return
	}
	module.closed = true
	if module.goRuntime {
		// A Go c-shared runtime owns process-lifetime threads and cannot be
		// unloaded safely. Close the module handle while leaving its mapping
		// and reserved TLS slot pinned until process exit.
		module.mapping = nil
		module.symbols = nil
		module.loadBias = 0
		return
	}

	if len(module.mapping) != 0 {
		_ = unix.Munmap(module.mapping)
		module.mapping = nil
	}
	module.symbols = nil
	module.loadBias = 0
}

func (module *Module) CallExport(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("export name cannot be empty")
	}

	candidates := []string{name}
	if strings.HasPrefix(name, "_") {
		candidates = append(candidates, strings.TrimPrefix(name, "_"))
	} else {
		candidates = append(candidates, "_"+name)
	}

	var (
		addr uintptr
		err  error
	)
	for _, candidate := range candidates {
		addr, err = module.ProcAddressByName(candidate)
		if err == nil {
			break
		}
	}
	if err != nil {
		return fmt.Errorf("resolve export %q: %w", name, err)
	}

	if module.goRuntime {
		if err := cCallVoid0OnThread(addr); err != nil {
			return fmt.Errorf("call Go export %q on isolated thread: %w", name, err)
		}
		return nil
	}

	cCallVoid0(addr)
	return nil
}

// CallExportWithArgs resolves and calls an exported native C/Rust function
// with up to MaxExportArguments machine-word arguments and returns the value
// from the platform's primary return register. Go c-shared callers must use
// CallExport instead.
//
//go:uintptrescapes
func (module *Module) CallExportWithArgs(name string, args ...uintptr) (uintptr, error) {
	if err := validateExportArguments(args); err != nil {
		return 0, err
	}
	if module.goRuntime {
		return 0, ErrGoExportArgumentsUnsupported
	}

	name = strings.TrimSpace(name)
	if name == "" {
		return 0, errors.New("export name cannot be empty")
	}

	candidates := []string{name}
	if strings.HasPrefix(name, "_") {
		candidates = append(candidates, strings.TrimPrefix(name, "_"))
	} else {
		candidates = append(candidates, "_"+name)
	}

	var (
		addr uintptr
		err  error
	)
	for _, candidate := range candidates {
		addr, err = module.ProcAddressByName(candidate)
		if err == nil {
			break
		}
	}
	if err != nil {
		return 0, fmt.Errorf("resolve export %q: %w", name, err)
	}

	return callExportFunction(addr, args...), nil
}

func (module *Module) ProcAddressByName(name string) (uintptr, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return 0, errors.New("export name cannot be empty")
	}

	module.mu.RLock()
	defer module.mu.RUnlock()

	if module.closed {
		return 0, errors.New("library is closed")
	}
	if len(module.mapping) == 0 {
		return 0, errors.New("library image is empty")
	}
	if module.symbols == nil {
		return 0, errors.New("symbol table is empty")
	}

	if addr, ok := module.symbols[name]; ok && addr != 0 {
		return addr, nil
	}
	return 0, fmt.Errorf("symbol %q not found", name)
}

func (module *Module) ProcAddressByOrdinal(ordinal uint16) (uintptr, error) {
	_ = ordinal
	return 0, errors.New("ProcAddressByOrdinal is not supported on linux; use ProcAddressByName")
}

func mapELFImage(raw []byte, f *elf.File) (mappedELF, error) {
	pageSize := uint64(unix.Getpagesize())
	if pageSize == 0 {
		return mappedELF{}, errors.New("invalid page size")
	}

	var (
		minVAddr uint64 = ^uint64(0)
		maxVAddr uint64
		progs    []*elf.Prog
	)

	for _, p := range f.Progs {
		if p.Type != elf.PT_LOAD || p.Memsz == 0 {
			continue
		}
		segStart := alignDown64(p.Vaddr, pageSize)
		segEnd := alignUp64(p.Vaddr+p.Memsz, pageSize)
		if segEnd <= segStart {
			return mappedELF{}, fmt.Errorf("invalid PT_LOAD range vaddr=%#x memsz=%#x", p.Vaddr, p.Memsz)
		}
		if segStart < minVAddr {
			minVAddr = segStart
		}
		if segEnd > maxVAddr {
			maxVAddr = segEnd
		}
		progs = append(progs, p)
	}
	if len(progs) == 0 || minVAddr == ^uint64(0) || maxVAddr <= minVAddr {
		return mappedELF{}, errors.New("ELF image has no loadable segments")
	}

	mapSize := maxVAddr - minVAddr
	if mapSize == 0 {
		return mappedELF{}, errors.New("ELF image mapping size is zero")
	}
	mapLen, err := u64ToInt(mapSize)
	if err != nil {
		return mappedELF{}, err
	}

	mapping, err := unix.Mmap(-1, 0, mapLen, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
	if err != nil {
		return mappedELF{}, fmt.Errorf("mmap ELF image: %w", err)
	}
	if len(mapping) == 0 {
		return mappedELF{}, errors.New("mmap ELF image returned empty mapping")
	}

	loadBias := uintptr(unsafe.Pointer(&mapping[0])) - uintptr(minVAddr)
	for _, p := range progs {
		if p.Filesz == 0 {
			continue
		}
		if p.Off > uint64(len(raw)) || p.Filesz > uint64(len(raw))-p.Off {
			_ = unix.Munmap(mapping)
			return mappedELF{}, fmt.Errorf("segment file range out of bounds off=%#x filesz=%#x", p.Off, p.Filesz)
		}
		dstLen, err := u64ToInt(p.Filesz)
		if err != nil {
			_ = unix.Munmap(mapping)
			return mappedELF{}, err
		}
		dst := unsafe.Slice((*byte)(unsafe.Pointer(loadBias+uintptr(p.Vaddr))), dstLen)
		src := raw[p.Off : p.Off+p.Filesz]
		copy(dst, src)
	}

	return mappedELF{
		mapping:  mapping,
		loadBias: loadBias,
		progs:    progs,
	}, nil
}

func validateELFHeaders(f *elf.File, raw []byte) error {
	machine, err := currentELFMachine()
	if err != nil {
		return err
	}
	if f.Machine != machine {
		return fmt.Errorf("foreign platform (provided: %s, expected: %s)", f.Machine, machine)
	}
	if f.Type != elf.ET_DYN {
		return fmt.Errorf("unsupported ELF file type: %s", f.Type)
	}
	if f.Data != elf.ELFDATA2LSB {
		return fmt.Errorf("unsupported ELF endianness: %s", f.Data)
	}
	if f.Class != elf.ELFCLASS32 && f.Class != elf.ELFCLASS64 {
		return fmt.Errorf("unsupported ELF class: %s", f.Class)
	}
	flags, err := linuxELFFlags(f.Class, raw)
	if err != nil {
		return err
	}
	if err := validateLinuxELFABI(f.Machine, f.Class, flags); err != nil {
		return err
	}
	return nil
}

func linuxELFFlags(class elf.Class, raw []byte) (uint32, error) {
	offset := 0
	switch class {
	case elf.ELFCLASS32:
		offset = 36
	case elf.ELFCLASS64:
		offset = 48
	default:
		return 0, fmt.Errorf("unsupported ELF class: %s", class)
	}
	if len(raw) < offset+4 {
		return 0, fmt.Errorf("truncated ELF header: need e_flags at offset %d", offset)
	}
	return binary.LittleEndian.Uint32(raw[offset : offset+4]), nil
}

func validateLinuxELFABI(machine elf.Machine, class elf.Class, flags uint32) error {
	wantClass := elf.ELFCLASS64
	if machine == elf.EM_386 || machine == elf.EM_ARM {
		wantClass = elf.ELFCLASS32
	}
	if class != wantClass {
		return fmt.Errorf("unsupported ELF class %s for %s; expected %s", class, machine, wantClass)
	}

	switch machine {
	case elf.EM_ARM:
		const (
			armEABIMask     = 0xff000000
			armEABIVersion5 = 0x05000000
			armFloatABIMask = 0x00000600
			armFloatABIHard = 0x00000400
		)
		if flags&armEABIMask != armEABIVersion5 {
			return fmt.Errorf("unsupported ARM ELF EABI flags %#x; require EABI5", flags)
		}
		if flags&armFloatABIMask != armFloatABIHard {
			return fmt.Errorf("unsupported ARM ELF floating-point ABI flags %#x; require hard-float", flags)
		}
	case elf.EM_RISCV:
		const (
			riscvFloatABIMask   = 0x00000006
			riscvFloatABIDouble = 0x00000004
			riscvRVC            = 0x00000001
			riscvRVE            = 0x00000008
			riscvTSO            = 0x00000010
			riscvKnownFlags     = riscvRVC | riscvFloatABIMask | riscvRVE | riscvTSO
		)
		if flags&riscvFloatABIMask != riscvFloatABIDouble {
			return fmt.Errorf("unsupported RISC-V ELF floating-point ABI flags %#x; require LP64D", flags)
		}
		if flags&riscvRVE != 0 {
			return fmt.Errorf("unsupported RISC-V ELF flags %#x; RV32E register ABI is invalid for riscv64", flags)
		}
		if flags&riscvTSO != 0 {
			return fmt.Errorf("unsupported RISC-V ELF flags %#x; RVTSO is not supported", flags)
		}
		if unknown := flags &^ uint32(riscvKnownFlags); unknown != 0 {
			return fmt.Errorf("unsupported RISC-V ELF flags %#x; unknown flags %#x", flags, unknown)
		}
	case elf.EM_PPC64:
		const ppc64ABIMask = 0x00000003
		if flags&ppc64ABIMask != 2 || flags&^uint32(ppc64ABIMask) != 0 {
			return fmt.Errorf("unsupported PPC64 ELF ABI flags %#x; require ELFv2", flags)
		}
	}
	return nil
}

func currentELFMachine() (elf.Machine, error) {
	switch runtime.GOARCH {
	case "386":
		return elf.EM_386, nil
	case "amd64":
		return elf.EM_X86_64, nil
	case "arm64":
		return elf.EM_AARCH64, nil
	case "arm":
		return elf.EM_ARM, nil
	case "riscv64":
		return elf.EM_RISCV, nil
	case "ppc64le":
		return elf.EM_PPC64, nil
	default:
		return 0, fmt.Errorf("unsupported linux architecture: %s", runtime.GOARCH)
	}
}

//go:build linux && !android && (386 || amd64 || arm64)

/* SPDX-License-Identifier: MIT
 *
 * ELF in-memory shared-library loader ported from sliverarmory/reflektor
 * (itself a fork of WireGuard LLC's memmod).
 */

package memmod

import (
	"debug/elf"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type procMapEntry struct {
	start  uintptr
	offset uintptr
	perms  string
	path   string
}

func resolveRuntimeAPISymbol(modules []runtimeELFModule, symbol string) (uintptr, error) {
	for _, module := range modules {
		off, err := findELFSymbolOffset(module.path, symbol)
		if err != nil || off == 0 {
			continue
		}
		return module.base + off, nil
	}
	return 0, fmt.Errorf("symbol %q not found in runtime modules", symbol)
}

// moduleBasenameMatches reports whether a /proc/self/maps basename begins with
// one of the known SONAME prefixes. Matching is anchored to the basename, not
// the full path: an agent stored as .../glibc-2.17/... must not be scored as
// libc merely because the path contains "libc".
func moduleBasenameMatches(name, prefix string) bool {
	if !strings.HasPrefix(name, prefix) {
		return false
	}
	rest := name[len(prefix):]
	if rest == "" {
		return true
	}
	switch {
	case strings.HasSuffix(prefix, "-"):
		return rest[0] >= '0' && rest[0] <= '9'
	case strings.HasSuffix(prefix, ".so"):
		return len(rest) > 1 && rest[0] == '.' && rest[1] >= '0' && rest[1] <= '9'
	case strings.Contains(prefix, "musl"):
		return rest[0] == '-' || rest[0] == '.'
	default:
		return rest[0] == '.' || rest[0] == '-' || rest[0] == '_'
	}
}

func libcPathScore(path string) int {
	name := strings.ToLower(filepath.Base(path))
	switch {
	case moduleBasenameMatches(name, "libc.so"):
		return 100
	case moduleBasenameMatches(name, "libc-"):
		return 95
	case moduleBasenameMatches(name, "ld-musl"):
		return 90
	case moduleBasenameMatches(name, "libc.musl"):
		return 90
	case moduleBasenameMatches(name, "musl"):
		return 85
	case moduleBasenameMatches(name, "ld-linux"):
		return 80
	default:
		return -1
	}
}

func readProcMaps() ([]procMapEntry, error) {
	raw, err := os.ReadFile("/proc/self/maps")
	if err != nil {
		return nil, fmt.Errorf("read /proc/self/maps: %w", err)
	}

	lines := strings.Split(string(raw), "\n")
	entries := make([]procMapEntry, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		if !strings.Contains(fields[1], "x") {
			continue
		}

		rangeParts := strings.SplitN(fields[0], "-", 2)
		if len(rangeParts) != 2 {
			continue
		}
		start, startErr := parseHexUintptr(rangeParts[0])
		offset, offsetErr := parseHexUintptr(fields[2])
		if startErr != nil || offsetErr != nil {
			continue
		}

		path := ""
		if len(fields) >= 6 {
			path = strings.Join(fields[5:], " ")
			path = strings.TrimSuffix(path, " (deleted)")
		}
		if path == "" || !strings.HasPrefix(path, "/") {
			continue
		}

		entries = append(entries, procMapEntry{
			start:  start,
			offset: offset,
			perms:  fields[1],
			path:   path,
		})
	}
	return entries, nil
}

func parseHexUintptr(s string) (uintptr, error) {
	var out uintptr
	for _, r := range s {
		out <<= 4
		switch {
		case r >= '0' && r <= '9':
			out += uintptr(r - '0')
		case r >= 'a' && r <= 'f':
			out += uintptr(r-'a') + 10
		case r >= 'A' && r <= 'F':
			out += uintptr(r-'A') + 10
		default:
			return 0, fmt.Errorf("invalid hex string %q", s)
		}
	}
	return out, nil
}

func findELFSymbolOffset(path string, symbol string) (uintptr, error) {
	f, err := elf.Open(path)
	if err != nil {
		return 0, fmt.Errorf("open elf %s: %w", path, err)
	}
	defer f.Close()

	// Only the dynamic symbol table participates in runtime symbol lookup. The
	// full symbol table can contain local and hidden definitions (glibc's own
	// __libc_dl* helpers among them) that the dynamic linker never exports.
	syms, err := f.DynamicSymbols()
	if err != nil {
		return 0, fmt.Errorf("read dynamic symbols from %s: %w", path, err)
	}
	if off, ok := matchSymbolOffset(syms, symbol); ok {
		return off, nil
	}
	return 0, fmt.Errorf("symbol %s not found in %s", symbol, path)
}

func matchSymbolOffset(symbols []elf.Symbol, want string) (uintptr, bool) {
	for _, s := range symbols {
		if s.Value == 0 || s.Section == elf.SHN_UNDEF {
			continue
		}
		bind := elf.ST_BIND(s.Info)
		if bind != elf.STB_GLOBAL && bind != elf.STB_WEAK {
			continue
		}
		if vis := elf.ST_VISIBILITY(s.Other); vis != elf.STV_DEFAULT && vis != elf.STV_PROTECTED {
			continue
		}
		// An IFUNC's st_value addresses its resolver, not the callable function.
		// Only the native dynamic loader can safely select its implementation.
		if elf.ST_TYPE(s.Info) == elf.STT_GNU_IFUNC {
			continue
		}
		if s.Name == want || strings.HasPrefix(s.Name, want+"@") {
			return uintptr(s.Value), true
		}
	}
	return 0, false
}

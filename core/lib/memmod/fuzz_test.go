//go:build linux

package memmod

import (
	"bytes"
	"debug/elf"
	"testing"

	"golang.org/x/sys/unix"
)

// FuzzLoadELF fuzzes the ELF parser, segment mapper, dynamic initializer
// parser, and symbol table builder on arbitrary bytes without jumping into
// untrusted DT_INIT machine code.
func FuzzLoadELF(f *testing.F) {
	// Minimal ELF64 header seed + corrupted variants.
	hdr := make([]byte, 64)
	copy(hdr, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0})
	f.Add(hdr)
	f.Add([]byte{0x7f, 'E', 'L', 'F', 1, 1, 1})
	f.Add([]byte("not-an-elf"))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 2<<20 {
			return
		}
		ef, err := elf.NewFile(bytes.NewReader(data))
		if err != nil {
			return
		}
		defer ef.Close()

		_ = relocationSections(ef)
		_ = collectNeededLibraries(ef)
		info, _ := parseDynamicInitInfo(ef)

		mapped, err := mapELFImage(data, ef)
		if err != nil {
			return
		}
		defer func() {
			if len(mapped.mapping) > 0 {
				_ = unix.Munmap(mapped.mapping)
			}
		}()

		_, _ = collectELFInitializers(mapped, ef.Class, info)
		_ = buildExportedSymbolTable(ef, mapped.loadBias)
	})
}

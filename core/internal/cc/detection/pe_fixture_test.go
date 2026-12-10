package detection

import (
	"encoding/binary"
	"unicode/utf16"
)

// testPEImage returns a minimal but structurally valid PE32+ image. Tests use
// it instead of a bare MZ prefix so the host PE preflight sees real headers,
// sections, and an executable entry point.
func testPEImage(variant byte) []byte {
	data := make([]byte, 0x10400)
	copy(data[0:], "MZ")
	binary.LittleEndian.PutUint32(data[0x3c:], 0x40)
	copy(data[0x40:], "PE\x00\x00")
	coff := 0x44
	binary.LittleEndian.PutUint16(data[coff:], 0x8664)  // AMD64
	binary.LittleEndian.PutUint16(data[coff+2:], 1)     // sections
	binary.LittleEndian.PutUint16(data[coff+16:], 0xf0) // optional header size
	binary.LittleEndian.PutUint16(data[coff+18:], 0x22) // executable, large address aware

	opt := 0x58
	binary.LittleEndian.PutUint16(data[opt:], 0x20b) // PE32+
	binary.LittleEndian.PutUint32(data[opt+16:], 0x1000)
	binary.LittleEndian.PutUint64(data[opt+24:], 0x140000000)
	binary.LittleEndian.PutUint32(data[opt+32:], 0x1000)  // SectionAlignment
	binary.LittleEndian.PutUint32(data[opt+36:], 0x200)   // FileAlignment
	binary.LittleEndian.PutUint16(data[opt+40:], 6)       // OS version
	binary.LittleEndian.PutUint16(data[opt+48:], 6)       // subsystem version
	binary.LittleEndian.PutUint32(data[opt+56:], 0x11000) // SizeOfImage
	binary.LittleEndian.PutUint32(data[opt+60:], 0x400)   // SizeOfHeaders
	binary.LittleEndian.PutUint16(data[opt+68:], 3)       // console
	binary.LittleEndian.PutUint64(data[opt+72:], 0x100000)
	binary.LittleEndian.PutUint64(data[opt+80:], 0x1000)
	binary.LittleEndian.PutUint64(data[opt+88:], 0x100000)
	binary.LittleEndian.PutUint64(data[opt+96:], 0x1000)
	binary.LittleEndian.PutUint32(data[opt+108:], 16)

	sec := opt + 0xf0
	copy(data[sec:], ".text")
	binary.LittleEndian.PutUint32(data[sec+8:], 0x100)   // VirtualSize
	binary.LittleEndian.PutUint32(data[sec+12:], 0x1000) // VirtualAddress
	binary.LittleEndian.PutUint32(data[sec+16:], 0x200)  // SizeOfRawData
	binary.LittleEndian.PutUint32(data[sec+20:], 0x400)  // PointerToRawData
	binary.LittleEndian.PutUint32(data[sec+36:], 0x60000020)
	data[len(data)-1] = variant
	sum, _ := peChecksum(data)
	binary.LittleEndian.PutUint32(data[opt+64:], sum)
	return data
}

// testVersionTree builds a VS_VERSIONINFO tree with the identity strings the
// carrier preflight requires.
func testVersionTree(company, product, version string) []byte {
	fixed := make([]byte, 52)
	strings := make([]byte, 0, 512)
	for _, item := range []struct{ key, value string }{
		{"CompanyName", company},
		{"ProductName", product},
		{"FileVersion", version},
	} {
		if item.value == "" {
			continue
		}
		strings = append(strings, versionNode(item.key, 1, testUTF16(item.value), nil)...)
		for len(strings)%4 != 0 {
			strings = append(strings, 0)
		}
	}
	return versionNode("VS_VERSION_INFO", 0, fixed,
		versionNode("StringFileInfo", 1, nil,
			versionNode("040904B0", 1, nil, strings)))
}

func testUTF16(value string) []byte {
	out := make([]byte, 0, len(value)*2)
	for _, unit := range utf16.Encode([]rune(value)) {
		out = append(out, byte(unit), byte(unit>>8))
	}
	return out
}

const testCarrierManifest = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><assemblyIdentity type="win32" name="Microsoft.Windows.Setup" version="1.0.0.0" processorArchitecture="amd64"/><trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges><requestedExecutionLevel level="asInvoker" uiAccess="false"/></requestedPrivileges></security></trustInfo></assembly>`

// testResourceSection lays out a minimal RT_VERSION/RT_MANIFEST resource tree
// whose data RVAs start at the .rsrc section RVA 0x2000.
func testResourceSection(version, manifest []byte) []byte {
	const (
		root = 0x00
		t16  = 0x20
		t24  = 0x38
		l16  = 0x50
		l24  = 0x68
		d16  = 0x80
		d24  = 0x90
		data = 0xA0
		va   = 0x2000
	)
	blob := make([]byte, data+len(version)+len(manifest))
	putDir := func(off int, entries [][2]uint32) {
		binary.LittleEndian.PutUint16(blob[off+14:], uint16(len(entries)))
		for i, entry := range entries {
			binary.LittleEndian.PutUint32(blob[off+16+i*8:], entry[0])
			binary.LittleEndian.PutUint32(blob[off+16+i*8+4:], entry[1])
		}
	}
	putDir(root, [][2]uint32{{16, 0x80000000 | t16}, {24, 0x80000000 | t24}})
	putDir(t16, [][2]uint32{{1, 0x80000000 | l16}})
	putDir(t24, [][2]uint32{{1, 0x80000000 | l24}})
	putDir(l16, [][2]uint32{{1033, d16}})
	putDir(l24, [][2]uint32{{1033, d24}})
	binary.LittleEndian.PutUint32(blob[d16:], va+data)
	binary.LittleEndian.PutUint32(blob[d16+4:], uint32(len(version)))
	binary.LittleEndian.PutUint32(blob[d24:], va+data+uint32(len(version)))
	binary.LittleEndian.PutUint32(blob[d24+4:], uint32(len(manifest)))
	copy(blob[data:], version)
	copy(blob[data+len(version):], manifest)
	return blob
}

// testPECarrierImage wraps a resource blob in a structurally valid PE32+ with
// a real COFF timestamp and a recomputed checksum.
func testPECarrierImage(version, manifest []byte) []byte {
	data := testPEImage(0)
	resources := testResourceSection(version, manifest)
	const rawPtr = 0x600
	const rawSize = 0x1000
	if need := rawPtr + rawSize; len(data) < need {
		data = append(data, make([]byte, need-len(data))...)
	}
	copy(data[rawPtr:], resources)
	coff := 0x44
	binary.LittleEndian.PutUint16(data[coff+2:], 2)
	binary.LittleEndian.PutUint32(data[coff+4:], 0x6553F100)
	opt := 0x58
	sec := opt + 0xf0
	rsrc := sec + 40
	copy(data[rsrc:], ".rsrc")
	binary.LittleEndian.PutUint32(data[rsrc+8:], uint32(len(resources)))
	binary.LittleEndian.PutUint32(data[rsrc+12:], 0x2000)
	binary.LittleEndian.PutUint32(data[rsrc+16:], rawSize)
	binary.LittleEndian.PutUint32(data[rsrc+20:], rawPtr)
	binary.LittleEndian.PutUint32(data[rsrc+36:], 0x40000040)
	binary.LittleEndian.PutUint32(data[opt+56:], 0x3000)
	binary.LittleEndian.PutUint32(data[opt+112+16:], 0x2000)
	binary.LittleEndian.PutUint32(data[opt+112+20:], uint32(len(resources)))
	sum, _ := peChecksum(data)
	binary.LittleEndian.PutUint32(data[opt+64:], sum)
	return data
}

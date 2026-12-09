package detection

import "encoding/binary"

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

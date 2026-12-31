package coffloader

import (
	"encoding/binary"
	"testing"
)

func FuzzPackLinuxArgs(f *testing.F) {
	f.Add("z:hello", "i:42", "s:-7", "b:deadbeef")
	f.Add("Z:wide-text", "i:0", "s:32767", "b:AA==")
	f.Add("", ":", "x:unknown", "i:notanint")

	f.Fuzz(func(t *testing.T, a1, a2, a3, a4 string) {
		args := []string{a1, a2, a3, a4}
		packed, err := PackLinuxArgs(args)
		if err == nil {
			// Packed BOF buffer starts with a 4-byte LE total length matching len-4.
			if len(packed) < 4 {
				t.Fatalf("PackLinuxArgs returned short buffer: %d bytes", len(packed))
			}
			bodyLen := binary.LittleEndian.Uint32(packed[:4])
			if int(bodyLen) != len(packed)-4 {
				t.Fatalf("PackLinuxArgs header=%d, actual body=%d", bodyLen, len(packed)-4)
			}
		}

		_, _ = PackCoffArgs([]CoffArg{
			{WireType: "z", Value: a1},
			{WireType: "Z", Value: a2},
			{WireType: "i", Value: a3},
			{WireType: "b", Value: a4},
		})
	})
}

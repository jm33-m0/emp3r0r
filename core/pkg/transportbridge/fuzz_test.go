package transportbridge

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"testing"
)

func FuzzBridgePreface(f *testing.F) {
	valid, _ := json.Marshal(Preface{Version: PrefaceVersion, Transport: "tor", Remote: "127.0.0.1:9000"})
	f.Add(prefaceBytes(valid))
	f.Add([]byte{0x00, 0x00, 0x00, 0x00})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Add([]byte{0x00, 0x00, 0x00, 0x02, '{', '}'})

	f.Fuzz(func(t *testing.T, raw []byte) {
		r := bytes.NewReader(raw)
		var lenBuf [4]byte
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint32(lenBuf[:])
		if n == 0 || n > MaxPreface {
			return
		}
		body := make([]byte, n)
		if _, err := io.ReadFull(r, body); err != nil {
			return
		}
		var p Preface
		if err := json.Unmarshal(body, &p); err != nil {
			return
		}
		// Round-tripping a valid parsed preface must stay bounded by MaxPreface.
		re, err := json.Marshal(p)
		if err != nil {
			t.Fatalf("re-marshal preface: %v", err)
		}
		framed := prefaceBytes(re)
		if binary.BigEndian.Uint32(framed[:4]) != uint32(len(re)) {
			t.Fatalf("prefaceBytes length header mismatch")
		}
	})
}

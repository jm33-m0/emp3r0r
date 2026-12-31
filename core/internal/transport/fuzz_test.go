package transport

import (
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
)

func FuzzAuthAndSMBAddr(f *testing.F) {
	f.Add([]byte{0xa0}, "10.0.0.1:445", "secret", "salt")
	f.Add([]byte{0xff, 0x00, 0x01}, "[::1]:445", "", "")
	f.Add([]byte{}, "host.local", "pw", "s")

	f.Fuzz(func(t *testing.T, raw []byte, addr, pass, salt string) {
		var auth def.MsgAuth
		if err := cbor.Unmarshal(raw, &auth); err == nil {
			_ = VerifyMsgAuth(&auth)
			_ = CanonicalAuthString(auth.AgentUUID, auth.Timestamp, auth.Nonce, auth.Route)
		}
		_, port := parseSMBAddr(addr)
		_ = smbPipeBase(pass, salt, port)
	})
}

func FuzzMalleableConfig(f *testing.F) {
	f.Add("/api/v1", "Cookie", "sid=%s", "Cookie", "init=1", "Cookie", "close=1")
	f.Add("", "", "", "", "", "", "")
	f.Add("///\x00\r\n", "X-Bad\r\n", "%s%s%d", "H", "V", "H2", "V2")

	f.Fuzz(func(t *testing.T, path, sh, sv, ih, iv, ch, cv string) {
		cfg := def.MalleableHTTPConfig{
			C2Path:        path,
			SessionHeader: sh,
			SessionValue:  sv,
			InitHeader:    ih,
			InitValue:     iv,
			CloseHeader:   ch,
			CloseValue:    cv,
		}
		norm := NormalizeMalleableHTTPConfig(cfg)
		if !isCompleteMalleableConfig(norm) {
			t.Fatalf("NormalizeMalleableHTTPConfig returned incomplete config: %+v", norm)
		}
	})
}

package def

import (
	"encoding/json"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func FuzzDecodeWireAndManifest(f *testing.F) {
	f.Add([]byte(`{"name":"test","platform":"Linux","agent_config":{"type":"starlark","files":["run.star"]}}`))
	f.Add([]byte(`[{"name":"suite","is_local":true,"build":"make"}]`))
	f.Add([]byte{0xa2, 0x63, 't', 'a', 'g', 0x61, 'x'})
	f.Add([]byte{0xff, 0xfe, 0x00, 0x01})

	f.Fuzz(func(t *testing.T, data []byte) {
		var msg MsgTunData
		_ = cbor.Unmarshal(data, &msg)

		var opMsg OperatorMsg
		_ = cbor.Unmarshal(data, &opMsg)

		var auth MsgAuth
		_ = cbor.Unmarshal(data, &auth)

		var op Operation
		_ = cbor.Unmarshal(data, &op)

		var cfg Config
		_ = cbor.Unmarshal(data, &cfg)

		var mod ModuleConfig
		_ = json.Unmarshal(data, &mod)

		var mods []ModuleConfig
		_ = json.Unmarshal(data, &mods)
	})
}

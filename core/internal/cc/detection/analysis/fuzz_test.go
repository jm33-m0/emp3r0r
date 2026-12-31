package analysis

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

func FuzzValidatePE(f *testing.F) {
	mz := make([]byte, 128)
	mz[0], mz[1] = 'M', 'Z'
	mz[0x3c] = 0x40
	copy(mz[0x40:], "PE\x00\x00")
	f.Add(mz)
	f.Add([]byte("MZ"))
	f.Add([]byte{})

	dir := f.TempDir()
	path := filepath.Join(dir, "sample.pe")
	policy := PEValidationPolicy{
		RequireTimestamp:   true,
		RequireChecksum:    true,
		RequireResources:   true,
		RequireVersionInfo: true,
		RequireManifest:    true,
		MaxBase64Run:       4096,
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			return
		}
		v, _ := ValidatePEWithPolicy(path, policy)
		_ = v.Fatal()
		_ = v.Findings()
		_ = v.String()
	})
}

func FuzzParseSandboxResults(f *testing.F) {
	f.Add([]byte(`{"yara":{"matches":[{"rule":"TestRule","severity":"high"}]},"checkplz":{"threat":"Trojan:Win32/Test"}}`))
	f.Add([]byte(`{"moneta":{"findings":[{"type":"Abnormal private executable memory","address":"0x1000","size":"0x2000"}]}}`))
	f.Add([]byte(`{"profiles":{"elastic":{"blocked_by_av":true,"risk_score":0.95}}}`))
	f.Add([]byte(`not json`))

	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 256<<10 {
			return
		}
		msg := json.RawMessage(raw)
		_ = parseStatic(msg)
		_ = parseCheckPlz(msg)
		_ = parseInfo(msg)
		_ = parseDynamicResults(msg)
		_ = parseEDRResults("elastic", msg)
		_ = parseGeneric(msg, model.StageStatic)
		_ = parseGeneric(msg, model.StageDynamic)
	})
}

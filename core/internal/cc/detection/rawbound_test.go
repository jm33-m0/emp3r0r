package detection

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestTrimRawKeepsAnalyzerFindings pins the cycle 20 failure: a dynamic result
// over the persistence bound was replaced with a note, so every analyzer
// finding of that cycle disappeared from the feedback.
func TestTrimRawKeepsAnalyzerFindings(t *testing.T) {
	padding := strings.Repeat("e", 4096)
	noise := make([]any, 2000)
	for i := range noise {
		noise[i] = map[string]any{
			"timestamp": "2026-12-08T00:00:00Z",
			"provider":  "Microsoft-Windows-Kernel-Memory",
			"message":   padding,
			"data":      map[string]any{"raw": padding},
		}
	}
	raw, err := json.Marshal(map[string]any{
		"moneta": map[string]any{"findings": map[string]any{
			"memory_regions": []any{map[string]any{
				"base":        "0x1c910000",
				"size":        0x65000,
				"state":       "MEM_PRIVATE",
				"description": "modified code",
			}},
		}},
		"hsb":    map[string]any{"findings": map[string]any{"findings": []any{}}},
		"rededr": map[string]any{"events": noise},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) <= maxStageResultBytes {
		t.Fatalf("fixture is %d bytes, want over the %d bound", len(raw), maxStageResultBytes)
	}

	trimmed := trimRaw(raw)
	if len(trimmed) > maxStageResultBytes {
		t.Fatalf("trimmed result is %d bytes, still over the bound", len(trimmed))
	}
	findings := parseDynamicResults(trimmed)
	found := false
	for _, finding := range findings {
		if finding.Rule == "moneta/modified-code" && finding.RegionSize == 0x65000 &&
			finding.RegionBase == "1c910000" {
			found = true
		}
	}
	if !found {
		t.Fatalf("trimRaw dropped the analyzer findings: %+v", findings)
	}
}

// TestTrimRawLeavesSmallResultsAlone keeps the bound from touching a result
// that already fits.
func TestTrimRawLeavesSmallResultsAlone(t *testing.T) {
	raw := json.RawMessage(`{"moneta":{"findings":{"findings":[]}}}`)
	if got := trimRaw(raw); string(got) != string(raw) {
		t.Fatalf("small result was rewritten: %s", got)
	}
}

// TestTrimRawNotesUnparseable keeps the note for a document that cannot be
// decoded, so a pathological result still cannot be persisted whole.
func TestTrimRawNotesUnparseable(t *testing.T) {
	raw := make([]byte, maxStageResultBytes+1)
	for i := range raw {
		raw[i] = 'x'
	}
	trimmed := trimRaw(raw)
	if len(trimmed) > 1024 {
		t.Fatalf("unparseable result was persisted: %d bytes", len(trimmed))
	}
	var note map[string]any
	if err := json.Unmarshal(trimmed, &note); err != nil {
		t.Fatalf("note is not JSON: %v", err)
	}
	if note["truncated"] != true || int(note["original_bytes"].(float64)) != len(raw) {
		t.Fatalf("note = %v", note)
	}
}

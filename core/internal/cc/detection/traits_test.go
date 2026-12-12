package detection

import (
	"math"
	"testing"
)

func TestCandidateDesignKeySensitivity(t *testing.T) {
	base := candidateDesignKey("tree-a", map[string]string{"format": "exe"}, map[string]string{"link_options": "+optimize"}, "windows_dll", "sha256:abc", "00112233")
	if again := candidateDesignKey("tree-a", map[string]string{"format": "exe"}, map[string]string{"link_options": "+optimize"}, "windows_dll", "sha256:abc", "00112233"); again != base {
		t.Fatalf("identical inputs produced different keys: %s vs %s", base, again)
	}
	cases := map[string]string{
		"tree":      candidateDesignKey("tree-b", map[string]string{"format": "exe"}, map[string]string{"link_options": "+optimize"}, "windows_dll", "sha256:abc", "00112233"),
		"build opt": candidateDesignKey("tree-a", map[string]string{"format": "dll"}, map[string]string{"link_options": "+optimize"}, "windows_dll", "sha256:abc", "00112233"),
		"prod opt":  candidateDesignKey("tree-a", map[string]string{"format": "exe"}, map[string]string{"link_options": "+disco"}, "windows_dll", "sha256:abc", "00112233"),
		"agent":     candidateDesignKey("tree-a", map[string]string{"format": "exe"}, map[string]string{"link_options": "+optimize"}, "windows_exe", "sha256:abc", "00112233"),
		"shellcode": candidateDesignKey("tree-a", map[string]string{"format": "exe"}, map[string]string{"link_options": "+optimize"}, "windows_dll", "sha256:def", "00112233"),
		"pack key":  candidateDesignKey("tree-a", map[string]string{"format": "exe"}, map[string]string{"link_options": "+optimize"}, "windows_dll", "sha256:abc", "44556677"),
	}
	for name, key := range cases {
		if key == base {
			t.Fatalf("%s change did not change the design key", name)
		}
	}
}

func TestSummarizeReplicates(t *testing.T) {
	odd := summarizeReplicates([]float64{0.9, 0.5, 0.7})
	if odd.N != 3 || odd.Median != 0.7 || odd.Min != 0.5 || odd.Max != 0.9 {
		t.Fatalf("odd summary = %+v", odd)
	}
	even := summarizeReplicates([]float64{0.8, 0.6})
	if even.N != 2 || math.Abs(even.Median-0.7) > 1e-9 {
		t.Fatalf("even summary = %+v", even)
	}
	if empty := summarizeReplicates(nil); empty.N != 0 || empty.Median != 0 {
		t.Fatalf("empty summary = %+v", empty)
	}
}

func TestSelectScoreModelDoesNotMixModels(t *testing.T) {
	model, scores, dropped := selectScoreModel(map[string][]float64{
		scoreModelFindingsDetection: {1.5},
		"endpointpe-v4-model":       {0.8143},
	}, []string{scoreModelFindingsDetection, "endpointpe-v4-model"})
	if model != "endpointpe-v4-model" || len(scores) != 1 || scores[0] != 0.8143 || dropped != 1 {
		t.Fatalf("selected (%q, %v, dropped=%d), want the endpoint model only", model, scores, dropped)
	}
	if model, scores, dropped := selectScoreModel(nil, nil); model != "" || scores != nil || dropped != 0 {
		t.Fatalf("empty selection = (%q, %v, dropped=%d)", model, scores, dropped)
	}
}

func TestAcceptanceBand(t *testing.T) {
	if band := acceptanceBand(0, 2); band != TraitNoiseFloor {
		t.Fatalf("band with no spread = %v, want floor %v", band, TraitNoiseFloor)
	}
	wide := acceptanceBand(0.1, 2)
	if wide <= TraitNoiseFloor || math.Abs(wide-0.1414) > 0.001 {
		t.Fatalf("band with sigma 0.1 and k=2 = %v", wide)
	}
	if narrower := acceptanceBand(0.1, 8); narrower >= wide {
		t.Fatalf("band did not shrink with more replicates: %v vs %v", narrower, wide)
	}
}

func TestClassifyCandidate(t *testing.T) {
	const band = 0.03
	cases := []struct {
		name      string
		champion  float64
		candidate float64
		newHigh   bool
		want      CandidateVerdict
	}{
		{"new high rejects even on a lower score", 0.9, 0.1, true, CandidateVerdictRejected},
		{"clear improvement", 0.84, 0.76, false, CandidateVerdictAccepted},
		{"clear regression", 0.76, 0.95, false, CandidateVerdictRejected},
		{"inside the band is neutral", 0.84, 0.845, false, CandidateVerdictNeutral},
		{"exactly at the band is neutral", 0.84, 0.81, false, CandidateVerdictNeutral},
		{"just past the band is accepted", 0.84, 0.809, false, CandidateVerdictAccepted},
	}
	for _, tc := range cases {
		if got := classifyCandidate(tc.champion, tc.candidate, band, tc.newHigh); got != tc.want {
			t.Errorf("%s: classifyCandidate(%v, %v) = %s, want %s", tc.name, tc.champion, tc.candidate, got, tc.want)
		}
	}
}

func TestValidateTraitSet(t *testing.T) {
	if err := validateTraitSet([]string{"a", "b", "c", "d"}); err != nil {
		t.Fatalf("four traits rejected: %v", err)
	}
	for name, set := range map[string][]string{
		"empty":      nil,
		"too many":   {"a", "b", "c", "d", "e"},
		"duplicate":  {"a", "A"},
		"blank name": {"a", " "},
	} {
		if err := validateTraitSet(set); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestTraitSetKeyIsOrderInsensitive(t *testing.T) {
	if traitSetKey([]string{"Stock Headers", "rsrc"}) != traitSetKey([]string{"rsrc", "stock headers"}) {
		t.Fatal("trait set key depends on order or case")
	}
	if traitSetKey([]string{"a", "b"}) == traitSetKey([]string{"a"}) {
		t.Fatal("different trait sets share a key")
	}
}

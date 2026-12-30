package workspace

import (
	"math"
	"strings"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/knowledge"
)

func TestSignatureLocateMatchesYARAStrings(t *testing.T) {
	query := `rule Test {
 strings:
  $a = "malware"
  $b = { 4D 5A }
 condition:
  all of them
}`
	patterns, condition := parseYARAPatterns(query)
	if len(patterns) != 2 {
		t.Fatalf("patterns = %+v", patterns)
	}
	hit := scanYARARule(knowledge.RuleHit{RuleID: "yara:test", Name: "Test"}, patterns, condition, []byte("xxmalwareyyMZzz"), 0, 100)
	if !hit.Matched || hit.FirstOffset != 2 || hit.LastEnd != 13 {
		t.Fatalf("hit = %+v", hit)
	}
	if hit.RegionHex == "" {
		t.Fatal("no region preview")
	}
}

func TestSignatureLocateHonorsRange(t *testing.T) {
	query := `rule Test { strings: $a = "malware" condition: any of them }`
	patterns, condition := parseYARAPatterns(query)
	data := []byte("xxmalwareyyMZzz")
	if hit := scanYARARule(knowledge.RuleHit{RuleID: "yara:test"}, patterns, condition, data, 0, 2); hit.Matched {
		t.Fatalf("range before the string matched: %+v", hit)
	}
	if hit := scanYARARule(knowledge.RuleHit{RuleID: "yara:test"}, patterns, condition, data, 2, 9); !hit.Matched {
		t.Fatalf("range covering the string did not match: %+v", hit)
	}
	if !strings.Contains(knowledge.FTSQuery("CryptoWall"), "cryptowall") {
		t.Fatal("FTS query lost the rule token")
	}
}

func TestSignatureLocateWildcardHex(t *testing.T) {
	patterns, condition := parseYARAPatterns(`rule W { strings: $a = { 4D 5A ?? 00 } condition: any of them }`)
	if len(patterns) != 1 || patterns[0].Mask == nil {
		t.Fatalf("patterns = %+v", patterns)
	}
	hit := scanYARARule(knowledge.RuleHit{RuleID: "yara:wild"}, patterns, condition, []byte("xxMZ\x90\x00yy"), 0, 100)
	if !hit.Matched || hit.FirstOffset != 2 {
		t.Fatalf("hit = %+v", hit)
	}
}

func TestSplitSignatureRange(t *testing.T) {
	ranges := splitSignatureRange(0, 100, 4)
	if len(ranges) != 4 || ranges[0][0] != 0 || ranges[3][1] != 100 {
		t.Fatalf("ranges = %+v", ranges)
	}
	if got := splitSignatureRange(10, 19, 8); len(got) == 0 || got[0][0] != 10 || got[len(got)-1][1] != 19 {
		t.Fatalf("short ranges = %+v", got)
	}
}

func TestSignatureLocateMatchAtOffsetZero(t *testing.T) {
	patterns, condition := parseYARAPatterns(`rule Z { strings: $a = "MZ" condition: any of them }`)
	hit := scanYARARule(knowledge.RuleHit{RuleID: "yara:zero"}, patterns, condition, []byte("MZpayload"), 0, 100)
	if !hit.Matched || hit.FirstOffset != 0 || len(hit.Patterns) != 1 || hit.Patterns[0].Offset != 0 {
		t.Fatalf("hit = %+v", hit)
	}
	if hit.RegionHex == "" {
		t.Fatal("match at offset 0 omitted its region preview")
	}
}

func TestSignatureLocateRangeAfterEarlierMatches(t *testing.T) {
	// Ten matches before the requested range exceed the old whole-file limit
	// of eight, which made the range scan return nothing.
	data := []byte(strings.Repeat("AB", 10) + "xxAByy")
	patterns, condition := parseYARAPatterns(`rule R { strings: $a = "AB" condition: any of them }`)
	hit := scanYARARule(knowledge.RuleHit{RuleID: "yara:range"}, patterns, condition, data, 22, 24)
	if !hit.Matched || len(hit.Patterns) != 1 || hit.Patterns[0].Offset != 22 {
		t.Fatalf("range after earlier matches = %+v", hit)
	}
}

func TestSignatureLocateRegexLength(t *testing.T) {
	patterns, condition := parseYARAPatterns(`rule Regex { strings: $a = /malware/ condition: any of them }`)
	hit := scanYARARule(knowledge.RuleHit{RuleID: "yara:regex"}, patterns, condition, []byte("xxmalwareyy"), 0, 100)
	if !hit.Matched || hit.FirstOffset != 2 || hit.LastEnd != 9 || len(hit.Patterns) != 1 || hit.Patterns[0].Length != 7 {
		t.Fatalf("regex hit = %+v", hit)
	}
}

func TestSignatureRangeDoesNotOverflow(t *testing.T) {
	start, end := signatureRange(10, math.MaxInt64, 100)
	if start != 10 || end != 100 {
		t.Fatalf("range = %d:%d, want 10:100", start, end)
	}
	start, end = signatureRange(0, math.MaxInt64, math.MaxInt64)
	if start != 0 || end != math.MaxInt64 {
		t.Fatalf("full range = %d:%d", start, end)
	}
}

package detection

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"
)

func versionNode(key string, typ uint16, value, children []byte) []byte {
	b := make([]byte, 6)
	if typ == 1 {
		// Text values are counted in UTF-16 code units.
		binary.LittleEndian.PutUint16(b[2:], uint16(len(value)/2))
	} else {
		binary.LittleEndian.PutUint16(b[2:], uint16(len(value)))
	}
	binary.LittleEndian.PutUint16(b[4:], typ)
	for _, unit := range utf16.Encode([]rune(key)) {
		b = append(b, byte(unit), byte(unit>>8))
	}
	b = append(b, 0, 0)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	b = append(b, value...)
	b = append(b, children...)
	binary.LittleEndian.PutUint16(b, uint16(len(b)))
	return b
}

func TestValidateVersionInfoRejectsMissingChildKeys(t *testing.T) {
	fixed := make([]byte, 52)
	valid := versionNode("VS_VERSION_INFO", 0, fixed,
		versionNode("StringFileInfo", 1, nil, nil))
	var v PEValidation
	validateVersionInfo(valid, &v)
	if v.Fatal() {
		t.Fatalf("valid minimal version tree rejected: %s", v.String())
	}

	malformed := versionNode("VS_VERSION_INFO", 0, fixed,
		versionNode("Bad", 1, nil, nil))
	v = PEValidation{}
	validateVersionInfo(malformed, &v)
	if !v.Fatal() {
		t.Fatalf("malformed child key was accepted: %s", v.String())
	}
}

func TestPEValidationFindingsSkipFatal(t *testing.T) {
	v := PEValidation{Issues: []PEIssue{
		{Code: "pe/timestamp", Severity: "high", Detail: "zero timestamp"},
		{Code: "pe/resource", Severity: "critical", Detail: "broken tree", Fatal: true},
	}}
	findings := v.Findings()
	if len(findings) != 1 || findings[0].Rule != "pe/timestamp" || findings[0].Stage != StageStatic {
		t.Fatalf("findings = %+v", findings)
	}
}

func TestValidateRealPEFixture(t *testing.T) {
	path := filepath.Join("..", "..", "..", "vendor", "github.com", "sagernet", "sing-tun", "internal", "wintun", "amd64", "wintun.dll")
	if _, err := os.Stat(path); err != nil {
		t.Skip("wintun fixture is not vendored")
	}
	v, err := ValidatePE(path)
	if err != nil {
		t.Fatal(err)
	}
	if v.Fatal() {
		t.Fatalf("valid signed vendor DLL rejected: %s", v.String())
	}
}

func TestPEPromptOnlyForWindows(t *testing.T) {
	e := &evolver{cfg: EvolveConfig{Platform: platformWindows, Stages: []string{"edr"}}}
	if !strings.Contains(e.systemPrompt(rolePlanner), "PE soundness") {
		t.Fatal("Windows planner prompt omitted the PE soundness preflight")
	}
	e.cfg.Platform = platformLinux
	if strings.Contains(e.systemPrompt(rolePlanner), "PE soundness") {
		t.Fatal("Linux planner prompt included the Windows PE preflight")
	}
}

func TestVersionInfoSkipsPaddedSiblings(t *testing.T) {
	fixed := make([]byte, 52)
	first := versionNode("CompanyName", 1, []byte{'A', 0}, nil)
	children := append([]byte{}, first...)
	for len(children)%4 != 0 {
		children = append(children, 0)
	}
	bad := make([]byte, 6)
	binary.LittleEndian.PutUint16(bad, 100) // length exceeds the parent
	children = append(children, bad...)
	tree := versionNode("VS_VERSION_INFO", 0, fixed,
		versionNode("StringFileInfo", 1, nil,
			versionNode("040904B0", 1, nil, children)))
	var v PEValidation
	validateVersionInfo(tree, &v)
	if !v.Fatal() {
		t.Fatalf("malformed sibling after alignment padding was accepted: %s", v.String())
	}
}

func TestVersionInfoAllowsEmptyTypeZeroContainers(t *testing.T) {
	fixed := make([]byte, 52)
	tree := versionNode("VS_VERSION_INFO", 0, fixed,
		versionNode("StringFileInfo", 0, nil,
			versionNode("040904B0", 0, nil, nil)))
	var v PEValidation
	validateVersionInfo(tree, &v)
	if v.Fatal() {
		t.Fatalf("empty type-zero containers were rejected: %s", v.String())
	}

	nonEmpty := versionNode("VS_VERSION_INFO", 0, fixed,
		versionNode("StringFileInfo", 0, []byte("x"), nil))
	v = PEValidation{}
	validateVersionInfo(nonEmpty, &v)
	if !v.Fatal() {
		t.Fatalf("non-empty type-zero container was accepted: %s", v.String())
	}
}

func TestVersionInfoRejectsDeepNesting(t *testing.T) {
	var v PEValidation
	parseVersionBlock(make([]byte, 6), 0, 6, 9, "", &v)
	if !v.Fatal() {
		t.Fatal("deep VS_VERSIONINFO nesting was accepted")
	}
}

func TestValidatePEBoundedRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "oversized.exe")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxSignatureArtifact + 1); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidatePE(path); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("oversized PE error = %v, want a size-limit error", err)
	}
}

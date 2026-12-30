package analysis

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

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

// testVersionTree builds a VS_VERSIONINFO tree with the identity strings the
// carrier preflight requires.
func testVersionTree(company, product, version string) []byte {
	fixed := make([]byte, 52)
	strings := make([]byte, 0, 512)
	for _, item := range []struct{ key, value string }{
		{"CompanyName", company},
		{"ProductName", product},
		{"FileVersion", version},
	} {
		if item.value == "" {
			continue
		}
		strings = append(strings, versionNode(item.key, 1, testUTF16(item.value), nil)...)
		for len(strings)%4 != 0 {
			strings = append(strings, 0)
		}
	}
	return versionNode("VS_VERSION_INFO", 0, fixed,
		versionNode("StringFileInfo", 1, nil,
			versionNode("040904B0", 1, nil, strings)))
}

func testUTF16(value string) []byte {
	out := make([]byte, 0, len(value)*2)
	for _, unit := range utf16.Encode([]rune(value)) {
		out = append(out, byte(unit), byte(unit>>8))
	}
	return out
}

const testCarrierManifest = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><assemblyIdentity type="win32" name="Microsoft.Windows.Setup" version="1.0.0.0" processorArchitecture="amd64"/><trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges><requestedExecutionLevel level="asInvoker" uiAccess="false"/></requestedPrivileges></security></trustInfo></assembly>`

// testResourceSection lays out a minimal RT_VERSION/RT_MANIFEST resource tree
// whose data RVAs start at the .rsrc section RVA 0x2000.
func testResourceSection(version, manifest []byte) []byte {
	const (
		root = 0x00
		t16  = 0x20
		t24  = 0x38
		l16  = 0x50
		l24  = 0x68
		d16  = 0x80
		d24  = 0x90
		data = 0xA0
		va   = 0x2000
	)
	blob := make([]byte, data+len(version)+len(manifest))
	putDir := func(off int, entries [][2]uint32) {
		binary.LittleEndian.PutUint16(blob[off+14:], uint16(len(entries)))
		for i, entry := range entries {
			binary.LittleEndian.PutUint32(blob[off+16+i*8:], entry[0])
			binary.LittleEndian.PutUint32(blob[off+16+i*8+4:], entry[1])
		}
	}
	putDir(root, [][2]uint32{{16, 0x80000000 | t16}, {24, 0x80000000 | t24}})
	putDir(t16, [][2]uint32{{1, 0x80000000 | l16}})
	putDir(t24, [][2]uint32{{1, 0x80000000 | l24}})
	putDir(l16, [][2]uint32{{1033, d16}})
	putDir(l24, [][2]uint32{{1033, d24}})
	binary.LittleEndian.PutUint32(blob[d16:], va+data)
	binary.LittleEndian.PutUint32(blob[d16+4:], uint32(len(version)))
	binary.LittleEndian.PutUint32(blob[d24:], va+data+uint32(len(version)))
	binary.LittleEndian.PutUint32(blob[d24+4:], uint32(len(manifest)))
	copy(blob[data:], version)
	copy(blob[data+len(version):], manifest)
	return blob
}

// testPECarrierImage wraps a resource blob in a structurally valid PE32+ with
// a real COFF timestamp and a recomputed checksum.
func testPECarrierImage(version, manifest []byte) []byte {
	data := testPEImage(0)
	resources := testResourceSection(version, manifest)
	const rawPtr = 0x600
	const rawSize = 0x1000
	if need := rawPtr + rawSize; len(data) < need {
		data = append(data, make([]byte, need-len(data))...)
	}
	copy(data[rawPtr:], resources)
	coff := 0x44
	binary.LittleEndian.PutUint16(data[coff+2:], 2)
	binary.LittleEndian.PutUint32(data[coff+4:], 0x6553F100)
	opt := 0x58
	sec := opt + 0xf0
	rsrc := sec + 40
	copy(data[rsrc:], ".rsrc")
	binary.LittleEndian.PutUint32(data[rsrc+8:], uint32(len(resources)))
	binary.LittleEndian.PutUint32(data[rsrc+12:], 0x2000)
	binary.LittleEndian.PutUint32(data[rsrc+16:], rawSize)
	binary.LittleEndian.PutUint32(data[rsrc+20:], rawPtr)
	binary.LittleEndian.PutUint32(data[rsrc+36:], 0x40000040)
	binary.LittleEndian.PutUint32(data[opt+56:], 0x3000)
	binary.LittleEndian.PutUint32(data[opt+112+16:], 0x2000)
	binary.LittleEndian.PutUint32(data[opt+112+20:], uint32(len(resources)))
	sum, _ := peChecksum(data)
	binary.LittleEndian.PutUint32(data[opt+64:], sum)
	return data
}

// testPEPolicy mirrors the preflight.pe block a Windows carrier module
// declares. Tests configure it explicitly; the validator has no defaults.
func testPEPolicy() PEValidationPolicy {
	return PEValidationPolicy{
		RequireTimestamp:   true,
		RequireChecksum:    true,
		RequireResources:   true,
		RequireVersionInfo: true,
		RequireManifest:    true,
		ManifestLevel:      "asInvoker",
		MaxBase64Run:       4096,
	}
}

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
	if len(findings) != 1 || findings[0].Rule != "pe/timestamp" || findings[0].Stage != model.StageStatic {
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
	parseVersionBlock(make([]byte, 6), 0, 6, 9, "", false, &v, nil)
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

func TestVersionInfoCollectorRecordsIdentityStrings(t *testing.T) {
	values := map[string]string{}
	var v PEValidation
	validateVersionInfoCollect(testVersionTree("Contoso", "Windows Setup", "10.0.19041.1"), &v, values)
	if v.Fatal() {
		t.Fatalf("valid identity version tree rejected: %s", v.String())
	}
	for key, want := range map[string]string{
		"CompanyName": "Contoso", "ProductName": "Windows Setup", "FileVersion": "10.0.19041.1",
	} {
		if values[key] != want {
			t.Fatalf("%s = %q, want %q (all %v)", key, values[key], want, values)
		}
	}

	values = map[string]string{}
	validateVersionInfoCollect(testVersionTree("Contoso", "", ""), &v, values)
	if len(values) != 1 || values["CompanyName"] != "Contoso" {
		t.Fatalf("missing strings were not detected: %v", values)
	}
}

func TestValidateManifestRequiresAsInvoker(t *testing.T) {
	var v PEValidation
	validateManifest([]byte(testCarrierManifest), "asInvoker", &v)
	if v.Fatal() {
		t.Fatalf("asInvoker manifest rejected: %s", v.String())
	}
	for name, manifest := range map[string]string{
		"elevated":   strings.Replace(testCarrierManifest, `level="asInvoker"`, `level="requireAdministrator"`, 1),
		"missing":    strings.Replace(testCarrierManifest, `requestedExecutionLevel level="asInvoker" uiAccess="false"`, "", 1),
		"noassembly": "requestedExecutionLevel level=\"asInvoker\"",
	} {
		v = PEValidation{}
		validateManifest([]byte(manifest), "asInvoker", &v)
		if !v.Fatal() {
			t.Fatalf("%s manifest was accepted", name)
		}
	}
}

func TestValidatePEWithPolicyPassesWellFormedIdentity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "carrier.exe")
	if err := os.WriteFile(path, testPECarrierImage(testVersionTree("Contoso", "Windows Setup", "10.0.19041.1"), []byte(testCarrierManifest)), 0o644); err != nil {
		t.Fatal(err)
	}
	v, err := ValidatePEWithPolicy(path, testPEPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if v.Fatal() {
		t.Fatalf("well-formed carrier identity rejected: %s", v.String())
	}
}

func TestValidatePEWithPolicyRejectsPlainPE(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plain.exe")
	if err := os.WriteFile(path, testPEImage(0), 0o644); err != nil {
		t.Fatal(err)
	}
	v, err := ValidatePEWithPolicy(path, testPEPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if !v.Fatal() {
		t.Fatalf("plain PE without identity was accepted: %s", v.String())
	}
	text := v.String()
	for _, want := range []string{"pe/timestamp", "pe/resource"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %s in %s", want, text)
		}
	}
}

func TestValidatePEWithPolicyRejectsIncompleteIdentity(t *testing.T) {
	cases := []struct {
		name     string
		version  []byte
		manifest string
		want     string
	}{
		{"missing strings", testVersionTree("", "", ""), testCarrierManifest, "pe/versioninfo"},
		{
			"elevated manifest", testVersionTree("Contoso", "Windows Setup", "1.0.0.0"),
			strings.Replace(testCarrierManifest, `level="asInvoker"`, `level="requireAdministrator"`, 1), "pe/manifest",
		},
	}
	for _, tc := range cases {
		path := filepath.Join(t.TempDir(), "carrier.exe")
		if err := os.WriteFile(path, testPECarrierImage(tc.version, []byte(tc.manifest)), 0o644); err != nil {
			t.Fatal(err)
		}
		v, err := ValidatePEWithPolicy(path, testPEPolicy())
		if err != nil {
			t.Fatal(err)
		}
		if !v.Fatal() || !strings.Contains(v.String(), tc.want) {
			t.Fatalf("%s was accepted: %s", tc.name, v.String())
		}
	}
}

func TestValidatePEWithPolicyRejectsZeroTimestamp(t *testing.T) {
	image := testPECarrierImage(testVersionTree("Contoso", "Windows Setup", "1.0.0.0"), []byte(testCarrierManifest))
	binary.LittleEndian.PutUint32(image[0x48:], 0)
	sum, _ := peChecksum(image)
	binary.LittleEndian.PutUint32(image[0x58+64:], sum)
	path := filepath.Join(t.TempDir(), "carrier.exe")
	if err := os.WriteFile(path, image, 0o644); err != nil {
		t.Fatal(err)
	}
	v, err := ValidatePEWithPolicy(path, testPEPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if !v.Fatal() || !strings.Contains(v.String(), "pe/timestamp") {
		t.Fatalf("zero timestamp was accepted: %s", v.String())
	}
}

func TestValidatePEWithPolicyRejectsMissingResourceTypes(t *testing.T) {
	image := testPECarrierImage(testVersionTree("Contoso", "Windows Setup", "1.0.0.0"), []byte(testCarrierManifest))
	binary.LittleEndian.PutUint32(image[0x610:], 17) // RT_VERSION -> unknown
	binary.LittleEndian.PutUint32(image[0x618:], 25) // RT_MANIFEST -> unknown
	sum, _ := peChecksum(image)
	binary.LittleEndian.PutUint32(image[0x58+64:], sum)
	path := filepath.Join(t.TempDir(), "carrier.exe")
	if err := os.WriteFile(path, image, 0o644); err != nil {
		t.Fatal(err)
	}
	v, err := ValidatePEWithPolicy(path, testPEPolicy())
	if err != nil {
		t.Fatal(err)
	}
	text := v.String()
	if !v.Fatal() || !strings.Contains(text, "RT_VERSION") || !strings.Contains(text, "RT_MANIFEST") {
		t.Fatalf("missing resource types were accepted: %s", text)
	}
}

func TestUnwrappedBase64LayoutIsReported(t *testing.T) {
	line := bytes.Repeat([]byte("A"), 5000)
	if start, length := unwrappedBase64Run(line); start != 0 || length != len(line) {
		t.Fatalf("single-line run = %d at %d, want %d", length, start, len(line))
	}
	var wrapped []byte
	for i := 0; i < len(line); i += 64 {
		end := min(i+64, len(line))
		wrapped = append(wrapped, line[i:end]...)
		wrapped = append(wrapped, '\n')
	}
	if _, length := unwrappedBase64Run(wrapped); length > 64 {
		t.Fatalf("wrapped base64 still has a %d-byte run", length)
	}

	image := testPECarrierImage(testVersionTree("Contoso", "Windows Setup", "1.0.0.0"), []byte(testCarrierManifest))
	if need := 0x1000 + len(line); len(image) < need {
		image = append(image, make([]byte, need-len(image))...)
	}
	copy(image[0x1000:], line)
	sum, _ := peChecksum(image)
	binary.LittleEndian.PutUint32(image[0x58+64:], sum)
	path := filepath.Join(t.TempDir(), "carrier.exe")
	if err := os.WriteFile(path, image, 0o644); err != nil {
		t.Fatal(err)
	}
	v, err := ValidatePEWithPolicy(path, testPEPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if v.Fatal() {
		t.Fatalf("layout finding became fatal: %s", v.String())
	}
	if !strings.Contains(v.String(), "pe/encoded-layout") {
		t.Fatalf("single-line base64 was not reported: %s", v.String())
	}
}

func testPEPolicyWithSubsystem(subsystem uint16) PEValidationPolicy {
	policy := testPEPolicy()
	policy.Subsystem = subsystem
	policy.SubsystemRaw = "console"
	if subsystem == peSubsystemGUI {
		policy.SubsystemRaw = "gui"
	}
	return policy
}

func TestValidatePEWithPolicyRequiresConfiguredSubsystem(t *testing.T) {
	image := testPECarrierImage(testVersionTree("Contoso", "Windows Setup", "1.0.0.0"), []byte(testCarrierManifest))
	path := filepath.Join(t.TempDir(), "carrier.exe")
	if err := os.WriteFile(path, image, 0o644); err != nil {
		t.Fatal(err)
	}
	v, err := ValidatePEWithPolicy(path, testPEPolicyWithSubsystem(peSubsystemConsole))
	if err != nil {
		t.Fatal(err)
	}
	if v.Fatal() {
		t.Fatalf("console carrier rejected under a console requirement: %s", v.String())
	}
	v, err = ValidatePEWithPolicy(path, testPEPolicyWithSubsystem(peSubsystemGUI))
	if err != nil {
		t.Fatal(err)
	}
	if !v.Fatal() || !strings.Contains(v.String(), "pe/subsystem") {
		t.Fatalf("console carrier accepted under a GUI requirement: %s", v.String())
	}
}

func TestValidatePEWithPolicyRejectsUnknownSubsystemName(t *testing.T) {
	path := filepath.Join(t.TempDir(), "carrier.exe")
	image := testPECarrierImage(testVersionTree("Contoso", "Windows Setup", "1.0.0.0"), []byte(testCarrierManifest))
	if err := os.WriteFile(path, image, 0o644); err != nil {
		t.Fatal(err)
	}
	policy := testPEPolicy()
	policy.SubsystemRaw = "posix" // parses as neither a known name nor a number
	v, err := ValidatePEWithPolicy(path, policy)
	if err != nil {
		t.Fatal(err)
	}
	if !v.Fatal() || !strings.Contains(v.String(), "pe/subsystem") {
		t.Fatalf("unknown subsystem policy accepted: %s", v.String())
	}
}

func TestPESubsystemValue(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want uint16
	}{
		{"", 0},
		{"console", peSubsystemConsole},
		{"CUI", peSubsystemConsole},
		{"gui", peSubsystemGUI},
		{"windows", peSubsystemGUI},
		{"2", peSubsystemGUI},
		{"3", peSubsystemConsole},
		{"posix", 0},
	} {
		if got := SubsystemValue(tc.in); got != tc.want {
			t.Fatalf("SubsystemValue(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

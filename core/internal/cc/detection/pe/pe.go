package pe

import (
	"cmp"
	"debug/pe"
	"encoding/binary"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/pathutil"
)

const maxSignatureArtifact = pathutil.MaxArtifactBytes

const (
	peSectionExecute   = 0x20000000
	peFileDLL          = 0x2000
	peResourceVersion  = 16
	peResourceManifest = 24
)

// SubsystemValue maps a manifest subsystem spelling to the PE value. The
// two user-mode Windows subsystems are the only names the preflight accepts;
// a numeric value is passed through so a custom target can name any value.
func SubsystemValue(value string) uint16 {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "":
		return 0
	case "gui", "windows":
		return SubsystemGUI
	case "console", "cui":
		return SubsystemConsole
	}
	if n, err := strconv.ParseUint(strings.TrimSpace(value), 10, 16); err == nil {
		return uint16(n)
	}
	return 0
}

// PEIssue is one host-side PE soundness result. Fatal issues stop a cycle
// before detonation; the rest are hygiene findings the model must see.
type PEIssue struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Detail   string `json:"detail"`
	Fatal    bool   `json:"fatal,omitempty"`
}

func (i PEIssue) String() string {
	if i.Fatal {
		return fmt.Sprintf("%s: %s", i.Code, i.Detail)
	}
	return fmt.Sprintf("%s (%s): %s", i.Code, i.Severity, i.Detail)
}

type PEValidation struct {
	Path   string    `json:"path"`
	Issues []PEIssue `json:"issues,omitempty"`
}

func (v PEValidation) Fatal() bool {
	for _, issue := range v.Issues {
		if issue.Fatal {
			return true
		}
	}
	return false
}

func (v PEValidation) String() string {
	lines := make([]string, 0, len(v.Issues))
	for _, issue := range v.Issues {
		lines = append(lines, "- "+issue.String())
	}
	if len(lines) == 0 {
		return "PE preflight passed"
	}
	return strings.Join(lines, "\n")
}

// Findings turns non-fatal PE defects into static hygiene findings, so the
// planner sees them in the next brief instead of discovering them by luck.
func (v PEValidation) Findings() []model.Finding {
	out := make([]model.Finding, 0, len(v.Issues))
	for _, issue := range v.Issues {
		if issue.Fatal {
			continue
		}
		out = append(out, model.Finding{
			Stage: model.StageStatic, Tool: "pe-validator",
			Severity: issue.Severity, Rule: issue.Code, Indicator: issue.Detail,
			Detail: issue.Detail,
		})
	}
	return out
}

type peOptional struct {
	sectionAlignment uint32
	fileAlignment    uint32
	sizeOfImage      uint32
	sizeOfHeaders    uint32
	entryPoint       uint32
	checksum         uint32
	dataDirs         []pe.DataDirectory
	subsystem        uint16
	dll              bool
}

// PEValidationPolicy is the per-module preflight contract. A zero policy
// checks only structural soundness; a module opts into identity checks in its
// own config.json preflight.pe block.
type PEValidationPolicy struct {
	RequireTimestamp   bool
	RequireChecksum    bool
	RequireResources   bool
	RequireVersionInfo bool
	RequireManifest    bool
	ManifestLevel      string
	MaxBase64Run       int
	// Subsystem requires a specific PE subsystem value; zero accepts any.
	// SubsystemRaw keeps the manifest spelling so a typo fails the preflight
	// instead of silently disabling the check.
	Subsystem    uint16
	SubsystemRaw string
}

// ValidatePE checks the structural PE properties the loop's build can break.
// It is deliberately a preflight: malformed headers, sections, or resources
// block detonation, while metadata hygiene is reported as findings.
func ValidatePE(path string) (PEValidation, error) {
	return validatePE(path, PEValidationPolicy{})
}

// ValidatePEWithPolicy applies the module-declared preflight checks. Missing
// or malformed identity is fatal: the artifact must be fixed before
// detonation, not discovered by the EDR.
func ValidatePEWithPolicy(path string, policy PEValidationPolicy) (PEValidation, error) {
	return validatePE(path, policy)
}

func validatePE(path string, policy PEValidationPolicy) (PEValidation, error) {
	v := PEValidation{Path: path}
	f, data, err := peValidateLoad(path)
	if err != nil {
		return v, err
	}
	defer func() { _ = f.Close() }()
	opt, err := readPEOptional(f)
	if err != nil {
		v.add("pe/header", "critical", err.Error(), true)
		return v, nil
	}
	peValidateTimestamp(f.TimeDateStamp, policy, &v)
	if !peValidateHeaderFields(opt, len(data), &v) {
		return v, nil
	}
	peValidateSections(f, len(data), opt, &v)
	peValidateEntryPoint(f, opt, &v)
	peValidateChecksum(data, opt, policy, &v)
	peValidateResources(data, f, opt, policy, &v)
	peValidateSubsystem(opt, policy, &v)
	peValidateEncodedLayout(data, policy, &v)
	return v, nil
}

func peValidateLoad(path string) (*pe.File, []byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, nil, fmt.Errorf("stat PE: %w", err)
	}
	if info.Size() > maxSignatureArtifact {
		return nil, nil, fmt.Errorf("PE file is %d bytes; limit is %d", info.Size(), int64(maxSignatureArtifact))
	}
	f, err := pe.Open(path)
	if err != nil {
		return nil, nil, fmt.Errorf("parse PE: %w", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("read PE: %w", err)
	}
	return f, data, nil
}

func peValidateTimestamp(stamp uint32, policy PEValidationPolicy, v *PEValidation) {
	if stamp == 0 || stamp < 86400 {
		severity, fatal := "low", false
		detail := fmt.Sprintf("COFF TimeDateStamp is %d (zero/1970 is a packer tell)", stamp)
		if policy.RequireTimestamp {
			severity, fatal = "high", true
			detail = fmt.Sprintf("COFF TimeDateStamp is %d; the module preflight requires a real build epoch", stamp)
		}
		v.add("pe/timestamp", severity, detail, fatal)
	}
}

func peValidateHeaderFields(opt peOptional, dataLen int, v *PEValidation) bool {
	if opt.fileAlignment == 0 || opt.sectionAlignment == 0 {
		v.add("pe/header", "critical", "FileAlignment or SectionAlignment is zero", true)
		return false
	}
	if opt.fileAlignment&(opt.fileAlignment-1) != 0 ||
		opt.fileAlignment < 512 || opt.fileAlignment > 65536 {
		v.add("pe/header", "critical", fmt.Sprintf("invalid FileAlignment %#x", opt.fileAlignment), true)
	}
	if opt.sectionAlignment < opt.fileAlignment ||
		opt.sectionAlignment&(opt.sectionAlignment-1) != 0 {
		v.add("pe/header", "critical", fmt.Sprintf("invalid SectionAlignment %#x", opt.sectionAlignment), true)
	}
	if opt.sizeOfHeaders == 0 || uint64(opt.sizeOfHeaders) > uint64(dataLen) ||
		opt.sizeOfHeaders%opt.fileAlignment != 0 {
		v.add("pe/header", "critical", fmt.Sprintf("invalid SizeOfHeaders %#x", opt.sizeOfHeaders), true)
	}
	if opt.sizeOfImage == 0 || opt.sizeOfImage%opt.sectionAlignment != 0 {
		v.add("pe/header", "critical", fmt.Sprintf("invalid SizeOfImage %#x", opt.sizeOfImage), true)
	}
	return true
}

func peValidateSections(f *pe.File, dataLen int, opt peOptional, v *PEValidation) {
	if len(f.Sections) == 0 {
		v.add("pe/sections", "critical", "PE has no sections", true)
	}
	var virtualRanges, rawRanges []peRange
	for _, sec := range f.Sections {
		raw, hasRaw, virtual, hasVirtual := peValidateSection(sec, dataLen, opt, v)
		if hasRaw {
			rawRanges = append(rawRanges, raw)
		}
		if hasVirtual {
			virtualRanges = append(virtualRanges, virtual)
		}
	}
	checkPERanges(virtualRanges, "virtual", v)
	checkPERanges(rawRanges, "raw", v)
}

func peValidateSection(sec *pe.Section, dataLen int, opt peOptional, v *PEValidation) (raw peRange, hasRaw bool, virtual peRange, hasVirtual bool) {
	name := strings.TrimRight(sec.Name, "\x00")
	if sec.VirtualAddress%opt.sectionAlignment != 0 {
		v.add("pe/sections", "critical",
			fmt.Sprintf("section %s VirtualAddress %#x is not section-aligned", name, sec.VirtualAddress), true)
	}
	if sec.Size > 0 {
		if sec.Offset%opt.fileAlignment != 0 ||
			sec.Size%opt.fileAlignment != 0 {
			v.add("pe/sections", "critical",
				fmt.Sprintf("section %s raw range %#x+%#x is not file-aligned", name, sec.Offset, sec.Size), true)
		}
		if uint64(sec.Offset)+uint64(sec.Size) > uint64(dataLen) {
			v.add("pe/sections", "critical",
				fmt.Sprintf("section %s raw data exceeds the file", name), true)
		}
		raw = peRange{
			start: uint64(sec.Offset),
			end:   uint64(sec.Offset) + uint64(sec.Size),
		}
		hasRaw = true
	}
	extent := max(sec.VirtualSize, sec.Size)
	end := uint64(sec.VirtualAddress) + uint64(extent)
	if end > uint64(opt.sizeOfImage) {
		v.add("pe/sections", "critical",
			fmt.Sprintf("section %s virtual range exceeds SizeOfImage", name), true)
	}
	if extent > 0 {
		virtual = peRange{start: uint64(sec.VirtualAddress), end: end}
		hasVirtual = true
	}
	return raw, hasRaw, virtual, hasVirtual
}

func peValidateEntryPoint(f *pe.File, opt peOptional, v *PEValidation) {
	if opt.entryPoint != 0 {
		ok := false
		for _, sec := range f.Sections {
			extent := max(sec.VirtualSize, sec.Size)
			if opt.entryPoint >= sec.VirtualAddress &&
				uint64(opt.entryPoint) < uint64(sec.VirtualAddress)+uint64(extent) {
				ok = sec.Characteristics&peSectionExecute != 0
				break
			}
		}
		if !ok {
			v.add("pe/entrypoint", "critical",
				fmt.Sprintf("AddressOfEntryPoint %#x is not in an executable section", opt.entryPoint), true)
		}
	} else if !opt.dll {
		v.add("pe/entrypoint", "low", "AddressOfEntryPoint is zero in a non-DLL image", false)
	}
}

func peValidateChecksum(data []byte, opt peOptional, policy PEValidationPolicy, v *PEValidation) {
	if sum, err := peChecksum(data); err != nil {
		v.add("pe/checksum", "critical", err.Error(), true)
	} else if opt.checksum == 0 {
		if policy.RequireChecksum {
			v.add("pe/checksum", "high",
				fmt.Sprintf("PE checksum is zero (computed %#x); the module preflight requires the computed checksum", sum), true)
		} else {
			v.add("pe/checksum", "low",
				fmt.Sprintf("PE checksum is zero (computed %#x)", sum), false)
		}
	} else if sum != opt.checksum {
		v.add("pe/checksum", "critical",
			fmt.Sprintf("PE checksum mismatch: stored %#x, computed %#x", opt.checksum, sum), true)
	}
}

func peValidateResources(data []byte, f *pe.File, opt peOptional, policy PEValidationPolicy, v *PEValidation) {
	if len(opt.dataDirs) > 2 && opt.dataDirs[2].VirtualAddress != 0 && opt.dataDirs[2].Size != 0 {
		validatePEResources(data, f.Sections, opt, opt.dataDirs[2], policy, v)
	} else if policy.RequireResources {
		v.add("pe/resource", "critical",
			"no resource directory; the module preflight requires an application resource tree", true)
	}
}

func peValidateSubsystem(opt peOptional, policy PEValidationPolicy, v *PEValidation) {
	if policy.SubsystemRaw != "" && policy.Subsystem == 0 {
		v.add("pe/subsystem", "critical",
			fmt.Sprintf("preflight.pe.subsystem %q is not a known subsystem", policy.SubsystemRaw), true)
	}
	if policy.Subsystem != 0 && opt.subsystem != policy.Subsystem {
		v.add("pe/subsystem", "high",
			fmt.Sprintf("PE subsystem is %d (%s); the module preflight requires %d (%s)",
				opt.subsystem, peSubsystemName(opt.subsystem), policy.Subsystem, peSubsystemName(policy.Subsystem)), true)
	}
}

func peValidateEncodedLayout(data []byte, policy PEValidationPolicy, v *PEValidation) {
	if policy.MaxBase64Run > 0 {
		if start, length := unwrappedBase64Run(data); length > policy.MaxBase64Run {
			v.add("pe/encoded-layout", "medium",
				fmt.Sprintf("base64 run of %d bytes without line breaks at %#x; break the encoded text into lines or interleave zero bytes", length, start), false)
		}
	}
}

func (v *PEValidation) add(code, severity, detail string, fatal bool) {
	v.Issues = append(v.Issues, PEIssue{Code: code, Severity: severity, Detail: detail, Fatal: fatal})
}

func readPEOptional(f *pe.File) (peOptional, error) {
	var out peOptional
	out.dll = f.Characteristics&peFileDLL != 0
	switch h := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		out.sectionAlignment = h.SectionAlignment
		out.fileAlignment = h.FileAlignment
		out.sizeOfImage = h.SizeOfImage
		out.sizeOfHeaders = h.SizeOfHeaders
		out.entryPoint = h.AddressOfEntryPoint
		out.checksum = h.CheckSum
		out.subsystem = h.Subsystem
		out.dataDirs = h.DataDirectory[:]
	case *pe.OptionalHeader64:
		out.sectionAlignment = h.SectionAlignment
		out.fileAlignment = h.FileAlignment
		out.sizeOfImage = h.SizeOfImage
		out.sizeOfHeaders = h.SizeOfHeaders
		out.entryPoint = h.AddressOfEntryPoint
		out.checksum = h.CheckSum
		out.subsystem = h.Subsystem
		out.dataDirs = h.DataDirectory[:]
	default:
		return out, fmt.Errorf("PE has no optional header")
	}
	return out, nil
}

// peSubsystemName renders the two subsystems a Windows user-mode loader uses.
func peSubsystemName(value uint16) string {
	switch value {
	case peSubsystemGUI:
		return "windows gui"
	case peSubsystemConsole:
		return "windows console"
	default:
		return fmt.Sprintf("subsystem %d", value)
	}
}

const (
	SubsystemGUI       = 2
	SubsystemConsole   = 3
	peSubsystemGUI     = SubsystemGUI
	peSubsystemConsole = SubsystemConsole
)

type peRange struct {
	start uint64
	end   uint64
}

func checkPERanges(ranges []peRange, label string, v *PEValidation) {
	slices.SortFunc(ranges, func(a, b peRange) int { return cmp.Compare(a.start, b.start) })
	for i := 1; i < len(ranges); i++ {
		if ranges[i].start < ranges[i-1].end {
			v.add("pe/sections", "critical",
				fmt.Sprintf("%s section ranges overlap at %#x", label, ranges[i].start), true)
		}
	}
}

// peChecksum implements the PE image checksum: sum 16-bit words with the
// checksum field skipped, fold carries, then add the file length.
func peChecksum(data []byte) (uint32, error) {
	if len(data) < 0x40 {
		return 0, fmt.Errorf("file is too small for a PE header")
	}
	lfanew := int(binary.LittleEndian.Uint32(data[0x3c:]))
	opt := lfanew + 4 + 20
	if lfanew < 0 || opt < 0 || opt+64+4 > len(data) {
		return 0, fmt.Errorf("optional header is out of bounds")
	}
	checksumOffset := opt + 64
	var sum uint32
	for i := 0; i < len(data); i += 2 {
		if i >= checksumOffset && i < checksumOffset+4 {
			continue
		}
		var word uint16
		if i+1 < len(data) {
			word = binary.LittleEndian.Uint16(data[i:])
		} else {
			word = uint16(data[i])
		}
		sum += uint32(word)
		sum = (sum & 0xffff) + (sum >> 16)
	}
	sum = (sum & 0xffff) + (sum >> 16)
	sum += uint32(len(data))
	return sum, nil
}

type peResourceValidator struct {
	data          []byte
	sections      []*pe.Section
	opt           peOptional
	issues        *PEValidation
	policy        PEValidationPolicy
	base          int
	size          int
	visited       map[uint32]bool
	hasVersion    bool
	hasManifest   bool
	manifest      []byte
	versionValues map[string]string
}

func validatePEResources(data []byte, sections []*pe.Section, opt peOptional, dir pe.DataDirectory, policy PEValidationPolicy, v *PEValidation) {
	base, ok := peRVAOffset(data, sections, opt.sizeOfHeaders, dir.VirtualAddress, dir.Size)
	if !ok {
		v.add("pe/resource", "critical",
			fmt.Sprintf("resource directory %#x+%#x is outside the mapped image", dir.VirtualAddress, dir.Size), true)
		return
	}
	r := peResourceValidator{
		data: data, sections: sections, opt: opt, issues: v, policy: policy,
		base: base, size: int(dir.Size), visited: make(map[uint32]bool),
		versionValues: make(map[string]string),
	}
	parsed := r.parseDir(0, 0, 0)
	if !parsed {
		return
	}
	if policy.RequireVersionInfo {
		if !r.hasVersion {
			v.add("pe/versioninfo", "high",
				"resource directory has no RT_VERSION; the module preflight requires a version resource", true)
		} else if len(r.versionValues) == 0 {
			v.add("pe/versioninfo", "high",
				"VS_VERSIONINFO has no non-empty StringFileInfo identity value", true)
		}
	}
	if policy.RequireManifest {
		if !r.hasManifest {
			v.add("pe/manifest", "high",
				"resource directory has no RT_MANIFEST; the module preflight requires an application manifest", true)
		} else {
			validateManifest(r.manifest, policy.ManifestLevel, v)
		}
	}
}

func (r *peResourceValidator) parseDir(off, depth int, typeID uint32) bool {
	if depth > 8 {
		r.add("pe/resource", "critical", "resource directory is nested too deeply", true)
		return false
	}
	if off < 0 || uint64(off)+16 > uint64(r.size) {
		r.add("pe/resource", "critical", "resource directory header is outside the resource range", true)
		return false
	}
	if uint64(r.base)+uint64(off)+16 > uint64(len(r.data)) {
		r.add("pe/resource", "critical", "resource directory header is outside the file", true)
		return false
	}
	start := r.base + off
	if r.visited[uint32(off)] {
		r.add("pe/resource", "critical", fmt.Sprintf("resource directory cycle at %#x", off), true)
		return false
	}
	r.visited[uint32(off)] = true
	named := int(binary.LittleEndian.Uint16(r.data[start+12:]))
	ids := int(binary.LittleEndian.Uint16(r.data[start+14:]))
	count := named + ids
	if count > 4096 {
		r.add("pe/resource", "critical", fmt.Sprintf("resource directory has %d entries", count), true)
		return false
	}
	entries := start + 16
	if entries+count*8 > len(r.data) || uint64(off)+16+uint64(count)*8 > uint64(r.size) {
		r.add("pe/resource", "critical", "resource directory entries are outside the resource range", true)
		return false
	}
	for i := 0; i < count; i++ {
		name := binary.LittleEndian.Uint32(r.data[entries+i*8:])
		offset := binary.LittleEndian.Uint32(r.data[entries+i*8+4:])
		entryType := typeID
		if depth == 0 {
			if name&0x80000000 == 0 {
				entryType = name
			} else {
				entryType = 0
			}
		}
		if name&0x80000000 != 0 {
			nameOff := uint64(name & 0x7fffffff)
			if nameOff+2 > uint64(r.size) || uint64(r.base)+nameOff+2 > uint64(len(r.data)) {
				r.add("pe/resource", "critical", "resource name is outside the resource range", true)
				return false
			}
			nameLen := uint64(binary.LittleEndian.Uint16(r.data[r.base+int(nameOff):]))
			if nameOff+2+nameLen*2 > uint64(r.size) ||
				uint64(r.base)+nameOff+2+nameLen*2 > uint64(len(r.data)) {
				r.add("pe/resource", "critical", "resource name exceeds the resource range", true)
				return false
			}
		}
		dataOff := int(offset & 0x7fffffff)
		if offset&0x80000000 != 0 {
			if depth >= 2 {
				r.add("pe/resource", "critical", "resource data directory appears below the language level", true)
				return false
			}
			if !r.parseDir(dataOff, depth+1, entryType) {
				return false
			}
			continue
		}
		if depth < 2 {
			r.add("pe/resource", "critical", "resource data entry appears before the language level", true)
			return false
		}
		if uint64(dataOff)+16 > uint64(r.size) || uint64(r.base)+uint64(dataOff)+16 > uint64(len(r.data)) {
			r.add("pe/resource", "critical", "resource data entry is outside the resource range", true)
			return false
		}
		entry := r.base + dataOff
		dataRVA := binary.LittleEndian.Uint32(r.data[entry:])
		dataSize := binary.LittleEndian.Uint32(r.data[entry+4:])
		if dataSize == 0 {
			r.add("pe/resource", "low", fmt.Sprintf("resource type %d has empty data", entryType), false)
			continue
		}
		dataOffFile, ok := peRVAOffset(r.data, r.sections, r.opt.sizeOfHeaders, dataRVA, dataSize)
		if !ok {
			r.add("pe/resource", "critical",
				fmt.Sprintf("resource data %#x+%#x is outside the mapped image", dataRVA, dataSize), true)
			return false
		}
		switch entryType {
		case peResourceVersion:
			r.hasVersion = true
			validateVersionInfoCollect(r.data[dataOffFile:dataOffFile+int(dataSize)], r.issues, r.versionValues)
		case peResourceManifest:
			r.hasManifest = true
			r.manifest = r.data[dataOffFile : dataOffFile+int(dataSize)]
		}
	}
	return true
}

func (r *peResourceValidator) add(code, severity, detail string, fatal bool) {
	r.issues.add(code, severity, detail, fatal)
}

func peRVAOffset(data []byte, sections []*pe.Section, sizeOfHeaders, rva, size uint32) (int, bool) {
	total := uint64(rva) + uint64(size)
	if rva < sizeOfHeaders {
		if total > uint64(sizeOfHeaders) || total > uint64(len(data)) {
			return 0, false
		}
		return int(rva), true
	}
	for _, sec := range sections {
		extent := max(sec.VirtualSize, sec.Size)
		start := uint64(sec.VirtualAddress)
		end := start + uint64(extent)
		if uint64(rva) < start || uint64(rva) >= end {
			continue
		}
		delta := uint64(rva) - start
		if delta+uint64(size) > uint64(sec.Size) {
			return 0, false
		}
		off := uint64(sec.Offset) + delta
		if off+uint64(size) > uint64(len(data)) {
			return 0, false
		}
		return int(off), true
	}
	return 0, false
}

// validateVersionInfo walks a VS_VERSIONINFO tree. The common failure is a
// forged .rsrc whose child blocks omit StringFileInfo/StringTable keys; that
// parses as a malformed PE even when the checksum is valid.
func validateVersionInfo(data []byte, v *PEValidation) {
	validateVersionInfoCollect(data, v, nil)
}

// validateVersionInfoCollect walks the tree and records non-empty string
// values keyed by their StringFileInfo name (CompanyName, ProductName, ...).
func validateVersionInfoCollect(data []byte, v *PEValidation, values map[string]string) {
	if len(data) < 6 {
		v.add("pe/resource", "critical", "VS_VERSIONINFO is empty", true)
		return
	}
	if _, ok := parseVersionBlock(data, 0, len(data), 0, "", false, v, values); !ok {
		return
	}
}

// validateManifest checks the declared execution level. An empty level only
// requires a requestedExecutionLevel; a configured level must match exactly.
func validateManifest(data []byte, level string, v *PEValidation) {
	text := strings.ToLower(manifestText(data))
	if !strings.Contains(text, "<assembly") {
		v.add("pe/manifest", "high", "RT_MANIFEST has no assembly root", true)
		return
	}
	if !strings.Contains(text, "requestedexecutionlevel") {
		v.add("pe/manifest", "high", "manifest has no requestedExecutionLevel", true)
		return
	}
	level = strings.ToLower(strings.TrimSpace(level))
	if level == "" {
		return
	}
	if !strings.Contains(text, "level=\""+level+"\"") {
		v.add("pe/manifest", "high",
			fmt.Sprintf("manifest requestedExecutionLevel does not declare %q", level), true)
	}
}

// manifestText decodes the common manifest encodings: UTF-8 (with or without
// a BOM) and UTF-16LE with a BOM or the tell-tale alternating NUL bytes.
func manifestText(data []byte) string {
	if len(data) >= 2 && data[0] == 0xFF && data[1] == 0xFE {
		return decodePEUTF16(data[2:])
	}
	if len(data) > 8 && data[1] == 0 && data[3] == 0 && data[5] == 0 {
		return decodePEUTF16(data)
	}
	return strings.TrimPrefix(string(data), "\ufeff")
}

func decodePEUTF16(data []byte) string {
	units := make([]uint16, 0, len(data)/2)
	for i := 0; i+1 < len(data); i += 2 {
		units = append(units, binary.LittleEndian.Uint16(data[i:]))
	}
	return strings.TrimRight(string(utf16.Decode(units)), "\x00")
}

// versionBlockTypeOK accepts the container types Windows resource compilers
// emit. A container with an empty value may carry wType 0; a non-empty value
// must be the text type 1.
func versionBlockTypeOK(blockType uint16, valueLength int) bool {
	if blockType == 1 {
		return true
	}
	return blockType == 0 && valueLength == 0
}

func parseVersionBlock(data []byte, off, end, depth int, parent string, inStringFile bool, v *PEValidation, values map[string]string) (int, bool) {
	if depth > 8 {
		v.add("pe/resource", "critical", "VS_VERSIONINFO nesting exceeds 8 levels", true)
		return end, false
	}
	if off < 0 || off+6 > end {
		v.add("pe/resource", "critical", "VS_VERSIONINFO block header is truncated", true)
		return end, false
	}
	length := int(binary.LittleEndian.Uint16(data[off:]))
	valueLength := int(binary.LittleEndian.Uint16(data[off+2:]))
	blockType := binary.LittleEndian.Uint16(data[off+4:])
	if length < 6 || off+length > end {
		v.add("pe/resource", "critical", fmt.Sprintf("VS_VERSIONINFO block length %d is invalid", length), true)
		return end, false
	}
	blockEnd := off + length
	key, keyEnd, ok := readPEUTF16Z(data, off+6, blockEnd)
	if !ok {
		v.add("pe/resource", "critical", "VS_VERSIONINFO key is not null-terminated", true)
		return blockEnd, false
	}
	switch depth {
	case 0:
		if key != "VS_VERSION_INFO" || blockType != 0 || valueLength != 52 {
			v.add("pe/resource", "critical",
				fmt.Sprintf("VS_VERSIONINFO root is invalid (key=%q type=%d value=%d)", key, blockType, valueLength), true)
			return blockEnd, false
		}
	case 1:
		if (key != "StringFileInfo" && key != "VarFileInfo") || !versionBlockTypeOK(blockType, valueLength) {
			v.add("pe/resource", "critical",
				fmt.Sprintf("VS_VERSIONINFO child key %q is not StringFileInfo/VarFileInfo", key), true)
			return blockEnd, false
		}
	case 2:
		if parent == "StringFileInfo" && (len(key) != 8 || !isHex8(key) || !versionBlockTypeOK(blockType, valueLength)) {
			v.add("pe/resource", "critical",
				fmt.Sprintf("StringTable key %q is not a language/codepage id", key), true)
			return blockEnd, false
		}
	}
	valueStart := align4(keyEnd)
	valueBytes := valueLength
	if blockType == 1 {
		valueBytes *= 2
	}
	if valueStart+valueBytes > blockEnd {
		v.add("pe/resource", "critical",
			fmt.Sprintf("VS_VERSIONINFO %q value exceeds its block", key), true)
		return blockEnd, false
	}
	if depth == 3 && inStringFile && blockType == 1 && valueLength > 0 && values != nil {
		value := strings.TrimSpace(decodePEUTF16(data[valueStart : valueStart+valueBytes]))
		if value != "" {
			values[key] = value
		}
	}
	child := align4(valueStart + valueBytes)
	for child < blockEnd {
		if child+6 > blockEnd {
			v.add("pe/resource", "critical",
				fmt.Sprintf("VS_VERSIONINFO %q has a truncated child", key), true)
			return blockEnd, false
		}
		childLength := int(binary.LittleEndian.Uint16(data[child:]))
		if childLength == 0 {
			break
		}
		next, ok := parseVersionBlock(data, child, blockEnd, depth+1, key,
			inStringFile || (depth == 1 && key == "StringFileInfo"), v, values)
		if !ok {
			return blockEnd, false
		}
		if next <= child {
			v.add("pe/resource", "critical", "VS_VERSIONINFO child does not advance", true)
			return blockEnd, false
		}
		// A child's wLength need not be 4-byte aligned. The zero padding
		// before the next sibling is outside the child block, so advancing to
		// next lands on 0x0000 and stops the sibling loop early.
		child = align4(next)
	}
	return blockEnd, true
}

func readPEUTF16Z(data []byte, off, end int) (string, int, bool) {
	units := make([]uint16, 0, 32)
	for off+2 <= end {
		unit := binary.LittleEndian.Uint16(data[off:])
		off += 2
		if unit == 0 {
			return string(utf16.Decode(units)), off, true
		}
		units = append(units, unit)
	}
	return "", off, false
}

func align4(value int) int {
	if value < 0 {
		return 0
	}
	return (value + 3) &^ 3
}

func isHex8(value string) bool {
	if len(value) != 8 {
		return false
	}
	for _, r := range value {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') && (r < 'A' || r > 'F') {
			return false
		}
	}
	return true
}

// unwrappedBase64Run returns the longest uninterrupted base64-alphabet run.
// A wrapped container breaks the run at each line ending; random zero-byte
// interleaving breaks it at each NUL. A whole-blob single line leaves one run
// the length of the payload.
func unwrappedBase64Run(data []byte) (int, int) {
	bestStart, bestLen := 0, 0
	start, run := 0, 0
	for i, b := range data {
		if isBase64Byte(b) {
			if run == 0 {
				start = i
			}
			run++
			if run > bestLen {
				bestStart, bestLen = start, run
			}
			continue
		}
		run = 0
	}
	return bestStart, bestLen
}

func ValidateVersionInfo(data []byte, v *PEValidation) {
	validateVersionInfo(data, v)
}

func ValidateVersionInfoCollect(data []byte, v *PEValidation, values map[string]string) {
	validateVersionInfoCollect(data, v, values)
}

func ValidateManifest(data []byte, level string, v *PEValidation) {
	validateManifest(data, level, v)
}

func ParseVersionBlock(data []byte, off, end, depth int, parent string, inStringFile bool, v *PEValidation, values map[string]string) (int, bool) {
	return parseVersionBlock(data, off, end, depth, parent, inStringFile, v, values)
}

func PEChecksum(data []byte) (uint32, error) {
	return peChecksum(data)
}

func UnwrappedBase64Run(data []byte) (int, int) {
	return unwrappedBase64Run(data)
}

func isBase64Byte(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') ||
		(b >= '0' && b <= '9') || b == '+' || b == '/' || b == '='
}

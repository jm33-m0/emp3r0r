package evolvecore

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/builder"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	build "github.com/jm33-m0/emp3r0r/core/internal/cc/detection/buildkit"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/pathutil"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/lib/modconfig"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
)

const (
	DefaultEvolveIterations = 3
	DefaultEvolveTurns      = 60
	MaxEvolveIterations     = 1 << 16
	MaxWorkerTurns          = 1 << 12
	MaxToolBudget           = 1 << 16
	MaxLoopTimeout          = 7 * 24 * time.Hour
	DefaultDebuggerTimeout  = 30 * time.Minute
	DefaultSessionTimeout   = 2 * time.Hour
	DefaultToolIdleTimeout  = 30 * time.Minute
	DefaultProgressInterval = 2 * time.Minute
	DefaultPlannerTimeout   = 5 * time.Minute
	DefaultEditorTimeout    = 10 * time.Minute

	FindingNoiseBand = 10.0
)

var (
	ErrBuildFailed   = errors.New("build failed")
	ErrStageConflict = errors.New("dynamic and EDR stages cannot run together: both detonate the artifact, and the C2 pins the artifact's agent identity to one key")
)

// ModuleOptions returns the declared options map for module inside dir.
func ModuleOptions(dir, name string) (def.ModOptions, error) {
	configs, err := modconfig.ReadConfigs(filepath.Join(dir, "config.json"))
	if err != nil {
		return nil, fmt.Errorf("read %s module config: %w", name, err)
	}
	for _, config := range configs {
		if config != nil && strings.EqualFold(config.Name, name) {
			return config.Options, nil
		}
	}
	return nil, fmt.Errorf("%s is not defined in %s/config.json", name, dir)
}

// ValidateModuleOptions checks operator-supplied values for declared module
// options. Unknown and host-managed option names are always rejected; empty
// values for declared non-internal options defer to the manifest default.
func ValidateModuleOptions(dir, name string, values map[string]string) error {
	declared, err := ModuleOptions(dir, name)
	if err != nil {
		return err
	}
	names := make([]string, 0, len(values))
	for key := range values {
		names = append(names, key)
	}
	slices.Sort(names)
	for _, key := range names {
		opt, ok := declared[key]
		if !ok || opt == nil {
			return fmt.Errorf("%s has no build option %q", name, key)
		}
		if opt.Internal {
			return fmt.Errorf("%s option %q is filled in by the host", name, key)
		}
		value := strings.TrimSpace(values[key])
		if value == "" {
			continue
		}
		if err := modconfig.ValidateOption(opt, value); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return nil
}

// ReadModuleConfig returns the named module from a source tree manifest.
func ReadModuleConfig(dir, module string) (*def.ModuleConfig, error) {
	configs, err := modconfig.ReadConfigs(filepath.Join(dir, "config.json"))
	if err != nil {
		return nil, err
	}
	for _, mod := range configs {
		if mod != nil && strings.EqualFold(mod.Name, module) {
			return mod, nil
		}
	}
	return nil, fmt.Errorf("module %q is not defined in %s", module, dir)
}

// ModuleRequiresShellcode reports whether a payload module declares a
// shellcode (or Linux agent-pic) input. Agent-only modules do not.
func ModuleRequiresShellcode(module, dir, platform string) bool {
	declared, err := ModuleOptions(dir, module)
	if err != nil {
		return true
	}
	name := "shellcode"
	if strings.EqualFold(strings.TrimSpace(platform), model.PlatformLinux) {
		name = "agent-pic"
	}
	opt, ok := declared[name]
	return ok && opt != nil
}

// ModuleNameForDir derives the module name from config.json inside dir.
func ModuleNameForDir(dir string) string {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return ""
	}
	configs, err := modconfig.ReadConfigs(filepath.Join(dir, "config.json"))
	if err != nil {
		return ""
	}
	base := strings.ToLower(filepath.Base(filepath.Clean(dir)))
	detection := make([]string, 0, len(configs))
	for _, mod := range configs {
		if mod == nil {
			continue
		}
		if strings.EqualFold(mod.Name, base) {
			return strings.ToLower(mod.Name)
		}
		if mod.Detection && mod.IsLocal {
			detection = append(detection, strings.ToLower(mod.Name))
		}
	}
	if len(detection) == 1 {
		return detection[0]
	}
	return ""
}

// PlatformForModuleDir derives the platform from the source manifest when the
// module is not in the installed registry.
func PlatformForModuleDir(module, dir string) string {
	if mod, err := ReadModuleConfig(dir, module); err == nil {
		return model.PlatformForManifest(mod)
	}
	return model.PlatformForModule(module)
}

// ProducerStageExpected reports whether the loop pipeline includes a producer stage.
func ProducerStageExpected(cfg EvolveConfig, plan build.BeaconPlan) bool {
	if plan.Platform == model.PlatformLinux {
		return true
	}
	if plan.Kind == builder.BeaconKindPICO {
		return false
	}
	if cfg.InitialShellcodeGenerated || strings.TrimSpace(cfg.InitialProducer) != "" {
		return true
	}
	return cfg.BuildAgent != nil && strings.TrimSpace(cfg.ExpectedAgentUUID) != ""
}

// ValidateStages validates the configured stage names for an autonomous loop.
func ValidateStages(stages []string) error {
	_, dynamic, edr, err := ParseEvolveStages(stages)
	if err != nil {
		return err
	}
	if !dynamic && !edr {
		return fmt.Errorf("the autonomous loop requires the dynamic or edr stage for per-payload telemetry")
	}
	if dynamic && edr {
		return ErrStageConflict
	}
	return nil
}

// StageSet normalizes and validates stage names.
func StageSet(stages []string) (map[string]bool, error) {
	set := make(map[string]bool, 3)
	for _, stage := range stages {
		name := strings.ToLower(strings.TrimSpace(stage))
		switch name {
		case "":
		case string(model.StageStatic), string(model.StageDynamic), string(model.StageEDR):
			set[name] = true
		default:
			return nil, fmt.Errorf("unknown stage %q; use %s, %s, or %s", stage, model.StageStatic, model.StageDynamic, model.StageEDR)
		}
	}
	return set, nil
}

// ParseEvolveStages returns which stages are enabled.
func ParseEvolveStages(stages []string) (static, dynamic, edr bool, err error) {
	set, err := StageSet(stages)
	if err != nil {
		return false, false, false, err
	}
	return set[string(model.StageStatic)], set[string(model.StageDynamic)], set[string(model.StageEDR)], nil
}

// StageConfigured reports whether want is listed in stages.
func StageConfigured(stages []string, want string) bool {
	for _, stage := range stages {
		if strings.EqualFold(strings.TrimSpace(stage), want) {
			return true
		}
	}
	return false
}

// EnsurePayloadPreserved checks that a built carrier did not drop its shellcode payload.
func EnsurePayloadPreserved(shellcode string, artifact model.Artifact) error {
	info, err := os.Stat(shellcode)
	if err != nil {
		return fmt.Errorf("active shellcode %q: %w", shellcode, err)
	}
	if info.Size() < MinAgentShellcodeBytes {
		return fmt.Errorf("active shellcode is only %d bytes; a real agent payload is larger", info.Size())
	}
	if artifact.Size < info.Size()/MinArtifactShellcodeRatio {
		return fmt.Errorf("artifact is %d bytes but the active shellcode is %d bytes; the build removed the agent payload",
			artifact.Size, info.Size())
	}
	return nil
}

// ActiveShellcodeSize returns the byte size of path or 0 if unavailable.
func ActiveShellcodeSize(path string) int64 {
	info, err := os.Stat(strings.TrimSpace(path))
	if err != nil {
		return 0
	}
	return info.Size()
}

// RunDiagnostics formats stage errors, notes, and trace summary for one run.
func RunDiagnostics(run model.Run) string {
	var parts []string
	for _, stage := range run.Stages {
		if stage.Status == "error" || stage.Error != "" {
			parts = append(parts, stage.Tool+": "+stage.Error)
		}
	}
	if len(run.Notes) > 0 {
		parts = append(parts, "notes="+strings.Join(run.Notes, "; "))
	}
	if run.Telemetry != nil {
		parts = append(parts, fmt.Sprintf("trace=%d events=%d attribution=%s",
			run.Telemetry.TraceID, run.Telemetry.Events, HeaderOrNone(run.Telemetry.Attribution)))
	}
	if len(parts) == 0 {
		return "no stage error was reported"
	}
	return model.ClipUTF8(sanitize.SanitizeOneLine(strings.Join(parts, "; ")), 4000)
}

// InstrumentationComparable reports whether two cycles delivered the same scanner set.
func InstrumentationComparable(previous *model.Cycle, current *CycleSummary) bool {
	if previous == nil || current == nil {
		return false
	}
	var prev CycleSummary
	if json.Unmarshal([]byte(previous.Summary), &prev) != nil || prev.Telemetry == nil || current.Telemetry == nil {
		return true
	}
	return SameDelivered(&prev, current)
}

// SameDelivered reports whether two cycle summaries delivered the same scanners.
func SameDelivered(a, b *CycleSummary) bool {
	if a == nil || b == nil || a.Telemetry == nil || b.Telemetry == nil {
		return false
	}
	before := StringSet(a.Telemetry.Coverage.Delivered)
	after := StringSet(b.Telemetry.Coverage.Delivered)
	if len(before) != len(after) {
		return false
	}
	for feature := range before {
		if !after[feature] {
			return false
		}
	}
	return true
}

// StringSet converts values into a lowercased trimmed set.
func StringSet(values []string) map[string]bool {
	set := make(map[string]bool, len(values))
	for _, value := range values {
		set[strings.ToLower(strings.TrimSpace(value))] = true
	}
	return set
}

// AttributeFindingOwners attributes memory analyzer findings to the outer loader
// or inner producer PICO based on active shellcode size and address ranges.
func AttributeFindingOwners(findings []model.Finding, shellcode string) {
	size := ActiveShellcodeSize(shellcode)
	for i := range findings {
		finding := &findings[i]
		if finding.RegionSize <= 0 || finding.Owner != "" {
			continue
		}
		rule := strings.ToLower(finding.Rule)
		if !strings.HasPrefix(rule, "moneta/") && !strings.HasPrefix(rule, "patriot/") && !strings.HasPrefix(rule, "pe_sieve/") {
			continue
		}
		owner := "producer inner PICO"
		if size > 0 && finding.RegionSize >= size && finding.RegionSize <= size+0x2000 {
			owner = "loader outer PICO"
		}
		finding.Owner = owner
		finding.Detail = strings.TrimSpace(fmt.Sprintf(
			"%s; host attribution: %s (region 0x%x, active shellcode %d B)",
			finding.Detail, owner, finding.RegionSize, size))
	}
	type ownedRange struct {
		base, size uint64
		owner      string
	}
	var owned []ownedRange
	for i := range findings {
		finding := findings[i]
		if finding.RegionBase == "" || finding.Owner == "" || finding.RegionSize <= 0 {
			continue
		}
		value, err := strconv.ParseUint(finding.RegionBase, 16, 64)
		if err != nil {
			continue
		}
		owned = append(owned, ownedRange{base: value, size: uint64(finding.RegionSize), owner: finding.Owner})
	}
	ownerOfAddress := func(address uint64) string {
		for _, r := range owned {
			if address >= r.base && address < r.base+r.size {
				return r.owner
			}
		}
		return ""
	}
	detailBase := regexp.MustCompile(`0x([0-9a-fA-F]{6,16})`)
	for i := range findings {
		finding := &findings[i]
		if finding.Owner != "" || !strings.HasPrefix(strings.ToLower(finding.Rule), "pe_sieve/") {
			continue
		}
		for _, match := range detailBase.FindAllStringSubmatch(finding.Detail, -1) {
			value, err := strconv.ParseUint(match[1], 16, 64)
			if err != nil {
				continue
			}
			owner := ownerOfAddress(value)
			if owner == "" {
				continue
			}
			finding.Owner = owner
			finding.Detail = strings.TrimSpace(fmt.Sprintf(
				"%s; host attribution: %s (dump base 0x%x falls in another analyzer's attributed region)",
				finding.Detail, owner, value))
			break
		}
	}
}

func HygieneKey(item HygieneFinding) string {
	return strings.ToLower(strings.TrimSpace(item.Rule)) + "|" + strings.ToLower(strings.TrimSpace(item.Indicator))
}

func CoverageComplete(summary CycleSummary) bool {
	return len(summary.CoverageMissing) == 0
}

func SameCycle(a, b *model.Cycle) bool {
	if a == nil || b == nil {
		return false
	}
	if a.ID != 0 && b.ID != 0 {
		return a.ID == b.ID
	}
	return a.LoopID == b.LoopID && a.Iteration == b.Iteration && a.PayloadKey == b.PayloadKey
}

func CountFindings(findings []model.Finding) FindingCounts {
	counts := FindingCounts{Total: len(findings)}
	for _, finding := range findings {
		severity := strings.ToLower(strings.TrimSpace(finding.Severity))
		class := analysis.ClassifyFinding(finding)
		switch severity {
		case "critical", "high":
			counts.High++
			switch class {
			case analysis.FindingDetection:
				counts.DetectionHigh++
			case analysis.FindingHygiene:
				counts.HygieneHigh++
			case analysis.FindingMemory:
				counts.MemoryHigh++
			}
		case "medium":
			counts.Medium++
			switch class {
			case analysis.FindingDetection:
				counts.DetectionMedium++
			case analysis.FindingHygiene:
				counts.HygieneMedium++
			case analysis.FindingMemory:
				counts.MemoryMedium++
			}
		}
		if finding.Stage == model.StageStatic {
			counts.Static++
		}
		if class == analysis.FindingHygiene {
			counts.HygieneStatic++
		}
		if class != analysis.FindingContext {
			counts.StableTotal++
		}
		if (class == analysis.FindingDetection || class == analysis.FindingMemory) && finding.Owner != "" && finding.RegionSize > 0 {
			if counts.Keys == nil {
				counts.Keys = make(map[string]struct{})
			}
			counts.Keys[FindingKey(finding)] = struct{}{}
		}
	}
	return counts
}

func FindingRegression(previous, current FindingCounts) bool {
	if current.HygieneHigh > previous.HygieneHigh || current.DetectionHigh > previous.DetectionHigh {
		return true
	}
	if current.Verdicts != previous.Verdicts {
		return current.Verdicts > previous.Verdicts
	}
	deterministic := DeterministicFindingScore(previous, current)
	if deterministic != 0 {
		return deterministic < 0
	}
	if SampledFindingScore(previous, current) < -FindingNoiseBand {
		return true
	}
	if len(previous.Keys) > 0 && len(current.Keys) > 0 {
		if added, removed := RegionKeyDelta(previous.Keys, current.Keys); added > 0 && removed == 0 {
			return true
		}
	}
	return false
}

func RegionKeyDelta(previous, current map[string]struct{}) (added, removed int) {
	for key := range current {
		if _, ok := previous[key]; !ok {
			added++
		}
	}
	for key := range previous {
		if _, ok := current[key]; !ok {
			removed++
		}
	}
	return added, removed
}

func DeterministicFindingScore(previous, current FindingCounts) float64 {
	return 4*float64(previous.DetectionHigh-current.DetectionHigh) +
		3*float64(previous.Static-current.Static) +
		3*float64(previous.HygieneHigh-current.HygieneHigh)
}

func SampledFindingScore(previous, current FindingCounts) float64 {
	return 2 * float64(previous.DetectionMedium-current.DetectionMedium)
}

func CountsFromSummary(summary CycleSummary, total int) FindingCounts {
	counts := FindingCounts{
		High: summary.HighFindings, Medium: summary.MediumFindings,
		Static: summary.StaticFindings, Total: total,
		Verdicts: len(summary.Verdicts),
	}
	if summary.DetectionClassified {
		counts.DetectionHigh = summary.DetectionHigh
		counts.DetectionMedium = summary.DetectionMedium
		counts.HygieneHigh = summary.HygieneHigh
		counts.HygieneMedium = summary.HygieneMedium
		counts.HygieneStatic = summary.HygieneStatic
		counts.StableTotal = summary.StableTotal
		counts.Keys = KeySet(summary.RegionKeys)
		return counts
	}
	counts.DetectionHigh = counts.High
	counts.DetectionMedium = counts.Medium
	counts.HygieneStatic = counts.Static
	counts.StableTotal = total
	return counts
}

func CycleFindingCounts(cycle *model.Cycle) FindingCounts {
	if cycle == nil {
		return FindingCounts{}
	}
	counts := FindingCounts{Total: cycle.Findings}
	if strings.TrimSpace(cycle.Summary) == "" {
		return counts
	}
	var summary CycleSummary
	if json.Unmarshal([]byte(cycle.Summary), &summary) != nil {
		return counts
	}
	counts = CountsFromSummary(summary, cycle.Findings)
	if cycle.Verdicts > counts.Verdicts {
		counts.Verdicts = cycle.Verdicts
	}
	return counts
}

func SummaryFindingCounts(summary CycleSummary, total int) FindingCounts {
	return CountsFromSummary(summary, total)
}

func LastVerifiedCycle(cycles []model.Cycle) *model.Cycle {
	for i := len(cycles) - 1; i >= 0; i-- {
		if cycles[i].Execution == ExecutionVerified {
			return &cycles[i]
		}
	}
	return nil
}

func ShortPayloadKey(key string) string {
	return pathutil.ShortSHA(strings.TrimPrefix(strings.TrimSpace(key), "sha256:"))
}

func WriteLoopReport(storeRoot, loopID, report string) (string, error) {
	return WriteLoopText(storeRoot, loopID, report)
}

func WriteLoopSummary(storeRoot, loopID, summary string) (string, error) {
	return WriteLoopText(storeRoot, loopID+"-summary", summary)
}

func WriteLoopText(storeRoot, name, text string) (string, error) {
	if strings.TrimSpace(storeRoot) == "" {
		return "", fmt.Errorf("store root is empty")
	}
	dir := filepath.Join(storeRoot, "reports")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	name = pathutil.SanitizeName(name)
	if name == "" {
		name = "loop"
	}
	path := filepath.Join(dir, name+".md")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		return "", err
	}
	return path, nil
}

func HeaderOrNone(value string) string {
	if strings.TrimSpace(value) == "" {
		return "none"
	}
	return value
}

func JoinOrNone(values []string) string {
	if len(values) == 0 {
		return "none"
	}
	return strings.Join(values, ",")
}

func LimitStrings(values []string, n int) []string {
	if len(values) <= n {
		return values
	}
	return values[:n]
}

func FindingKey(finding model.Finding) string {
	if finding.Owner != "" && finding.RegionSize > 0 {
		return fmt.Sprintf("%s|%s|0x%x", finding.Rule, finding.Owner, RegionSizeClass(finding.RegionSize))
	}
	return finding.Rule + "|" + finding.Indicator
}

func KeySet(keys []string) map[string]struct{} {
	if len(keys) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(keys))
	for _, key := range keys {
		set[key] = struct{}{}
	}
	return set
}

func RegionSizeClass(size int64) int64 {
	const page = 0x1000
	if size <= 0 {
		return 0
	}
	return (size + page - 1) &^ (page - 1)
}

func AttemptLabel(attempt int) string {
	if attempt <= 1 {
		return "base"
	}
	return fmt.Sprintf("r%d", attempt)
}

func LastGoodRef(cycle *model.Cycle) string {
	if cycle == nil {
		return "none"
	}
	if cycle.PayloadKey != "" {
		return cycle.PayloadKey
	}
	return pathutil.ShortSHA(cycle.RunID)
}

// FormatBuildOptions renders a sorted key=value option summary.
func FormatBuildOptions(opts map[string]string) string {
	if len(opts) == 0 {
		return "module defaults"
	}
	names := make([]string, 0, len(opts))
	for name := range opts {
		names = append(names, name)
	}
	slices.Sort(names)
	parts := make([]string, 0, len(names))
	for _, name := range names {
		value := strings.TrimSpace(opts[name])
		if value == "" {
			value = `""`
		}
		parts = append(parts, name+"="+value)
	}
	return strings.Join(parts, " ")
}

const (
	MaxStageResultBytes = 2 << 20
	rawTruncationMarker = "[truncated]"
)

type rawLimits struct {
	maxString    int
	maxRawOutput int
	maxArray     int
	maxDepth     int
	dropRedEdr   bool
}

func hasRedEdrBlock(decoded any) bool {
	top, ok := decoded.(map[string]any)
	if !ok {
		return false
	}
	for key, child := range top {
		if strings.EqualFold(key, "rededr") {
			return true
		}
		if strings.EqualFold(key, "results") {
			if nested, ok := child.(map[string]any); ok {
				for nestedKey := range nested {
					if strings.EqualFold(nestedKey, "rededr") {
						return true
					}
				}
			}
		}
	}
	return false
}

// TrimRaw shrinks oversized sandbox JSON payloads to fit MaxStageResultBytes.
// RedEdr event arrays are imported separately into telemetry.db from the full
// untrimmed response, so TrimRaw strips bulky RedEdr streams first (losslessly
// preserving all other analyzer blocks when that alone fits) before falling
// back to progressively tighter string and array truncation.
func TrimRaw(raw json.RawMessage) json.RawMessage {
	if len(raw) <= MaxStageResultBytes {
		return raw
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var decoded any
	if dec.Decode(&decoded) != nil {
		return truncatedRawNote(len(raw))
	}
	passes := make([]rawLimits, 0, 5)
	if hasRedEdrBlock(decoded) {
		passes = append(passes, rawLimits{maxDepth: 64, dropRedEdr: true})
	}
	passes = append(passes,
		rawLimits{maxString: 4096, maxRawOutput: 65536, maxArray: 256, maxDepth: 24, dropRedEdr: true},
		rawLimits{maxString: 1024, maxRawOutput: 16384, maxArray: 128, maxDepth: 24, dropRedEdr: true},
		rawLimits{maxString: 256, maxRawOutput: 4096, maxArray: 64, maxDepth: 16, dropRedEdr: true},
		rawLimits{maxString: 64, maxRawOutput: 64, maxArray: 16, maxDepth: 8, dropRedEdr: true},
	)
	for _, limits := range passes {
		shrunk, err := json.Marshal(shrinkJSON(decoded, limits, 0, ""))
		if err == nil && len(shrunk) <= MaxStageResultBytes {
			return shrunk
		}
	}
	return truncatedRawNote(len(raw))
}

func shrinkJSON(value any, limits rawLimits, depth int, fieldKey string) any {
	switch typed := value.(type) {
	case map[string]any:
		if limits.maxDepth > 0 && depth >= limits.maxDepth {
			return rawTruncationMarker
		}
		out := make(map[string]any, len(typed))
		for key, child := range typed {
			if limits.dropRedEdr &&
				(depth == 0 || (depth == 1 && strings.EqualFold(fieldKey, "results"))) &&
				strings.EqualFold(key, "rededr") {
				out[key] = map[string]any{"trimmed": true}
				continue
			}
			out[key] = shrinkJSON(child, limits, depth+1, key)
		}
		return out
	case []any:
		if limits.maxArray > 0 && len(typed) > limits.maxArray {
			typed = typed[:limits.maxArray]
		}
		out := make([]any, len(typed))
		for i, child := range typed {
			out[i] = shrinkJSON(child, limits, depth+1, fieldKey)
		}
		return out
	case string:
		limit := limits.maxString
		if limits.maxRawOutput > limit && strings.EqualFold(fieldKey, "raw_output") {
			limit = limits.maxRawOutput
		}
		if limit > 0 {
			return model.ClipUTF8(typed, limit)
		}
		return typed
	}
	return value
}

func truncatedRawNote(size int) json.RawMessage {
	replacement, _ := json.Marshal(map[string]any{
		"truncated":      true,
		"original_bytes": size,
		"note":           "sandbox result exceeded the persistence bound",
	})
	return replacement
}

// MemoryFinding is one parsed rule/indicator pair stored in loop memory and reports.
type MemoryFinding struct {
	Rule      string
	Indicator string
	Stage     string
	Severity  string
	Direction string
}

func (f MemoryFinding) Key() string {
	if f.Rule != "" {
		return f.Rule + "\x00" + f.Indicator
	}
	return "\x00" + f.Indicator
}

// ParseMemoryFinding splits a stored top-finding line such as
// "high pe/checksum PE checksum" into severity, rule, and indicator.
func ParseMemoryFinding(text string) (MemoryFinding, bool) {
	text = strings.TrimSpace(text)
	if text == "" {
		return MemoryFinding{}, false
	}
	fields := strings.Fields(text)
	severity := ""
	rest := text
	if len(fields) > 0 {
		switch strings.ToLower(fields[0]) {
		case "critical", "high", "medium", "low", "info":
			severity = strings.ToLower(fields[0])
			rest = strings.TrimSpace(strings.TrimPrefix(text, fields[0]))
		}
	}
	rule := ""
	indicator := rest
	if parts := strings.Fields(rest); len(parts) > 0 && strings.Contains(parts[0], "/") {
		rule = parts[0]
		indicator = strings.TrimSpace(strings.TrimPrefix(rest, parts[0]))
	}
	if rule == "" && indicator == "" {
		return MemoryFinding{}, false
	}
	stage := ""
	switch {
	case strings.HasPrefix(rule, "telemetry/"):
		stage = string(model.StageTelemetry)
	case strings.HasPrefix(rule, "pe/"), strings.HasPrefix(rule, "analyzer/static"):
		stage = string(model.StageStatic)
	case strings.HasPrefix(rule, "analyzer/dynamic"):
		stage = string(model.StageDynamic)
	}
	return MemoryFinding{Rule: rule, Indicator: indicator, Stage: stage, Severity: severity}, true
}

func MemorySeverityRank(severity string) int {
	switch strings.ToLower(severity) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func MemoryVolatileFinding(finding MemoryFinding) bool {
	text := strings.ToLower(finding.Rule + " " + finding.Indicator)
	for _, marker := range []string{"base:", "protection:", "size:", "at base"} {
		if strings.Contains(text, marker) {
			return true
		}
	}
	for _, field := range strings.Fields(text) {
		if len(field) >= 10 && strings.HasPrefix(field, "0x") {
			return true
		}
	}
	return false
}

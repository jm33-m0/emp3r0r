package model

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

//go:embed default_rules.yaml
var defaultRulesYAML []byte

// MaxRulesFileBytes bounds external YAML rule files loaded from disk or HTTP.
const MaxRulesFileBytes = 1 << 20

// SeverityBand defines the Noisy-OR anchor and ceiling for one severity tier.
type SeverityBand struct {
	Anchor  float64 `yaml:"anchor" json:"anchor"`
	Ceiling float64 `yaml:"ceiling" json:"ceiling"`
}

// ScoringConfig holds the Noisy-OR weights, bands, and risk level thresholds.
type ScoringConfig struct {
	ExtraWeightScale     float64                 `yaml:"extra_weight_scale" json:"extra_weight_scale"`
	BandFloor            float64                 `yaml:"band_floor,omitempty" json:"band_floor,omitempty"`
	CeilingBandScale     float64                 `yaml:"ceiling_band_scale,omitempty" json:"ceiling_band_scale,omitempty"`
	MaxCandidateSpread   float64                 `yaml:"max_candidate_spread,omitempty" json:"max_candidate_spread,omitempty"`
	TraitNoiseFloor      float64                 `yaml:"trait_noise_floor,omitempty" json:"trait_noise_floor,omitempty"`
	MinModuleHeaderSpan  uint64                  `yaml:"min_module_header_span,omitempty" json:"min_module_header_span,omitempty"`
	ActionableSeverities []string                `yaml:"actionable_severities" json:"actionable_severities"`
	Weights              map[string]float64      `yaml:"weights" json:"weights"`
	Bands                map[string]SeverityBand `yaml:"bands" json:"bands"`
	LevelThresholds      map[string]float64      `yaml:"level_thresholds" json:"level_thresholds"`
}

// ClassificationConfig maps tools and suppressed rules into scoring tiers.
type ClassificationConfig struct {
	MemoryScanners     []string `yaml:"memory_scanners,omitempty" json:"memory_scanners,omitempty"`
	ContextTools       []string `yaml:"context_tools,omitempty" json:"context_tools,omitempty"`
	EDRSuppressedRules []string `yaml:"edr_suppressed_rules,omitempty" json:"edr_suppressed_rules,omitempty"`
}

// FiltersConfig holds configurable path, module, scanner, and runtime filters.
type FiltersConfig struct {
	SystemPaths          []string `yaml:"system_paths,omitempty" json:"system_paths,omitempty"`
	WritableExecPaths    []string `yaml:"writable_exec_paths,omitempty" json:"writable_exec_paths,omitempty"`
	IgnoredHostImages    []string `yaml:"ignored_host_images,omitempty" json:"ignored_host_images,omitempty"`
	DLLHostImages        []string `yaml:"dll_host_images,omitempty" json:"dll_host_images,omitempty"`
	ScannerPatterns      []string `yaml:"scanner_patterns,omitempty" json:"scanner_patterns,omitempty"`
	AmbientModules       []string `yaml:"ambient_modules,omitempty" json:"ambient_modules,omitempty"`
	ContainerRuntimes    []string `yaml:"container_runtimes,omitempty" json:"container_runtimes,omitempty"`
	UnbackedStackMarkers []string `yaml:"unbacked_stack_markers,omitempty" json:"unbacked_stack_markers,omitempty"`
}

// PEHygieneConfig holds static PE hygiene thresholds and exemptions.
type PEHygieneConfig struct {
	EntropyHigh              float64  `yaml:"entropy_high,omitempty" json:"entropy_high,omitempty"`
	EntropyMedium            float64  `yaml:"entropy_medium,omitempty" json:"entropy_medium,omitempty"`
	ChecksumExemptToolchains []string `yaml:"checksum_exempt_toolchains,omitempty" json:"checksum_exempt_toolchains,omitempty"`
}

// MonetaConfig holds Moneta analyzer filter settings.
type MonetaConfig struct {
	IgnoreAnnotations []string `yaml:"ignore_annotations,omitempty" json:"ignore_annotations,omitempty"`
}

// AnalyzersConfig holds per-analyzer rule overrides.
type AnalyzersConfig struct {
	PEHygiene PEHygieneConfig `yaml:"pe_hygiene,omitempty" json:"pe_hygiene,omitempty"`
	Moneta    MonetaConfig    `yaml:"moneta,omitempty" json:"moneta,omitempty"`
}

// RuleMatch specifies the predicates for a single-event telemetry rule.
type RuleMatch struct {
	Operation           []string `yaml:"operation,omitempty" json:"operation,omitempty"`
	EventID             []int64  `yaml:"event_id,omitempty" json:"event_id,omitempty"`
	CrossProcess        *bool    `yaml:"cross_process,omitempty" json:"cross_process,omitempty"`
	TargetZeroAsRemote  bool     `yaml:"target_zero_as_remote,omitempty" json:"target_zero_as_remote,omitempty"`
	AccessMaskAny       []int64  `yaml:"access_mask_any,omitempty" json:"access_mask_any,omitempty"`
	AccessMaskAll       []int64  `yaml:"access_mask_all,omitempty" json:"access_mask_all,omitempty"`
	TargetImageContains []string `yaml:"target_image_contains,omitempty" json:"target_image_contains,omitempty"`
	ImageContains       []string `yaml:"image_contains,omitempty" json:"image_contains,omitempty"`
	PathContains        []string `yaml:"path_contains,omitempty" json:"path_contains,omitempty"`
	ProtectionContains  []string `yaml:"protection_contains,omitempty" json:"protection_contains,omitempty"`
	APIContains         []string `yaml:"api_contains,omitempty" json:"api_contains,omitempty"`
	UnbackedStack       *bool    `yaml:"unbacked_stack,omitempty" json:"unbacked_stack,omitempty"`
	ExcludeSystemPath   bool     `yaml:"exclude_system_path,omitempty" json:"exclude_system_path,omitempty"`
	WritableExecPath    bool     `yaml:"writable_exec_path,omitempty" json:"writable_exec_path,omitempty"`
	DefenderVerdict     bool     `yaml:"defender_verdict,omitempty" json:"defender_verdict,omitempty"`
	DefenderScan        bool     `yaml:"defender_scan,omitempty" json:"defender_scan,omitempty"`
	MinSize             int64    `yaml:"min_size,omitempty" json:"min_size,omitempty"`
	MaxSize             int64    `yaml:"max_size,omitempty" json:"max_size,omitempty"`
}

// TelemetryRule classifies one normalized telemetry event into a Finding.
type TelemetryRule struct {
	ID           string    `yaml:"id" json:"id"`
	Platform     string    `yaml:"platform,omitempty" json:"platform,omitempty"`
	Category     string    `yaml:"category" json:"category"`
	Severity     string    `yaml:"severity" json:"severity"`
	Indicator    string    `yaml:"indicator" json:"indicator"`
	Signal       string    `yaml:"signal,omitempty" json:"signal,omitempty"`
	Actionable   *bool     `yaml:"actionable,omitempty" json:"actionable,omitempty"`
	SourceHint   string    `yaml:"source_hint,omitempty" json:"source_hint,omitempty"`
	DetectorTags []string  `yaml:"detector_tags,omitempty" json:"detector_tags,omitempty"`
	Limit        int       `yaml:"limit,omitempty" json:"limit,omitempty"`
	Match        RuleMatch `yaml:"match" json:"match"`
}

// CorrelationRule emits a finding when any listed combination of single-event
// rule IDs fires within the same trace.
type CorrelationRule struct {
	ID         string     `yaml:"id" json:"id"`
	Severity   string     `yaml:"severity" json:"severity"`
	Indicator  string     `yaml:"indicator" json:"indicator"`
	Detail     string     `yaml:"detail" json:"detail"`
	RequireAny [][]string `yaml:"require_any" json:"require_any"`
}

// TelemetryRuleSet is the parsed representation of telemetry_rules.yaml.
type TelemetryRuleSet struct {
	Version        int                  `yaml:"version" json:"version"`
	Scoring        ScoringConfig        `yaml:"scoring" json:"scoring"`
	Classification ClassificationConfig `yaml:"classification,omitempty" json:"classification,omitempty"`
	Filters        FiltersConfig        `yaml:"filters,omitempty" json:"filters,omitempty"`
	Analyzers      AnalyzersConfig      `yaml:"analyzers,omitempty" json:"analyzers,omitempty"`
	Rules          []TelemetryRule      `yaml:"rules" json:"rules"`
	Correlations   []CorrelationRule    `yaml:"correlations" json:"correlations"`
	RawYAML        []byte               `yaml:"-" json:"-"`
	SHA256         string               `yaml:"-" json:"sha256,omitempty"`
	Source         string               `yaml:"-" json:"source,omitempty"`

	byCategory map[string][]TelemetryRule
}

// TelemetryEventView carries the fields evaluated by RuleMatch predicates.
type TelemetryEventView struct {
	Platform           string
	Category           string
	Event              string
	Operation          string
	EventID            int64
	ActorPID           int64
	TargetPID          int64
	TargetImage        string
	Image              string
	Path               string
	Protection         string
	Access             int64
	Size               int64
	Stack              string
	IsSystemPath       bool
	IsWritableExecPath bool
	DefenderVerdict    bool
	DefenderScan       bool
}

var (
	activeRulesMu      sync.RWMutex
	activeRules        *TelemetryRuleSet
	activeRulesWatch   string
	activeRulesModNS   int64
	activeRulesSize    int64
	activeRulesPinned  bool
	defaultRulesVal    *TelemetryRuleSet
	defaultRulesErr    error
	defaultOnce        sync.Once
)

// DefaultRulesYAML returns a copy of the embedded default YAML bytes.
func DefaultRulesYAML() []byte {
	out := make([]byte, len(defaultRulesYAML))
	copy(out, defaultRulesYAML)
	return out
}

// DefaultRuleSet returns the parsed embedded default ruleset.
func DefaultRuleSet() *TelemetryRuleSet {
	defaultOnce.Do(func() {
		defaultRulesVal, defaultRulesErr = ParseRuleSet(defaultRulesYAML, "embedded")
		if defaultRulesErr != nil {
			panic("invalid embedded default_rules.yaml: " + defaultRulesErr.Error())
		}
	})
	return defaultRulesVal
}

// ActiveRuleSet returns the active ruleset. When a watched file path is active
// (via LoadAndActivateRules, WatchRulesFile, or EMP3R0R_DETECTION_RULES), it
// hot-reloads automatically whenever the file's mtime or size changes. If the
// file is mid-edit or temporarily invalid, the last known-good ruleset is kept.
func ActiveRuleSet() *TelemetryRuleSet {
	activeRulesMu.RLock()
	rs := activeRules
	watch := activeRulesWatch
	modNS := activeRulesModNS
	size := activeRulesSize
	pinned := activeRulesPinned
	activeRulesMu.RUnlock()

	if pinned && rs != nil {
		return rs
	}
	if watch == "" {
		if envPath := strings.TrimSpace(os.Getenv("EMP3R0R_DETECTION_RULES")); envPath != "" {
			watch = ExpandHomePath(envPath)
		}
	}
	if watch != "" {
		if info, err := os.Stat(watch); err == nil && info.Mode().IsRegular() {
			curMod := info.ModTime().UnixNano()
			curSize := info.Size()
			if rs == nil || watch != activeRulesWatchSnapshot() || curMod != modNS || curSize != size {
				if loaded, loadErr := LoadRuleSetFromFile(watch); loadErr == nil {
					activeRulesMu.Lock()
					if !activeRulesPinned {
						activeRules = loaded
						activeRulesWatch = watch
						activeRulesModNS = curMod
						activeRulesSize = curSize
					}
					rs = activeRules
					activeRulesMu.Unlock()
					if rs != nil {
						return rs
					}
				}
			}
		}
	}
	if rs != nil {
		return rs
	}
	return DefaultRuleSet()
}

func activeRulesWatchSnapshot() string {
	activeRulesMu.RLock()
	defer activeRulesMu.RUnlock()
	return activeRulesWatch
}

// SetActiveRuleSet replaces the process-wide active ruleset with an in-memory
// ruleset (clearing any watched file path). Passing nil resets back to the
// embedded default.
func SetActiveRuleSet(rs *TelemetryRuleSet) {
	activeRulesMu.Lock()
	activeRules = rs
	activeRulesWatch = ""
	activeRulesModNS = 0
	activeRulesSize = 0
	activeRulesPinned = rs != nil
	activeRulesMu.Unlock()
}

// WatchRulesFile loads a YAML rules file from disk, installs it as the active
// ruleset, and watches its path for on-the-fly mtime/size hot-reloads.
func WatchRulesFile(path string) (*TelemetryRuleSet, error) {
	clean := ExpandHomePath(strings.TrimSpace(path))
	info, err := os.Stat(clean)
	if err != nil {
		return nil, fmt.Errorf("stat rules file %s: %w", clean, err)
	}
	loaded, err := LoadRuleSetFromFile(clean)
	if err != nil {
		return nil, err
	}
	activeRulesMu.Lock()
	activeRules = loaded
	activeRulesWatch = clean
	activeRulesModNS = info.ModTime().UnixNano()
	activeRulesSize = info.Size()
	activeRulesPinned = false
	activeRulesMu.Unlock()
	return loaded, nil
}

// ReloadActiveRuleSet explicitly checks the watched rules file (if any) and
// reports whether the active ruleset changed along with any parse/read error.
func ReloadActiveRuleSet() (*TelemetryRuleSet, bool, error) {
	activeRulesMu.RLock()
	watch := activeRulesWatch
	prevSHA := ""
	if activeRules != nil {
		prevSHA = activeRules.SHA256
	}
	pinned := activeRulesPinned
	activeRulesMu.RUnlock()

	if pinned || watch == "" {
		return ActiveRuleSet(), false, nil
	}
	loaded, err := WatchRulesFile(watch)
	if err != nil {
		return ActiveRuleSet(), false, err
	}
	return loaded, loaded.SHA256 != prevSHA, nil
}

// ResetActiveRuleSet restores the embedded default ruleset and clears any
// watched rules file.
func ResetActiveRuleSet() {
	SetActiveRuleSet(nil)
}

// ParseRuleSet decodes, validates, and indexes a YAML telemetry ruleset.
func ParseRuleSet(data []byte, source string) (*TelemetryRuleSet, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("telemetry rules YAML is empty")
	}
	if len(data) > MaxRulesFileBytes {
		return nil, fmt.Errorf("telemetry rules YAML exceeds %d bytes", MaxRulesFileBytes)
	}
	var rs TelemetryRuleSet
	if err := yaml.Unmarshal(data, &rs); err != nil {
		return nil, fmt.Errorf("parse telemetry rules YAML: %w", err)
	}
	if err := rs.validateAndIndex(); err != nil {
		return nil, err
	}
	raw := make([]byte, len(data))
	copy(raw, data)
	rs.RawYAML = raw
	sum := sha256.Sum256(raw)
	rs.SHA256 = hex.EncodeToString(sum[:])
	rs.Source = source
	return &rs, nil
}

// LoadRuleSetFromFile reads and parses a YAML rules file from disk.
func LoadRuleSetFromFile(path string) (*TelemetryRuleSet, error) {
	clean := ExpandHomePath(strings.TrimSpace(path))
	if clean == "" {
		return nil, fmt.Errorf("empty rules file path")
	}
	info, err := os.Stat(clean)
	if err != nil {
		return nil, fmt.Errorf("stat rules file %s: %w", clean, err)
	}
	if !info.Mode().IsRegular() || info.Size() > MaxRulesFileBytes {
		return nil, fmt.Errorf("rules file %s must be a regular file <= %d bytes", clean, MaxRulesFileBytes)
	}
	data, err := os.ReadFile(clean)
	if err != nil {
		return nil, fmt.Errorf("read rules file %s: %w", clean, err)
	}
	return ParseRuleSet(data, clean)
}

// RulesPath resolves the local rules override path from explicitPath,
// EMP3R0R_DETECTION_RULES, or <storeRoot>/rules.yaml (if present).
func RulesPath(storeRoot, explicitPath string) string {
	if p := strings.TrimSpace(explicitPath); p != "" {
		return ExpandHomePath(p)
	}
	if env := strings.TrimSpace(os.Getenv("EMP3R0R_DETECTION_RULES")); env != "" {
		return ExpandHomePath(env)
	}
	if strings.TrimSpace(storeRoot) != "" {
		candidate := filepath.Join(storeRoot, "rules.yaml")
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() {
			return candidate
		}
	}
	return ""
}

// LoadAndActivateRules loads a local override file if configured, activates it,
// and watches it for on-the-fly hot-reloads. Returns (rs, isLocalOverride, err).
// When no local override exists, the active/default ruleset is returned without
// overriding an already synced ruleset.
func LoadAndActivateRules(storeRoot, explicitPath string) (*TelemetryRuleSet, bool, error) {
	path := RulesPath(storeRoot, explicitPath)
	if path == "" {
		return ActiveRuleSet(), false, nil
	}
	rs, err := WatchRulesFile(path)
	if err != nil {
		return nil, true, err
	}
	return rs, true, nil
}

func (rs *TelemetryRuleSet) validateAndIndex() error {
	if rs.Version <= 0 {
		rs.Version = 1
	}
	if rs.Version != 1 {
		return fmt.Errorf("unsupported telemetry rules version %d (want 1)", rs.Version)
	}
	if rs.Scoring.ExtraWeightScale <= 0 {
		rs.Scoring.ExtraWeightScale = 8.0
	}
	if rs.Scoring.BandFloor <= 0 {
		rs.Scoring.BandFloor = 0.05
	}
	if rs.Scoring.CeilingBandScale <= 0 {
		rs.Scoring.CeilingBandScale = 0.25
	}
	if rs.Scoring.MaxCandidateSpread <= 0 {
		rs.Scoring.MaxCandidateSpread = 0.06
	}
	if rs.Scoring.TraitNoiseFloor <= 0 {
		rs.Scoring.TraitNoiseFloor = 0.02
	}
	if rs.Scoring.MinModuleHeaderSpan == 0 {
		rs.Scoring.MinModuleHeaderSpan = 0x2000
	}
	if len(rs.Scoring.ActionableSeverities) == 0 {
		rs.Scoring.ActionableSeverities = []string{"critical", "high", "medium"}
	}
	if rs.Scoring.Weights == nil {
		rs.Scoring.Weights = map[string]float64{
			"critical": 10.0, "high": 4.0, "medium": 1.5, "low": 0.5,
		}
	}
	if rs.Scoring.Bands == nil {
		rs.Scoring.Bands = map[string]SeverityBand{
			"critical": {Anchor: 0.90, Ceiling: 0.98},
			"high":     {Anchor: 0.55, Ceiling: 0.78},
			"medium":   {Anchor: 0.20, Ceiling: 0.50},
			"low":      {Anchor: 0.05, Ceiling: 0.25},
		}
	}
	for sev, band := range rs.Scoring.Bands {
		if band.Anchor < 0 || band.Anchor > 1 || band.Ceiling < band.Anchor || band.Ceiling > 1 {
			return fmt.Errorf("invalid scoring band for %q: anchor=%v ceiling=%v", sev, band.Anchor, band.Ceiling)
		}
	}
	if rs.Scoring.LevelThresholds == nil {
		rs.Scoring.LevelThresholds = map[string]float64{
			"critical": 0.90, "high": 0.70, "medium": 0.40,
		}
	}
	rs.applySectionDefaults()
	rs.byCategory = make(map[string][]TelemetryRule)
	for i := range rs.Rules {
		r := &rs.Rules[i]
		r.ID = strings.TrimSpace(r.ID)
		r.Platform = strings.ToLower(strings.TrimSpace(r.Platform))
		r.Category = strings.ToLower(strings.TrimSpace(r.Category))
		r.Severity = strings.ToLower(strings.TrimSpace(r.Severity))
		if r.ID == "" || r.Category == "" {
			return fmt.Errorf("rule #%d missing id or category", i)
		}
		switch r.Severity {
		case "critical", "high", "medium", "low", "info":
		default:
			return fmt.Errorf("rule %q has invalid severity %q", r.ID, r.Severity)
		}
		if r.Signal == "" {
			r.Signal = "signal"
		}
		rs.byCategory[r.Category] = append(rs.byCategory[r.Category], *r)
	}
	for i := range rs.Correlations {
		c := &rs.Correlations[i]
		c.ID = strings.TrimSpace(c.ID)
		c.Severity = strings.ToLower(strings.TrimSpace(c.Severity))
		if c.ID == "" || len(c.RequireAny) == 0 {
			return fmt.Errorf("correlation #%d missing id or require_any", i)
		}
	}
	return nil
}

// SeverityWeight returns the configured Noisy-OR weight for a severity level.
func (s ScoringConfig) SeverityWeight(severity string) float64 {
	return s.Weights[strings.ToLower(strings.TrimSpace(severity))]
}

// IsActionableWeight reports whether weight meets the minimum actionable
// severity threshold configured in ActionableSeverities.
func (s ScoringConfig) IsActionableWeight(weight float64) bool {
	if weight <= 0 {
		return false
	}
	minActionable := 0.0
	for _, sev := range s.ActionableSeverities {
		w := s.SeverityWeight(sev)
		if w > 0 && (minActionable == 0 || w < minActionable) {
			minActionable = w
		}
	}
	if minActionable == 0 {
		minActionable = 1.5
	}
	return weight >= minActionable
}

// BandForMaxWeight returns the (anchor, ceiling) band matching maxWeight.
func (s ScoringConfig) BandForMaxWeight(maxWeight float64) (anchor, ceiling float64) {
	if maxWeight <= 0 {
		return 0, 0
	}
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		w := s.SeverityWeight(sev)
		if sev == "low" || (w > 0 && maxWeight >= w) {
			if band, ok := s.Bands[sev]; ok {
				return band.Anchor, band.Ceiling
			}
		}
	}
	return 0, 0
}

// applySectionDefaults populates optional classification, filter, and analyzer
// sections so minimal custom YAML files inherit sensible built-in defaults.
func (rs *TelemetryRuleSet) applySectionDefaults() {
	if len(rs.Classification.MemoryScanners) == 0 {
		rs.Classification.MemoryScanners = []string{
			"moneta", "pe_sieve", "pe-sieve", "patriot", "hsb", "memory",
			"hollows_hunter", "hollows-hunter", "hollowshunter",
		}
	}
	if len(rs.Classification.ContextTools) == 0 {
		rs.Classification.ContextTools = []string{"stringnalyzer"}
	}
	if len(rs.Classification.EDRSuppressedRules) == 0 {
		rs.Classification.EDRSuppressedRules = []string{
			"process termination followed by deletion",
			"elastic/process-termination-followed-by-deletion",
		}
	}
	if len(rs.Filters.SystemPaths) == 0 {
		rs.Filters.SystemPaths = []string{
			`\windows\`, `\program files\`, `\programdata\microsoft\windows defender\`, `\systemroot\`,
			"/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/etc/",
		}
	}
	if len(rs.Filters.WritableExecPaths) == 0 {
		rs.Filters.WritableExecPaths = []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/root/"}
	}
	if len(rs.Filters.IgnoredHostImages) == 0 {
		rs.Filters.IgnoredHostImages = []string{"dll_runner.exe", "whiskers.exe"}
	}
	if len(rs.Filters.DLLHostImages) == 0 {
		rs.Filters.DLLHostImages = []string{"rundll32.exe", "regsvr32.exe", "dll_runner.exe", "whiskers.exe"}
	}
	if len(rs.Filters.ScannerPatterns) == 0 {
		rs.Filters.ScannerPatterns = []string{
			"msmpeng", "mpengine", "mssense", "windefend", "rededr",
			`\litterbox\scanners\`, `\scanners\`, `\litterbox\rededr\`,
			"pe-sieve", "hollowshunter", "moneta",
		}
	}
	if len(rs.Filters.AmbientModules) == 0 {
		rs.Filters.AmbientModules = []string{
			"msvcp140.dll", "msvcp140_1.dll", "msvcp140_2.dll",
			"vcruntime140.dll", "vcruntime140_1.dll", "concrt140.dll",
			"ucrtbase.dll", "apphelp.dll", "dbgcore.dll", "dbghelp.dll",
		}
	}
	if len(rs.Filters.ContainerRuntimes) == 0 {
		rs.Filters.ContainerRuntimes = []string{"crun", "conmon", "runc", "podman", "pause"}
	}
	if len(rs.Filters.UnbackedStackMarkers) == 0 {
		rs.Filters.UnbackedStackMarkers = []string{"unbacked", "unknown", "<unknown>", "no_module", "private"}
	}
	if rs.Analyzers.PEHygiene.EntropyHigh <= 0 {
		rs.Analyzers.PEHygiene.EntropyHigh = 7.5
	}
	if rs.Analyzers.PEHygiene.EntropyMedium <= 0 {
		rs.Analyzers.PEHygiene.EntropyMedium = 6.8
	}
	if len(rs.Analyzers.PEHygiene.ChecksumExemptToolchains) == 0 {
		rs.Analyzers.PEHygiene.ChecksumExemptToolchains = []string{"go", "rust"}
	}
	if len(rs.Analyzers.Moneta.IgnoreAnnotations) == 0 {
		rs.Analyzers.Moneta.IgnoreAnnotations = []string{"unsigned module"}
	}
}

// IsMemoryScannerTool reports whether tool is classified as a memory scanner.
func (rs *TelemetryRuleSet) IsMemoryScannerTool(tool string) bool {
	if rs == nil {
		rs = DefaultRuleSet()
	}
	return containsFoldSlice(rs.Classification.MemoryScanners, tool)
}

// IsContextTool reports whether tool is classified as non-scored static context.
func (rs *TelemetryRuleSet) IsContextTool(tool string) bool {
	if rs == nil {
		rs = DefaultRuleSet()
	}
	return containsFoldSlice(rs.Classification.ContextTools, tool)
}

// IsSuppressedEDRRule reports whether an EDR rule title or normalized rule ID
// is configured as harness/cleanup baseline noise.
func (rs *TelemetryRuleSet) IsSuppressedEDRRule(rule string) bool {
	if rs == nil {
		rs = DefaultRuleSet()
	}
	low := strings.ToLower(strings.TrimSpace(rule))
	if low == "" {
		return false
	}
	for _, pat := range rs.Classification.EDRSuppressedRules {
		p := strings.ToLower(strings.TrimSpace(pat))
		if p != "" && (low == p || strings.Contains(low, p)) {
			return true
		}
	}
	return false
}

// MatchCategory returns the first rule in category matching ev.
func (rs *TelemetryRuleSet) MatchCategory(category string, ev TelemetryEventView) (TelemetryRule, bool) {
	if rs == nil {
		rs = DefaultRuleSet()
	}
	cat := strings.ToLower(strings.TrimSpace(category))
	evPlatform := strings.ToLower(strings.TrimSpace(ev.Platform))
	for _, rule := range rs.byCategory[cat] {
		if rule.Platform != "" {
			if evPlatform == "" || !strings.EqualFold(rule.Platform, evPlatform) {
				continue
			}
		} else if evPlatform == "linux" {
			// Skip Windows-targeted rules (those without platform: linux) when
			// matching Linux-platform telemetry events, unless no platform was specified.
			continue
		}
		if rule.Match.Matches(ev) {
			return rule, true
		}
	}
	return TelemetryRule{}, false
}

// MatchCorrelations returns all correlation rules satisfied by firedRuleIDs.
func (rs *TelemetryRuleSet) MatchCorrelations(firedRuleIDs map[string]bool) []CorrelationRule {
	if rs == nil {
		rs = DefaultRuleSet()
	}
	var matched []CorrelationRule
	for _, corr := range rs.Correlations {
		for _, combo := range corr.RequireAny {
			if len(combo) == 0 {
				continue
			}
			ok := true
			for _, req := range combo {
				if !firedRuleIDs[strings.ToLower(strings.TrimSpace(req))] {
					ok = false
					break
				}
			}
			if ok {
				matched = append(matched, corr)
				break
			}
		}
	}
	return matched
}

// NormalizeProtection normalizes decimal or hex Windows memory-protection
// values (e.g. "64" -> "0x40", "PAGE_EXECUTE_READWRITE") for rule matching.
func NormalizeProtection(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	low := strings.ToLower(s)
	if n, err := strconv.ParseUint(low, 0, 64); err == nil {
		return fmt.Sprintf("0x%x", n)
	}
	return low
}

// IsUnbackedStack reports whether a RedEdr callstack summary contains an
// unbacked (non-module / private memory) frame.
func IsUnbackedStack(stack string) bool {
	s := strings.TrimSpace(stack)
	if s == "" {
		return false
	}
	low := strings.ToLower(s)
	markers := ActiveRuleSet().Filters.UnbackedStackMarkers
	if len(markers) == 0 {
		markers = []string{"unbacked", "unknown", "<unknown>", "no_module", "private"}
	}
	for _, marker := range markers {
		m := strings.ToLower(strings.TrimSpace(marker))
		if m != "" && strings.Contains(low, m) {
			return true
		}
	}
	// RedEdr formats frames like "0x7ff... (ntdll.dll)" or bare "0x1a2b0000".
	// A bare hex frame token with no module/symbol suffix indicates unbacked memory.
	for _, part := range strings.FieldsFunc(low, func(r rune) bool {
		return r == ',' || r == ';' || r == '|' || r == '>'
	}) {
		tok := strings.TrimSpace(part)
		if strings.HasPrefix(tok, "0x") && !strings.Contains(tok, ".dll") && !strings.Contains(tok, ".exe") && !strings.Contains(tok, ".sys") && !strings.Contains(tok, "!") {
			if _, err := strconv.ParseUint(tok, 0, 64); err == nil {
				return true
			}
		}
	}
	return false
}

// Matches reports whether ev satisfies every predicate in m.
func (m RuleMatch) Matches(ev TelemetryEventView) bool {
	if m.DefenderVerdict && !ev.DefenderVerdict {
		return false
	}
	if m.DefenderScan && !ev.DefenderScan {
		return false
	}
	if m.ExcludeSystemPath && ev.IsSystemPath {
		return false
	}
	if m.WritableExecPath && !ev.IsWritableExecPath {
		return false
	}
	if len(m.Operation) > 0 && !containsFoldSlice(m.Operation, ev.Operation) {
		return false
	}
	if len(m.EventID) > 0 && !containsInt64(m.EventID, ev.EventID) {
		return false
	}
	if m.CrossProcess != nil {
		remote := ev.TargetPID != 0 && ev.ActorPID != 0 && ev.TargetPID != ev.ActorPID
		if m.TargetZeroAsRemote && ev.TargetPID == 0 {
			remote = true
		}
		if *m.CrossProcess != remote {
			return false
		}
	}
	if len(m.AccessMaskAny) > 0 || len(m.AccessMaskAll) > 0 {
		matchedMask := false
		if ev.Access != 0 {
			for _, mask := range m.AccessMaskAny {
				if (ev.Access & mask) != 0 {
					matchedMask = true
					break
				}
			}
			if !matchedMask {
				for _, mask := range m.AccessMaskAll {
					if (ev.Access & mask) == mask {
						matchedMask = true
						break
					}
				}
			}
		}
		if !matchedMask {
			return false
		}
	}
	if len(m.TargetImageContains) > 0 && !containsAnySubstring(ev.TargetImage, m.TargetImageContains) {
		return false
	}
	if len(m.ImageContains) > 0 && !containsAnySubstring(ev.Image, m.ImageContains) {
		return false
	}
	if len(m.PathContains) > 0 && !containsAnySubstring(ev.Path, m.PathContains) {
		return false
	}
	if len(m.ProtectionContains) > 0 && !containsAnySubstring(NormalizeProtection(ev.Protection), m.ProtectionContains) {
		return false
	}
	if len(m.APIContains) > 0 && !containsAnySubstring(ev.Event, m.APIContains) {
		return false
	}
	if m.UnbackedStack != nil && *m.UnbackedStack != IsUnbackedStack(ev.Stack) {
		return false
	}
	if m.MinSize > 0 && ev.Size > 0 && ev.Size < m.MinSize {
		return false
	}
	if m.MaxSize > 0 && ev.Size > 0 && ev.Size > m.MaxSize {
		return false
	}
	return true
}

func containsFoldSlice(items []string, target string) bool {
	for _, item := range items {
		if strings.EqualFold(strings.TrimSpace(item), strings.TrimSpace(target)) {
			return true
		}
	}
	return false
}

func containsInt64(items []int64, target int64) bool {
	for _, v := range items {
		if v == target {
			return true
		}
	}
	return false
}

func containsAnySubstring(value string, needles []string) bool {
	low := strings.ToLower(strings.TrimSpace(value))
	if low == "" {
		return false
	}
	for _, n := range needles {
		nLow := strings.ToLower(strings.TrimSpace(n))
		if nLow != "" && strings.Contains(low, nLow) {
			return true
		}
	}
	return false
}

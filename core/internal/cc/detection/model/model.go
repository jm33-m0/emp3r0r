// Package model contains detection types shared by the loop engine and its
// domain packages.
package model

// SourceRoot is one directory the detection agent may read or edit.
type SourceRoot struct {
	Name     string
	Dir      string
	Writable bool
}

const (
	PlatformWindows = "windows"
	PlatformLinux   = "linux"
)

// StageKind is one class of sandbox test.
type StageKind string

const (
	StageStatic    StageKind = "static"
	StageDynamic   StageKind = "dynamic"
	StageEDR       StageKind = "edr"
	StageTelemetry StageKind = "telemetry"
)

// SourceLocation is one place in the module source a detection maps to.
type SourceLocation struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Column  int    `json:"column"`
	Excerpt string `json:"excerpt"`
}

// Finding is one detection indicator with the source it maps to.
type Finding struct {
	Stage          StageKind        `json:"stage"`
	Tool           string           `json:"tool"`
	Severity       string           `json:"severity"`
	Rule           string           `json:"rule,omitempty"`
	Indicator      string           `json:"indicator"`
	Signal         string           `json:"signal,omitempty"`
	Detail         string           `json:"detail,omitempty"`
	Executes       bool             `json:"executes"`
	Sources        []SourceLocation `json:"sources,omitempty"`
	RegionBase     string           `json:"region_base,omitempty"`
	RegionSize     int64            `json:"region_size,omitempty"`
	Owner          string           `json:"owner,omitempty"`
	Source         string           `json:"source,omitempty"`
	SeveritySource string           `json:"severity_source,omitempty"`
	Provenance     string           `json:"provenance,omitempty"`
	SourceHint     string           `json:"-"`
}

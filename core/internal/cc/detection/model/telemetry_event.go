package model

import "time"

// MetaString reads a string from the parsed trace metadata.
func (p ParsedTelemetry) MetaString(key string) string {
	value, _ := p.Meta[key].(string)
	return value
}

// TelemetryEvent is one normalized telemetry event from a sandbox collector.
type TelemetryEvent struct {
	TS          time.Time
	EventKey    string
	Type        string
	Source      string
	Event       string
	Provider    string
	EventID     int64
	PID         int64
	TID         int64
	ActorPID    int64
	TargetPID   int64
	TargetTID   int64
	ParentPID   int64
	Operation   string
	Process     string
	TargetImage string
	Path        string
	Image       string
	Address     int64
	Size        int64
	Protection  string
	Access      int64
	Status      string
	Command     string
	Proto       string
	SrcAddr     string
	SrcPort     int64
	DstAddr     string
	DstPort     int64
	Bytes       int64
	Stack       string
	Category    string
	Severity    string
	Signal      string
	Role        string
	Attrs       string
}

// ParsedTelemetry is a parsed trace before persistence.
type ParsedTelemetry struct {
	Source       string
	Platform     string
	ExternalID   string
	Meta         map[string]any
	Events       []TelemetryEvent
	First        time.Time
	Last         time.Time
	PayloadPID   int64
	PayloadImage string
	Attribution  string
	Coverage     TelemetryCoverage
}

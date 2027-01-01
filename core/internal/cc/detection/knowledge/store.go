package knowledge

import (
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/telemetry"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

// Store implements LoopMemory queries, recording, and planner/editor guard
// checks against a telemetry database without coupling to the evolver loop.
type Store struct {
	DB               *telemetry.TelemetryDB
	Cfg              model.EvolveConfig
	RoundLoopIDFn    func() string
	CurrentMechanism func() string
	LogClassFn       func(class logging.Class, format string, args ...any)
}

func (e *Store) RoundLoopID() string {
	if e != nil && e.RoundLoopIDFn != nil {
		return e.RoundLoopIDFn()
	}
	if e != nil {
		if e.Cfg.BaseLoopID != "" {
			return e.Cfg.BaseLoopID
		}
		return e.Cfg.LoopID
	}
	return ""
}

func (e *Store) CurrentRoundMechanism() string {
	if e != nil && e.CurrentMechanism != nil {
		return e.CurrentMechanism()
	}
	return ""
}

func (e *Store) LogClass(class logging.Class, format string, args ...any) {
	if e != nil && e.LogClassFn != nil {
		e.LogClassFn(class, format, args...)
	}
}

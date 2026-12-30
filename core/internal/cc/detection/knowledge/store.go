package knowledge

import (
	"context"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/telemetry"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

// Store implements LoopMemory queries, recording, and planner/editor brief
// synthesis against a telemetry database without coupling to the evolver loop.
type Store struct {
	DB               *telemetry.TelemetryDB
	Cfg              model.EvolveConfig
	RoundLoopIDFn    func() string
	CurrentMechanism func() string
	EdrSelectedFn    func() bool
	LogClassFn       func(class logging.Class, format string, args ...any)
	LoadRoundStateFn func(ctx context.Context) model.RoundState
	RoundPlateauFn   func(ctx context.Context) model.RoundPlateauState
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

func (e *Store) EdrSelected() bool {
	if e != nil && e.EdrSelectedFn != nil {
		return e.EdrSelectedFn()
	}
	return e != nil && model.StageConfigured(e.Cfg.Stages, "edr")
}

func (e *Store) LogClass(class logging.Class, format string, args ...any) {
	if e != nil && e.LogClassFn != nil {
		e.LogClassFn(class, format, args...)
	}
}

func (e *Store) LoadRoundState(ctx context.Context) model.RoundState {
	if e != nil && e.LoadRoundStateFn != nil {
		return e.LoadRoundStateFn(ctx)
	}
	return model.RoundState{}
}

func (e *Store) RoundPlateauState(ctx context.Context) model.RoundPlateauState {
	if e != nil && e.RoundPlateauFn != nil {
		return e.RoundPlateauFn(ctx)
	}
	return model.RoundPlateauState{}
}

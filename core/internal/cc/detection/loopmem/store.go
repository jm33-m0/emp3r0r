package loopmem

import (
	"context"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/telemetry"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

// Store implements LoopMemory queries, recording, and planner/editor brief
// synthesis against a telemetry database without coupling to the evolver loop.
type Store struct {
	DB               *telemetry.TelemetryDB
	Cfg              evolvecore.EvolveConfig
	RoundLoopIDFn    func() string
	CurrentMechanism func() string
	EdrSelectedFn    func() bool
	LogClassFn       func(class logging.Class, format string, args ...any)
	LastComparisonFn func() *model.Cycle
	RetainedBaseFn   func() *model.Cycle
	ComparisonForFn  func(current *model.Cycle, summary *evolvecore.CycleSummary) *model.Cycle
	MemoryBaseForFn  func(current *model.Cycle) *model.Cycle
	LoadRoundStateFn func(ctx context.Context) evolvecore.RoundState
	RoundPlateauFn   func(ctx context.Context) evolvecore.RoundPlateauState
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
	return e != nil && evolvecore.StageConfigured(e.Cfg.Stages, "edr")
}

func (e *Store) LogClass(class logging.Class, format string, args ...any) {
	if e != nil && e.LogClassFn != nil {
		e.LogClassFn(class, format, args...)
	}
}

func (e *Store) lastComparison() *model.Cycle {
	if e != nil && e.LastComparisonFn != nil {
		return e.LastComparisonFn()
	}
	return nil
}

func (e *Store) retainedBaseline() *model.Cycle {
	if e != nil && e.RetainedBaseFn != nil {
		return e.RetainedBaseFn()
	}
	return nil
}

func (e *Store) ComparisonBaselineFor(current *model.Cycle, summary *evolvecore.CycleSummary) *model.Cycle {
	if e != nil && e.ComparisonForFn != nil {
		return e.ComparisonForFn(current, summary)
	}
	return nil
}

func (e *Store) MemoryBaselineFor(current *model.Cycle) *model.Cycle {
	if e != nil && e.MemoryBaseForFn != nil {
		return e.MemoryBaseForFn(current)
	}
	return nil
}

func (e *Store) LoadRoundState(ctx context.Context) evolvecore.RoundState {
	if e != nil && e.LoadRoundStateFn != nil {
		return e.LoadRoundStateFn(ctx)
	}
	return evolvecore.RoundState{}
}

func (e *Store) RoundPlateauState(ctx context.Context) evolvecore.RoundPlateauState {
	if e != nil && e.RoundPlateauFn != nil {
		return e.RoundPlateauFn(ctx)
	}
	return evolvecore.RoundPlateauState{}
}

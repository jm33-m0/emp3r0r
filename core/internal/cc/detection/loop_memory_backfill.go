package detection

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

// LoopMemoryBackfillStats reports what one backfill pass did. Eligible counts
// the cycles the recorder would accept; Recorded counts the observations that
// are now in loop_memory_evidence. A dry run reports Eligible without writing.
type LoopMemoryBackfillStats struct {
	Loops     int `json:"loops"`
	Cycles    int `json:"cycles"`
	Eligible  int `json:"eligible"`
	Recorded  int `json:"recorded"`
	Skipped   int `json:"skipped"`
	AlreadyIn int `json:"already_in"`
}

// BackfillLoopMemory reconstructs technique memory for cycles recorded before
// the loop stored blocked endpoint outcomes and verified wins. It replays each
// loop in iteration order, applies the same execution-gate state machine the
// detection cycle uses, and records the resulting observations with
// recordTechniqueMemory. A cycle that already has evidence is never recorded
// twice, so the pass is idempotent and safe to run before every loop.
func BackfillLoopMemory(ctx context.Context, db *TelemetryDB, loopIDs []string, dryRun bool, logf func(logging.Class, string, ...any)) (LoopMemoryBackfillStats, error) {
	var stats LoopMemoryBackfillStats
	if db == nil || db.db == nil {
		return stats, fmt.Errorf("telemetry database is unavailable")
	}
	ids := make([]string, 0, len(loopIDs))
	seen := map[string]bool{}
	for _, id := range loopIDs {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		rows, err := db.db.QueryContext(ctx, `SELECT DISTINCT loop_id FROM loop_cycles ORDER BY loop_id`)
		if err != nil {
			return stats, fmt.Errorf("list loops: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return stats, fmt.Errorf("scan loop id: %w", err)
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			return stats, fmt.Errorf("list loops: %w", err)
		}
	}
	for _, loopID := range ids {
		stats.Loops++
		if err := backfillLoopMemory(ctx, db, loopID, dryRun, &stats, logf); err != nil {
			return stats, fmt.Errorf("backfill %s: %w", loopID, err)
		}
	}
	return stats, nil
}

// backfillLoopMemory replays one loop. The gate state mirrors
// recordExecution and setRetainedBaseline: bestEDR only moves on a lower
// blocked score, a score rollback keeps the best payload as the source
// baseline, and a verified cycle becomes the executing baseline.
func backfillLoopMemory(ctx context.Context, db *TelemetryDB, loopID string, dryRun bool, stats *LoopMemoryBackfillStats, logf func(logging.Class, string, ...any)) error {
	cycles, err := db.CyclesForLoop(ctx, loopID)
	if err != nil {
		return err
	}
	if len(cycles) == 0 {
		return nil
	}
	recorded, err := backfilledIterations(ctx, db, loopID)
	if err != nil {
		return err
	}
	// Blocked endpoint outcomes are only recordable when the run selected the
	// EDR stage. The cycles themselves are the evidence: a stored ML score
	// means the stage was active, so no stage name is assumed.
	stages := make([]string, 0, 1)
	for i := range cycles {
		var summary cycleSummary
		if json.Unmarshal([]byte(cycles[i].Summary), &summary) == nil && summary.MLScore > 0 {
			stages = append(stages, "edr")
			break
		}
	}
	if logf == nil {
		logf = func(class logging.Class, format string, args ...any) {
			if class == logging.ClassWarning || class == logging.ClassError {
				logging.Warningf(format, args...)
			}
		}
	}
	e := &evolver{
		cfg:  EvolveConfig{LoopID: loopID, Stages: stages},
		db:   db,
		logf: logf,
	}
	var retained, best, lastExecuting *Cycle
	var bestScore float64
	for i := range cycles {
		cycle := &cycles[i]
		var summary cycleSummary
		if json.Unmarshal([]byte(cycle.Summary), &summary) != nil {
			continue
		}
		stats.Cycles++
		e.cycles = cycles[:i+1]
		e.retainedBaseline = retained
		e.lastExecuting = lastExecuting
		e.bestEDR = best
		e.bestEDRScore = bestScore
		e.lastComparison = lastExecuting

		gate := backfillGate(cycle, summary, lastExecuting, best, bestScore)
		if recorded[cycle.Iteration] {
			stats.AlreadyIn++
		} else if !backfillRecordable(gate, summary, retained) {
			stats.Skipped++
		} else {
			stats.Eligible++
			if !dryRun {
				e.recordTechniqueMemory(ctx, *cycle, summary, gate)
				if backfilledIterationsHas(ctx, db, loopID, cycle.Iteration) {
					stats.Recorded++
				}
			}
		}

		switch summary.Execution {
		case executionVerified:
			if gate != gateRegressed {
				// A verified regression keeps its source but leaves the
				// executing and comparison baselines untouched.
				lastExecuting = cycle
			}
			retained = cycle
		case executionBlocked:
			switch gate {
			case gateScoreProgress:
				best, bestScore = cycle, summary.MLScore
				retained = cycle
			case gateScoreRegressed:
				retained = best
			case gateDetectionRegressed:
				retained = lastExecuting
			default:
				if best == nil && summary.MLScore > 0 {
					best, bestScore = cycle, summary.MLScore
				}
				retained = cycle
			}
		case executionOffline:
			retained = lastExecuting
		default:
			retained = cycle
		}
	}
	return nil
}

// backfillGate derives the execution gate a historical cycle would have
// produced. Verified regressions compare against the last verified cycle;
// blocked cycles need the best endpoint score seen so far.
func backfillGate(cycle *Cycle, summary cycleSummary, lastExecuting, best *Cycle, bestScore float64) executionGate {
	switch summary.Execution {
	case executionVerified:
		// recordExecution compares a verified cycle only with an earlier
		// verified cycle: a blocked baseline proves a finding, not an
		// execution regression.
		if lastExecuting != nil && instrumentationComparable(lastExecuting, &summary) {
			if findingRegression(cycleFindingCounts(lastExecuting), summaryFindingCounts(summary, cycle.Findings)) {
				return gateRegressed
			}
		}
		if summary.InstrumentationChanged || !coverageComplete(summary) {
			return gateUnchanged
		}
		return gateExecuting
	case executionBlocked:
		if lastExecuting != nil {
			return gateDetectionRegressed
		}
		if summary.MLScore <= 0 {
			return gateUnchanged
		}
		switch {
		case best == nil:
			return gateUnchanged
		case summary.MLScore < bestScore-edrScoreEpsilon:
			return gateScoreProgress
		case summary.MLScore > bestScore+edrScoreEpsilon:
			return gateScoreRegressed
		}
		return gateUnchanged
	case executionOffline:
		return gateRestore
	}
	return gateUnchanged
}

// backfillRecordable mirrors the guard at the top of recordTechniqueMemory so
// a dry run does not report cycles the recorder would ignore.
func backfillRecordable(gate executionGate, summary cycleSummary, previous *Cycle) bool {
	if previous == nil || !coverageComplete(summary) {
		return false
	}
	switch summary.Execution {
	case executionVerified:
		return gate == gateExecuting || gate == gateRegressed
	case executionBlocked:
		return summary.MLScore > 0 &&
			(gate == gateScoreProgress || gate == gateScoreRegressed || gate == gateDetectionRegressed)
	}
	return false
}

func backfilledIterations(ctx context.Context, db *TelemetryDB, loopID string) (map[int]bool, error) {
	rows, err := db.db.QueryContext(ctx,
		`SELECT DISTINCT iteration FROM loop_memory_evidence WHERE loop_id = ?`, loopID)
	if err != nil {
		return nil, fmt.Errorf("read existing memory evidence: %w", err)
	}
	defer rows.Close()
	out := map[int]bool{}
	for rows.Next() {
		var iteration int
		if err := rows.Scan(&iteration); err != nil {
			return nil, fmt.Errorf("scan memory evidence: %w", err)
		}
		out[iteration] = true
	}
	return out, rows.Err()
}

func backfilledIterationsHas(ctx context.Context, db *TelemetryDB, loopID string, iteration int) bool {
	var count int
	if err := db.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM loop_memory_evidence WHERE loop_id = ? AND iteration = ?`,
		loopID, iteration).Scan(&count); err != nil {
		return false
	}
	return count > 0
}

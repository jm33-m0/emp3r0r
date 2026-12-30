package telemetry

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

// LoadRound step helpers.

func (t *TelemetryDB) loadRoundCandidates(ctx context.Context, loopID string, round int) ([]Candidate, error) {
	rows, err := t.db.QueryContext(ctx, `
		SELECT id, name, round, base_commit, trait_names, composition_commits, tree_sha,
		       build_options, producer_options, state, verdict, reason
		FROM loop_candidates WHERE loop_id = ? AND round = ? AND verdict <> '' ORDER BY id`, loopID, round)
	if err != nil {
		return nil, fmt.Errorf("round candidates: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var loaded []Candidate
	for rows.Next() {
		var candidate Candidate
		var names, commits, buildOpts, producerOpts string
		if err := rows.Scan(&candidate.ID, &candidate.Name, &candidate.Round, &candidate.BaseCommit,
			&names, &commits, &candidate.TreeSHA, &buildOpts, &producerOpts,
			&candidate.State, &candidate.Verdict, &candidate.Reason); err != nil {
			return nil, fmt.Errorf("scan candidate: %w", err)
		}
		candidate.TraitNames = decodeStored[[]string](names)
		candidate.CompositionCommits = decodeStored[[]string](commits)
		candidate.BuildOptions = decodeStored[map[string]string](buildOpts)
		candidate.ProducerOptions = decodeStored[map[string]string](producerOpts)
		candidate.LoopID = loopID
		loaded = append(loaded, candidate)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("round candidates: %w", err)
	}
	return loaded, nil
}

func loadCandidateResult(candidate Candidate, evaluations []CandidateEvaluation) CandidateResult {
	scoresByModel := make(map[string][]float64, 2)
	modelOrder := make([]string, 0, 2)
	var memoryScores []float64
	runtimeSummary := ""
	noScore := 0
	var findings []string
	verifiedCount := 0
	newHigh := false
	execution := ""
	var coverage *TelemetryCoverage
	for _, evaluation := range evaluations {
		if evaluation.Model != "" {
			if _, seen := scoresByModel[evaluation.Model]; !seen {
				modelOrder = append(modelOrder, evaluation.Model)
			}
			scoresByModel[evaluation.Model] = append(scoresByModel[evaluation.Model], evaluation.Score)
		} else {
			noScore++
		}
		if evaluation.MemoryScore > 0 {
			memoryScores = append(memoryScores, evaluation.MemoryScore)
		}
		if evaluation.RuntimeSummary != "" {
			runtimeSummary = evaluation.RuntimeSummary
		}
		if model.ReplicateExecutionPreferred(evaluation.Execution, execution) {
			execution = evaluation.Execution
			if evaluation.Coverage != nil {
				coverage = evaluation.Coverage
			}
		}
		for _, finding := range evaluation.Findings {
			findings = analysis.AppendUnique(findings, finding)
		}
		if evaluation.Verified {
			verifiedCount++
		}
		newHigh = newHigh || evaluation.DetectionHigh
	}
	scoreModel, scores, mismatched := model.SelectScoreModel(scoresByModel, modelOrder)
	summary := model.SummarizeReplicates(scores)
	summary.NoScore = noScore + mismatched
	memScore := model.SummarizeReplicates(memoryScores).Median
	verified := len(evaluations) > 0 && verifiedCount == len(evaluations)
	return CandidateResult{
		Candidate:        candidate,
		Summary:          summary,
		ScoreModel:       scoreModel,
		MemoryScore:      memScore,
		RuntimeSummary:   runtimeSummary,
		Coverage:         coverage,
		Verdict:          CandidateVerdict(candidate.Verdict),
		Verified:         verified,
		DetectionHigh:    newHigh,
		NewDetectionHigh: newHigh && !verified,
		Execution:        execution,
		Findings:         findings,
	}
}

func applyLoadedBaselineMeasurement(champion *ChampionState, candidate Candidate, measured CandidateResult) {
	if !model.IsBaselineCandidate(candidate) {
		return
	}
	if champion.CommitSHA == "" {
		champion.CommitSHA = candidate.BaseCommit
	}
	if candidate.State == CandidateStateInvalid || measured.Summary.N == 0 ||
		!model.BaselineComparable(*champion, candidate) {
		return
	}
	switch measured.Execution {
	case executionVerified, executionBlocked, executionStatic:
		champion.Measured = true
		champion.Score = measured.Summary.Median
		champion.ScoreModel = measured.ScoreModel
		champion.Execution = measured.Execution
		champion.Findings = measured.Findings
		champion.High = measured.DetectionHigh
		champion.BuildOptions = candidate.BuildOptions
		champion.ProducerOptions = candidate.ProducerOptions
	}
}

func (t *TelemetryDB) loadRoundBand(ctx context.Context, loopID string, round int, result *RoundResult) error {
	// The acceptance band is stored with the measurement. Recomputing it needs
	// the round's replicate count, and a round loaded without one told the
	// planner "band 0.000" for candidates the host had classified against a
	// real band.
	if err := t.db.QueryRowContext(ctx,
		`SELECT sigma, band, mechanism FROM loop_rounds WHERE loop_id = ? AND round = ?`,
		loopID, round).Scan(&result.Sigma, &result.Band, &result.Mechanism); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("load round band: %w", err)
	}
	if result.Band > 0 {
		return nil
	}
	// Rounds measured before the band was recorded: rebuild both from the
	// replicate spread the candidate rows still carry.
	result.Sigma = model.EstimateSigma(result.Candidates)
	replicates := 1
	for _, candidate := range result.Candidates {
		replicates = max(replicates, candidate.Summary.N)
	}
	result.Band = model.AcceptanceBand(result.Sigma, replicates)
	return nil
}

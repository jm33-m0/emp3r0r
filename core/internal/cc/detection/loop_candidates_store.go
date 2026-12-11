package detection

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Round persistence: traits, candidates, per-scan evaluations, round records,
// and the champion row. The champion row is the only authoritative statement
// about retained state, and it is written only when a decision is applied.

// RoundRecord is one evaluated round and its decision.
type RoundRecord struct {
	LoopID            string `json:"loop_id"`
	Round             int    `json:"round"`
	Plan              string `json:"plan,omitempty"`
	Decision          string `json:"decision,omitempty"`
	ChampionBefore    string `json:"champion_before,omitempty"`
	ChampionAfter     string `json:"champion_after,omitempty"`
	ChampionCandidate int64  `json:"champion_candidate,omitempty"`
	Verdict           string `json:"verdict,omitempty"`
	Note              string `json:"note,omitempty"`
	// Sigma is the replicate spread and Band the delta a candidate had to beat
	// to count as progress. They are stored with the measurement so a decision
	// made from a reloaded round sees the same numbers the host classified it
	// with.
	Sigma float64 `json:"sigma,omitempty"`
	Band  float64 `json:"band,omitempty"`
}

// ready reports whether the database handle is usable.
func (t *TelemetryDB) ready() error {
	if t == nil || t.db == nil {
		return fmt.Errorf("telemetry database is unavailable")
	}
	return nil
}

// encodeJSON serializes one stored field. The stored values are slices, maps,
// and scalars, whose marshaling cannot fail; an empty string marks a failed
// write, which the matching decode reads as empty.
func encodeStored(value any) string {
	body, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return string(body)
}

// decodeStored reads one stored field. A corrupt cell decodes to the zero value
// and is repaired by the next save.
func decodeStored[T any](raw string) T {
	var out T
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return out
	}
	_ = json.Unmarshal([]byte(raw), &out)
	return out
}

// SaveTrait upserts one trait and returns its id.
func (t *TelemetryDB) SaveTrait(ctx context.Context, trait Trait) (int64, error) {
	if err := t.ready(); err != nil {
		return 0, err
	}
	trait.LoopID = strings.TrimSpace(trait.LoopID)
	trait.Name = strings.TrimSpace(trait.Name)
	if trait.LoopID == "" || trait.Name == "" {
		return 0, fmt.Errorf("trait needs a loop id and a name")
	}
	now := time.Now().UnixMilli()
	if trait.Status == "" {
		trait.Status = TraitStatusProposed
	}
	if _, err := t.db.ExecContext(ctx, `
		INSERT INTO loop_traits
			(loop_id, name, kind, module, files, effect_class,
			 status, note, round, base_commit, commit_sha, branch, updated_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(loop_id, name) DO UPDATE SET
			kind = excluded.kind,
			module = excluded.module,
			files = excluded.files,
			effect_class = excluded.effect_class,
			status = excluded.status,
			note = excluded.note,
			round = excluded.round,
			base_commit = excluded.base_commit,
			commit_sha = excluded.commit_sha,
			branch = excluded.branch,
			updated_at = excluded.updated_at`,
		trait.LoopID, trait.Name, trait.Kind, trait.Module, encodeStored(trait.Files),
		trait.EffectClass, trait.Status, trait.Note, trait.Round, trait.BaseCommit,
		trait.CommitSHA, trait.Branch, now); err != nil {
		return 0, fmt.Errorf("save trait %s: %w", trait.Name, err)
	}
	var id int64
	if err := t.db.QueryRowContext(ctx,
		`SELECT id FROM loop_traits WHERE loop_id = ? AND name = ?`, trait.LoopID, trait.Name).Scan(&id); err != nil {
		return 0, fmt.Errorf("trait id %s: %w", trait.Name, err)
	}
	return id, nil
}

// TraitByName loads one trait of a loop.
func (t *TelemetryDB) TraitByName(ctx context.Context, loopID, name string) (Trait, bool, error) {
	var trait Trait
	if err := t.ready(); err != nil {
		return trait, false, err
	}
	var files string
	err := t.db.QueryRowContext(ctx, `
		SELECT id, loop_id, name, kind, module, files, effect_class,
		       status, note, round, base_commit, commit_sha, branch
		FROM loop_traits WHERE loop_id = ? AND name = ?`, loopID, strings.TrimSpace(name)).
		Scan(&trait.ID, &trait.LoopID, &trait.Name, &trait.Kind, &trait.Module, &files,
			&trait.EffectClass, &trait.Status, &trait.Note, &trait.Round,
			&trait.BaseCommit, &trait.CommitSHA, &trait.Branch)
	if errors.Is(err, sql.ErrNoRows) {
		return trait, false, nil
	}
	if err != nil {
		return trait, false, fmt.Errorf("trait %s: %w", name, err)
	}
	trait.Files = decodeStored[[]string](files)
	return trait, true, nil
}

// SetTraitStatus moves one trait through its lifecycle.
func (t *TelemetryDB) SetTraitStatus(ctx context.Context, loopID, name, status string) error {
	if err := t.ready(); err != nil {
		return err
	}
	_, err := t.db.ExecContext(ctx,
		`UPDATE loop_traits SET status = ?, updated_at = ? WHERE loop_id = ? AND name = ?`,
		status, time.Now().UnixMilli(), loopID, strings.TrimSpace(name))
	if err != nil {
		return fmt.Errorf("set trait %s status: %w", name, err)
	}
	return nil
}

// SaveCandidate inserts or updates one candidate and returns its id.
func (t *TelemetryDB) SaveCandidate(ctx context.Context, candidate Candidate) (int64, error) {
	if err := t.ready(); err != nil {
		return 0, err
	}
	now := time.Now().UnixMilli()
	if candidate.ID == 0 {
		result, err := t.db.ExecContext(ctx, `
			INSERT INTO loop_candidates
				(loop_id, name, round, base_commit, trait_names, trait_ids,
				 composition_commits, tree_sha, build_options, producer_options, agent_uuid,
				 agent_type, shellcode_sha, pack_key, design_key, state, verdict, updated_at)
			VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			candidate.LoopID, candidate.Name, candidate.Round, candidate.BaseCommit,
			encodeStored(candidate.TraitNames), encodeStored(candidate.TraitIDs),
			encodeStored(candidate.CompositionCommits), candidate.TreeSHA,
			encodeStored(candidate.BuildOptions), encodeStored(candidate.ProducerOptions),
			candidate.AgentUUID, candidate.AgentType, candidate.ShellcodeSHA, candidate.PackKey,
			candidate.DesignKey, candidate.State, candidate.Verdict, now)
		if err != nil {
			return 0, fmt.Errorf("insert candidate: %w", err)
		}
		id, err := result.LastInsertId()
		if err != nil {
			return 0, fmt.Errorf("candidate id: %w", err)
		}
		return id, nil
	}
	if _, err := t.db.ExecContext(ctx, `
		UPDATE loop_candidates SET
			name = ?, state = ?, verdict = ?, reason = ?, design_key = ?, tree_sha = ?,
			composition_commits = ?, updated_at = ?
		WHERE id = ?`,
		candidate.Name, candidate.State, candidate.Verdict, candidate.Reason, candidate.DesignKey,
		candidate.TreeSHA, encodeStored(candidate.CompositionCommits), now, candidate.ID); err != nil {
		return 0, fmt.Errorf("update candidate %d: %w", candidate.ID, err)
	}
	return candidate.ID, nil
}

// SaveEvaluation records one detonation of one candidate.
func (t *TelemetryDB) SaveEvaluation(ctx context.Context, evaluation CandidateEvaluation) error {
	if err := t.ready(); err != nil {
		return err
	}
	if evaluation.CreatedAt == 0 {
		evaluation.CreatedAt = time.Now().UnixMilli()
	}
	_, err := t.db.ExecContext(ctx, `
		INSERT INTO loop_evaluations
			(candidate_id, replicate, artifact_sha256, trace_pk, ml_model,
			 ml_score, ml_threshold, blocked, execution, detection_high, verified, findings, coverage, created_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		evaluation.CandidateID, evaluation.Replicate, evaluation.ArtifactSHA,
		evaluation.TracePK, evaluation.Model, evaluation.Score,
		evaluation.Threshold, boolInt(evaluation.Blocked), evaluation.Execution,
		boolInt(evaluation.DetectionHigh), boolInt(evaluation.Verified),
		encodeStored(evaluation.Findings), encodeStored(evaluation.Coverage), evaluation.CreatedAt)
	if err != nil {
		return fmt.Errorf("save evaluation: %w", err)
	}
	return nil
}

// Evaluations loads every detonation recorded for one candidate.
func (t *TelemetryDB) Evaluations(ctx context.Context, candidateID int64) ([]CandidateEvaluation, error) {
	if err := t.ready(); err != nil {
		return nil, err
	}
	rows, err := t.db.QueryContext(ctx, `
		SELECT candidate_id, replicate, artifact_sha256, trace_pk, ml_model,
		       ml_score, ml_threshold, blocked, execution, detection_high, verified,
		       findings, coverage, created_at
		FROM loop_evaluations WHERE candidate_id = ? ORDER BY replicate, id`, candidateID)
	if err != nil {
		return nil, fmt.Errorf("evaluations: %w", err)
	}
	defer rows.Close()
	var out []CandidateEvaluation
	for rows.Next() {
		var item CandidateEvaluation
		var findings, coverage string
		var blocked, detectionHigh, verified int
		if err := rows.Scan(&item.CandidateID, &item.Replicate, &item.ArtifactSHA, &item.TracePK,
			&item.Model, &item.Score, &item.Threshold, &blocked,
			&item.Execution, &detectionHigh, &verified, &findings, &coverage, &item.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan evaluation: %w", err)
		}
		item.Blocked = blocked != 0
		item.DetectionHigh = detectionHigh != 0
		item.Verified = verified != 0
		item.Findings = decodeStored[[]string](findings)
		item.Coverage = decodeStored[*TelemetryCoverage](coverage)
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("evaluations: %w", err)
	}
	return out, nil
}

// SaveRound upserts the round record.
func (t *TelemetryDB) SaveRound(ctx context.Context, record RoundRecord) error {
	if err := t.ready(); err != nil {
		return err
	}
	_, err := t.db.ExecContext(ctx, `
		INSERT INTO loop_rounds
			(loop_id, round, plan, decision, champion_before, champion_after,
			 champion_candidate, verdict, note, sigma, band, created_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(loop_id, round) DO UPDATE SET
			plan = excluded.plan,
			decision = excluded.decision,
			champion_before = excluded.champion_before,
			champion_after = excluded.champion_after,
			champion_candidate = excluded.champion_candidate,
			verdict = excluded.verdict,
			note = excluded.note,
			sigma = CASE WHEN excluded.band > 0 THEN excluded.sigma ELSE sigma END,
			band = CASE WHEN excluded.band > 0 THEN excluded.band ELSE band END`,
		record.LoopID, record.Round, record.Plan, record.Decision, record.ChampionBefore,
		record.ChampionAfter, record.ChampionCandidate, record.Verdict, record.Note,
		record.Sigma, record.Band, time.Now().UnixMilli())
	if err != nil {
		return fmt.Errorf("save round %d: %w", record.Round, err)
	}
	return nil
}

// Champion loads the retained state of one loop.
func (t *TelemetryDB) Champion(ctx context.Context, loopID string) (ChampionState, bool, error) {
	var state ChampionState
	if err := t.ready(); err != nil {
		return state, false, err
	}
	var traits, carry, findings, buildOpts, producerOpts string
	var high, measured int
	err := t.db.QueryRowContext(ctx, `
		SELECT loop_id, commit_sha, candidate_id, traits, carry, score, score_model, detection_high, findings, execution, measured,
		       build_options, producer_options
		FROM loop_champion WHERE loop_id = ?`, loopID).
		Scan(&state.LoopID, &state.CommitSHA, &state.Candidate, &traits, &carry, &state.Score, &state.ScoreModel, &high,
			&findings, &state.Execution, &measured, &buildOpts, &producerOpts)
	if errors.Is(err, sql.ErrNoRows) {
		return state, false, nil
	}
	if err != nil {
		return state, false, fmt.Errorf("champion %s: %w", loopID, err)
	}
	state.Traits = decodeStored[[]string](traits)
	state.Carry = decodeStored[[]string](carry)
	state.Findings = decodeStored[[]string](findings)
	state.High = high != 0
	state.Measured = measured != 0
	state.BuildOptions = decodeStored[map[string]string](buildOpts)
	state.ProducerOptions = decodeStored[map[string]string](producerOpts)
	return state, true, nil
}

// SetChampion writes the retained state. This is the only place the champion
// changes, so a crash can never leave a half-applied decision.
func (t *TelemetryDB) SetChampion(ctx context.Context, state ChampionState) error {
	if err := t.ready(); err != nil {
		return err
	}
	if strings.TrimSpace(state.LoopID) == "" || strings.TrimSpace(state.CommitSHA) == "" {
		return fmt.Errorf("champion needs a loop id and a commit")
	}
	_, err := t.db.ExecContext(ctx, `
		INSERT INTO loop_champion (loop_id, commit_sha, candidate_id, traits, carry, score, score_model, detection_high, findings, execution, measured, build_options, producer_options, updated_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(loop_id) DO UPDATE SET
			commit_sha = excluded.commit_sha,
			candidate_id = excluded.candidate_id,
			traits = excluded.traits,
			carry = excluded.carry,
			score = excluded.score,
			score_model = excluded.score_model,
			detection_high = excluded.detection_high,
			findings = excluded.findings,
			execution = excluded.execution,
			measured = excluded.measured,
			build_options = excluded.build_options,
			producer_options = excluded.producer_options,
			updated_at = excluded.updated_at`,
		state.LoopID, state.CommitSHA, state.Candidate, encodeStored(state.Traits),
		encodeStored(state.Carry), state.Score, state.ScoreModel, boolInt(state.High), encodeStored(state.Findings),
		state.Execution, boolInt(state.Measured), encodeStored(canonicalStringMap(state.BuildOptions)),
		encodeStored(canonicalStringMap(state.ProducerOptions)), time.Now().UnixMilli())
	if err != nil {
		return fmt.Errorf("set champion %s: %w", state.LoopID, err)
	}
	return nil
}

// NextRound returns the next round number for a loop.
func (t *TelemetryDB) NextRound(ctx context.Context, loopID string) (int, error) {
	if err := t.ready(); err != nil {
		return 0, err
	}
	var round int
	if err := t.db.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(round), 0) FROM loop_rounds WHERE loop_id = ?`, loopID).Scan(&round); err != nil {
		return 0, fmt.Errorf("next round: %w", err)
	}
	return round + 1, nil
}

// UndecidedRound reports a measured round whose decision was never applied.
// The host refuses to measure a new round until the previous one is decided.
func (t *TelemetryDB) UndecidedRound(ctx context.Context, loopID string) (int, bool, error) {
	if err := t.ready(); err != nil {
		return 0, false, err
	}
	var round int
	err := t.db.QueryRowContext(ctx, `
		SELECT round FROM loop_rounds
		WHERE loop_id = ? AND verdict = 'evaluated'
		ORDER BY round DESC LIMIT 1`, loopID).Scan(&round)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("undecided round: %w", err)
	}
	return round, true, nil
}

// LoadRound rebuilds a measured round from its candidates and evaluations, so
// a decision in a later session applies the same numbers the editor saw.
func (t *TelemetryDB) LoadRound(ctx context.Context, loopID string, round int) (RoundResult, error) {
	var result RoundResult
	if err := t.ready(); err != nil {
		return result, err
	}
	result.Round = round
	// The round's own candidates only carry the champion's measurement, not
	// its trait set. Reload the retained row so applying a keep decision cannot
	// erase the traits the champion already carries.
	stored, ok, err := t.Champion(ctx, loopID)
	if err != nil {
		return result, err
	}
	if ok && strings.TrimSpace(stored.CommitSHA) != "" {
		result.Champion = stored
	}
	rows, err := t.db.QueryContext(ctx, `
		SELECT id, name, round, base_commit, trait_names, composition_commits, tree_sha,
		       build_options, producer_options, state, verdict, reason
		FROM loop_candidates WHERE loop_id = ? AND round = ? AND verdict <> '' ORDER BY id`, loopID, round)
	if err != nil {
		return result, fmt.Errorf("round candidates: %w", err)
	}
	defer rows.Close()
	var loaded []Candidate
	for rows.Next() {
		var candidate Candidate
		var names, commits, buildOpts, producerOpts string
		if err := rows.Scan(&candidate.ID, &candidate.Name, &candidate.Round, &candidate.BaseCommit,
			&names, &commits, &candidate.TreeSHA, &buildOpts, &producerOpts,
			&candidate.State, &candidate.Verdict, &candidate.Reason); err != nil {
			return result, fmt.Errorf("scan candidate: %w", err)
		}
		candidate.TraitNames = decodeStored[[]string](names)
		candidate.CompositionCommits = decodeStored[[]string](commits)
		candidate.BuildOptions = decodeStored[map[string]string](buildOpts)
		candidate.ProducerOptions = decodeStored[map[string]string](producerOpts)
		candidate.LoopID = loopID
		loaded = append(loaded, candidate)
	}
	if err := rows.Err(); err != nil {
		return result, fmt.Errorf("round candidates: %w", err)
	}
	for _, candidate := range loaded {
		evaluations, err := t.Evaluations(ctx, candidate.ID)
		if err != nil {
			return result, err
		}
		scores := make([]float64, 0, len(evaluations))
		noScore := 0
		var findings []string
		verified, newHigh := false, false
		execution := ""
		scoreModel := ""
		var coverage *TelemetryCoverage
		for _, evaluation := range evaluations {
			if evaluation.Model != "" {
				scores = append(scores, evaluation.Score)
				if scoreModel == "" {
					scoreModel = evaluation.Model
				}
			} else {
				noScore++
			}
			if executionRank(evaluation.Execution) >= executionRank(execution) {
				execution = evaluation.Execution
				if evaluation.Coverage != nil {
					coverage = evaluation.Coverage
				}
			}
			for _, finding := range evaluation.Findings {
				findings = appendUnique(findings, finding)
			}
			verified = verified || evaluation.Verified
			newHigh = newHigh || evaluation.DetectionHigh
		}
		summary := summarizeReplicates(scores)
		summary.NoScore = noScore
		candidateResult := CandidateResult{
			Candidate:        candidate,
			Summary:          summary,
			ScoreModel:       scoreModel,
			Coverage:         coverage,
			Verdict:          CandidateVerdict(candidate.Verdict),
			Verified:         verified,
			DetectionHigh:    newHigh,
			NewDetectionHigh: newHigh && !verified,
			Execution:        execution,
			Findings:         findings,
		}
		if len(candidate.TraitNames) == 0 {
			if result.Champion.CommitSHA == "" {
				result.Champion.CommitSHA = candidate.BaseCommit
			}
			if candidate.State != CandidateStateInvalid && candidateResult.Summary.N > 0 &&
				baselineComparable(result.Champion, candidate) {
				switch candidateResult.Execution {
				case executionVerified, executionBlocked, executionStatic:
					result.Champion.Measured = true
					result.Champion.Score = candidateResult.Summary.Median
					result.Champion.ScoreModel = candidateResult.ScoreModel
					result.Champion.Execution = candidateResult.Execution
					result.Champion.Findings = candidateResult.Findings
					result.Champion.High = candidateResult.DetectionHigh
					result.Champion.BuildOptions = candidate.BuildOptions
					result.Champion.ProducerOptions = candidate.ProducerOptions
				}
			}
		}
		result.Candidates = append(result.Candidates, candidateResult)
	}
	if result.Champion.CommitSHA == "" {
		for _, candidate := range result.Candidates {
			if candidate.Candidate.BaseCommit != "" {
				result.Champion.CommitSHA = candidate.Candidate.BaseCommit
				break
			}
		}
	}
	// The acceptance band is stored with the measurement. Recomputing it needs
	// the round's replicate count, and a round loaded without one told the
	// planner "band 0.000" for candidates the host had classified against a
	// real band.
	if err := t.db.QueryRowContext(ctx,
		`SELECT sigma, band FROM loop_rounds WHERE loop_id = ? AND round = ?`,
		loopID, round).Scan(&result.Sigma, &result.Band); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return result, fmt.Errorf("load round band: %w", err)
	}
	if result.Band <= 0 {
		// Rounds measured before the band was recorded: rebuild both from the
		// replicate spread the candidate rows still carry.
		result.Sigma = estimateSigma(result.Candidates)
		replicates := 1
		for _, candidate := range result.Candidates {
			replicates = max(replicates, candidate.Summary.N)
		}
		result.Band = acceptanceBand(result.Sigma, replicates)
	}
	result.Champion.LoopID = loopID
	return result, nil
}

// Rounds lists a loop's rounds in order.
func (t *TelemetryDB) Rounds(ctx context.Context, loopID string) ([]RoundRecord, error) {
	if err := t.ready(); err != nil {
		return nil, err
	}
	rows, err := t.db.QueryContext(ctx, `
		SELECT loop_id, round, plan, decision, champion_before, champion_after,
		       champion_candidate, verdict, note, sigma, band
		FROM loop_rounds WHERE loop_id = ? ORDER BY round`, loopID)
	if err != nil {
		return nil, fmt.Errorf("rounds: %w", err)
	}
	defer rows.Close()
	var out []RoundRecord
	for rows.Next() {
		var record RoundRecord
		if err := rows.Scan(&record.LoopID, &record.Round, &record.Plan, &record.Decision,
			&record.ChampionBefore, &record.ChampionAfter, &record.ChampionCandidate,
			&record.Verdict, &record.Note, &record.Sigma, &record.Band); err != nil {
			return nil, fmt.Errorf("scan round: %w", err)
		}
		out = append(out, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rounds: %w", err)
	}
	return out, nil
}

// TraitsInLoop lists a loop's traits with their lifecycle status.
func (t *TelemetryDB) TraitsInLoop(ctx context.Context, loopID string) ([]Trait, error) {
	if err := t.ready(); err != nil {
		return nil, err
	}
	rows, err := t.db.QueryContext(ctx, `
		SELECT id, name, kind, module, files, effect_class, status, note, round,
		       base_commit, commit_sha, branch
		FROM loop_traits WHERE loop_id = ? ORDER BY round, name`, loopID)
	if err != nil {
		return nil, fmt.Errorf("traits: %w", err)
	}
	defer rows.Close()
	var out []Trait
	for rows.Next() {
		var trait Trait
		var files string
		if err := rows.Scan(&trait.ID, &trait.Name, &trait.Kind, &trait.Module, &files,
			&trait.EffectClass, &trait.Status, &trait.Note, &trait.Round, &trait.BaseCommit,
			&trait.CommitSHA, &trait.Branch); err != nil {
			return nil, fmt.Errorf("scan trait: %w", err)
		}
		trait.LoopID = loopID
		trait.Files = decodeStored[[]string](files)
		out = append(out, trait)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("traits: %w", err)
	}
	return out, nil
}

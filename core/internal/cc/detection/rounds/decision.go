package rounds

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/workspace"
)

// applyKeepDecision retains the current champion, refusing to keep a worse
// champion while the round measured an accepted improvement.
func (r *Engine) applyKeepDecision(ctx context.Context, base model.ChampionState, result model.RoundResult, decision model.RoundDecision, record model.RoundRecord) (model.ChampionState, error) {
	if base.Measured {
		if accepted := acceptedImprovement(result); accepted != nil {
			baseSHA := strings.TrimSpace(base.CommitSHA)
			candBase := strings.TrimSpace(accepted.Candidate.BaseCommit)
			if baseSHA == "" || candBase == "" || baseSHA == candBase {
				candLabel := "no score"
				if accepted.Summary.N > 0 {
					candLabel = fmt.Sprintf("measured %.3f", accepted.Summary.Median)
				}
				return base, fmt.Errorf(
					"candidate %d (%s) %s against the champion's %.3f and was classified %s; pass champion=%d to move the champion",
					accepted.Candidate.ID, model.HeaderOrNone(accepted.Candidate.Name),
					candLabel, base.Score, accepted.Verdict, accepted.Candidate.ID)
			}
		}
	}
	state, err := r.keepChampion(ctx, base, result, decision)
	if err != nil {
		return base, err
	}
	record.Verdict = model.RoundVerdictUnchanged
	record.ChampionAfter = state.CommitSHA
	if err := r.Store.SaveRound(ctx, record); err != nil {
		return base, err
	}
	return state, nil
}

func validateChosenCandidate(chosen model.CandidateResult, id int64) error {
	if chosen.Candidate.State == model.CandidateStateInvalid {
		return fmt.Errorf("candidate %d is invalid and cannot become the champion", id)
	}
	if chosen.Verdict == model.CandidateVerdictRejected {
		return fmt.Errorf("candidate %d was rejected; it cannot become the champion", id)
	}
	if chosen.Execution == model.ExecutionOffline {
		return fmt.Errorf("candidate %d has execution=offline and cannot become the champion; pass champion=0 to keep the current champion", id)
	}
	return nil
}

// applyBaselineDecision records a chosen baseline measurement while keeping
// the champion commit.
func (r *Engine) applyBaselineDecision(ctx context.Context, base model.ChampionState, result model.RoundResult, decision model.RoundDecision, chosen model.CandidateResult, record model.RoundRecord) (model.ChampionState, error) {
	// The round only measured the champion source; record its score and keep
	// the commit, so the next round has a reference point. Only a baseline
	// built with the champion's own options is comparable: a global build or
	// producer option change rebuilds the same source differently, and
	// adopting that score would pin the drifted artifact as the reference
	// while the stored options silently move with it.
	dropped, err := r.validateKeepDecisionTraits(ctx, base, result, decision)
	if err != nil {
		return base, err
	}
	state := base
	state.Requires = ExecutionRequires(base, result)
	if chosen.Summary.N > 0 && model.BaselineComparable(state, chosen.Candidate) {
		applyChampionMeasurement(&state, chosen)
		if state.Execution == model.ExecutionVerified {
			state.Requires = nil
		}
	}
	// The baseline path keeps the champion, so the round's traits never move
	// it; their lifecycle still has to follow the decision, or a dropped
	// trait stays "committed" and later rounds and the report treat it as
	// live.
	return r.CommitDecision(ctx, base, state, result, record, dropped, model.RoundVerdictBaseline, 0)
}

// applyOptionDecision promotes a measured build-option candidate. The source
// commit and retained traits stay unchanged; the champion records the new
// build and producer options under which the candidate was measured.
func (r *Engine) applyOptionDecision(ctx context.Context, base model.ChampionState, result model.RoundResult, decision model.RoundDecision, chosen model.CandidateResult, record model.RoundRecord) (model.ChampionState, error) {
	if err := checkDecisionTraits(result, chosen, decision, r.decisionTraitNames(ctx)); err != nil {
		return base, err
	}
	state := base
	state.Candidate = chosen.Candidate.ID
	state.Measured = chosen.Summary.N > 0
	state.Score = chosen.Summary.Median
	state.ScoreModel = chosen.ScoreModel
	state.Execution = chosen.Execution
	state.Findings = chosen.Findings
	state.High = chosen.DetectionHigh
	state.BuildOptions = maps.Clone(chosen.Candidate.BuildOptions)
	state.ProducerOptions = maps.Clone(chosen.Candidate.ProducerOptions)
	if chosen.Execution == model.ExecutionVerified {
		state.Requires = nil
	}
	return r.CommitDecision(ctx, base, state, result, record, traitNameSet(decision.Drop), string(chosen.Verdict), chosen.Candidate.ID)
}

func (r *Engine) CommitDecision(ctx context.Context, base, state model.ChampionState, result model.RoundResult, record model.RoundRecord, dropped map[string]struct{}, verdict string, candidateID int64) (model.ChampionState, error) {
	if err := r.applyTraitVerdicts(ctx, &state, result, dropped); err != nil {
		return base, err
	}
	if err := r.Store.SetChampion(ctx, state); err != nil {
		return base, err
	}
	record.Verdict = verdict
	record.ChampionAfter = state.CommitSHA
	record.ChampionCandidate = candidateID
	if err := r.Store.SaveRound(ctx, record); err != nil {
		return state, err
	}
	return state, nil
}

// applyPromotionDecision composes the chosen candidate on the retained commit
// and moves the champion branch to it.
func (r *Engine) applyPromotionDecision(ctx context.Context, base model.ChampionState, result model.RoundResult, decision model.RoundDecision, chosen model.CandidateResult, record model.RoundRecord) (model.ChampionState, error) {
	if err := checkDecisionTraits(result, chosen, decision, r.decisionTraitNames(ctx)); err != nil {
		return base, err
	}
	if chosen.Execution != model.ExecutionVerified {
		if missing := model.PruneRequires(base.Requires, chosen.Candidate.TraitNames); len(missing) > 0 {
			return base, fmt.Errorf("candidate %d omits execution prerequisite(s) %s; compose them with the runtime trait", chosen.Candidate.ID, strings.Join(missing, ", "))
		}
	}
	commit, err := r.composeChampionMove(ctx, base, result, chosen)
	if err != nil {
		return base, err
	}
	// The chosen candidate is composed on the champion commit, so the new
	// champion carries the retained traits as well as the chosen one. Traits
	// held in carry (neutral prerequisites) survive unless the decision drops
	// them; a promotion must not silently forget them.
	carried := roundCarriedTraits(base, chosen)
	droppedNames := traitNameSet(decision.Drop)
	carry := roundCarryTraits(base, result, carried, droppedNames)
	var requires []string
	if chosen.Execution == model.ExecutionBlocked {
		nextBase := base
		nextBase.Traits = carried
		nextBase.Execution = chosen.Execution
		requires = model.PruneRequires(ExecutionRequires(nextBase, result), carried)
	}
	state := model.ChampionState{
		LoopID:          r.LoopID,
		Module:          r.Root.Name,
		CommitSHA:       commit,
		Candidate:       chosen.Candidate.ID,
		Traits:          carried,
		Carry:           carry,
		Requires:        requires,
		Measured:        chosen.Summary.N > 0,
		Score:           chosen.Summary.Median,
		ScoreModel:      chosen.ScoreModel,
		Findings:        chosen.Findings,
		Execution:       chosen.Execution,
		High:            chosen.DetectionHigh,
		BuildOptions:    maps.Clone(chosen.Candidate.BuildOptions),
		ProducerOptions: maps.Clone(chosen.Candidate.ProducerOptions),
	}
	if err := r.Rec.TagRound(r.Root, result.Round, commit); err != nil {
		return base, err
	}
	return r.CommitDecision(ctx, base, state, result, record, droppedNames, string(chosen.Verdict), chosen.Candidate.ID)
}

func (r *Engine) composeChampionMove(ctx context.Context, base model.ChampionState, result model.RoundResult, chosen model.CandidateResult) (string, error) {
	byRoot := map[string][]workspace.ComposedTrait{}
	commitsByRoot := map[string][]string{}
	namesByRoot := map[string][]string{}
	for i, name := range chosen.Candidate.TraitNames {
		commit := ""
		if i < len(chosen.Candidate.CompositionCommits) {
			commit = chosen.Candidate.CompositionCommits[i]
		}
		rootName := r.Root.Name
		if stored, ok, err := r.Store.TraitByName(ctx, r.LoopID, name); err == nil && ok {
			if mod := strings.TrimSpace(stored.Module); mod != "" {
				rootName = mod
			}
			if strings.TrimSpace(stored.CommitSHA) != "" {
				commit = strings.TrimSpace(stored.CommitSHA)
			}
		}
		byRoot[rootName] = append(byRoot[rootName], workspace.ComposedTrait{Name: name, Commit: commit})
		commitsByRoot[rootName] = append(commitsByRoot[rootName], commit)
		namesByRoot[rootName] = append(namesByRoot[rootName], name)
	}
	type stagedMove struct {
		root    model.SourceRoot
		baseSHA string
		dir     string
		parents []string
		message string
	}
	var staged []stagedMove
	affectedNames := make([]string, 0, len(byRoot))
	for rootName := range byRoot {
		affectedNames = append(affectedNames, rootName)
	}
	slices.Sort(affectedNames)
	// Compose and check conflicts across every affected root before moving any
	// champion ref so a conflict in a second root never leaves partial promotion.
	for _, rootName := range affectedNames {
		root, ok := r.rootByName(rootName)
		if !ok {
			return "", fmt.Errorf("chosen candidate references unconfigured source root %q", rootName)
		}
		var baseSHA string
		if root.Name == r.Root.Name {
			baseSHA = base.CommitSHA
		} else {
			var err error
			baseSHA, err = r.rootBaseSHA(root)
			if err != nil {
				return "", err
			}
		}
		dir := r.candidateRootDir(fmt.Sprintf("r%d-decision", result.Round), root.Name)
		conflicts, err := r.Rec.ComposeCandidate(ctx, root, baseSHA, byRoot[rootName], dir)
		if err != nil {
			return "", err
		}
		if len(conflicts) > 0 {
			return "", fmt.Errorf("chosen candidate does not compose cleanly in %s: %v", root.Name, conflicts)
		}
		staged = append(staged, stagedMove{
			root:    root,
			baseSHA: baseSHA,
			dir:     dir,
			parents: append([]string{baseSHA}, commitsByRoot[rootName]...),
			message: fmt.Sprintf("round %d: %s", result.Round, strings.Join(namesByRoot[rootName], "+")),
		})
	}
	primaryCommit := base.CommitSHA
	for _, move := range staged {
		commit, err := r.Rec.CommitComposition(ctx, move.root, move.dir, move.message, move.parents)
		if err != nil {
			return "", err
		}
		if err := r.Rec.MoveRef(move.root, workspace.ChampionBranch, commit); err != nil {
			return "", err
		}
		if move.root.Name == r.Root.Name {
			primaryCommit = commit
		} else {
			if err := r.Rec.TagRound(move.root, result.Round, commit); err != nil {
				return "", err
			}
		}
	}
	return primaryCommit, nil
}

func roundCarriedTraits(base model.ChampionState, chosen model.CandidateResult) []string {
	carried := append([]string(nil), base.Traits...)
	for _, name := range chosen.Candidate.TraitNames {
		carried = analysis.AppendUnique(carried, name)
	}
	return carried
}

func traitNameSet(names []string) map[string]struct{} {
	out := make(map[string]struct{}, len(names))
	for _, name := range names {
		out[name] = struct{}{}
	}
	return out
}

func roundCarryTraits(base model.ChampionState, result model.RoundResult, carried []string, dropped map[string]struct{}) []string {
	carry := make([]string, 0, len(base.Carry))
	for _, name := range base.Carry {
		if slices.Contains(carried, name) {
			continue
		}
		if _, drop := dropped[name]; drop {
			continue
		}
		carry = analysis.AppendUnique(carry, name)
	}
	for _, candidate := range result.Candidates {
		if candidate.Verdict != model.CandidateVerdictNeutral {
			continue
		}
		for _, name := range candidate.Candidate.TraitNames {
			if slices.Contains(carried, name) {
				continue
			}
			if _, drop := dropped[name]; drop {
				continue
			}
			carry = analysis.AppendUnique(carry, name)
		}
	}
	return carry
}

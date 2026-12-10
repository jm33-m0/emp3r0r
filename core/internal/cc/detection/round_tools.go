package detection

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

// toolFailure turns an internal error into a bounded tool failure.
func toolFailure(err error) tool.Result {
	return tool.Errorf(clipUTF8(sanitizeLine(err.Error()), 2000))
}

// roundView is the bounded table a planner decides from.
type roundView struct {
	Round            int             `json:"round"`
	Band             float64         `json:"band"`
	Sigma            float64         `json:"sigma"`
	ChampionCommit   string          `json:"champion_commit"`
	ChampionScore    float64         `json:"champion_score"`
	ChampionMeasured bool            `json:"champion_measured"`
	Candidates       []candidateView `json:"candidates"`
}

type candidateView struct {
	ID        int64    `json:"id"`
	Name      string   `json:"name"`
	Traits    []string `json:"traits"`
	Score     float64  `json:"score"`
	NoScore   int      `json:"no_score,omitempty"`
	Low       float64  `json:"low"`
	High      float64  `json:"high"`
	Scans     int      `json:"scans"`
	Verdict   string   `json:"verdict"`
	Execution string   `json:"execution,omitempty"`
	State     string   `json:"state,omitempty"`
	Reason    string   `json:"reason,omitempty"`
	Findings  []string `json:"findings,omitempty"`
	Verified  bool     `json:"verified,omitempty"`
	Conflict  []string `json:"conflict,omitempty"`
}

// candidateScoreLabel names the comparable classifier result and separates
// the runs that blocked or executed without one.
func candidateScoreLabel(candidate candidateView) string {
	if candidate.Scans == 0 {
		if candidate.NoScore > 0 {
			return fmt.Sprintf("unmeasured (%d no verdict)", candidate.NoScore)
		}
		return "unmeasured"
	}
	if candidate.NoScore > 0 {
		return fmt.Sprintf("%.3f (%d no verdict)", candidate.Score, candidate.NoScore)
	}
	return fmt.Sprintf("%.3f", candidate.Score)
}

func roundViewOf(result RoundResult) roundView {
	view := roundView{
		Round:            result.Round,
		Band:             result.Band,
		Sigma:            result.Sigma,
		ChampionCommit:   result.Champion.CommitSHA,
		ChampionScore:    result.Champion.Score,
		ChampionMeasured: result.Champion.Measured,
	}
	for _, candidate := range result.Candidates {
		item := candidateView{
			ID:        candidate.Candidate.ID,
			Name:      candidate.Candidate.Name,
			Traits:    candidate.Candidate.TraitNames,
			Score:     candidate.Summary.Median,
			NoScore:   candidate.Summary.NoScore,
			Low:       candidate.Summary.Min,
			High:      candidate.Summary.Max,
			Scans:     candidate.Summary.N,
			Verdict:   string(candidate.Verdict),
			Execution: candidate.Execution,
			State:     candidate.Candidate.State,
			Reason:    candidate.Candidate.Reason,
			Findings:  append([]string(nil), candidate.Findings...),
			Verified:  candidate.Verified,
		}
		for _, conflict := range candidate.Conflicts {
			item.Conflict = append(item.Conflict, conflict.String())
		}
		view.Candidates = append(view.Candidates, item)
	}
	return view
}

// roundEvaluateTool records the editor's declared traits, measures every
// planned candidate, and returns the table for the planner's decision.
func (e *evolver) roundEvaluateTool() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: toolRoundEvaluate,
		Description: "Measure one round of detection candidates. Edit the live module source once, then declare each " +
			"technique as a trait with the exact files it owns. Every changed file must belong to exactly one trait. " +
			"The host commits each trait separately, composes the single traits and their pairs, builds and detonates " +
			"each candidate, and returns the score table. Then return your result; the planner decides which candidate " +
			"becomes the champion with RoundDecision.",
		Prompt: "Evaluate the round you prepared.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"traits": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"name":         map[string]any{"type": "string", "description": "Short lowercase slug naming one technique."},
							"kind":         map[string]any{"type": "string", "enum": []string{TraitKindSourcePatch}, "description": "Trait kind; only source-patch traits are implemented."},
							"files":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Files this trait changes, module-relative."},
							"effect_class": map[string]any{"type": "string", "enum": []string{TraitEffectDetection, TraitEffectHygiene}, "description": "detection when it targets a detection finding, hygiene when it only removes static noise."},
							"note":         map[string]any{"type": "string", "description": "The actionable recipe: the rule or finding it targets and the implementation detail."},
						},
						"required": []string{"name", "files"},
					},
					"description": "One entry per technique. Files must be disjoint across traits; an unassigned change is rejected.",
				},
				"candidates": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"description": "Optional trait sets to measure. Omit for every single trait and every pair.",
				},
				"note":       map[string]any{"type": "string", "description": "One falsifiable prediction for this round."},
				"prediction": map[string]any{"type": "string", "description": "The observable that would prove or disprove the round."},
			},
			"required": []string{"traits"},
		},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			if e.sessionCycles.Load() >= 1 {
				return tool.Errorf("one RoundEvaluate per plan; return your result and let the planner decide"), nil
			}
			var args struct {
				Traits     []traitSpec `json:"traits"`
				Candidates [][]string  `json:"candidates"`
				Note       string      `json:"note"`
				Prediction string      `json:"prediction"`
			}
			_ = json.Unmarshal(raw, &args)
			if len(args.Candidates) > maxPlannedCandidates {
				return tool.Errorf(fmt.Sprintf("candidate list has %d entries; the maximum is %d", len(args.Candidates), maxPlannedCandidates)), nil
			}
			for _, set := range args.Candidates {
				if err := validateTraitSet(set); err != nil {
					return toolFailure(err), nil
				}
			}
			if pending, ok, err := e.db.UndecidedRound(ctx, e.roundLoopID()); err != nil {
				return toolFailure(err), nil
			} else if ok {
				return tool.Errorf(fmt.Sprintf("round %d was measured but never decided; call RoundDecision before measuring another round", pending)), nil
			}
			round, err := e.db.NextRound(ctx, e.roundLoopID())
			if err != nil {
				return toolFailure(err), nil
			}
			engine, err := e.roundEngine(round)
			if err != nil {
				return toolFailure(err), nil
			}
			engine.note = clip(args.Note+" "+args.Prediction, 600)
			guard := e.snapshotRoundState(engine.root)
			defer e.restoreRoundState(guard)
			champion, err := e.ensureChampion(ctx, engine)
			if err != nil {
				return toolFailure(err), nil
			}
			traits, err := (traitExtraction{
				rec: e.git, root: engine.root, store: e.db, loopID: e.roundLoopID(),
				round: round, baseSHA: champion.CommitSHA, liveDir: e.cfg.ModuleDir,
				storeRoot: e.cfg.StoreRoot,
				rootHint:  func(rel string) string { return e.foreignRootFor(engine.root, rel) },
			}).extract(ctx, args.Traits)
			if err != nil {
				return toolFailure(err), nil
			}
			planned := planRoundCandidates(traits)
			if len(args.Candidates) > 0 {
				planned = nil
				seen := make(map[string]struct{}, len(args.Candidates))
				for _, set := range args.Candidates {
					key := traitSetKey(set)
					if _, dup := seen[key]; dup {
						continue
					}
					seen[key] = struct{}{}
					planned = append(planned, plannedCandidate{Name: strings.Join(set, "+"), Traits: set})
				}
			}
			for _, plan := range planned {
				for _, name := range plan.Traits {
					if _, ok := traitByName(traits, name); !ok {
						return tool.Errorf(fmt.Sprintf("candidate names trait %q, which this round did not declare", name)), nil
					}
				}
			}
			if e.dynamicEnabled() {
				if _, err := e.waitSandbox(ctx); err != nil {
					return toolFailure(err), nil
				}
			}
			// Pin the build identity every candidate in this round shares, so
			// the design key names the artifact and not just the tree.
			identity := plannedCandidate{
				BuildOptions: e.buildOptionsSnapshot(), ProducerOptions: e.activeProducerOptions(),
				AgentType: e.cfg.AgentType,
			}
			for i := range planned {
				planned[i].BuildOptions = identity.BuildOptions
				planned[i].ProducerOptions = identity.ProducerOptions
				planned[i].AgentType = identity.AgentType
			}
			result, err := engine.Run(ctx, champion, planned)
			if err != nil {
				return toolFailure(err), nil
			}
			if err := e.restoreLiveChampion(ctx); err != nil {
				e.logClass(logging.ClassError, "restore champion after round: %v", err)
			}
			if strings.EqualFold(e.cfg.DebuggerPolicy, debuggerPolicyCandidate) {
				e.setDebugTargets(offlineDebugTargets(result))
			} else {
				e.setDebugTargets(nil)
			}
			e.iter.Add(1)
			e.sessionCycles.Add(1)
			view := roundViewOf(result)
			data, err := json.Marshal(view)
			if err != nil {
				return toolFailure(err), nil
			}
			return tool.Text(string(data)), nil
		},
	})
}

// roundDecisionTool applies the planner's keep/drop decision to the champion.
func (e *evolver) roundDecisionTool() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: toolRoundDecision,
		Description: "Apply the decision for the last measured round. Pass the candidate id that becomes the champion " +
			"(0 keeps the current one), and list which traits survive and which do not. The host moves the champion " +
			"commit and makes the live source match it.",
		Prompt: "Decide the round.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"champion":  map[string]any{"type": "integer", "description": "Candidate id from the round table; 0 keeps the current champion."},
				"keep":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Traits in the chosen candidate that survive."},
				"drop":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Traits that did not help and must not be carried."},
				"rationale": map[string]any{"type": "string", "description": "Why this candidate, citing the measured numbers."},
			},
			"required": []string{"champion"},
		},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var args struct {
				Champion  int64    `json:"champion"`
				Keep      []string `json:"keep"`
				Drop      []string `json:"drop"`
				Rationale string   `json:"rationale"`
			}
			_ = json.Unmarshal(raw, &args)
			if len(args.Keep) > maxDecisionTraits || len(args.Drop) > maxDecisionTraits {
				return tool.Errorf(fmt.Sprintf("keep/drop lists are limited to %d traits", maxDecisionTraits)), nil
			}
			round, ok, err := e.db.UndecidedRound(ctx, e.roundLoopID())
			if err != nil {
				return toolFailure(err), nil
			}
			if !ok {
				return tool.Errorf("no measured round is awaiting a decision"), nil
			}
			result, err := e.db.LoadRound(ctx, e.roundLoopID(), round)
			if err != nil {
				return toolFailure(err), nil
			}
			engine, err := e.roundEngine(round)
			if err != nil {
				return toolFailure(err), nil
			}
			state, err := engine.ApplyDecision(ctx, result, RoundDecision{
				Champion: args.Champion, Keep: args.Keep, Drop: args.Drop,
				Rationale: clip(args.Rationale, 400),
			})
			if err != nil {
				return toolFailure(err), nil
			}
			e.recordTraitOutcomes(ctx)
			if err := e.restoreLiveChampion(ctx); err != nil {
				return tool.Errorf(fmt.Sprintf("decision applied, but restoring the live source failed: %v", err)), nil
			}
			data, err := json.Marshal(state)
			if err != nil {
				return toolFailure(err), nil
			}
			return tool.Text(string(data)), nil
		},
	})
}

// foreignRootFor names another writable source root that holds rel. A round
// composes patches of the payload module only, so an edit in another root
// cannot become a trait and the error says where the file actually lives.
func (e *evolver) foreignRootFor(payload sourceRoot, rel string) string {
	if e == nil || e.roots == nil {
		return ""
	}
	if rel == "" || strings.HasPrefix(rel, "../") || filepath.IsAbs(rel) {
		return ""
	}
	for _, name := range e.roots.names {
		root := e.roots.roots[name]
		if !root.Writable || root.Name == payload.Name {
			continue
		}
		candidate := rel
		if prefix, rest, ok := strings.Cut(rel, "/"); ok && strings.EqualFold(prefix, name) {
			candidate = rest
		}
		if _, err := os.Stat(filepath.Join(root.Dir, filepath.FromSlash(candidate))); err == nil {
			return name
		}
	}
	return ""
}

// foreignRoot is one writable root a round cannot compose, snapshotted so an
// edit made while preparing the round cannot leak into the next one.
type foreignRoot struct {
	name string
	dir  string
}

// roundStateGuard is the live state a round cannot score: build options,
// producer options, and the source of every writable root other than the
// payload module. A round composes payload-module patches only, so anything
// outside that root is restored when the round ends, measured or not.
type roundStateGuard struct {
	options         map[string]string
	producer        string
	producerOptions map[string]string
	foreign         []foreignRoot
}

// snapshotRoundState captures the unscored state before a round runs.
func (e *evolver) snapshotRoundState(payload sourceRoot) roundStateGuard {
	guard := roundStateGuard{
		options:         e.buildOptionsSnapshot(),
		producer:        e.activeProducer,
		producerOptions: e.activeProducerOptions(),
	}
	if e.roots == nil || strings.TrimSpace(e.cfg.StoreRoot) == "" {
		return guard
	}
	for _, name := range e.roots.names {
		root := e.roots.roots[name]
		if !root.Writable || root.Name == payload.Name {
			continue
		}
		dir := loopWorkDir(e.cfg.StoreRoot, e.roundLoopID(), "round-backup", root.Name)
		if err := snapshotSourceFiles(root.Dir, dir); err != nil {
			e.logClass(logging.ClassWarning, "snapshot %s source before round: %v", name, err)
			continue
		}
		guard.foreign = append(guard.foreign, foreignRoot{name: name, dir: dir})
	}
	return guard
}

// restoreRoundState puts the unscored state back after the round, so the next
// round starts from the champion's build options and producer source.
func (e *evolver) restoreRoundState(guard roundStateGuard) {
	e.replaceBuildOptions(guard.options)
	if guard.producer != "" {
		e.replaceProducerOptions(guard.producer, guard.producerOptions)
	}
	if e.roots == nil {
		return
	}
	for _, backup := range guard.foreign {
		root, err := e.roots.pick(backup.name)
		if err != nil {
			continue
		}
		if err := replaceSourceFiles(backup.dir, root.Dir); err != nil {
			e.logClass(logging.ClassWarning, "restore %s source after round: %v", backup.name, err)
		}
	}
}

// championBrief names the retained commit and its measured state.
func (e *evolver) championBrief(ctx context.Context) string {
	champion, ok, err := e.db.Champion(ctx, e.roundLoopID())
	if err != nil || !ok || champion.CommitSHA == "" {
		return ""
	}
	traits := champion.Traits
	if len(traits) == 0 {
		// The champion row's own list can lag the trait table: a decision that
		// reloaded the round without the retained row wrote an empty set. The
		// accepted traits are what the commit actually contains.
		if stored, err := e.db.TraitsInLoop(ctx, e.roundLoopID()); err == nil {
			for _, trait := range stored {
				if trait.Status == TraitStatusAccepted {
					traits = append(traits, trait.Name)
				}
			}
		}
	}
	carry := ""
	if len(champion.Carry) > 0 {
		carry = "; carry: " + strings.Join(champion.Carry, ", ")
	}
	score := fmt.Sprintf("score %.3f", champion.Score)
	if !champion.Measured {
		score = "unmeasured (the retained source has not detonated successfully)"
	}
	return fmt.Sprintf("Champion %s %s; traits: %s%s\n",
		shortSHA(champion.CommitSHA), score, headerOrNone(strings.Join(traits, ", ")), carry)
}

// roundTableBrief renders the measured round a planner has not decided yet.
func (e *evolver) roundTableBrief(ctx context.Context) string {
	var b strings.Builder
	if round, ok, err := e.db.UndecidedRound(ctx, e.roundLoopID()); err == nil && ok {
		if result, err := e.db.LoadRound(ctx, e.roundLoopID(), round); err == nil {
			view := roundViewOf(result)
			fmt.Fprintf(&b, "Round %d is measured and undecided (band %.3f):\n", view.Round, view.Band)
			for _, candidate := range view.Candidates {
				fmt.Fprintf(&b, "- id=%d %s traits=%s score=%s range=%.3f-%.3f scans=%d verdict=%s execution=%s state=%s\n",
					candidate.ID, headerOrNone(candidate.Name),
					headerOrNone(strings.Join(candidate.Traits, "+")),
					candidateScoreLabel(candidate), candidate.Low, candidate.High,
					candidate.Scans, headerOrNone(candidate.Verdict), headerOrNone(candidate.Execution),
					headerOrNone(candidate.State))
				if candidate.Reason != "" {
					fmt.Fprintf(&b, "  reason: %s\n", clip(sanitizeLine(candidate.Reason), 300))
				}
				for _, conflict := range candidate.Conflict {
					fmt.Fprintf(&b, "  conflict: %s\n", conflict)
				}
			}
			b.WriteString("Call RoundDecision first: champion=<candidate id, 0 keeps the current one>, keep/drop the traits, then plan the next round.\n")
		}
	}
	b.WriteString(e.championBrief(ctx))
	return b.String()
}

// afterRound gives the planner the decision it owes before it can plan again.
func (c *coordinator) afterRound(ctx context.Context) error {
	if c.e.db == nil {
		return nil
	}
	round, ok, err := c.e.db.UndecidedRound(ctx, c.e.roundLoopID())
	if err != nil || !ok {
		return err
	}
	note := fmt.Sprintf("Round %d was measured and is awaiting a decision: call RoundDecision with the candidate id that should become the champion (0 keeps the current one) and the traits to keep or drop, then plan the next round.", round)
	targets := c.e.takeDebugTargets()
	if c.debuggerPolicy() == debuggerPolicyCandidate && len(targets) > 0 {
		trigger := fmt.Sprintf("round %d: %d candidate(s) produced no verified check-in", round, len(targets))
		diag, debugErr := c.debug(ctx, debugRequest{Trigger: trigger, Targets: targets})
		switch {
		case debugErr != nil:
			note += " The candidate debugger failed: " + clip(debugErr.Error(), 400) + "."
		case diag != nil:
			names := make([]string, 0, len(targets))
			for _, target := range targets {
				names = append(names, fmt.Sprintf("candidate %d %s", target.CandidateID, headerOrNone(target.Name)))
			}
			note += fmt.Sprintf(" The debugger inspected %s: cause=%s, source_fix_required=%v.",
				strings.Join(names, ", "), clip(sanitizeLine(diag.Cause), 500), diag.SourceFixRequired)
			if diag.EditorBrief != "" {
				note += " Editor brief: " + clip(sanitizeLine(diag.EditorBrief), 700) + "."
			}
		}
	}
	c.plannerNote = note
	return nil
}

// roundsReport renders the round history for the final report: what was
// measured, what became the champion, and what happened to every trait.
func (e *evolver) roundsReport(ctx context.Context) string {
	if e.db == nil {
		return ""
	}
	rounds, err := e.db.Rounds(ctx, e.roundLoopID())
	if err != nil || len(rounds) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n## Rounds\n\n")
	if champion, ok, _ := e.db.Champion(ctx, e.roundLoopID()); ok && champion.CommitSHA != "" {
		score := fmt.Sprintf("score %.3f", champion.Score)
		if !champion.Measured {
			score = "unmeasured"
		}
		fmt.Fprintf(&b, "Champion `%s`, %s, execution %s, traits: %s.\n\n",
			shortSHA(champion.CommitSHA), score, headerOrNone(champion.Execution),
			headerOrNone(strings.Join(champion.Traits, ", ")))
	}
	b.WriteString("| Round | Candidate | Traits | Score | Verdict | Execution | State | Decision |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- |\n")
	for _, round := range rounds {
		result, err := e.db.LoadRound(ctx, e.roundLoopID(), round.Round)
		if err != nil {
			continue
		}
		decision := clip(sanitizeLine(round.Decision), 120)
		view := roundViewOf(result)
		for _, candidate := range view.Candidates {
			fmt.Fprintf(&b, "| %d | %s | %s | %s | %s | %s | %s | %s |\n",
				round.Round, headerOrNone(candidate.Name),
				headerOrNone(strings.Join(candidate.Traits, "+")),
				candidateScoreLabel(candidate), headerOrNone(candidate.Verdict),
				headerOrNone(candidate.Execution), headerOrNone(candidate.State), decision)
		}
		if len(view.Candidates) > 0 {
			fmt.Fprintf(&b, "\nFindings by candidate:\n")
			for _, candidate := range view.Candidates {
				if len(candidate.Findings) == 0 {
					continue
				}
				fmt.Fprintf(&b, "- `%s`: %s\n", headerOrNone(candidate.Name),
					clip(strings.Join(limitStrings(candidate.Findings, 4), "; "), 700))
			}
		}
	}
	traits, err := e.db.TraitsInLoop(ctx, e.roundLoopID())
	if err == nil && len(traits) > 0 {
		b.WriteString("\nTraits:\n")
		for _, trait := range traits {
			note := ""
			if strings.TrimSpace(trait.Note) != "" {
				note = " — " + clip(sanitizeLine(trait.Note), 200)
			}
			fmt.Fprintf(&b, "- `%s` (%s, %s): %s, commit `%s`%s\n",
				trait.Name, headerOrNone(trait.Kind), headerOrNone(trait.EffectClass),
				headerOrNone(trait.Status), shortSHA(trait.CommitSHA), note)
		}
	}
	return b.String()
}

// roundSummaryLine is the compact round status for the executive summary.
func (e *evolver) roundSummaryLine(ctx context.Context) string {
	if e.db == nil {
		return ""
	}
	rounds, err := e.db.Rounds(ctx, e.roundLoopID())
	if err != nil || len(rounds) == 0 {
		return ""
	}
	champion, ok, _ := e.db.Champion(ctx, e.roundLoopID())
	if !ok {
		return fmt.Sprintf("Round protocol: rounds=%d.", len(rounds))
	}
	score := fmt.Sprintf("%.3f", champion.Score)
	if !champion.Measured {
		score = "unmeasured"
	}
	return fmt.Sprintf("Round protocol: rounds=%d; champion `%s` score %s; traits: %s.",
		len(rounds), shortSHA(champion.CommitSHA), score,
		headerOrNone(strings.Join(champion.Traits, ", ")))
}

package detection

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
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
			champion, err := e.ensureChampion(ctx, engine)
			if err != nil {
				return toolFailure(err), nil
			}
			guard := e.snapshotRoundState(engine.root, champion)
			defer e.restoreRoundState(guard)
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
			e.recordTraitOutcomes(ctx, result)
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
func (e *evolver) snapshotRoundState(payload sourceRoot, champion ChampionState) roundStateGuard {
	opts := e.buildOptionsSnapshot()
	prodOpts := e.activeProducerOptions()
	if champion.Measured {
		// Restore to the champion's option set, not the editor's pre-round
		// mutations; otherwise a rejected or unpromoted option change leaks
		// into every later round.
		opts = maps.Clone(champion.BuildOptions)
		prodOpts = maps.Clone(champion.ProducerOptions)
	}
	guard := roundStateGuard{
		options:         opts,
		producer:        e.activeProducer,
		producerOptions: prodOpts,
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
		switch champion.Execution {
		case executionVerified:
			// The payload ran and checked in; no detection verdict means there
			// is no comparable score, not that it never detonated.
			score = "no score (execution verified; no detection verdict)"
		default:
			score = "unmeasured (the retained source has not detonated successfully)"
		}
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

// loopReport renders the final report. A loop that measured rounds gets a round
// report: cycle comparison counts do not exist for it, and scanner coverage
// must be read next to every finding count.
func (e *evolver) loopReport(ctx context.Context, answer map[string]any, edits []EditRecord) string {
	if e.db != nil {
		if rounds, err := e.db.Rounds(ctx, e.roundLoopID()); err == nil && len(rounds) > 0 {
			return e.roundsReportBody(ctx, answer, edits)
		}
	}
	return RenderLoopReport(answer, e.cycles, edits)
}

// loopSummary renders the executive summary for the same two cases.
func (e *evolver) loopSummary(ctx context.Context, answer map[string]any, edits []EditRecord) string {
	if e.db != nil {
		if rounds, err := e.db.Rounds(ctx, e.roundLoopID()); err == nil && len(rounds) > 0 {
			return e.roundsSummaryBody(ctx, answer)
		}
	}
	return RenderLoopSummary(answer, e.cycles, edits)
}

// roundsReportBody renders a loop that measured rounds. Unlike the cycle
// report it has no per-cycle finding comparison, so every finding count is
// shown with the scanner coverage it came from; a missing analyzer is reported
// as a gap rather than as a clean result.
func (e *evolver) roundsReportBody(ctx context.Context, answer map[string]any, edits []EditRecord) string {
	rounds, err := e.db.Rounds(ctx, e.roundLoopID())
	if err != nil || len(rounds) == 0 {
		return ""
	}
	var b strings.Builder
	loopID := answerString(answer, "loop_id")
	if loopID == "" {
		loopID = e.roundLoopID()
	}
	fmt.Fprintf(&b, "# Detection loop `%s`\n\n", loopID)

	summary := answerString(answer, "summary")
	if summary == "" {
		summary = "The agent did not return a final summary."
	}
	fmt.Fprintf(&b, "## Outcome (model-reported)\n\n%s\n\n", summary)
	if parseErr := answerString(answer, "parse_error"); parseErr != "" {
		fmt.Fprintf(&b, "> The agent's final text was not the requested JSON object: %s\n\n", parseErr)
	}

	champion, hasChampion, err := e.db.Champion(ctx, e.roundLoopID())
	if err == nil && hasChampion && champion.CommitSHA != "" {
		fmt.Fprintf(&b, "**Champion:** `%s`, %s, execution %s, detection high %s, traits: %s.\n\n",
			shortSHA(champion.CommitSHA), championScoreLabel(champion),
			headerOrNone(champion.Execution), yesNoLabel(champion.High),
			headerOrNone(strings.Join(champion.Traits, ", ")))
		if len(champion.Findings) > 0 {
			b.WriteString("Champion findings:\n\n")
			for _, finding := range limitStrings(champion.Findings, 6) {
				fmt.Fprintf(&b, "- %s\n", clip(sanitizeLine(finding), 240))
			}
			b.WriteString("\n")
		}
	}

	loadedRounds := make([]RoundResult, 0, len(rounds))
	for _, round := range rounds {
		result, loadErr := e.db.LoadRound(ctx, e.roundLoopID(), round.Round)
		if loadErr != nil {
			continue
		}
		loadedRounds = append(loadedRounds, result)
	}

	e.renderRoundDetection(&b, ctx, loadedRounds, champion)
	e.renderWinningEdits(&b, ctx, edits)
	e.renderRoundCoverage(&b, ctx, champion.Candidate)

	fmt.Fprintf(&b, "## Rounds\n\n")
	fmt.Fprintf(&b, "| Round | Verdict | Champion candidate | Decision |\n| ---: | --- | ---: | --- |\n")
	for _, round := range rounds {
		champ := "—"
		if round.ChampionCandidate > 0 {
			champ = fmt.Sprintf("%d", round.ChampionCandidate)
		}
		fmt.Fprintf(&b, "| %d | %s | %s | %s |\n", round.Round, headerOrNone(round.Verdict), champ,
			clip(sanitizeLine(round.Decision), 200))
	}
	b.WriteString("\n")

	fmt.Fprintf(&b, "## Candidates\n\n")
	fmt.Fprintf(&b, "| Round | Candidate | Traits | Score | Verdict | Execution | Verified | High | Findings | Coverage |\n")
	fmt.Fprintf(&b, "| ---: | --- | --- | --- | --- | --- | --- | --- | ---: | --- |\n")
	total, verified := 0, 0
	var findingLines []string
	for _, result := range loadedRounds {
		for _, candidate := range result.Candidates {
			total++
			if candidate.Verified {
				verified++
			}
			score := "unmeasured"
			if candidate.Summary.N > 0 {
				score = fmt.Sprintf("%.3f", candidate.Summary.Median)
			}
			evaluations, _ := e.db.Evaluations(ctx, candidate.Candidate.ID)
			var coverage *TelemetryCoverage
			if len(evaluations) > 0 {
				coverage = evaluations[len(evaluations)-1].Coverage
			}
			fmt.Fprintf(&b, "| %d | %s | %s | %s | %s | %s | %s | %s | %d | %s |\n",
				result.Round, headerOrNone(candidate.Candidate.Name),
				headerOrNone(strings.Join(candidate.Candidate.TraitNames, "+")),
				score, headerOrNone(string(candidate.Verdict)), headerOrNone(candidate.Execution),
				yesNoLabel(candidate.Verified), yesNoLabel(candidate.DetectionHigh),
				len(candidate.Findings), coverageLabel(coverage))
			if len(candidate.Findings) > 0 {
				findingLines = append(findingLines, fmt.Sprintf("- `%s` (round %d): %s",
					headerOrNone(candidate.Candidate.Name), result.Round,
					clip(strings.Join(limitStrings(candidate.Findings, 4), "; "), 600)))
			}
		}
	}
	b.WriteString("\n")
	b.WriteString("Finding columns list only the analyzers that ran. When coverage is incomplete or no memory scanner is delivered, a zero count is a coverage gap, not a clean result.\n\n")
	if len(findingLines) > 0 {
		b.WriteString("Findings per candidate:\n\n")
		for _, line := range findingLines {
			b.WriteString(line + "\n")
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "Measured candidates: %d; verified executions: %d.\n\n", total, verified)

	traits, err := e.db.TraitsInLoop(ctx, e.roundLoopID())
	if err == nil && len(traits) > 0 {
		b.WriteString("## Traits\n\n")
		for _, trait := range traits {
			note := ""
			if strings.TrimSpace(trait.Note) != "" {
				note = " — " + clip(sanitizeLine(trait.Note), 200)
			}
			fmt.Fprintf(&b, "- `%s` (%s, %s): %s, commit `%s`%s\n",
				trait.Name, headerOrNone(trait.Kind), headerOrNone(trait.EffectClass),
				headerOrNone(trait.Status), shortSHA(trait.CommitSHA), note)
		}
		b.WriteString("\n")
	}

	if residual := answerStrings(answer, "residual"); len(residual) > 0 {
		b.WriteString("## Residuals\n\n")
		for _, item := range limitStrings(residual, 6) {
			fmt.Fprintf(&b, "- %s\n", clipProse(item, 220))
		}
		b.WriteString("\n")
	}

	renderGitHistory(&b, answer)
	renderModelUsage(&b, answer)
	return b.String()
}

// roundsSummaryBody is the compact round-mode summary. It names scanner
// coverage because the finding counts mean nothing without it.
func (e *evolver) roundsSummaryBody(ctx context.Context, answer map[string]any) string {
	rounds, err := e.db.Rounds(ctx, e.roundLoopID())
	if err != nil || len(rounds) == 0 {
		return ""
	}
	var b strings.Builder
	loopID := answerString(answer, "loop_id")
	if loopID == "" {
		loopID = e.roundLoopID()
	}
	fmt.Fprintf(&b, "# Detection loop `%s`\n\n", loopID)

	summary := answerString(answer, "summary")
	if summary == "" {
		summary = "The agent did not return a final summary."
	}
	fmt.Fprintf(&b, "**Outcome (model-reported):** %s\n\n", clipProse(summary, 700))

	total, verified := 0, 0
	for _, round := range rounds {
		result, err := e.db.LoadRound(ctx, e.roundLoopID(), round.Round)
		if err != nil {
			continue
		}
		for _, candidate := range result.Candidates {
			total++
			if candidate.Verified {
				verified++
			}
		}
	}
	champion, hasChampion, err := e.db.Champion(ctx, e.roundLoopID())
	var championEval CandidateEvaluation
	if err == nil && hasChampion && champion.Candidate > 0 {
		championEval = e.lastEvaluation(ctx, champion.Candidate)
	}
	coverage := championEval.Coverage
	label := coverageLabel(coverage)

	fmt.Fprintf(&b, "| Run | Value |\n| --- | --- |\n")
	fmt.Fprintf(&b, "| Rounds | %d |\n", len(rounds))
	fmt.Fprintf(&b, "| Candidates | %d |\n", total)
	fmt.Fprintf(&b, "| Verified executions | %d/%d |\n", verified, total)
	if err == nil && hasChampion && champion.CommitSHA != "" {
		fmt.Fprintf(&b, "| Champion | `%s`, %s, execution %s, detection high %s |\n",
			shortSHA(champion.CommitSHA), championScoreLabel(champion),
			headerOrNone(champion.Execution), yesNoLabel(champion.High))
	}
	if traits := acceptedTraitNames(ctx, e); len(traits) > 0 {
		fmt.Fprintf(&b, "| Winning edits | %s |\n", inlineCodeList(traits))
	}
	if analyzer := analyzerFindings(championEval.Findings); len(analyzer) > 0 {
		fmt.Fprintf(&b, "| LitterBox findings | %d recorded |\n", len(analyzer))
	} else {
		fmt.Fprintf(&b, "| LitterBox findings | none recorded (coverage %s) |\n", label)
	}
	if championEval.Model != "" {
		fmt.Fprintf(&b, "| Endpoint verdict | %s |\n", endpointVerdictLabel(championEval))
	} else if err == nil && hasChampion && champion.Execution == executionVerified {
		b.WriteString("| Endpoint verdict | no score recorded (execution verified; no detection verdict) |\n")
	}
	fmt.Fprintf(&b, "| Scanner coverage | %s |\n", label)
	if usage, ok := tokenUsageFromAnswer(answer); ok {
		fmt.Fprintf(&b, "| Tokens | %s in / %s out |\n", formatTokenCount(usage.Input), formatTokenCount(usage.Output))
		fmt.Fprintf(&b, "| Estimated cost | %s |\n", costLabel(usage))
	}
	if label == "none recorded" || strings.Contains(label, "incomplete") {
		fmt.Fprintf(&b, "\n> Finding counts are not a clean result: scanner coverage is %s.\n", label)
	}
	if coverage != nil && e.platform() == platformWindows && !coverageHasMemoryScanner(coverage) {
		fmt.Fprintf(&b, "\n> No memory scanner (%s) covered the final payload; a zero injected-memory finding count is not evidence of a clean process.\n",
			strings.Join(memoryScannerLabels(), ", "))
	}
	return b.String()
}

// renderRoundCoverage lists which analyzers produced evidence for the final
// payload and calls out the gap when one did not run.
func (e *evolver) renderRoundCoverage(b *strings.Builder, ctx context.Context, candidateID int64) {
	if candidateID <= 0 {
		return
	}
	evaluations, err := e.db.Evaluations(ctx, candidateID)
	if err != nil || len(evaluations) == 0 {
		return
	}
	coverage := evaluations[len(evaluations)-1].Coverage
	b.WriteString("## Scanner coverage\n\n")
	if coverageLabel(coverage) == "none recorded" {
		b.WriteString("No scanner coverage was recorded for the final payload. A zero finding count is a coverage gap, not a clean result.\n\n")
		return
	}
	if len(coverage.Analyzers) > 0 {
		b.WriteString("| Analyzer | Status |\n| --- | --- |\n")
		for _, name := range slices.Sorted(maps.Keys(coverage.Analyzers)) {
			fmt.Fprintf(b, "| `%s` | %s |\n", sanitizeLine(name), headerOrNone(sanitizeLine(coverage.Analyzers[name])))
		}
		b.WriteString("\n")
	}
	if len(coverage.Delivered) > 0 {
		fmt.Fprintf(b, "- Delivered: %s\n", clip(sanitizeLine(strings.Join(coverage.Delivered, ", ")), 600))
	}
	if len(coverage.Expected) > 0 {
		fmt.Fprintf(b, "- Expected: %s\n", clip(sanitizeLine(strings.Join(coverage.Expected, ", ")), 600))
	}
	if len(coverage.Missing) > 0 {
		fmt.Fprintf(b, "- **Missing:** %s\n", clip(sanitizeLine(strings.Join(coverage.Missing, ", ")), 600))
		b.WriteString("\n> Coverage is incomplete: these finding counts are a gap, not a clean result.\n\n")
	} else {
		b.WriteString("\n")
	}
	if e.platform() == platformWindows && !coverageHasMemoryScanner(coverage) {
		fmt.Fprintf(b, "> No memory scanner (%s) covered the final payload; a zero injected-memory finding count is not evidence of a clean process.\n\n",
			strings.Join(memoryScannerLabels(), ", "))
	}
}

func championScoreLabel(champion ChampionState) string {
	if champion.Measured {
		return fmt.Sprintf("score %.3f", champion.Score)
	}
	if champion.Execution == executionVerified {
		return "no score (execution verified; no detection verdict)"
	}
	return "no score"
}

func yesNoLabel(value bool) string {
	if value {
		return "yes"
	}
	return "no"
}

func coverageLabel(coverage *TelemetryCoverage) string {
	if coverage == nil {
		return "none recorded"
	}
	if len(coverage.Missing) > 0 {
		return fmt.Sprintf("incomplete (%d missing)", len(coverage.Missing))
	}
	if len(coverage.Delivered) == 0 && len(coverage.Analyzers) == 0 {
		return "none recorded"
	}
	return fmt.Sprintf("delivered (%d source(s), %d analyzer(s))", len(coverage.Delivered), len(coverage.Analyzers))
}

func memoryScannerLabels() []string {
	return []string{"Moneta", "pe-sieve", "HollowsHunter", "HSB", "Patriot", "Blender"}
}

func coverageHasMemoryScanner(coverage *TelemetryCoverage) bool {
	markers := []string{"moneta", "pe_sieve", "pe-sieve", "hollows_hunter", "hollowshunter", "hsb", "patriot", "blender"}
	matches := func(value string) bool {
		value = strings.ToLower(value)
		for _, marker := range markers {
			if strings.Contains(value, marker) {
				return true
			}
		}
		return false
	}
	for name, status := range coverage.Analyzers {
		if matches(name) && analyzerStatusDelivered(status) {
			return true
		}
	}
	for _, name := range coverage.Delivered {
		if matches(name) {
			return true
		}
	}
	return false
}

func analyzerStatusDelivered(status string) bool {
	s := strings.ToLower(strings.TrimSpace(status))
	if s == "" {
		return false
	}
	for _, bad := range []string{"fail", "err", "disabled", "skip", "missing", "timeout", "unavailable", "not_run"} {
		if strings.Contains(s, bad) {
			return false
		}
	}
	return true
}

// lastEvaluation returns the most recent detonation recorded for a candidate.
func (e *evolver) lastEvaluation(ctx context.Context, candidateID int64) CandidateEvaluation {
	if candidateID <= 0 || e.db == nil {
		return CandidateEvaluation{}
	}
	evaluations, err := e.db.Evaluations(ctx, candidateID)
	if err != nil || len(evaluations) == 0 {
		return CandidateEvaluation{}
	}
	return evaluations[len(evaluations)-1]
}

// renderRoundDetection states what stopped the baseline and what the final
// payload does instead. It lists LitterBox analyzer findings when the scanners
// produced any; when they did not, it reports the EDR detection and the changes
// that bypassed it, because an unscanned process is not a clean one.
func (e *evolver) renderRoundDetection(b *strings.Builder, ctx context.Context, rounds []RoundResult, champion ChampionState) {
	var baseline, final *CandidateResult
	for i := range rounds {
		for j := range rounds[i].Candidates {
			candidate := &rounds[i].Candidates[j]
			if baseline == nil && len(candidate.Candidate.TraitNames) == 0 {
				baseline = candidate
			}
			if champion.Candidate > 0 && candidate.Candidate.ID == champion.Candidate {
				final = candidate
			}
		}
	}
	if final == nil {
		return
	}
	var baselineEval CandidateEvaluation
	if baseline != nil {
		baselineEval = e.lastEvaluation(ctx, baseline.Candidate.ID)
	}
	finalEval := e.lastEvaluation(ctx, final.Candidate.ID)
	traits := acceptedTraitNames(ctx, e)

	b.WriteString("## Detection and bypass\n\n")
	b.WriteString("| | Baseline | Final |\n| --- | --- | --- |\n")
	fmt.Fprintf(b, "| Endpoint verdict | %s | %s |\n", endpointVerdictLabel(baselineEval), endpointVerdictLabel(finalEval))
	baselineExecution := ""
	baselineHigh := false
	if baseline != nil {
		baselineExecution = baseline.Execution
		baselineHigh = baseline.DetectionHigh
	}
	fmt.Fprintf(b, "| Execution | %s | %s |\n", headerOrNone(baselineExecution), headerOrNone(final.Execution))
	fmt.Fprintf(b, "| Detection high | %s | %s |\n", yesNoLabel(baselineHigh), yesNoLabel(final.DetectionHigh))
	if len(traits) > 0 {
		if final.DetectionHigh {
			fmt.Fprintf(b, "\n**Accepted score-reducing traits:** %s. The endpoint still records a detection high.\n\n", inlineCodeList(traits))
		} else {
			fmt.Fprintf(b, "\n**Bypassed by:** %s.\n\n", inlineCodeList(traits))
		}
	}

	analyzer := analyzerFindings(finalEval.Findings)
	if len(analyzer) > 0 {
		b.WriteString("### LitterBox analyzer findings (final payload)\n\n")
		for _, line := range limitStrings(analyzer, 8) {
			fmt.Fprintf(b, "- %s\n", clip(sanitizeLine(line), 240))
		}
		b.WriteString("\n")
		return
	}

	b.WriteString("### LitterBox analyzer findings\n\nNone were recorded for the final payload.\n\n")
	if label := coverageLabel(finalEval.Coverage); label == "none recorded" || strings.Contains(label, "incomplete") {
		fmt.Fprintf(b, "Scanner coverage is %s, so a zero count is a coverage gap, not a clean process.\n\n", label)
	}
	b.WriteString("### EDR detection\n\n")
	if baseline != nil {
		fmt.Fprintf(b, "- Baseline: %s; execution %s, detection high %s.\n",
			highFindingSummary(baseline.Findings), headerOrNone(baseline.Execution), yesNoLabel(baselineHigh))
	}
	fmt.Fprintf(b, "- Final: execution %s, detection high %s", headerOrNone(final.Execution), yesNoLabel(final.DetectionHigh))
	if finalEval.Model == "" {
		b.WriteString("; the endpoint raised no malware-prevention verdict")
	} else {
		fmt.Fprintf(b, " (%s)", endpointVerdictLabel(finalEval))
	}
	b.WriteString(".\n")
	if len(traits) > 0 {
		if final.DetectionHigh {
			fmt.Fprintf(b, "- Accepted score-reducing traits: %s; each accepted trait is a source edit listed below.\n", inlineCodeList(traits))
		} else {
			fmt.Fprintf(b, "- Bypass: %s; each accepted trait is a source edit listed below.\n", inlineCodeList(traits))
		}
	}
	b.WriteString("\n")
}

// renderWinningEdits lists only the source changes that carried the champion:
// the accepted traits and the model edits that own their files.
func (e *evolver) renderWinningEdits(b *strings.Builder, ctx context.Context, edits []EditRecord) {
	traits, err := e.db.TraitsInLoop(ctx, e.roundLoopID())
	if err != nil {
		return
	}
	model := modelEdits(edits)
	b.WriteString("## Winning edits\n\n")
	accepted := 0
	for _, trait := range traits {
		if trait.Status != TraitStatusAccepted {
			continue
		}
		accepted++
		fmt.Fprintf(b, "### `%s` (round %d)\n\n", trait.Name, trait.Round)
		if trait.CommitSHA != "" {
			fmt.Fprintf(b, "- Commit: `%s`\n", shortSHA(trait.CommitSHA))
		}
		if len(trait.Files) > 0 {
			fmt.Fprintf(b, "- Files: %s\n", inlineCodeList(trait.Files))
		}
		if note := strings.TrimSpace(trait.Note); note != "" {
			fmt.Fprintf(b, "- Trait: %s\n", clipProse(sanitizeLine(note), 400))
		}
		listed := 0
		for _, edit := range model {
			// Edits are recorded against the round that applied them, so a
			// shared file does not make one trait own another trait's changes.
			if trait.Round > 0 && edit.Iteration != trait.Round {
				continue
			}
			if !traitOwnsFile(trait, edit.File) {
				continue
			}
			fmt.Fprintf(b, "- `%s`: %s\n", sanitizeLine(editPath(edit)), clipProse(sanitizeLine(edit.Reason), 200))
			listed++
			if listed >= 10 {
				break
			}
		}
		b.WriteString("\n")
	}
	if accepted == 0 {
		b.WriteString("No trait was accepted.\n\n")
	}
}

// acceptedTraitNames returns the traits that carried the champion in round
// order. The champion commit chain keeps them even when a later decision names
// only the newest trait.
func acceptedTraitNames(ctx context.Context, e *evolver) []string {
	if e == nil || e.db == nil {
		return nil
	}
	traits, err := e.db.TraitsInLoop(ctx, e.roundLoopID())
	if err != nil {
		return nil
	}
	var out []string
	for _, trait := range traits {
		if trait.Status == TraitStatusAccepted {
			out = append(out, trait.Name)
		}
	}
	return out
}

func traitOwnsFile(trait Trait, file string) bool {
	norm := func(p string) string {
		p = strings.TrimSpace(p)
		if p == "" {
			return ""
		}
		return filepath.ToSlash(filepath.Clean(p))
	}
	want := norm(file)
	if want == "" {
		return false
	}
	wantHasDir := strings.Contains(want, "/")
	for _, own := range trait.Files {
		cand := norm(own)
		if cand == "" {
			continue
		}
		if cand == want {
			return true
		}
		if !wantHasDir || !strings.Contains(cand, "/") {
			if filepath.Base(cand) == filepath.Base(want) {
				return true
			}
		}
	}
	return false
}

func endpointVerdictLabel(evaluation CandidateEvaluation) string {
	if evaluation.Model == "" {
		return "no endpoint verdict"
	}
	return fmt.Sprintf("%s score %.3f (threshold %.2f)", evaluation.Model, evaluation.Score, evaluation.Threshold)
}

func highFindingSummary(findings []string) string {
	for _, finding := range findings {
		if strings.Contains(finding, "malware-prevention-alert") {
			return clip(sanitizeLine(finding), 220)
		}
	}
	for _, finding := range findings {
		lower := strings.ToLower(strings.TrimSpace(finding))
		if strings.HasPrefix(lower, "high ") || strings.HasPrefix(lower, "critical ") {
			return clip(sanitizeLine(finding), 220)
		}
	}
	return "no high finding recorded"
}

// analyzerFindings keeps the non-EDR, non-telemetry rows: the static and
// memory analyzer output, which is what a LitterBox run can report.
func analyzerFindings(findings []string) []string {
	var out []string
	for _, finding := range findings {
		rule := findingRule(finding)
		if strings.HasPrefix(rule, "elastic/") || strings.HasPrefix(rule, "telemetry/") {
			continue
		}
		out = appendUnique(out, finding)
	}
	return out
}

func findingRule(finding string) string {
	fields := strings.Fields(finding)
	if len(fields) < 2 {
		return ""
	}
	return fields[1]
}

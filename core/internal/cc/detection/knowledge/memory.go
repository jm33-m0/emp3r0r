package knowledge

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"

	"github.com/jm33-m0/emp3r0r/core/lib/logging"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/telemetry"
)

// Loop memory is the loop's own knowledge base, separate from the remotely
// synced knowledge cache. Round evaluations record traits, combinations, and
// detection outcomes so later planners know what worked or regressed.

// sanitizeMemoryText keeps target- and model-derived memory text on one
// bounded line before it is stored or shown to a model. Backticks are replaced
// so the value cannot break the Markdown fences used by the prompt brief.
func sanitizeMemoryText(text string, limit int) string {
	text = strings.ReplaceAll(sanitize.SanitizeOneLine(strings.TrimSpace(text)), "`", "'")
	return model.ClipUTF8(text, limit)
}

// sanitizeMemoryCommit keeps only a valid git object prefix in loop memory.
// Commit references are pointers for GitHistory; source bodies stay in git.
func sanitizeMemoryCommit(commit string) string {
	return model.NormalizeCommitSHA(commit)
}

func memoryShortCommit(commit string) string {
	return model.ShortCommitSHA(commit)
}

type memoryCommitRef struct {
	Commit string
	LoopID string
}

func sanitizeMemoryLoopID(loopID string) string {
	return sanitizeMemoryText(strings.TrimSpace(loopID), 160)
}

func encodeMemoryCommits(commits map[string]string) string {
	if len(commits) == 0 {
		return "{}"
	}
	return telemetry.EncodeStored(commits)
}

func encodeMemoryCommitLoops(loops map[string]string) string {
	if len(loops) == 0 {
		return "{}"
	}
	return telemetry.EncodeStored(loops)
}

func memoryTraitCommitRefs(names []string, stored map[string]model.Trait, candidate model.CandidateResult, currentLoopID string) map[string]memoryCommitRef {
	refs := make(map[string]memoryCommitRef, len(names))
	currentLoopID = sanitizeMemoryLoopID(currentLoopID)
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if trait, ok := stored[name]; ok {
			if commit := sanitizeMemoryCommit(trait.CommitSHA); commit != "" {
				loopID := sanitizeMemoryLoopID(trait.LoopID)
				if loopID == "" {
					loopID = currentLoopID
				}
				refs[name] = memoryCommitRef{Commit: commit, LoopID: loopID}
			}
		}
	}
	for i, name := range candidate.Candidate.TraitNames {
		name = strings.TrimSpace(name)
		if name == "" || i >= len(candidate.Candidate.CompositionCommits) {
			continue
		}
		if commit := sanitizeMemoryCommit(candidate.Candidate.CompositionCommits[i]); commit != "" {
			loopID := sanitizeMemoryLoopID(candidate.Candidate.LoopID)
			if loopID == "" {
				loopID = currentLoopID
			}
			refs[name] = memoryCommitRef{Commit: commit, LoopID: loopID}
		}
	}
	if len(refs) == 0 {
		return nil
	}
	return refs
}

func memoryCommitRefMaps(refs map[string]memoryCommitRef) (map[string]string, map[string]string) {
	if len(refs) == 0 {
		return nil, nil
	}
	commits := make(map[string]string, len(refs))
	loops := make(map[string]string, len(refs))
	for name, ref := range refs {
		if ref.Commit == "" {
			continue
		}
		commits[name] = ref.Commit
		if ref.LoopID != "" {
			loops[name] = ref.LoopID
		}
	}
	if len(commits) == 0 {
		return nil, nil
	}
	if len(loops) == 0 {
		loops = nil
	}
	return commits, loops
}

func memoryCommitRefsBrief(commits, loops map[string]string) string {
	if len(commits) == 0 {
		return ""
	}
	parts := make([]string, 0, len(commits))
	for _, key := range slices.Sorted(maps.Keys(commits)) {
		label := sanitizeMemoryText(key, 120)
		short := memoryShortCommit(commits[key])
		if label == "" || short == "" {
			continue
		}
		ref := label + "=" + short
		if loopID := sanitizeMemoryLoopID(loops[key]); loopID != "" {
			ref += "@" + loopID
		}
		parts = append(parts, ref)
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, ", ")
}

func sanitizeMemoryFinding(finding model.MemoryFinding) model.MemoryFinding {
	finding.Rule = sanitizeMemoryText(finding.Rule, 200)
	finding.Indicator = sanitizeMemoryText(StripVolatileAddresses(finding.Indicator), 300)
	finding.Stage = sanitizeMemoryText(finding.Stage, 20)
	finding.Severity = sanitizeMemoryText(finding.Severity, 20)
	return finding
}

// scoreModelsCompatible reports whether two score models belong to the same
// family for LoopMemory visibility. Sibling findings/* tiers share a family so
// dead-end traits recorded under findings/hygiene stay visible under
// findings/memory, while endpoint ML models stay strictly isolated.
func scoreModelsCompatible(activeModel, candidateModel string) bool {
	activeModel = strings.TrimSpace(activeModel)
	candidateModel = strings.TrimSpace(candidateModel)
	if activeModel == "" || candidateModel == "" || activeModel == candidateModel {
		return true
	}
	return strings.HasPrefix(activeModel, "findings/") && strings.HasPrefix(candidateModel, "findings/")
}

func scoreModelFilterSQL(column, scoreModel string) (string, []any) {
	scoreModel = strings.TrimSpace(scoreModel)
	if scoreModel == "" {
		return "", nil
	}
	if strings.HasPrefix(scoreModel, "findings/") {
		return fmt.Sprintf("(%s = ? OR %s LIKE 'findings/%%' OR %s = '')", column, column, column), []any{scoreModel}
	}
	return fmt.Sprintf("(%s = ? OR %s = '')", column, column), []any{scoreModel}
}

// activeScoreModel returns the retained champion's score model (including any
// version suffix), used to partition LoopMemory across detector releases. A
// fresh loop has no champion yet, so fall back to the newest measured model;
// otherwise an unfiltered query exposes different metric scales as if they
// were comparable endpoint scores.
func (e *Store) ActiveScoreModel(ctx context.Context) string {
	if e == nil || e.DB == nil {
		return ""
	}
	champion, ok, err := e.DB.Champion(ctx, e.RoundLoopID())
	if err == nil && ok && strings.TrimSpace(champion.ScoreModel) != "" {
		return strings.TrimSpace(champion.ScoreModel)
	}
	var fallback string
	if err := e.DB.SQL().QueryRowContext(ctx, `
		SELECT ml_model FROM loop_evaluations
		WHERE ml_model <> '' ORDER BY id DESC LIMIT 1`).Scan(&fallback); err == nil {
		return strings.TrimSpace(fallback)
	}
	return ""
}

func memoryMLScore(scoreModel string, score float64) float64 {
	scoreModel = strings.TrimSpace(scoreModel)
	if scoreModel != "" && !model.IsEndpointMLScoreModel(scoreModel) {
		return 0
	}
	return score
}

func memoryMeasurementNote(note, scoreModel, baseModel string, score, baseScore float64, verdict string, scans int) string {
	if score <= 0 || scans <= 0 {
		return strings.TrimSpace(note)
	}
	verdict = model.HeaderOrNone(verdict)
	if scoreModel != "" && baseModel != "" && scoreModel != baseModel {
		return strings.TrimSpace(fmt.Sprintf("%s %s score %.3f (base %s score %.3f; %s, %d scans; scores not comparable)",
			note, scoreModel, score, baseModel, baseScore, verdict, scans))
	}
	if scoreModel != "" && !model.IsEndpointMLScoreModel(scoreModel) {
		return strings.TrimSpace(fmt.Sprintf("%s %s score %.3f (%s, %d scans; no endpoint score)",
			note, model.HeaderOrNone(scoreModel), score, verdict, scans))
	}
	if baseScore > 0 {
		return strings.TrimSpace(fmt.Sprintf("%s measured %.3f vs base %.3f (%+.3f, %s, %d scans)",
			note, score, baseScore, score-baseScore, verdict, scans))
	}
	return strings.TrimSpace(fmt.Sprintf("%s measured %.3f (%s, %d scans)",
		note, score, verdict, scans))
}

func MemoryTraitSlug(name string) string {
	name = strings.TrimSpace(name)
	name = strings.TrimPrefix(name, "trait|")
	return strings.ToLower(strings.TrimSpace(name))
}

func (e *Store) ResolveMemoryExamplePath(file string) string {
	if e == nil {
		return ""
	}
	file = strings.TrimSpace(file)
	if file == "" {
		return ""
	}
	file = filepath.ToSlash(filepath.Clean(file))
	tryDir := func(dir, rel string) string {
		if strings.TrimSpace(dir) == "" || strings.TrimSpace(rel) == "" {
			return ""
		}
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if model.EnsureWithin(dir, full) != nil {
			return ""
		}
		return full
	}
	if prefix, rest, ok := strings.Cut(file, "/"); ok && rest != "" {
		if strings.EqualFold(prefix, strings.TrimSpace(e.Cfg.Module)) {
			return tryDir(e.Cfg.ModuleDir, rest)
		}
		if agentDir := strings.TrimSpace(e.Cfg.AgentSourceDir); agentDir != "" && strings.EqualFold(prefix, filepath.Base(filepath.Clean(agentDir))) {
			return tryDir(agentDir, rest)
		}
		for name, dir := range e.Cfg.ProducerDirs {
			if strings.EqualFold(prefix, name) {
				return tryDir(dir, rest)
			}
		}
	}
	if full := tryDir(e.Cfg.ModuleDir, file); full != "" {
		if _, err := os.Stat(full); err == nil {
			return full
		}
	}
	if full := tryDir(e.Cfg.AgentSourceDir, file); full != "" {
		if _, err := os.Stat(full); err == nil {
			return full
		}
	}
	for _, dir := range e.Cfg.ProducerDirs {
		if full := tryDir(dir, file); full != "" {
			if _, err := os.Stat(full); err == nil {
				return full
			}
		}
	}
	return tryDir(e.Cfg.ModuleDir, file)
}

// memoryTechniqueAlreadyInLiveSource reports whether every substantive recorded
// example edit of technique is already present verbatim in the live module tree.
func (e *Store) MemoryTechniqueAlreadyInLiveSource(technique model.MemoryTechnique) bool {
	if e == nil || strings.TrimSpace(e.Cfg.ModuleDir) == "" || len(technique.Examples) == 0 {
		return false
	}
	// A declared file that does not exist proves the trait is not live.
	for _, file := range strings.Split(technique.Files, ",") {
		file = strings.TrimSpace(file)
		if file == "" {
			continue
		}
		path := e.ResolveMemoryExamplePath(file)
		if path == "" {
			return false
		}
		if _, err := os.Stat(path); err != nil {
			return false
		}
	}
	const maxStoredExample = 4000 // MemoryExamples clip; truncated bodies cannot prove containment
	checked := 0
	for _, example := range technique.Examples {
		snippet := strings.TrimSpace(strings.ReplaceAll(example.New, "\r\n", "\n"))
		if len(snippet) < 12 {
			continue
		}
		if len(snippet) >= maxStoredExample {
			return false
		}
		path := e.ResolveMemoryExamplePath(example.File)
		if path == "" {
			return false
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return false
		}
		normalized := strings.ReplaceAll(string(body), "\r\n", "\n")
		if !strings.Contains(normalized, snippet) {
			return false
		}
		checked++
	}
	return checked > 0
}

// testedSingleTraitsOnChampion returns single-trait candidates already
// evaluated against champion's commit and option set in this loop.
func (e *Store) TestedSingleTraitsOnChampion(ctx context.Context, champion model.ChampionState) map[string]struct {
	Verdict string
	Round   int
} {
	out := map[string]struct {
		Verdict string
		Round   int
	}{}
	if e == nil || e.DB == nil || e.DB.SQL() == nil || strings.TrimSpace(champion.CommitSHA) == "" {
		return out
	}
	rows, err := e.DB.SQL().QueryContext(ctx, `
		SELECT trait_names, build_options, producer_options, verdict, round
		FROM loop_candidates
		WHERE loop_id = ? AND base_commit = ? AND state = 'evaluated'
		ORDER BY id ASC`, e.RoundLoopID(), champion.CommitSHA)
	if err != nil {
		return out
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var rawTraits, rawBuild, rawProd, verdict string
		var round int
		if err := rows.Scan(&rawTraits, &rawBuild, &rawProd, &verdict, &round); err != nil {
			return out
		}
		traits := telemetry.DecodeStored[[]string](rawTraits)
		if len(traits) != 1 {
			continue
		}
		buildOpts := telemetry.DecodeStored[map[string]string](rawBuild)
		prodOpts := telemetry.DecodeStored[map[string]string](rawProd)
		if !model.OptionsEqual(buildOpts, champion.BuildOptions) || !model.OptionsEqual(prodOpts, champion.ProducerOptions) {
			continue
		}
		slug := MemoryTraitSlug(traits[0])
		if slug == "" {
			continue
		}
		out[slug] = struct {
			Verdict string
			Round   int
		}{Verdict: strings.TrimSpace(verdict), Round: round}
	}
	return out
}

func (e *Store) AnnotateMemoryTechniques(ctx context.Context, items []model.MemoryTechnique, activeModel string) {
	if len(items) == 0 {
		return
	}
	var champion model.ChampionState
	hasChampion := false
	if e != nil && e.DB != nil {
		if ch, ok, err := e.DB.Champion(ctx, e.RoundLoopID()); err == nil && ok {
			champion = ch
			hasChampion = true
		}
	}
	tested := map[string]struct {
		Verdict string
		Round   int
	}{}
	if hasChampion {
		tested = e.TestedSingleTraitsOnChampion(ctx, champion)
	}
	for i := range items {
		items[i].StaleModel = activeModel != "" && items[i].ScoreModel != "" && !scoreModelsCompatible(activeModel, items[i].ScoreModel)
		slug := MemoryTraitSlug(items[i].Name)
		if hasChampion && slug != "" {
			for _, carried := range champion.Traits {
				if MemoryTraitSlug(carried) == slug {
					items[i].AlreadyInChampion = true
					break
				}
			}
			if rec, ok := tested[slug]; ok {
				items[i].TestedOnChampion = rec.Verdict
			}
		}
		items[i].AlreadyInLiveSource = e.MemoryTechniqueAlreadyInLiveSource(items[i])
	}
}

// memorySearch returns techniques for a rule, a free-text query, or the
// highest-ranked techniques when neither is given, scoped to the active
// score_model when one is known.
func (e *Store) MemorySearch(ctx context.Context, rule, mechanism, query string, limit int) ([]model.MemoryTechnique, error) {
	return e.MemorySearchWithOptions(ctx, rule, mechanism, query, limit, false)
}

func (e *Store) MemorySearchWithOptions(ctx context.Context, rule, mechanism, query string, limit int, allModels bool) ([]model.MemoryTechnique, error) {
	if e == nil || e.DB == nil || e.DB.SQL() == nil {
		return nil, fmt.Errorf("loop memory is unavailable")
	}
	if limit <= 0 || limit > 10 {
		limit = 5
	}
	rule = strings.TrimSpace(rule)
	mechanism = strings.TrimSpace(mechanism)
	query = strings.TrimSpace(query)
	activeModel := e.ActiveScoreModel(ctx)
	filterModel := activeModel
	if allModels {
		filterModel = ""
	}
	out, err := e.MemorySearchTechniques(ctx, rule, mechanism, query, filterModel, limit)
	if err != nil {
		return nil, err
	}
	for i := range out {
		out[i].Examples = e.MemoryExamples(ctx, out[i].ID)
	}
	e.AnnotateMemoryTechniques(ctx, out, activeModel)
	return out, nil
}

func (e *Store) MemoryExamples(ctx context.Context, techniqueID int64) []model.MemoryExample {
	rows, err := e.DB.SQL().QueryContext(ctx, `
		WITH scored AS (
			SELECT e.file, e.reason, e.old, e.new, e.id AS edit_id,
			       (SELECT MIN(COALESCE(NULLIF(ev.ml_score, 0), NULLIF(ev.score, 0))) FROM loop_memory_evidence ev
			        WHERE ev.technique_id = me.technique_id AND ev.loop_id = e.loop_id
			          AND ev.iteration = e.iteration AND (ev.ml_score > 0 OR ev.score > 0)) AS best_metric
			FROM loop_memory_edits me
			JOIN loop_edits e ON e.id = me.edit_id
			WHERE me.technique_id = ?
		)
		SELECT file, reason, old, new FROM scored
		ORDER BY CASE WHEN best_metric IS NULL THEN 1 ELSE 0 END,
		         best_metric ASC,
		         CASE WHEN best_metric IS NULL THEN edit_id END DESC,
		         CASE WHEN best_metric IS NOT NULL THEN edit_id END ASC,
		         edit_id DESC
		LIMIT 2`, techniqueID)
	if err != nil {
		return nil
	}
	defer func() { _ = rows.Close() }()
	var out []model.MemoryExample
	for rows.Next() {
		var item model.MemoryExample
		if err := rows.Scan(&item.File, &item.Reason, &item.Old, &item.New); err != nil {
			return out
		}
		item.File = sanitizeMemoryText(item.File, 200)
		item.Reason = sanitizeMemoryText(item.Reason, 1000)
		item.Old = model.ClipUTF8(item.Old, 4000)
		item.New = model.ClipUTF8(item.New, 4000)
		out = append(out, item)
	}
	return out
}

// loopMemoryTool exposes the loop's verified technique memory to the workers.
func (e *Store) LoopMemoryTool() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: model.ToolLoopMemory,
		Description: "Query the loop's local verified record by detection rule (for example pe/checksum, " +
			"pe/sections, telemetry/thread-suspend) or free text. Returns compact technique and trait-stack " +
			"outcomes with wins, losses, scores, last execution, the loop that measured them, and notes. " +
			"Examples list only file and reason; old/new source bodies are omitted so this record can never " +
			"be used as a source cache. A loss or worse endpoint score is a proven-bad variant; do not repeat " +
			"it unchanged. A blocked score below the champion is progress evidence, not verified execution. " +
			"Combinations are ranked by net wins first. Each technique carries commit_sha plus commit_loop, and each combination carries commits plus commit_loops (trait -> owning loop); pass commit and loop_id to GitHistory to read the exact source diff from the owning loop's shadow git tree. Verified prior winners include their recorded build_options and producer_options; replay a winner with those options rather than re-testing its traits under a different container. This is the loop's own tested memory, not the remote cache.",
		Prompt: "The brief embeds the compact loop memory record. Call this only when a specific rule or trait is missing from the brief, then pass commit_sha+commit_loop or commits+commit_loops to GitHistory with loop_id to inspect the exact source change; do not query repeatedly to reconstruct old source.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"rule":       map[string]any{"type": "string", "description": "Exact rule or indicator, for example pe/checksum."},
				"mechanism":  map[string]any{"type": "string", "description": "Optional mechanism filter, for example static-hygiene."},
				"query":      map[string]any{"type": "string", "description": "Free-text search over rule, indicator, note, and technique name."},
				"limit":      map[string]any{"type": "integer", "description": "Maximum techniques, default 5, at most 10."},
				"all_models": map[string]any{"type": "boolean", "description": "Include historical entries from other score_model versions (tagged stale_model=true)."},
			},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var args struct {
				Rule      string `json:"rule"`
				Mechanism string `json:"mechanism"`
				Query     string `json:"query"`
				Limit     int    `json:"limit"`
				AllModels bool   `json:"all_models"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return tool.Errorf("invalid arguments"), nil
			}
			activeModel := e.ActiveScoreModel(ctx)
			techniques, err := e.MemorySearchWithOptions(ctx, args.Rule, args.Mechanism, args.Query, args.Limit, args.AllModels)
			if err != nil {
				return tool.Errorf(fmt.Sprintf("loop memory: %v", err)), nil
			}
			combinations, err := e.MemoryCombinationSearchWithOptions(ctx, args.Rule, args.Mechanism, args.Query, args.Limit, args.AllModels)
			if err != nil {
				return tool.Errorf(fmt.Sprintf("loop memory: %v", err)), nil
			}
			for i := range techniques {
				techniques[i].Note = model.ClipUTF8(techniques[i].Note, 800)
				techniques[i].Examples = compactMemoryExamples(techniques[i].Examples, 2)
			}
			for i := range combinations {
				combinations[i].Note = model.ClipUTF8(combinations[i].Note, 800)
				combinations[i].Examples = compactMemoryExamples(combinations[i].Examples, 2)
			}
			data, _ := json.Marshal(map[string]any{
				"rule": args.Rule, "mechanism": args.Mechanism, "query": args.Query,
				"score_model": activeModel,
				"techniques":  techniques, "combinations": combinations,
				"verified_winners": e.verifiedChampionsForModel(ctx, activeModel),
				"note":             "local loop memory partitioned by score_model: ignore entries with already_in_champion, already_in_live_source, tested_on_champion, or stale_model=true. Blocked-only scores did not achieve execution. commit_sha/commits point to git objects and commit_loop/commit_loops identify the owning loop git tree; query GitHistory with commit and loop_id to inspect source context. verified_winners carry the build_options and producer_options that produced each clean verified result; include them in the plan when replaying that winner.",
			})
			return tool.Text(string(data)), nil
		},
	})
}

// compactMemoryExamples keeps only the file and reason so tool output stays a
// compact verified record instead of a truncated source dump.
func compactMemoryExamples(examples []model.MemoryExample, limit int) []model.MemoryExample {
	if len(examples) == 0 {
		return nil
	}
	if limit > 0 && len(examples) > limit {
		examples = examples[:limit]
	}
	out := make([]model.MemoryExample, 0, len(examples))
	for _, example := range examples {
		example.Old = ""
		example.New = ""
		out = append(out, example)
	}
	return out
}

func MemoryOutcome(technique model.MemoryTechnique) string {
	var parts []string
	if technique.LastExecution == model.ExecutionVerified {
		parts = append(parts, "verified execution")
	}
	if technique.Losses > 0 {
		parts = append(parts, fmt.Sprintf("%d loss(es)", technique.Losses))
	}
	if technique.Neutral > 0 {
		parts = append(parts, fmt.Sprintf("%d neutral", technique.Neutral))
	}
	if technique.LastMLScore > 0 {
		execution := "endpoint"
		if technique.LastExecution != "" {
			execution = technique.LastExecution + " endpoint"
		}
		scorePart := fmt.Sprintf("%s score %.3f", execution, technique.LastMLScore)
		if technique.LastExecution == model.ExecutionBlocked {
			scorePart += " (did not bypass)"
		}
		parts = append(parts, scorePart)
		if technique.BestMLScore > 0 && technique.BestMLScore < technique.LastMLScore-model.EDRScoreEpsilon {
			parts = append(parts, fmt.Sprintf("best %.3f", technique.BestMLScore))
		}
	} else if technique.BestScore > 0 || technique.AvgScore > 0 {
		score := technique.BestScore
		if score <= 0 {
			score = technique.AvgScore
		}
		label := technique.ScoreModel
		if label == "" {
			label = "findings"
		}
		parts = append(parts, fmt.Sprintf("%s score %.3f", label, score))
	}
	return strings.Join(parts, ", ")
}

// traitOutcome is one trait's final result in a loop, with the measurement
// that produced it. The planner and editor briefs render these so a rejected
// technique is named before the model plans, instead of being rediscovered by
// another detonation.
type traitOutcome struct {
	Name       string   `json:"name"`
	Status     string   `json:"status"`
	Round      int      `json:"round"`
	Score      float64  `json:"score,omitempty"`
	Scans      int      `json:"scans,omitempty"`
	Verdict    string   `json:"verdict,omitempty"`
	Files      []string `json:"files,omitempty"`
	CommitSHA  string   `json:"commit_sha,omitempty"`
	CommitLoop string   `json:"commit_loop,omitempty"`
	Note       string   `json:"note,omitempty"`
}

// traitOutcomes joins a loop's trait lifecycle with the candidate measurement
// that decided it. Traits without a measurement keep their status but report
// no score.
func (e *Store) TraitOutcomes(ctx context.Context) []traitOutcome {
	if e == nil || e.DB == nil {
		return nil
	}
	loopID := e.RoundLoopID()
	traits, err := e.DB.TraitsInLoop(ctx, loopID)
	if err != nil || len(traits) == 0 {
		return nil
	}
	measured := e.MemoryTraitMeasurements(ctx, loopID)
	out := make([]traitOutcome, 0, len(traits))
	for _, trait := range traits {
		out = append(out, memoryTraitOutcome(trait, measured))
	}
	return out
}

// traitOutcomeBrief names what this loop already proved, winning and losing,
// with the measured numbers. It is the host's answer to a planner that would
// otherwise re-test a technique the loop already rejected.
func (e *Store) TraitOutcomeBrief() string {
	if e == nil || e.DB == nil {
		return ""
	}
	ctx, cancel := memoryBriefContext()
	defer cancel()
	outcomes := e.TraitOutcomes(ctx)
	combos := e.CombinationOutcomes(ctx)
	if len(outcomes) == 0 && len(combos) == 0 {
		return ""
	}
	comboGood, comboBad := memoryCombinationOutcomeLines(combos)
	good, bad, neutral := memoryTraitOutcomeLines(outcomes)
	if len(good) == 0 && len(bad) == 0 && len(neutral) == 0 && len(comboGood) == 0 && len(comboBad) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("Traits measured in this loop (do not re-test a known-bad trait unchanged; build on a known-good one):")
	writeMemoryBriefSection(&b, "Known good (measured improvement or retained champion)", good, 6)
	writeMemoryBriefSection(&b, "Known bad (measured regression)", bad, 8)
	writeMemoryBriefSection(&b, "Dropped inside the noise band (no measured regression)", neutral, 8)
	writeMemoryBriefSection(&b, "Known good combinations (measured improvement as a stack)", comboGood, 6)
	writeMemoryBriefSection(&b, "Known bad combinations (measured regression as a stack)", comboBad, 8)
	return b.String()
}

// recordTraitOutcomes writes one measured round's verdicts into loop memory, so
// a later loop starts from what this one proved. It records the measurement,
// not the decision: a trait the planner dropped after the host classified it as
// progress is a win, and the retained champion's trait does not collect a win
// for every round it survives.
func (e *Store) RecordTraitOutcomes(ctx context.Context, result model.RoundResult) {
	if e == nil || e.DB == nil || e.DB.SQL() == nil || len(result.Candidates) == 0 {
		return
	}
	traits, err := e.DB.TraitsInLoop(ctx, e.RoundLoopID())
	if err != nil {
		return
	}
	stored := make(map[string]model.Trait, len(traits))
	for _, trait := range traits {
		stored[trait.Name] = trait
	}
	champion, _, err := e.DB.Champion(ctx, e.RoundLoopID())
	if err != nil {
		return
	}
	loopID := e.RoundLoopID()
	now := time.Now().UnixMilli()
	seen := make(map[string]struct{})
	// A build, a preflight, or a sandbox run that never produced a usable scan
	// is not evidence for the trait. Recording it as a loss tells a later
	// planner the technique was tested and failed, so a family that never ran
	// looks exhausted. Only a verified execution, a blocked endpoint scan, or
	// a static-mode scan is a measurement.
	ordered := make([]model.CandidateResult, 0, len(result.Candidates))
	for _, candidate := range result.Candidates {
		if !memoryCandidateMeasured(candidate) {
			continue
		}
		switch candidate.Verdict {
		case model.CandidateVerdictAccepted, model.CandidateVerdictRejected, model.CandidateVerdictNeutral:
			ordered = append(ordered, candidate)
		}
	}
	verdictOrder := func(verdict model.CandidateVerdict) int {
		if verdict == model.CandidateVerdictNeutral {
			return 1
		}
		return 0
	}
	// Smaller trait sets (singles) come before combinations so a synergistic
	// pair win or conflict loss never overrides a trait's own neutral single.
	sort.SliceStable(ordered, func(i, j int) bool {
		li, lj := len(ordered[i].Candidate.TraitNames), len(ordered[j].Candidate.TraitNames)
		if li != lj {
			return li < lj
		}
		return verdictOrder(ordered[i].Verdict) < verdictOrder(ordered[j].Verdict)
	})
	for _, candidate := range ordered {
		win, loss, neutral := 0, 0, 0
		switch candidate.Verdict {
		case model.CandidateVerdictAccepted:
			win = 1
		case model.CandidateVerdictRejected:
			loss = 1
		case model.CandidateVerdictNeutral:
			neutral = 1
		default:
			continue
		}
		scoreModel := strings.TrimSpace(candidate.ScoreModel)
		if scoreModel == "" {
			scoreModel = strings.TrimSpace(result.Champion.ScoreModel)
		}
		if scoreModel == "" {
			scoreModel = strings.TrimSpace(champion.ScoreModel)
		}
		scoreModel = sanitizeMemoryText(scoreModel, 160)
		baseScore := 0.0
		if result.Champion.Measured && result.Champion.Score > 0 {
			baseScore = result.Champion.Score
		} else if champion.Measured && champion.Score > 0 {
			baseScore = champion.Score
		}
		target := memoryOutcomeTarget(champion, result.Champion, candidate)
		deltas := memoryOutcomeDeltas(champion, result.Champion, candidate)
		candidateRefs := memoryTraitCommitRefs(candidate.Candidate.TraitNames, stored, candidate, loopID)
		for _, traitName := range candidate.Candidate.TraitNames {
			if _, done := seen[traitName]; done {
				continue
			}
			// The round plans single traits before their pairs, so the first
			// decisive candidate carrying a trait is that trait's measurement.
			seen[traitName] = struct{}{}
			trait := stored[traitName]
			note := sanitizeMemoryText(trait.Note, 1000)
			note = memoryMeasurementNote(note, scoreModel, result.Champion.ScoreModel,
				candidate.Summary.Median, baseScore, string(candidate.Verdict), candidate.Summary.N)
			mlScore := memoryMLScore(scoreModel, candidate.Summary.Median)
			name := model.ClipUTF8("trait|"+sanitizeMemoryText(traitName, 120), 180)
			ref := candidateRefs[traitName]
			if _, err := e.DB.SQL().ExecContext(ctx, `
			INSERT INTO loop_memory_techniques
				(mechanism, name, score_model, module, files, commit_sha, commit_loop, note, samples, wins, losses, neutral, avg_score, best_score, last_score,
				 last_loop, last_iteration, last_trace, last_execution, last_ml_score, best_ml_score, updated_at)
			VALUES('round-trait', ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)
			ON CONFLICT(mechanism, name, score_model) DO UPDATE SET
				samples = samples + 1,
				wins = wins + excluded.wins,
				losses = losses + excluded.losses,
				neutral = neutral + excluded.neutral,
				avg_score = (avg_score * samples + excluded.last_score) / (samples + 1),
				best_score = CASE
					WHEN excluded.last_score <= 0 THEN best_score
					WHEN best_score <= 0 OR excluded.last_score < best_score THEN excluded.last_score
					ELSE best_score END,
				last_score = excluded.last_score,
				commit_sha = CASE WHEN excluded.commit_sha <> '' THEN excluded.commit_sha ELSE commit_sha END,
				commit_loop = CASE WHEN excluded.commit_sha <> '' AND excluded.commit_loop <> '' THEN excluded.commit_loop ELSE commit_loop END,
				note = CASE
					WHEN excluded.last_ml_score > 0 AND (last_ml_score <= 0 OR excluded.last_ml_score <= last_ml_score) THEN excluded.note
					WHEN excluded.last_ml_score <= 0 AND excluded.last_score > 0 AND (best_score <= 0 OR excluded.last_score <= best_score) THEN excluded.note
					WHEN note = '' THEN excluded.note
					ELSE note END,
				module = CASE WHEN excluded.module <> '' THEN excluded.module ELSE module END,
				files = CASE WHEN excluded.files <> '' THEN excluded.files ELSE files END,
				last_loop = excluded.last_loop,
				last_iteration = excluded.last_iteration,
				last_execution = excluded.last_execution,
				last_ml_score = excluded.last_ml_score,
				best_ml_score = CASE
					WHEN excluded.best_ml_score <= 0 THEN best_ml_score
					WHEN best_ml_score <= 0 OR excluded.best_ml_score < best_ml_score THEN excluded.best_ml_score
					ELSE best_ml_score END,
				updated_at = excluded.updated_at`,
				name, scoreModel, sanitizeMemoryText(trait.Module, 120), sanitizeMemoryText(strings.Join(trait.Files, ","), 500), ref.Commit, ref.LoopID, note,
				win, loss, neutral, candidate.Summary.Median, candidate.Summary.Median, candidate.Summary.Median,
				loopID, result.Round, model.HeaderOrNone(candidate.Execution),
				mlScore, mlScore, now); err != nil {
				e.LogClass(logging.ClassWarning, "round memory: technique %s: %v", traitName, err)
				continue
			}
			if !isBuildPrerequisiteTrait(trait) {
				if len(deltas) > 0 {
					for _, delta := range deltas {
						e.LinkMemoryFindingWithDirection(ctx, "round-trait", name, scoreModel, delta.finding, delta.direction, loopID, result.Round, now)
					}
				} else {
					e.LinkMemoryFinding(ctx, "round-trait", name, scoreModel, target, loopID, result.Round, now)
				}
			}
			if win > 0 {
				e.LinkRoundTraitEdits(ctx, "round-trait", name, scoreModel, loopID, result.Round, trait)
			}
		}
		if win > 0 || loss > 0 || neutral > 0 {
			stack := memoryCandidateStack(candidate, result.Champion, champion)
			e.RecordCombinationOutcome(ctx, loopID, result.Round, result.Mechanism, scoreModel, result.Champion.ScoreModel, baseScore, target, deltas, stored, candidate, stack, win, loss, neutral, now)
		}
	}
}

// memoryOutcomeTarget picks the detection rule a measured candidate addressed.
// A clean winner has no findings of its own, so fall back to the base champion
// it improved on; otherwise the winning trait and combination would have no
// rule link and disappear from rule-scoped LoopMemory queries.
func memoryOutcomeTarget(champion, base model.ChampionState, candidate model.CandidateResult) model.MemoryFinding {
	for _, findings := range [][]string{candidate.Findings, champion.Findings, base.Findings} {
		for _, finding := range findings {
			parsed, ok := model.ParseMemoryFinding(finding)
			if ok && (parsed.Rule != "" || parsed.Indicator != "") {
				return parsed
			}
		}
	}
	return model.MemoryFinding{}
}

// memoryCandidateStack returns the full trait stack a candidate measured:
// the base champion's retained traits plus the candidate's declared traits,
// or the promoted champion's exact stack when the candidate became champion.
func memoryCandidateStack(candidate model.CandidateResult, base, champion model.ChampionState) []string {
	if candidate.Candidate.ID != 0 && champion.Candidate == candidate.Candidate.ID {
		return append([]string(nil), champion.Traits...)
	}
	stack := append([]string(nil), base.Traits...)
	for _, name := range candidate.Candidate.TraitNames {
		if !slices.Contains(stack, name) {
			stack = append(stack, name)
		}
	}
	return stack
}

// memoryCandidateMeasured reports whether a candidate produced detection
// evidence. Invalid builds and offline runs are not measurements.
func memoryCandidateMeasured(candidate model.CandidateResult) bool {
	return candidate.Candidate.State != model.CandidateStateInvalid &&
		(candidate.Verified || candidate.Execution == model.ExecutionBlocked || candidate.Execution == model.ExecutionStatic)
}

// linkRoundTraitEdits attaches the source edits a trait declared to its memory
// row, so LoopMemory returns the exact winning change instead of a prose note
// the editor has to reconstruct from the round's logs. Edits are recorded under
// the round in which the editor made them, and the trait names its own files,
// so the match is the loop, the round, and the file (with or without the
// module prefix the edit may carry).
func (e *Store) LinkRoundTraitEdits(ctx context.Context, mechanism, name, scoreModel, loopID string, round int, trait model.Trait) {
	if len(trait.Files) == 0 {
		return
	}
	if trait.Round > 0 {
		round = trait.Round
	}
	var techniqueID int64
	if err := e.DB.SQL().QueryRowContext(ctx,
		`SELECT id FROM loop_memory_techniques WHERE mechanism = ? AND name = ? AND score_model = ?`,
		mechanism, name, scoreModel).Scan(&techniqueID); err != nil {
		return
	}
	editLoopID := strings.TrimSpace(e.Cfg.LoopID)
	if editLoopID == "" {
		editLoopID = loopID
	}
	traitModule := strings.TrimSpace(trait.Module)
	for _, file := range trait.Files {
		file = strings.TrimSpace(file)
		if file == "" {
			continue
		}
		file = filepath.ToSlash(filepath.Clean(file))
		if _, err := e.DB.SQL().ExecContext(ctx, `
			INSERT OR IGNORE INTO loop_memory_edits(technique_id, edit_id)
			SELECT ?, id FROM loop_edits
			WHERE id = (
				SELECT MAX(e2.id) FROM loop_edits e2
				WHERE e2.loop_id IN (?, ?) AND e2.iteration = ? AND e2.kind = ? AND e2.reverted = 0
				  AND (? = '' OR COALESCE(e2.module, '') = '' OR e2.module = ?)
				  AND (e2.file = ? OR (COALESCE(e2.module, '') <> '' AND e2.module || '/' || e2.file = ?))
			)`,
			techniqueID, loopID, editLoopID, round, model.EditKindModel, traitModule, traitModule, file, file); err != nil {
			e.LogClass(logging.ClassWarning, "round memory: link edit %s: %v", file, err)
		}
	}
}

type memoryFindingDelta struct {
	finding   model.MemoryFinding
	direction string
}

func isBuildPrerequisiteTrait(trait model.Trait) bool {
	kind := strings.ToLower(strings.TrimSpace(trait.Kind))
	if kind == "build-fix" || kind == "crash-fix" || kind == "debug-fix" {
		return true
	}
	name := strings.ToLower(strings.TrimSpace(trait.Name))
	for _, marker := range []string{"build-fix", "compile-fix", "crash-fix", "debug-fix", "fix-build"} {
		if strings.Contains(name, marker) {
			return true
		}
	}
	return false
}

// memoryOutcomeDeltas computes per-rule diffs between the base champion and
// candidate: rules present on base but absent on candidate are tagged
// "removed"; remaining candidate findings (up to 3) are tagged "observed".
func memoryOutcomeDeltas(champion, base model.ChampionState, candidate model.CandidateResult) []memoryFindingDelta {
	parseList := func(raw []string) ([]model.MemoryFinding, map[string]bool) {
		var list []model.MemoryFinding
		seen := map[string]bool{}
		for _, item := range raw {
			parsed, ok := model.ParseMemoryFinding(item)
			if !ok || (parsed.Rule == "" && parsed.Indicator == "") {
				continue
			}
			parsed = sanitizeMemoryFinding(parsed)
			if strings.HasPrefix(strings.ToLower(parsed.Rule), "analyzer/") {
				continue
			}
			key := strings.ToLower(parsed.Rule)
			if key == "" {
				key = strings.ToLower(parsed.Indicator)
			}
			if seen[key] {
				continue
			}
			seen[key] = true
			list = append(list, parsed)
		}
		return list, seen
	}

	candList, candRules := parseList(candidate.Findings)
	baseFindings := base.Findings
	if len(baseFindings) == 0 && len(candList) == 0 {
		baseFindings = champion.Findings
	}
	baseList, _ := parseList(baseFindings)

	var out []memoryFindingDelta
	// Record rules actually removed relative to a measured baseline.
	if base.Measured || len(candList) == 0 {
		for _, bf := range baseList {
			key := strings.ToLower(bf.Rule)
			if key == "" {
				key = strings.ToLower(bf.Indicator)
			}
			if !candRules[key] {
				out = append(out, memoryFindingDelta{finding: bf, direction: "removed"})
			}
			if len(out) >= 4 {
				break
			}
		}
	}
	observedAdded := 0
	for _, cf := range candList {
		out = append(out, memoryFindingDelta{finding: cf, direction: "observed"})
		observedAdded++
		if observedAdded >= 3 {
			break
		}
	}
	return out
}

// linkMemoryFinding attaches one technique to the detection rule it was
// measured against, so a later planner can query memory by that rule.
func (e *Store) LinkMemoryFinding(ctx context.Context, mechanism, technique, scoreModel string, target model.MemoryFinding, loopID string, iteration int, now int64) {
	e.LinkMemoryFindingWithDirection(ctx, mechanism, technique, scoreModel, target, "observed", loopID, iteration, now)
}

func (e *Store) LinkMemoryFindingWithDirection(ctx context.Context, mechanism, technique, scoreModel string, target model.MemoryFinding, direction, loopID string, iteration int, now int64) {
	if target.Rule == "" && target.Indicator == "" {
		return
	}
	if direction != "removed" {
		direction = "observed"
	}
	target = sanitizeMemoryFinding(target)
	var techniqueID int64
	if err := e.DB.SQL().QueryRowContext(ctx,
		`SELECT id FROM loop_memory_techniques WHERE mechanism = ? AND name = ? AND score_model = ?`,
		mechanism, technique, scoreModel).Scan(&techniqueID); err != nil {
		return
	}
	if _, err := e.DB.SQL().ExecContext(ctx, `
		INSERT INTO loop_memory_findings
			(rule, indicator, stage, severity, occurrences, first_loop, last_loop, updated_at)
		VALUES(?, ?, ?, ?, 1, ?, ?, ?)
		ON CONFLICT(rule, indicator) DO UPDATE SET
			occurrences = occurrences + 1,
			last_loop = excluded.last_loop,
			updated_at = excluded.updated_at`,
		target.Rule, target.Indicator, target.Stage, target.Severity, loopID, loopID, now); err != nil {
		return
	}
	var findingID int64
	if err := e.DB.SQL().QueryRowContext(ctx,
		`SELECT id FROM loop_memory_findings WHERE rule = ? AND indicator = ?`,
		target.Rule, target.Indicator).Scan(&findingID); err != nil {
		return
	}
	if _, err := e.DB.SQL().ExecContext(ctx, `
		INSERT INTO loop_memory_links(technique_id, finding_id, direction, count, last_loop, last_iteration)
		VALUES(?, ?, ?, 1, ?, ?)
		ON CONFLICT(technique_id, finding_id, direction) DO UPDATE SET
			count = count + 1,
			last_loop = excluded.last_loop,
			last_iteration = excluded.last_iteration`,
		techniqueID, findingID, direction, loopID, iteration); err != nil {
		return
	}
}

// loopMemoryBrief surfaces relevant, non-redundant techniques for the active
// score_model. Already-applied, already-tested, stale-model, and plateaued
// blocked-only entries are filtered out so memory does not trap the planner.
func (e *Store) LoopMemoryBrief() string {
	if e == nil || e.DB == nil || e.DB.SQL() == nil {
		return ""
	}
	ctx, cancel := memoryBriefContext()
	defer cancel()
	state := e.LoadRoundState(ctx)
	plateau := e.RoundPlateauState(ctx)
	suppressBlocked := plateau.RoundsSincePromotion >= model.PlateauWarningRounds
	activeModel := strings.TrimSpace(state.Champion.ScoreModel)
	view := "Loop memory (prior-loop hints scoped to current score_model; skip anything already in the champion or tested here; query with rule=<exact rule>):"
	if activeModel != "" {
		view = fmt.Sprintf("Loop memory (prior-loop hints for score_model %s; skip anything already in the champion or tested here; query with rule=<exact rule>):", activeModel)
	}
	candidates := memoryBriefCandidates(state)
	lines := e.MemoryBriefRuleLines(ctx, candidates, state.Champion, suppressBlocked)
	if len(lines) == 0 {
		lines = e.MemoryBriefFallbackLines(ctx, state.Champion, suppressBlocked)
	}
	lines = append(lines, e.MemoryBriefCombinationLines(ctx, candidates, state.Champion, suppressBlocked)...)
	if len(lines) == 0 {
		return ""
	}
	return view + "\n" + strings.Join(lines, "\n")
}

// memoryBriefTechniqueEligible filters out techniques that would cause no-op or
// local-minimum loops in the brief.
func memoryBriefTechniqueEligible(technique model.MemoryTechnique, suppressBlocked bool) bool {
	if technique.StaleModel || technique.AlreadyInChampion || technique.AlreadyInLiveSource {
		return false
	}
	if technique.TestedOnChampion == string(model.CandidateVerdictNeutral) || technique.TestedOnChampion == string(model.CandidateVerdictRejected) {
		return false
	}
	if technique.Wins == 0 && technique.Losses == 0 && technique.Neutral > 0 {
		return false
	}
	if suppressBlocked && technique.LastExecution != model.ExecutionVerified {
		return false
	}
	return true
}

// memoryBriefCombinationEligible filters out combinations already completely
// carried by the champion, neutral-only noise, or blocked-only stacks during a
// plateau.
func memoryBriefCombinationEligible(combo MemoryCombination, champion model.ChampionState, tested map[string]struct {
	Verdict string
	Round   int
}, suppressBlocked bool,
) bool {
	if combo.StaleModel {
		return false
	}
	if combo.Wins == 0 && combo.Losses == 0 && combo.Neutral > 0 {
		return false
	}
	if suppressBlocked && combo.LastExecution != model.ExecutionVerified {
		return false
	}
	uncarried := 0
	allUncarriedTested := true
	for _, trait := range combo.Traits {
		slug := MemoryTraitSlug(trait)
		carried := slices.ContainsFunc(champion.Traits, func(c string) bool {
			return MemoryTraitSlug(c) == slug
		})
		if carried {
			continue
		}
		uncarried++
		rec, ok := tested[slug]
		if !ok || (rec.Verdict != string(model.CandidateVerdictNeutral) && rec.Verdict != string(model.CandidateVerdictRejected)) {
			allUncarriedTested = false
		}
	}
	if uncarried == 0 {
		return false
	}
	if allUncarriedTested {
		return false
	}
	return true
}

package detection

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

// Loop memory is the loop's own knowledge base, separate from the remotely
// synced knowledge cache. A verified cycle records the technique it tested,
// the detection findings that changed, the score, and a link to the exact
// source edits, so a later planner can ask "what worked for this rule before".

type memoryFinding struct {
	Rule      string
	Indicator string
	Stage     string
	Severity  string
	Direction string
}

func (f memoryFinding) key() string {
	if f.Rule != "" {
		return f.Rule + "\x00" + f.Indicator
	}
	return "\x00" + f.Indicator
}

// parseMemoryFinding splits a stored top-finding line such as
// "high pe/checksum PE checksum" into severity, rule, and indicator.
func parseMemoryFinding(text string) (memoryFinding, bool) {
	text = strings.TrimSpace(text)
	if text == "" {
		return memoryFinding{}, false
	}
	fields := strings.Fields(text)
	severity := ""
	rest := text
	if len(fields) > 0 {
		switch strings.ToLower(fields[0]) {
		case "critical", "high", "medium", "low", "info":
			severity = strings.ToLower(fields[0])
			rest = strings.TrimSpace(strings.TrimPrefix(text, fields[0]))
		}
	}
	rule := ""
	indicator := rest
	if parts := strings.Fields(rest); len(parts) > 0 && strings.Contains(parts[0], "/") {
		rule = parts[0]
		indicator = strings.TrimSpace(strings.TrimPrefix(rest, parts[0]))
	}
	if rule == "" && indicator == "" {
		return memoryFinding{}, false
	}
	stage := ""
	switch {
	case strings.HasPrefix(rule, "telemetry/"):
		stage = string(StageTelemetry)
	case strings.HasPrefix(rule, "pe/"), strings.HasPrefix(rule, "analyzer/static"):
		stage = string(StageStatic)
	case strings.HasPrefix(rule, "analyzer/dynamic"):
		stage = string(StageDynamic)
	}
	return memoryFinding{Rule: rule, Indicator: indicator, Stage: stage, Severity: severity}, true
}

func memorySeverityRank(severity string) int {
	switch strings.ToLower(severity) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

// memoryStaticFindings returns the static hygiene surface of a cycle: the
// dedicated hygiene backlog plus any static finding that reached the top list.
// Some deterministic rules (pe/checksum, pe/sections) never enter the top
// eight, so the backlog is the authoritative source for them.
func memoryStaticFindings(summary cycleSummary) map[string]memoryFinding {
	out := map[string]memoryFinding{}
	for _, item := range summary.Hygiene {
		finding, ok := parseMemoryFinding(item.Rule + " " + item.Indicator)
		if !ok {
			continue
		}
		if strings.TrimSpace(item.Severity) != "" {
			finding.Severity = strings.ToLower(item.Severity)
		}
		finding.Stage = string(StageStatic)
		out[finding.key()] = finding
	}
	for _, top := range summary.TopFindings {
		finding, ok := parseMemoryFinding(top)
		if !ok || finding.Stage != string(StageStatic) {
			continue
		}
		if existing, ok := out[finding.key()]; !ok || memorySeverityRank(finding.Severity) > memorySeverityRank(existing.Severity) {
			out[finding.key()] = finding
		}
	}
	return out
}

// memoryDynamicFindings returns the stable dynamic/telemetry rules. Analyzer
// summaries with no rule and address-specific lines ("Base: 0x...", size,
// protection) are not usable technique targets: they change every run.
func memoryDynamicFindings(summary cycleSummary) map[string]memoryFinding {
	out := map[string]memoryFinding{}
	for _, top := range summary.TopFindings {
		finding, ok := parseMemoryFinding(top)
		if !ok || finding.Rule == "" {
			continue
		}
		if finding.Stage != string(StageTelemetry) && finding.Stage != string(StageDynamic) &&
			!strings.HasPrefix(finding.Rule, "analyzer/dynamic") {
			continue
		}
		if memoryVolatileFinding(finding) {
			continue
		}
		out[finding.key()] = finding
	}
	return out
}

func memoryVolatileFinding(finding memoryFinding) bool {
	text := strings.ToLower(finding.Rule + " " + finding.Indicator)
	for _, marker := range []string{"base:", "protection:", "size:", "at base"} {
		if strings.Contains(text, marker) {
			return true
		}
	}
	for _, field := range strings.Fields(text) {
		if len(field) >= 10 && strings.HasPrefix(field, "0x") {
			return true
		}
	}
	return false
}

// sanitizeMemoryText keeps target- and model-derived memory text on one
// bounded line before it is stored or shown to a model. Backticks are replaced
// so the value cannot break the Markdown fences used by the prompt brief.
func sanitizeMemoryText(text string, limit int) string {
	text = strings.ReplaceAll(sanitizeLine(strings.TrimSpace(text)), "`", "'")
	return clipUTF8(text, limit)
}

func sanitizeMemoryFinding(finding memoryFinding) memoryFinding {
	finding.Rule = sanitizeMemoryText(finding.Rule, 200)
	finding.Indicator = sanitizeMemoryText(finding.Indicator, 300)
	finding.Stage = sanitizeMemoryText(finding.Stage, 20)
	finding.Severity = sanitizeMemoryText(finding.Severity, 20)
	return finding
}

// diffMemoryFindings returns the findings a cycle removed and added relative
// to its comparison baseline. A static-hygiene cycle only claims static rules;
// a dynamic change under a static edit is not the edit's effect.
func diffMemoryFindings(previous, current cycleSummary, mechanism string) (removed, added []memoryFinding) {
	before := memoryStaticFindings(previous)
	after := memoryStaticFindings(current)
	if !strings.EqualFold(strings.TrimSpace(mechanism), "static-hygiene") {
		for key, finding := range memoryDynamicFindings(previous) {
			before[key] = finding
		}
		for key, finding := range memoryDynamicFindings(current) {
			after[key] = finding
		}
	}
	for key, finding := range before {
		if _, ok := after[key]; !ok {
			finding.Direction = "removed"
			removed = append(removed, finding)
		}
	}
	for key, finding := range after {
		if _, ok := before[key]; !ok {
			finding.Direction = "added"
			added = append(added, finding)
		}
	}
	sortMemoryFindings(removed)
	sortMemoryFindings(added)
	return removed, added
}

func sortMemoryFindings(findings []memoryFinding) {
	sort.Slice(findings, func(i, j int) bool {
		ri, rj := memorySeverityRank(findings[i].Severity), memorySeverityRank(findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if findings[i].Rule != findings[j].Rule {
			return findings[i].Rule < findings[j].Rule
		}
		return findings[i].Indicator < findings[j].Indicator
	})
}

// findingScore weights a verified change by the metric it improves. A removal
// is positive; an addition is negative. High findings dominate hygiene, which
// dominates static signatures. The regression gate uses these weights only
// when the verdict count is unchanged, so a material static win can outweigh a
// medium increase without overriding a real detection.
func findingScore(previous, current findingCounts) float64 {
	high := previous.DetectionHigh - current.DetectionHigh
	hygieneHigh := previous.HygieneHigh - current.HygieneHigh
	medium := previous.DetectionMedium - current.DetectionMedium
	hygieneMedium := previous.HygieneMedium - current.HygieneMedium
	static := previous.Static - current.Static
	return 4*float64(high) + 3*float64(hygieneHigh) + 2*float64(medium) + 1*float64(hygieneMedium) + 1*float64(static)
}

func memoryTechniqueName(mechanism string, target memoryFinding, direction string, files []string) string {
	if mechanism == "" {
		mechanism = "other"
	}
	label := target.Rule
	if label == "" {
		label = target.Indicator
	}
	if label == "" {
		label = "finding"
	}
	name := mechanism + "|" + direction + ":" + label
	if len(files) > 0 {
		name += "|" + strings.Join(files, ",")
	}
	return clipUTF8(name, 180)
}

// memoryScoreTarget picks the detection rule a score-only blocked test was
// measured against. Static hygiene changes often leave the finding list
// unchanged while moving the endpoint score, so the rule must still be
// queryable later.
func memoryScoreTarget(current, previous cycleSummary) memoryFinding {
	for _, summary := range []cycleSummary{current, previous} {
		for _, text := range summary.TopFindings {
			if finding, ok := parseMemoryFinding(text); ok && finding.Rule != "" {
				return finding
			}
		}
	}
	return memoryFinding{}
}

// recordTechniqueMemory persists an observation after the execution gate.
// Verified cycles teach which finding a change removed. A blocked cycle is
// still evidence: the endpoint verdict is the real objective, so a lower
// malware score is a win even when the payload did not run, and a higher score
// is a loss even when static findings disappeared. Those blocked outcomes are
// what keep a later planner from repeating a proven regression.
func (e *evolver) recordTechniqueMemory(ctx context.Context, cycle Cycle, summary cycleSummary, gate executionGate) {
	blocked, ok := e.memoryRecordEligible(summary, gate)
	if !ok {
		return
	}
	previous, previousSummary, ok := e.memoryRecordBaseline(cycle, summary)
	if !ok {
		return
	}
	previousCounts := cycleFindingCounts(previous)
	currentCounts := summaryFindingCounts(summary, cycle.Findings)
	mechanism := sanitizeMemoryText(summary.Mechanism, 80)
	removed, added, target, direction, ok := memoryRecordTarget(previousSummary, summary, mechanism, blocked)
	if !ok {
		return
	}
	loopID := strings.TrimSpace(cycle.LoopID)
	if loopID == "" {
		loopID = e.cfg.LoopID
	}
	tx, err := e.db.db.BeginTx(ctx, nil)
	if err != nil {
		e.logClass(logging.ClassWarning, "loop memory: begin: %v", err)
		return
	}
	defer func() { _ = tx.Rollback() }()

	edits, ok := e.memoryRecordLoadEdits(ctx, tx, loopID, cycle.Iteration)
	if !ok {
		return
	}
	editSummary := memoryRecordSummarizeEdits(edits, summary.Note)
	name := memoryTechniqueName(mechanism, target, direction, editSummary.files)
	result := memoryRecordScore(previousCounts, currentCounts, previousSummary, summary, gate, blocked)
	now := time.Now().UnixMilli()

	techniqueID, ok := e.memoryRecordUpsertTechnique(ctx, tx, memoryRecordTechnique{
		mechanism: mechanism,
		name:      name,
		module:    editSummary.module,
		files:     strings.Join(editSummary.files, ","),
		note:      editSummary.note,
		loopID:    loopID,
		iteration: cycle.Iteration,
		traceID:   cycle.TraceID,
		execution: summary.Execution,
		score:     result.score,
		mlScore:   result.mlScore,
		win:       result.win,
		loss:      result.loss,
		now:       now,
	})
	if !ok {
		return
	}
	if !e.memoryRecordLinkFindings(ctx, tx, techniqueID, removed, added, target, direction, loopID, cycle.Iteration, now) {
		return
	}
	delivered := ""
	if summary.Telemetry != nil {
		delivered = strings.Join(summary.Telemetry.Coverage.Delivered, ",")
	}
	if !e.memoryRecordInsertEvidence(ctx, tx, techniqueID, loopID, cycle.Iteration, cycle.TraceID, result.score, result.mlScore, summary.Execution, delivered, editSummary.note, now) {
		return
	}
	if !memoryRecordLinkEdits(ctx, tx, techniqueID, edits) {
		return
	}
	if !memoryRecordTrimEvidence(ctx, tx, techniqueID) {
		return
	}
	if err := tx.Commit(); err != nil {
		e.logClass(logging.ClassWarning, "loop memory: commit: %v", err)
	}
}

// memoryTechnique is one row returned by the LoopMemory tool and brief.
type memoryTechnique struct {
	ID                  int64           `json:"id"`
	Mechanism           string          `json:"mechanism"`
	Name                string          `json:"name"`
	Module              string          `json:"module,omitempty"`
	ScoreModel          string          `json:"score_model,omitempty"`
	StaleModel          bool            `json:"stale_model,omitempty"`
	AlreadyInChampion   bool            `json:"already_in_champion,omitempty"`
	AlreadyInLiveSource bool            `json:"already_in_live_source,omitempty"`
	TestedOnChampion    string          `json:"tested_on_champion,omitempty"`
	Files               string          `json:"files,omitempty"`
	Note                string          `json:"note,omitempty"`
	Samples             int             `json:"samples"`
	Wins                int             `json:"wins"`
	Losses              int             `json:"losses"`
	Neutral             int             `json:"neutral,omitempty"`
	AvgScore            float64         `json:"avg_score"`
	BestScore           float64         `json:"best_score"`
	LastLoop            string          `json:"last_loop,omitempty"`
	LastIteration       int             `json:"last_iteration,omitempty"`
	LastExecution       string          `json:"last_execution,omitempty"`
	LastMLScore         float64         `json:"last_ml_score,omitempty"`
	BestMLScore         float64         `json:"best_ml_score,omitempty"`
	Direction           string          `json:"direction,omitempty"`
	Count               int             `json:"count,omitempty"`
	Examples            []memoryExample `json:"examples,omitempty"`
}

type memoryExample struct {
	File   string `json:"file"`
	Reason string `json:"reason,omitempty"`
	Old    string `json:"old,omitempty"`
	New    string `json:"new,omitempty"`
}

// activeScoreModel returns the retained champion's score model (including any
// version suffix), used to partition LoopMemory across detector releases.
func (e *evolver) activeScoreModel(ctx context.Context) string {
	if e == nil || e.db == nil {
		return ""
	}
	champion, ok, err := e.db.Champion(ctx, e.roundLoopID())
	if err != nil || !ok {
		return ""
	}
	return strings.TrimSpace(champion.ScoreModel)
}

func memoryTraitSlug(name string) string {
	name = strings.TrimSpace(name)
	name = strings.TrimPrefix(name, "trait|")
	return strings.ToLower(strings.TrimSpace(name))
}

func (e *evolver) resolveMemoryExamplePath(file string) string {
	if e == nil || strings.TrimSpace(e.cfg.ModuleDir) == "" {
		return ""
	}
	file = strings.TrimSpace(file)
	if file == "" {
		return ""
	}
	file = filepath.ToSlash(filepath.Clean(file))
	if prefix, rest, ok := strings.Cut(file, "/"); ok && strings.EqualFold(prefix, strings.TrimSpace(e.cfg.Module)) {
		file = rest
	}
	full := filepath.Join(e.cfg.ModuleDir, filepath.FromSlash(file))
	if ensureWithin(e.cfg.ModuleDir, full) != nil {
		return ""
	}
	return full
}

// memoryTechniqueAlreadyInLiveSource reports whether every substantive recorded
// example edit of technique is already present verbatim in the live module tree.
func (e *evolver) memoryTechniqueAlreadyInLiveSource(technique memoryTechnique) bool {
	if e == nil || strings.TrimSpace(e.cfg.ModuleDir) == "" || len(technique.Examples) == 0 {
		return false
	}
	checked := 0
	for _, example := range technique.Examples {
		snippet := strings.TrimSpace(strings.ReplaceAll(example.New, "\r\n", "\n"))
		if len(snippet) < 12 {
			continue
		}
		path := e.resolveMemoryExamplePath(example.File)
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
func (e *evolver) testedSingleTraitsOnChampion(ctx context.Context, champion ChampionState) map[string]struct {
	verdict string
	round   int
} {
	out := map[string]struct {
		verdict string
		round   int
	}{}
	if e == nil || e.db == nil || e.db.db == nil || strings.TrimSpace(champion.CommitSHA) == "" {
		return out
	}
	rows, err := e.db.db.QueryContext(ctx, `
		SELECT trait_names, build_options, producer_options, verdict, round
		FROM loop_candidates
		WHERE loop_id = ? AND base_commit = ? AND state = 'evaluated'
		ORDER BY id ASC`, e.roundLoopID(), champion.CommitSHA)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var rawTraits, rawBuild, rawProd, verdict string
		var round int
		if err := rows.Scan(&rawTraits, &rawBuild, &rawProd, &verdict, &round); err != nil {
			return out
		}
		traits := decodeStored[[]string](rawTraits)
		if len(traits) != 1 {
			continue
		}
		buildOpts := decodeStored[map[string]string](rawBuild)
		prodOpts := decodeStored[map[string]string](rawProd)
		if !optionsEqual(buildOpts, champion.BuildOptions) || !optionsEqual(prodOpts, champion.ProducerOptions) {
			continue
		}
		slug := memoryTraitSlug(traits[0])
		if slug == "" {
			continue
		}
		out[slug] = struct {
			verdict string
			round   int
		}{verdict: strings.TrimSpace(verdict), round: round}
	}
	return out
}

func (e *evolver) annotateMemoryTechniques(ctx context.Context, items []memoryTechnique, activeModel string) {
	if len(items) == 0 {
		return
	}
	var champion ChampionState
	hasChampion := false
	if e != nil && e.db != nil {
		if ch, ok, err := e.db.Champion(ctx, e.roundLoopID()); err == nil && ok {
			champion = ch
			hasChampion = true
		}
	}
	tested := map[string]struct {
		verdict string
		round   int
	}{}
	if hasChampion {
		tested = e.testedSingleTraitsOnChampion(ctx, champion)
	}
	for i := range items {
		items[i].StaleModel = activeModel != "" && items[i].ScoreModel != activeModel
		slug := memoryTraitSlug(items[i].Name)
		if hasChampion && slug != "" {
			for _, carried := range champion.Traits {
				if memoryTraitSlug(carried) == slug {
					items[i].AlreadyInChampion = true
					break
				}
			}
			if rec, ok := tested[slug]; ok {
				items[i].TestedOnChampion = rec.verdict
			}
		}
		items[i].AlreadyInLiveSource = e.memoryTechniqueAlreadyInLiveSource(items[i])
	}
}

// memorySearch returns techniques for a rule, a free-text query, or the
// highest-ranked techniques when neither is given, scoped to the active
// score_model when one is known.
func (e *evolver) memorySearch(ctx context.Context, rule, mechanism, query string, limit int) ([]memoryTechnique, error) {
	return e.memorySearchWithOptions(ctx, rule, mechanism, query, limit, false)
}

func (e *evolver) memorySearchWithOptions(ctx context.Context, rule, mechanism, query string, limit int, allModels bool) ([]memoryTechnique, error) {
	if e == nil || e.db == nil || e.db.db == nil {
		return nil, fmt.Errorf("loop memory is unavailable")
	}
	if limit <= 0 || limit > 10 {
		limit = 5
	}
	rule = strings.TrimSpace(rule)
	mechanism = strings.TrimSpace(mechanism)
	query = strings.TrimSpace(query)
	activeModel := e.activeScoreModel(ctx)
	filterModel := activeModel
	if allModels {
		filterModel = ""
	}
	out, err := e.memorySearchTechniques(ctx, rule, mechanism, query, filterModel, limit)
	if err != nil {
		return nil, err
	}
	for i := range out {
		out[i].Examples = e.memoryExamples(ctx, out[i].ID)
	}
	e.annotateMemoryTechniques(ctx, out, activeModel)
	return out, nil
}

func (e *evolver) memoryExamples(ctx context.Context, techniqueID int64) []memoryExample {
	rows, err := e.db.db.QueryContext(ctx, `
		WITH scored AS (
			SELECT e.file, e.reason, e.old, e.new, e.id AS edit_id,
			       (SELECT MIN(ev.ml_score) FROM loop_memory_evidence ev
			        WHERE ev.technique_id = me.technique_id AND ev.loop_id = e.loop_id
			          AND ev.iteration = e.iteration AND ev.ml_score > 0) AS best_ml
			FROM loop_memory_edits me
			JOIN loop_edits e ON e.id = me.edit_id
			WHERE me.technique_id = ?
		)
		SELECT file, reason, old, new FROM scored
		ORDER BY CASE WHEN best_ml IS NULL THEN 1 ELSE 0 END,
		         best_ml ASC,
		         CASE WHEN best_ml IS NULL THEN edit_id END DESC,
		         CASE WHEN best_ml IS NOT NULL THEN edit_id END ASC,
		         edit_id DESC
		LIMIT 2`, techniqueID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []memoryExample
	for rows.Next() {
		var item memoryExample
		if err := rows.Scan(&item.File, &item.Reason, &item.Old, &item.New); err != nil {
			return out
		}
		item.File = sanitizeMemoryText(item.File, 200)
		item.Reason = sanitizeMemoryText(item.Reason, 1000)
		item.Old = clipUTF8(item.Old, 4000)
		item.New = clipUTF8(item.New, 4000)
		out = append(out, item)
	}
	return out
}

// loopMemoryTool exposes the loop's verified technique memory to the workers.
func (e *evolver) loopMemoryTool() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: toolLoopMemory,
		Description: "Query the loop's local technique memory by detection rule (for example pe/checksum, " +
			"pe/sections, telemetry/thread-suspend) or free text. Returns techniques that removed or added the " +
			"finding, wins and losses, the last execution and endpoint malware score, actionable notes, and " +
			"example source edits (old/new), plus measured trait combinations (stacks) with their wins, " +
			"losses, scores, outcome, and edits. Combinations are ranked by net wins and wins first; use " +
			"outcome=known-good combinations as the starting stack, not a neutral combination " +
			"with a lower absolute score. A loss or a worse endpoint score is a proven-bad variant for the " +
			"same context; inspect the examples and do not repeat the losing variant unchanged. A blocked run " +
			"with a lower endpoint score is progress evidence, not a verified execution. This is the loop's own " +
			"tested memory, not the remote cache.",
		Prompt: "Query this with rule=<exact rule> before planning or implementing a fix for a known detector rule.",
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
			activeModel := e.activeScoreModel(ctx)
			techniques, err := e.memorySearchWithOptions(ctx, args.Rule, args.Mechanism, args.Query, args.Limit, args.AllModels)
			if err != nil {
				return tool.Errorf(fmt.Sprintf("loop memory: %v", err)), nil
			}
			combinations, err := e.memoryCombinationSearchWithOptions(ctx, args.Rule, args.Mechanism, args.Query, args.Limit, args.AllModels)
			if err != nil {
				return tool.Errorf(fmt.Sprintf("loop memory: %v", err)), nil
			}
			data, _ := json.Marshal(map[string]any{
				"rule": args.Rule, "mechanism": args.Mechanism, "query": args.Query,
				"score_model": activeModel,
				"techniques":  techniques, "combinations": combinations,
				"note": "local loop memory partitioned by score_model: ignore entries with already_in_champion, already_in_live_source, tested_on_champion, or stale_model=true. Blocked-only scores did not achieve execution.",
			})
			return tool.Text(string(data)), nil
		},
	})
}

func memoryOutcome(technique memoryTechnique) string {
	var parts []string
	if technique.LastExecution == executionVerified {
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
		if technique.LastExecution == executionBlocked {
			scorePart += " (did not bypass)"
		}
		parts = append(parts, scorePart)
		if technique.BestMLScore > 0 && technique.BestMLScore < technique.LastMLScore-edrScoreEpsilon {
			parts = append(parts, fmt.Sprintf("best %.3f", technique.BestMLScore))
		}
	}
	return strings.Join(parts, ", ")
}

// traitOutcome is one trait's final result in a loop, with the measurement
// that produced it. The planner and editor briefs render these so a rejected
// technique is named before the model plans, instead of being rediscovered by
// another detonation.
type traitOutcome struct {
	Name    string   `json:"name"`
	Status  string   `json:"status"`
	Round   int      `json:"round"`
	Score   float64  `json:"score,omitempty"`
	Scans   int      `json:"scans,omitempty"`
	Verdict string   `json:"verdict,omitempty"`
	Files   []string `json:"files,omitempty"`
	Note    string   `json:"note,omitempty"`
}

// traitOutcomes joins a loop's trait lifecycle with the candidate measurement
// that decided it. Traits without a measurement keep their status but report
// no score.
func (e *evolver) traitOutcomes(ctx context.Context) []traitOutcome {
	if e == nil || e.db == nil {
		return nil
	}
	loopID := e.roundLoopID()
	traits, err := e.db.TraitsInLoop(ctx, loopID)
	if err != nil || len(traits) == 0 {
		return nil
	}
	measured := e.memoryTraitMeasurements(ctx, loopID)
	out := make([]traitOutcome, 0, len(traits))
	for _, trait := range traits {
		out = append(out, memoryTraitOutcome(trait, measured))
	}
	return out
}

// traitOutcomeBrief names what this loop already proved, winning and losing,
// with the measured numbers. It is the host's answer to a planner that would
// otherwise re-test a technique the loop already rejected.
func (e *evolver) traitOutcomeBrief() string {
	if e == nil || e.db == nil {
		return ""
	}
	ctx, cancel := memoryBriefContext()
	defer cancel()
	outcomes := e.traitOutcomes(ctx)
	combos := e.combinationOutcomes(ctx)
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
func (e *evolver) recordTraitOutcomes(ctx context.Context, result RoundResult) {
	if e == nil || e.db == nil || e.db.db == nil || len(result.Candidates) == 0 {
		return
	}
	traits, err := e.db.TraitsInLoop(ctx, e.roundLoopID())
	if err != nil {
		return
	}
	stored := make(map[string]Trait, len(traits))
	for _, trait := range traits {
		stored[trait.Name] = trait
	}
	champion, _, err := e.db.Champion(ctx, e.roundLoopID())
	if err != nil {
		return
	}
	target := memoryFinding{}
	for _, finding := range champion.Findings {
		parsed, ok := parseMemoryFinding(finding)
		if ok && parsed.Rule != "" {
			target = parsed
			break
		}
	}
	loopID := e.roundLoopID()
	now := time.Now().UnixMilli()
	seen := make(map[string]struct{})
	// A build, a preflight, or a sandbox run that never produced a usable scan
	// is not evidence for the trait. Recording it as a loss tells a later
	// planner the technique was tested and failed, so a family that never ran
	// looks exhausted. Only a verified execution, a blocked endpoint scan, or
	// a static-mode scan is a measurement.
	measuredCandidate := func(candidate CandidateResult) bool {
		return candidate.Candidate.State != CandidateStateInvalid &&
			(candidate.Verified || candidate.Execution == executionBlocked || candidate.Execution == executionStatic)
	}
	ordered := make([]CandidateResult, 0, len(result.Candidates))
	for _, candidate := range result.Candidates {
		if !measuredCandidate(candidate) {
			continue
		}
		switch candidate.Verdict {
		case CandidateVerdictAccepted, CandidateVerdictRejected, CandidateVerdictNeutral:
			ordered = append(ordered, candidate)
		}
	}
	verdictOrder := func(verdict CandidateVerdict) int {
		if verdict == CandidateVerdictNeutral {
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
		case CandidateVerdictAccepted:
			win = 1
		case CandidateVerdictRejected:
			loss = 1
		case CandidateVerdictNeutral:
			neutral = 1
		default:
			continue
		}
		scoreModel := strings.TrimSpace(candidate.ScoreModel)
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
		for _, traitName := range candidate.Candidate.TraitNames {
			if _, done := seen[traitName]; done {
				continue
			}
			// The round plans single traits before their pairs, so the first
			// decisive candidate carrying a trait is that trait's measurement.
			seen[traitName] = struct{}{}
			trait := stored[traitName]
			note := sanitizeMemoryText(trait.Note, 1000)
			if candidate.Summary.Median > 0 {
				if baseScore > 0 {
					note = strings.TrimSpace(fmt.Sprintf("%s measured %.3f vs base %.3f (%+.3f, %s, %d scans)",
						note, candidate.Summary.Median, baseScore, candidate.Summary.Median-baseScore,
						headerOrNone(string(candidate.Verdict)), candidate.Summary.N))
				} else {
					note = strings.TrimSpace(fmt.Sprintf("%s measured %.3f (%s, %d scans)",
						note, candidate.Summary.Median, headerOrNone(string(candidate.Verdict)), candidate.Summary.N))
				}
			}
			name := clipUTF8("trait|"+sanitizeMemoryText(traitName, 120), 180)
			if _, err := e.db.db.ExecContext(ctx, `
			INSERT INTO loop_memory_techniques
				(mechanism, name, score_model, module, files, note, samples, wins, losses, neutral, avg_score, best_score, last_score,
				 last_loop, last_iteration, last_trace, last_execution, last_ml_score, best_ml_score, updated_at)
			VALUES('round-trait', ?, ?, '', ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)
			ON CONFLICT(mechanism, name, score_model) DO UPDATE SET
				samples = samples + 1,
				wins = wins + excluded.wins,
				losses = losses + excluded.losses,
				neutral = neutral + excluded.neutral,
				avg_score = (avg_score * samples + excluded.last_score) / (samples + 1),
				last_score = excluded.last_score,
				note = CASE
					WHEN excluded.last_ml_score > 0 AND (last_ml_score <= 0 OR excluded.last_ml_score <= last_ml_score) THEN excluded.note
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
				name, scoreModel, sanitizeMemoryText(strings.Join(trait.Files, ","), 500), note,
				win, loss, neutral, candidate.Summary.Median, candidate.Summary.Median, candidate.Summary.Median,
				loopID, result.Round, headerOrNone(candidate.Execution),
				candidate.Summary.Median, candidate.Summary.Median, now); err != nil {
				e.logClass(logging.ClassWarning, "round memory: technique %s: %v", traitName, err)
				continue
			}
			e.linkMemoryFinding(ctx, "round-trait", name, scoreModel, target, loopID, result.Round, now)
			if win > 0 {
				e.linkRoundTraitEdits(ctx, "round-trait", name, scoreModel, loopID, result.Round, trait)
			}
		}
		if win > 0 || loss > 0 || neutral > 0 {
			e.recordCombinationOutcome(ctx, loopID, result.Round, result.Mechanism, scoreModel, baseScore, target, stored, candidate, win, loss, neutral, now)
		}
	}
}

// linkRoundTraitEdits attaches the source edits a trait declared to its memory
// row, so LoopMemory returns the exact winning change instead of a prose note
// the editor has to reconstruct from the round's logs. Edits are recorded under
// the round in which the editor made them, and the trait names its own files,
// so the match is the loop, the round, and the file (with or without the
// module prefix the edit may carry).
func (e *evolver) linkRoundTraitEdits(ctx context.Context, mechanism, name, scoreModel, loopID string, round int, trait Trait) {
	if len(trait.Files) == 0 {
		return
	}
	if trait.Round > 0 {
		round = trait.Round
	}
	var techniqueID int64
	if err := e.db.db.QueryRowContext(ctx,
		`SELECT id FROM loop_memory_techniques WHERE mechanism = ? AND name = ? AND score_model = ?`,
		mechanism, name, scoreModel).Scan(&techniqueID); err != nil {
		return
	}
	editLoopID := strings.TrimSpace(e.cfg.LoopID)
	if editLoopID == "" {
		editLoopID = loopID
	}
	for _, file := range trait.Files {
		file = strings.TrimSpace(file)
		if file == "" {
			continue
		}
		file = filepath.ToSlash(filepath.Clean(file))
		if _, err := e.db.db.ExecContext(ctx, `
			INSERT OR IGNORE INTO loop_memory_edits(technique_id, edit_id)
			SELECT ?, id FROM loop_edits
			WHERE loop_id IN (?, ?) AND iteration = ? AND kind = ? AND reverted = 0
			  AND (file = ? OR (COALESCE(module, '') <> '' AND module || '/' || file = ?))`,
			techniqueID, loopID, editLoopID, round, EditKindModel, file, file); err != nil {
			e.logClass(logging.ClassWarning, "round memory: link edit %s: %v", file, err)
		}
	}
}

// linkMemoryFinding attaches one technique to the detection rule it was
// measured against, so a later planner can query memory by that rule.
func (e *evolver) linkMemoryFinding(ctx context.Context, mechanism, technique, scoreModel string, target memoryFinding, loopID string, iteration int, now int64) {
	if target.Rule == "" && target.Indicator == "" {
		return
	}
	target = sanitizeMemoryFinding(target)
	var techniqueID int64
	if err := e.db.db.QueryRowContext(ctx,
		`SELECT id FROM loop_memory_techniques WHERE mechanism = ? AND name = ? AND score_model = ?`,
		mechanism, technique, scoreModel).Scan(&techniqueID); err != nil {
		return
	}
	if _, err := e.db.db.ExecContext(ctx, `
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
	if err := e.db.db.QueryRowContext(ctx,
		`SELECT id FROM loop_memory_findings WHERE rule = ? AND indicator = ?`,
		target.Rule, target.Indicator).Scan(&findingID); err != nil {
		return
	}
	if _, err := e.db.db.ExecContext(ctx, `
		INSERT INTO loop_memory_links(technique_id, finding_id, direction, count, last_loop, last_iteration)
		VALUES(?, ?, 'observed', 1, ?, ?)
		ON CONFLICT(technique_id, finding_id, direction) DO UPDATE SET
			count = count + 1,
			last_loop = excluded.last_loop,
			last_iteration = excluded.last_iteration`,
		techniqueID, findingID, loopID, iteration); err != nil {
		return
	}
}

// loopMemoryBrief surfaces relevant, non-redundant techniques for the active
// score_model. Already-applied, already-tested, stale-model, and plateaued
// blocked-only entries are filtered out so memory does not trap the planner.
func (e *evolver) loopMemoryBrief() string {
	if e == nil || e.db == nil || e.db.db == nil {
		return ""
	}
	ctx, cancel := memoryBriefContext()
	defer cancel()
	state := e.loadRoundState(ctx)
	plateau := e.roundPlateauState(ctx)
	suppressBlocked := plateau.roundsSincePromotion >= plateauWarningRounds
	activeModel := strings.TrimSpace(state.champion.ScoreModel)
	view := "Loop memory (prior-loop hints scoped to current score_model; skip anything already in the champion or tested here; query with rule=<exact rule>):"
	if activeModel != "" {
		view = fmt.Sprintf("Loop memory (prior-loop hints for score_model %s; skip anything already in the champion or tested here; query with rule=<exact rule>):", activeModel)
	}
	candidates := memoryBriefCandidates(state)
	lines := e.memoryBriefRuleLines(ctx, candidates, state.champion, suppressBlocked)
	if len(lines) == 0 {
		lines = e.memoryBriefFallbackLines(ctx, state.champion, suppressBlocked)
	}
	lines = append(lines, e.memoryBriefCombinationLines(ctx, candidates, state.champion, suppressBlocked)...)
	if len(lines) == 0 {
		return ""
	}
	return view + "\n" + strings.Join(lines, "\n")
}

// memoryBriefTechniqueEligible filters out techniques that would cause no-op or
// local-minimum loops in the brief.
func memoryBriefTechniqueEligible(technique memoryTechnique, suppressBlocked bool) bool {
	if technique.StaleModel || technique.AlreadyInChampion || technique.AlreadyInLiveSource {
		return false
	}
	if technique.TestedOnChampion == string(CandidateVerdictNeutral) || technique.TestedOnChampion == string(CandidateVerdictRejected) {
		return false
	}
	if technique.Wins == 0 && technique.Losses == 0 && technique.Neutral > 0 {
		return false
	}
	if suppressBlocked && technique.LastExecution != executionVerified {
		return false
	}
	return true
}

// memoryBriefCombinationEligible filters out combinations already completely
// carried by the champion, neutral-only noise, or blocked-only stacks during a
// plateau.
func memoryBriefCombinationEligible(combo memoryCombination, champion ChampionState, tested map[string]struct {
	verdict string
	round   int
}, suppressBlocked bool,
) bool {
	if combo.StaleModel {
		return false
	}
	if combo.Wins == 0 && combo.Losses == 0 && combo.Neutral > 0 {
		return false
	}
	if suppressBlocked && combo.LastExecution != executionVerified {
		return false
	}
	uncarried := 0
	allUncarriedTested := true
	for _, trait := range combo.Traits {
		slug := memoryTraitSlug(trait)
		carried := slices.ContainsFunc(champion.Traits, func(c string) bool {
			return memoryTraitSlug(c) == slug
		})
		if carried {
			continue
		}
		uncarried++
		rec, ok := tested[slug]
		if !ok || (rec.verdict != string(CandidateVerdictNeutral) && rec.verdict != string(CandidateVerdictRejected)) {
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

package loopmem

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

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/pathutil"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/telemetry"
)

// Loop memory is the loop's own knowledge base, separate from the remotely
// synced knowledge cache. A verified cycle records the technique it tested,
// the detection findings that changed, the score, and a link to the exact
// source edits, so a later planner can ask "what worked for this rule before".

// memoryStaticFindings returns the static hygiene surface of a cycle: the
// dedicated hygiene backlog plus any static finding that reached the top list.
// Some deterministic rules (pe/checksum, pe/sections) never enter the top
// eight, so the backlog is the authoritative source for them.
func memoryStaticFindings(summary evolvecore.CycleSummary) map[string]evolvecore.MemoryFinding {
	out := map[string]evolvecore.MemoryFinding{}
	for _, item := range summary.Hygiene {
		finding, ok := evolvecore.ParseMemoryFinding(item.Rule + " " + item.Indicator)
		if !ok {
			continue
		}
		if strings.TrimSpace(item.Severity) != "" {
			finding.Severity = strings.ToLower(item.Severity)
		}
		finding.Stage = string(model.StageStatic)
		out[finding.Key()] = finding
	}
	for _, top := range summary.TopFindings {
		finding, ok := evolvecore.ParseMemoryFinding(top)
		if !ok || finding.Stage != string(model.StageStatic) {
			continue
		}
		if existing, ok := out[finding.Key()]; !ok || evolvecore.MemorySeverityRank(finding.Severity) > evolvecore.MemorySeverityRank(existing.Severity) {
			out[finding.Key()] = finding
		}
	}
	return out
}

// memoryDynamicFindings returns the stable dynamic/telemetry rules. Analyzer
// summaries with no rule and address-specific lines ("Base: 0x...", size,
// protection) are not usable technique targets: they change every run.
func memoryDynamicFindings(summary evolvecore.CycleSummary) map[string]evolvecore.MemoryFinding {
	out := map[string]evolvecore.MemoryFinding{}
	for _, top := range summary.TopFindings {
		finding, ok := evolvecore.ParseMemoryFinding(top)
		if !ok || finding.Rule == "" {
			continue
		}
		if finding.Stage != string(model.StageTelemetry) && finding.Stage != string(model.StageDynamic) &&
			!strings.HasPrefix(finding.Rule, "analyzer/dynamic") {
			continue
		}
		if evolvecore.MemoryVolatileFinding(finding) {
			continue
		}
		out[finding.Key()] = finding
	}
	return out
}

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
	return pathutil.NormalizeCommitSHA(commit)
}

func memoryShortCommit(commit string) string {
	return pathutil.ShortCommitSHA(commit)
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

func sanitizeMemoryFinding(finding evolvecore.MemoryFinding) evolvecore.MemoryFinding {
	finding.Rule = sanitizeMemoryText(finding.Rule, 200)
	finding.Indicator = sanitizeMemoryText(finding.Indicator, 300)
	finding.Stage = sanitizeMemoryText(finding.Stage, 20)
	finding.Severity = sanitizeMemoryText(finding.Severity, 20)
	return finding
}

// diffMemoryFindings returns the findings a cycle removed and added relative
// to its comparison baseline. A static-hygiene cycle only claims static rules;
// a dynamic change under a static edit is not the edit's effect.
func diffMemoryFindings(previous, current evolvecore.CycleSummary, mechanism string) (removed, added []evolvecore.MemoryFinding) {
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

func sortMemoryFindings(findings []evolvecore.MemoryFinding) {
	sort.Slice(findings, func(i, j int) bool {
		ri, rj := evolvecore.MemorySeverityRank(findings[i].Severity), evolvecore.MemorySeverityRank(findings[j].Severity)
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
func findingScore(previous, current evolvecore.FindingCounts) float64 {
	high := previous.DetectionHigh - current.DetectionHigh
	hygieneHigh := previous.HygieneHigh - current.HygieneHigh
	medium := previous.DetectionMedium - current.DetectionMedium
	hygieneMedium := previous.HygieneMedium - current.HygieneMedium
	static := previous.Static - current.Static
	return 4*float64(high) + 3*float64(hygieneHigh) + 2*float64(medium) + 1*float64(hygieneMedium) + 1*float64(static)
}

func memoryTechniqueName(mechanism string, target evolvecore.MemoryFinding, direction string, files []string) string {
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
	return model.ClipUTF8(name, 180)
}

// memoryScoreTarget picks the detection rule a score-only blocked test was
// measured against. Static hygiene changes often leave the finding list
// unchanged while moving the endpoint score, so the rule must still be
// queryable later.
func memoryScoreTarget(current, previous evolvecore.CycleSummary) evolvecore.MemoryFinding {
	for _, summary := range []evolvecore.CycleSummary{current, previous} {
		for _, text := range summary.TopFindings {
			if finding, ok := evolvecore.ParseMemoryFinding(text); ok && finding.Rule != "" {
				return finding
			}
		}
	}
	return evolvecore.MemoryFinding{}
}

// recordTechniqueMemory persists an observation after the execution gate.
// Verified cycles teach which finding a change removed. A blocked cycle is
// still evidence: the endpoint verdict is the real objective, so a lower
// malware score is a win even when the payload did not run, and a higher score
// is a loss even when static findings disappeared. Those blocked outcomes are
// what keep a later planner from repeating a proven regression.
func (e *Store) RecordTechniqueMemory(ctx context.Context, cycle model.Cycle, summary evolvecore.CycleSummary, gate evolvecore.ExecutionGate) {
	blocked, ok := e.MemoryRecordEligible(summary, gate)
	if !ok {
		return
	}
	previous, previousSummary, ok := e.MemoryRecordBaseline(cycle, summary)
	if !ok {
		return
	}
	previousCounts := evolvecore.CycleFindingCounts(previous)
	currentCounts := evolvecore.SummaryFindingCounts(summary, cycle.Findings)
	mechanism := sanitizeMemoryText(summary.Mechanism, 80)
	removed, added, target, direction, ok := memoryRecordTarget(previousSummary, summary, mechanism, blocked)
	if !ok {
		return
	}
	loopID := strings.TrimSpace(cycle.LoopID)
	if loopID == "" {
		loopID = e.Cfg.LoopID
	}
	tx, err := e.DB.SQL().BeginTx(ctx, nil)
	if err != nil {
		e.LogClass(logging.ClassWarning, "loop memory: begin: %v", err)
		return
	}
	defer func() { _ = tx.Rollback() }()

	edits, ok := e.MemoryRecordLoadEdits(ctx, tx, loopID, cycle.Iteration)
	if !ok {
		return
	}
	editSummary := memoryRecordSummarizeEdits(edits, summary.Note)
	name := memoryTechniqueName(mechanism, target, direction, editSummary.files)
	result := memoryRecordScore(previousCounts, currentCounts, previousSummary, summary, gate, blocked)
	commit := memorySummaryCommit(e.Cfg.Module, summary)
	commitLoop := ""
	if commit != "" {
		commitLoop = loopID
	}
	now := time.Now().UnixMilli()

	techniqueID, ok := e.MemoryRecordUpsertTechnique(ctx, tx, memoryRecordTechnique{
		mechanism:  mechanism,
		name:       name,
		module:     editSummary.module,
		files:      strings.Join(editSummary.files, ","),
		commit:     commit,
		commitLoop: commitLoop,
		note:       editSummary.note,
		loopID:     loopID,
		iteration:  cycle.Iteration,
		traceID:    cycle.TraceID,
		execution:  summary.Execution,
		score:      result.score,
		mlScore:    result.mlScore,
		win:        result.win,
		loss:       result.loss,
		now:        now,
	})
	if !ok {
		return
	}
	if !e.MemoryRecordLinkFindings(ctx, tx, techniqueID, removed, added, target, direction, loopID, cycle.Iteration, now) {
		return
	}
	delivered := ""
	if summary.Telemetry != nil {
		delivered = strings.Join(summary.Telemetry.Coverage.Delivered, ",")
	}
	if !e.MemoryRecordInsertEvidence(ctx, tx, techniqueID, loopID, cycle.Iteration, cycle.TraceID, result.score, result.mlScore, summary.Execution, delivered, editSummary.note, now) {
		return
	}
	if !memoryRecordLinkEdits(ctx, tx, techniqueID, edits) {
		return
	}
	if !memoryRecordTrimEvidence(ctx, tx, techniqueID) {
		return
	}
	if err := tx.Commit(); err != nil {
		e.LogClass(logging.ClassWarning, "loop memory: commit: %v", err)
	}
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
	verdict = evolvecore.HeaderOrNone(verdict)
	if scoreModel != "" && baseModel != "" && scoreModel != baseModel {
		return strings.TrimSpace(fmt.Sprintf("%s %s score %.3f (base %s score %.3f; %s, %d scans; scores not comparable)",
			note, scoreModel, score, baseModel, baseScore, verdict, scans))
	}
	if scoreModel != "" && !model.IsEndpointMLScoreModel(scoreModel) {
		return strings.TrimSpace(fmt.Sprintf("%s %s score %.3f (%s, %d scans; no endpoint score)",
			note, evolvecore.HeaderOrNone(scoreModel), score, verdict, scans))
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
		if pathutil.EnsureWithin(dir, full) != nil {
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
func (e *Store) MemoryTechniqueAlreadyInLiveSource(technique evolvecore.MemoryTechnique) bool {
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

func (e *Store) AnnotateMemoryTechniques(ctx context.Context, items []evolvecore.MemoryTechnique, activeModel string) {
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
		items[i].StaleModel = activeModel != "" && items[i].ScoreModel != "" && items[i].ScoreModel != activeModel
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
func (e *Store) MemorySearch(ctx context.Context, rule, mechanism, query string, limit int) ([]evolvecore.MemoryTechnique, error) {
	return e.MemorySearchWithOptions(ctx, rule, mechanism, query, limit, false)
}

func (e *Store) MemorySearchWithOptions(ctx context.Context, rule, mechanism, query string, limit int, allModels bool) ([]evolvecore.MemoryTechnique, error) {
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

func (e *Store) MemoryExamples(ctx context.Context, techniqueID int64) []evolvecore.MemoryExample {
	rows, err := e.DB.SQL().QueryContext(ctx, `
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
	defer func() { _ = rows.Close() }()
	var out []evolvecore.MemoryExample
	for rows.Next() {
		var item evolvecore.MemoryExample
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
		Name: evolvecore.ToolLoopMemory,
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
func compactMemoryExamples(examples []evolvecore.MemoryExample, limit int) []evolvecore.MemoryExample {
	if len(examples) == 0 {
		return nil
	}
	if limit > 0 && len(examples) > limit {
		examples = examples[:limit]
	}
	out := make([]evolvecore.MemoryExample, 0, len(examples))
	for _, example := range examples {
		example.Old = ""
		example.New = ""
		out = append(out, example)
	}
	return out
}

func MemoryOutcome(technique evolvecore.MemoryTechnique) string {
	var parts []string
	if technique.LastExecution == evolvecore.ExecutionVerified {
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
		if technique.LastExecution == evolvecore.ExecutionBlocked {
			scorePart += " (did not bypass)"
		}
		parts = append(parts, scorePart)
		if technique.BestMLScore > 0 && technique.BestMLScore < technique.LastMLScore-evolvecore.EDRScoreEpsilon {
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
				last_score = excluded.last_score,
				commit_sha = CASE WHEN excluded.commit_sha <> '' THEN excluded.commit_sha ELSE commit_sha END,
				commit_loop = CASE WHEN excluded.commit_sha <> '' AND excluded.commit_loop <> '' THEN excluded.commit_loop ELSE commit_loop END,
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
				name, scoreModel, sanitizeMemoryText(trait.Module, 120), sanitizeMemoryText(strings.Join(trait.Files, ","), 500), ref.Commit, ref.LoopID, note,
				win, loss, neutral, candidate.Summary.Median, candidate.Summary.Median, candidate.Summary.Median,
				loopID, result.Round, evolvecore.HeaderOrNone(candidate.Execution),
				mlScore, mlScore, now); err != nil {
				e.LogClass(logging.ClassWarning, "round memory: technique %s: %v", traitName, err)
				continue
			}
			e.LinkMemoryFinding(ctx, "round-trait", name, scoreModel, target, loopID, result.Round, now)
			if win > 0 {
				e.LinkRoundTraitEdits(ctx, "round-trait", name, scoreModel, loopID, result.Round, trait)
			}
		}
		if win > 0 || loss > 0 || neutral > 0 {
			stack := memoryCandidateStack(candidate, result.Champion, champion)
			e.RecordCombinationOutcome(ctx, loopID, result.Round, result.Mechanism, scoreModel, result.Champion.ScoreModel, baseScore, target, stored, candidate, stack, win, loss, neutral, now)
		}
	}
}

// memoryOutcomeTarget picks the detection rule a measured candidate addressed.
// A clean winner has no findings of its own, so fall back to the base champion
// it improved on; otherwise the winning trait and combination would have no
// rule link and disappear from rule-scoped LoopMemory queries.
func memoryOutcomeTarget(champion, base model.ChampionState, candidate model.CandidateResult) evolvecore.MemoryFinding {
	for _, findings := range [][]string{candidate.Findings, champion.Findings, base.Findings} {
		for _, finding := range findings {
			parsed, ok := evolvecore.ParseMemoryFinding(finding)
			if ok && (parsed.Rule != "" || parsed.Indicator != "") {
				return parsed
			}
		}
	}
	return evolvecore.MemoryFinding{}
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
		(candidate.Verified || candidate.Execution == evolvecore.ExecutionBlocked || candidate.Execution == evolvecore.ExecutionStatic)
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

// linkMemoryFinding attaches one technique to the detection rule it was
// measured against, so a later planner can query memory by that rule.
func (e *Store) LinkMemoryFinding(ctx context.Context, mechanism, technique, scoreModel string, target evolvecore.MemoryFinding, loopID string, iteration int, now int64) {
	if target.Rule == "" && target.Indicator == "" {
		return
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
func (e *Store) LoopMemoryBrief() string {
	if e == nil || e.DB == nil || e.DB.SQL() == nil {
		return ""
	}
	ctx, cancel := memoryBriefContext()
	defer cancel()
	state := e.LoadRoundState(ctx)
	plateau := e.RoundPlateauState(ctx)
	suppressBlocked := plateau.RoundsSincePromotion >= evolvecore.PlateauWarningRounds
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
func memoryBriefTechniqueEligible(technique evolvecore.MemoryTechnique, suppressBlocked bool) bool {
	if technique.StaleModel || technique.AlreadyInChampion || technique.AlreadyInLiveSource {
		return false
	}
	if technique.TestedOnChampion == string(model.CandidateVerdictNeutral) || technique.TestedOnChampion == string(model.CandidateVerdictRejected) {
		return false
	}
	if technique.Wins == 0 && technique.Losses == 0 && technique.Neutral > 0 {
		return false
	}
	if suppressBlocked && technique.LastExecution != evolvecore.ExecutionVerified {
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
	if suppressBlocked && combo.LastExecution != evolvecore.ExecutionVerified {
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

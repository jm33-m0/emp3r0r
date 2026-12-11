package detection

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"path/filepath"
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
	if e == nil || e.db == nil || e.db.db == nil {
		return
	}
	if !coverageComplete(summary) {
		return
	}
	blocked := summary.Execution == executionBlocked
	switch {
	case summary.Execution == executionVerified:
		if gate != gateExecuting && gate != gateRegressed {
			return
		}
	case blocked:
		if !e.edrSelected() || summary.MLScore <= 0 {
			return
		}
		switch gate {
		case gateScoreProgress, gateScoreRegressed, gateDetectionRegressed:
		default:
			return
		}
	default:
		return
	}
	previous := e.retainedBaseline
	if previous == nil {
		previous = e.lastComparison
	}
	if previous == nil {
		previous = e.comparisonBaselineFor(&cycle, &summary)
	}
	if previous == nil {
		previous = e.memoryBaselineFor(&cycle)
	}
	if previous == nil {
		return
	}
	var previousSummary cycleSummary
	if json.Unmarshal([]byte(previous.Summary), &previousSummary) != nil {
		return
	}
	previousCounts := cycleFindingCounts(previous)
	currentCounts := summaryFindingCounts(summary, cycle.Findings)
	mechanism := sanitizeMemoryText(summary.Mechanism, 80)
	removed, added := diffMemoryFindings(previousSummary, summary, mechanism)
	var target memoryFinding
	direction := "removed"
	switch {
	case len(removed) > 0:
		target = removed[0]
	case len(added) > 0:
		target = added[0]
		direction = "added"
	case blocked || summary.Execution == executionVerified:
		// A header or metadata change can clear the endpoint without
		// changing a static finding. Attach it to the detection rule it was
		// tested against so a later planner can query that rule and see the
		// verified or blocked outcome instead of retrying the change blind.
		target = memoryScoreTarget(summary, previousSummary)
		direction = "observed"
	default:
		return
	}
	if target.Rule == "" && target.Indicator == "" {
		return
	}
	target.Direction = direction
	target = sanitizeMemoryFinding(target)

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

	editRows, err := tx.QueryContext(ctx, `
		SELECT id, COALESCE(module, ''), file, reason
		FROM loop_edits
		WHERE loop_id = ? AND iteration = ? AND kind = ? AND reverted = 0
		ORDER BY id`, loopID, cycle.Iteration, EditKindModel)
	if err != nil {
		e.logClass(logging.ClassWarning, "loop memory: read edits: %v", err)
		return
	}
	type memoryEdit struct {
		id     int64
		module string
		file   string
		reason string
	}
	var edits []memoryEdit
	for editRows.Next() {
		var item memoryEdit
		if err := editRows.Scan(&item.id, &item.module, &item.file, &item.reason); err != nil {
			_ = editRows.Close()
			return
		}
		edits = append(edits, item)
	}
	_ = editRows.Close()
	if err := editRows.Err(); err != nil {
		return
	}

	fileSet := map[string]bool{}
	var files []string
	var reasons []string
	module := ""
	for _, edit := range edits {
		path := edit.file
		if edit.module != "" {
			path = edit.module + "/" + edit.file
			if module == "" {
				module = edit.module
			}
		}
		if !fileSet[path] {
			fileSet[path] = true
			files = append(files, sanitizeMemoryText(path, 200))
		}
		if strings.TrimSpace(edit.reason) != "" {
			reasons = append(reasons, sanitizeMemoryText(edit.reason, 1000))
		}
	}
	sort.Strings(files)
	module = sanitizeMemoryText(module, 100)
	note := sanitizeMemoryText(summary.Note, 4000)
	if len(reasons) > 0 {
		if note != "" {
			note += " | "
		}
		note += strings.Join(reasons, " | ")
	}
	note = sanitizeMemoryText(note, 4000)
	name := memoryTechniqueName(mechanism, target, direction, files)
	// The metric that ranks a technique must match the objective. For a
	// blocked cycle the real result is the endpoint score, so a lower score is
	// the win and a higher one is the loss, regardless of static counts. For a
	// verified cycle executing is the win and a finding regression is the
	// loss.
	score := findingScore(previousCounts, currentCounts)
	win, loss := 0, 0
	mlScore := 0.0
	if summary.MLScore > 0 {
		mlScore = summary.MLScore
	}
	if blocked {
		var previousSummaryML cycleSummary
		previousML := 0.0
		if json.Unmarshal([]byte(previous.Summary), &previousSummaryML) == nil {
			previousML = previousSummaryML.MLScore
		}
		if previousML > 0 && mlScore > 0 {
			score = (previousML - mlScore) * 10
		}
		switch gate {
		case gateScoreProgress:
			win = 1
		case gateScoreRegressed, gateDetectionRegressed:
			loss = 1
		}
	} else if gate == gateRegressed {
		loss = 1
	} else {
		win = 1
	}
	now := time.Now().UnixMilli()

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO loop_memory_techniques
			(mechanism, name, module, files, note, samples, wins, losses, avg_score, best_score, last_score, last_loop, last_iteration, last_trace, last_execution, last_ml_score, best_ml_score, updated_at)
		VALUES(?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(mechanism, name) DO UPDATE SET
			samples = samples + 1,
			wins = wins + excluded.wins,
			losses = losses + excluded.losses,
			avg_score = (avg_score * samples + excluded.last_score) / (samples + 1),
			best_score = MAX(best_score, excluded.last_score),
			last_score = excluded.last_score,
			note = CASE
				WHEN note = '' THEN excluded.note
				WHEN excluded.last_ml_score > 0 AND (last_ml_score <= 0 OR excluded.last_ml_score <= last_ml_score) THEN excluded.note
				WHEN excluded.last_ml_score <= 0 AND last_ml_score <= 0 AND excluded.last_score >= last_score THEN excluded.note
				ELSE note END,
			module = CASE WHEN excluded.module <> '' THEN excluded.module ELSE module END,
			files = CASE WHEN excluded.files <> '' THEN excluded.files ELSE files END,
			last_loop = excluded.last_loop,
			last_iteration = excluded.last_iteration,
			last_trace = excluded.last_trace,
			last_execution = excluded.last_execution,
			last_ml_score = excluded.last_ml_score,
			best_ml_score = CASE
				WHEN excluded.best_ml_score <= 0 THEN best_ml_score
				WHEN best_ml_score <= 0 OR excluded.best_ml_score < best_ml_score THEN excluded.best_ml_score
				ELSE best_ml_score END,
			updated_at = excluded.updated_at`,
		mechanism, name, module, strings.Join(files, ","), note, win, loss, score, score, score, loopID, cycle.Iteration, cycle.TraceID, summary.Execution, mlScore, mlScore, now); err != nil {
		e.logClass(logging.ClassWarning, "loop memory: upsert technique: %v", err)
		return
	}
	var techniqueID int64
	if err := tx.QueryRowContext(ctx,
		`SELECT id FROM loop_memory_techniques WHERE mechanism = ? AND name = ?`,
		mechanism, name).Scan(&techniqueID); err != nil {
		e.logClass(logging.ClassWarning, "loop memory: technique id: %v", err)
		return
	}

	var linkErr error
	link := func(findings []memoryFinding) {
		if linkErr != nil {
			return
		}
		for _, finding := range findings {
			finding = sanitizeMemoryFinding(finding)
			if finding.Rule == "" && finding.Indicator == "" {
				continue
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO loop_memory_findings
					(rule, indicator, stage, severity, occurrences, first_loop, last_loop, updated_at)
				VALUES(?, ?, ?, ?, 1, ?, ?, ?)
				ON CONFLICT(rule, indicator) DO UPDATE SET
					occurrences = occurrences + 1,
					severity = CASE WHEN excluded.severity <> '' THEN excluded.severity ELSE severity END,
					stage = CASE WHEN excluded.stage <> '' THEN excluded.stage ELSE stage END,
					last_loop = excluded.last_loop,
					updated_at = excluded.updated_at`,
				finding.Rule, finding.Indicator, finding.Stage, finding.Severity, loopID, loopID, now); err != nil {
				linkErr = err
				return
			}
			var findingID int64
			if err := tx.QueryRowContext(ctx,
				`SELECT id FROM loop_memory_findings WHERE rule = ? AND indicator = ?`,
				finding.Rule, finding.Indicator).Scan(&findingID); err != nil {
				linkErr = err
				return
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO loop_memory_links(technique_id, finding_id, direction, count, last_loop, last_iteration)
				VALUES(?, ?, ?, 1, ?, ?)
				ON CONFLICT(technique_id, finding_id, direction) DO UPDATE SET
					count = count + 1,
					last_loop = excluded.last_loop,
					last_iteration = excluded.last_iteration`,
				techniqueID, findingID, finding.Direction, loopID, cycle.Iteration); err != nil {
				linkErr = err
				return
			}
		}
	}
	link(removed)
	link(added)
	if direction == "observed" {
		link([]memoryFinding{target})
	}
	if linkErr != nil {
		e.logClass(logging.ClassWarning, "loop memory: link findings: %v", linkErr)
		return
	}

	delivered := ""
	if summary.Telemetry != nil {
		delivered = strings.Join(summary.Telemetry.Coverage.Delivered, ",")
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO loop_memory_evidence
			(technique_id, loop_id, iteration, trace_id, score, ml_score, execution, coverage, note, created_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		techniqueID, loopID, cycle.Iteration, cycle.TraceID, score, mlScore, summary.Execution,
		delivered, note, now); err != nil {
		e.logClass(logging.ClassWarning, "loop memory: evidence: %v", err)
		return
	}
	for _, edit := range edits {
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO loop_memory_edits(technique_id, edit_id) VALUES(?, ?)`,
			techniqueID, edit.id); err != nil {
			return
		}
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM loop_memory_evidence
		WHERE technique_id = ? AND id NOT IN (
			SELECT id FROM loop_memory_evidence WHERE technique_id = ? ORDER BY id DESC LIMIT 20
		)`, techniqueID, techniqueID); err != nil {
		return
	}
	if err := tx.Commit(); err != nil {
		e.logClass(logging.ClassWarning, "loop memory: commit: %v", err)
	}
}

// memoryTechnique is one row returned by the LoopMemory tool and brief.
type memoryTechnique struct {
	ID            int64           `json:"id"`
	Mechanism     string          `json:"mechanism"`
	Name          string          `json:"name"`
	Module        string          `json:"module,omitempty"`
	Files         string          `json:"files,omitempty"`
	Note          string          `json:"note,omitempty"`
	Samples       int             `json:"samples"`
	Wins          int             `json:"wins"`
	Losses        int             `json:"losses"`
	AvgScore      float64         `json:"avg_score"`
	BestScore     float64         `json:"best_score"`
	LastLoop      string          `json:"last_loop,omitempty"`
	LastIteration int             `json:"last_iteration,omitempty"`
	LastExecution string          `json:"last_execution,omitempty"`
	LastMLScore   float64         `json:"last_ml_score,omitempty"`
	BestMLScore   float64         `json:"best_ml_score,omitempty"`
	Direction     string          `json:"direction,omitempty"`
	Count         int             `json:"count,omitempty"`
	Examples      []memoryExample `json:"examples,omitempty"`
}

type memoryExample struct {
	File   string `json:"file"`
	Reason string `json:"reason,omitempty"`
	Old    string `json:"old,omitempty"`
	New    string `json:"new,omitempty"`
}

// memorySearch returns verified techniques for a rule, a free-text query, or
// the highest-scoring techniques when neither is given.
func (e *evolver) memorySearch(ctx context.Context, rule, mechanism, query string, limit int) ([]memoryTechnique, error) {
	if e == nil || e.db == nil || e.db.db == nil {
		return nil, fmt.Errorf("loop memory is unavailable")
	}
	if limit <= 0 || limit > 10 {
		limit = 5
	}
	rule = strings.TrimSpace(rule)
	mechanism = strings.TrimSpace(mechanism)
	query = strings.TrimSpace(query)
	var rows *sql.Rows
	var err error
	if rule != "" || query != "" {
		where := []string{}
		args := []any{}
		if rule != "" {
			where = append(where, "(f.rule = ? OR f.indicator = ? OR f.rule LIKE ? OR f.indicator LIKE ?)")
			like := "%" + rule + "%"
			args = append(args, rule, rule, like, like)
		}
		if terms := strings.Fields(query); len(terms) > 0 {
			// A free-text query is a set of independent terms, not a phrase.
			// "pe/entropy endpointpe score" must still find the pe/entropy
			// recipe; requiring the whole sentence as a substring returns
			// nothing and sends the planner to a worse technique. Cap the
			// terms like elasticFTSQuery: each term adds four binds, and a
			// worker can send an arbitrarily long query.
			if len(terms) > 8 {
				terms = terms[:8]
			}
			clauses := make([]string, 0, len(terms))
			for _, term := range terms {
				clauses = append(clauses, "(f.rule LIKE ? OR f.indicator LIKE ? OR t.note LIKE ? OR t.name LIKE ?)")
				like := "%" + term + "%"
				args = append(args, like, like, like, like)
			}
			where = append(where, "("+strings.Join(clauses, " OR ")+")")
		}
		if mechanism != "" {
			where = append(where, "t.mechanism = ?")
			args = append(args, mechanism)
		}
		args = append(args, limit)
		rows, err = e.db.db.QueryContext(ctx, `
			SELECT t.id, t.mechanism, t.name, t.module, t.files, t.note,
			       t.samples, t.wins, t.losses, t.avg_score, t.best_score,
			       t.last_loop, t.last_iteration, t.last_execution,
			       t.last_ml_score, t.best_ml_score, l.direction, l.count
			FROM loop_memory_findings f
			JOIN loop_memory_links l ON l.finding_id = f.id
			JOIN loop_memory_techniques t ON t.id = l.technique_id
			WHERE `+strings.Join(where, " AND ")+`
			ORDER BY CASE l.direction WHEN 'removed' THEN 0 ELSE 1 END,
			         CASE WHEN EXISTS (
			             SELECT 1 FROM loop_memory_evidence ev
			             WHERE ev.technique_id = t.id AND ev.execution = 'verified'
			         ) THEN 0
			         WHEN t.best_ml_score > 0 THEN 1
			         ELSE 2 END,
			         CASE WHEN t.best_ml_score > 0 THEN t.best_ml_score END ASC,
			         t.wins DESC, t.avg_score DESC, t.updated_at DESC
			LIMIT ?`, args...)
	} else {
		rows, err = e.db.db.QueryContext(ctx, `
			SELECT id, mechanism, name, module, files, note,
			       samples, wins, losses, avg_score, best_score,
			       last_loop, last_iteration, last_execution,
			       last_ml_score, best_ml_score, '', 0
			FROM loop_memory_techniques
			ORDER BY CASE WHEN EXISTS (
			             SELECT 1 FROM loop_memory_evidence ev
			             WHERE ev.technique_id = loop_memory_techniques.id AND ev.execution = 'verified'
			         ) THEN 0
			         WHEN best_ml_score > 0 THEN 1
			         ELSE 2 END,
			         CASE WHEN best_ml_score > 0 THEN best_ml_score END ASC,
			         wins DESC, avg_score DESC, updated_at DESC
			LIMIT ?`, limit)
	}
	if err != nil {
		return nil, err
	}
	var out []memoryTechnique
	for rows.Next() {
		var item memoryTechnique
		if err := rows.Scan(&item.ID, &item.Mechanism, &item.Name, &item.Module, &item.Files, &item.Note,
			&item.Samples, &item.Wins, &item.Losses, &item.AvgScore, &item.BestScore,
			&item.LastLoop, &item.LastIteration, &item.LastExecution,
			&item.LastMLScore, &item.BestMLScore, &item.Direction, &item.Count); err != nil {
			rows.Close()
			return nil, err
		}
		item.Mechanism = sanitizeMemoryText(item.Mechanism, 80)
		item.Name = sanitizeMemoryText(item.Name, 300)
		item.Module = sanitizeMemoryText(item.Module, 200)
		item.Files = sanitizeMemoryText(item.Files, 500)
		item.Note = sanitizeMemoryText(item.Note, 4000)
		item.LastExecution = sanitizeMemoryText(item.LastExecution, 40)
		item.Direction = sanitizeMemoryText(item.Direction, 20)
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	for i := range out {
		out[i].Examples = e.memoryExamples(ctx, out[i].ID)
	}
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
			"example source edits (old/new). A loss or a worse endpoint score is a proven-bad variant for the " +
			"same context; inspect the examples and do not repeat the losing variant unchanged. A blocked run " +
			"with a lower endpoint score is progress evidence, not a verified execution. This is the loop's own " +
			"tested memory, not the remote cache.",
		Prompt: "Query this with rule=<exact rule> before planning or implementing a fix for a known detector rule.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"rule":      map[string]any{"type": "string", "description": "Exact rule or indicator, for example pe/checksum."},
				"mechanism": map[string]any{"type": "string", "description": "Optional mechanism filter, for example static-hygiene."},
				"query":     map[string]any{"type": "string", "description": "Free-text search over rule, indicator, note, and technique name."},
				"limit":     map[string]any{"type": "integer", "description": "Maximum techniques, default 5, at most 10."},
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
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return tool.Errorf("invalid arguments"), nil
			}
			techniques, err := e.memorySearch(ctx, args.Rule, args.Mechanism, args.Query, args.Limit)
			if err != nil {
				return tool.Errorf(fmt.Sprintf("loop memory: %v", err)), nil
			}
			data, _ := json.Marshal(map[string]any{
				"rule": args.Rule, "mechanism": args.Mechanism, "query": args.Query,
				"techniques": techniques,
				"note":       "local loop memory: verified execution and blocked endpoint outcomes are both recorded; example edits are the exact source changes that produced the result",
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
	if technique.LastMLScore > 0 {
		execution := "endpoint"
		if technique.LastExecution != "" {
			execution = technique.LastExecution + " endpoint"
		}
		parts = append(parts, fmt.Sprintf("%s score %.3f", execution, technique.LastMLScore))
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
	traits, err := e.db.TraitsInLoop(ctx, e.roundLoopID())
	if err != nil || len(traits) == 0 {
		return nil
	}
	out := make([]traitOutcome, 0, len(traits))
	// Index every measured candidate by the traits it composed. A trait row may
	// carry no round (an extracted trait before its round is recorded), so the
	// fallback scan finds its measurement instead of reporting a bare status.
	type measurement struct {
		score   float64
		scans   int
		verdict string
		round   int
	}
	measured := map[string]measurement{}
	rounds, err := e.db.Rounds(ctx, e.roundLoopID())
	if err == nil {
		for _, record := range rounds {
			result, err := e.db.LoadRound(ctx, e.roundLoopID(), record.Round)
			if err != nil {
				continue
			}
			for _, candidate := range result.Candidates {
				for _, name := range candidate.Candidate.TraitNames {
					if _, dup := measured[name]; dup {
						continue
					}
					measured[name] = measurement{
						score: candidate.Summary.Median, scans: candidate.Summary.N,
						verdict: string(candidate.Verdict), round: record.Round,
					}
				}
			}
		}
	}
	for _, trait := range traits {
		item := traitOutcome{
			Name: trait.Name, Status: trait.Status, Round: trait.Round,
			Files: trait.Files, Note: trait.Note,
		}
		if value, ok := measured[trait.Name]; ok {
			item.Score = value.score
			item.Scans = value.scans
			item.Verdict = value.verdict
			if item.Round == 0 {
				item.Round = value.round
			}
		}
		out = append(out, item)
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
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	outcomes := e.traitOutcomes(ctx)
	if len(outcomes) == 0 {
		return ""
	}
	var good, bad, neutral []string
	for _, item := range outcomes {
		line := fmt.Sprintf("`%s` (round %d", item.Name, item.Round)
		if item.Scans > 0 && item.Score > 0 {
			line += fmt.Sprintf(", %s %.3f", headerOrNone(item.Verdict), item.Score)
		}
		line += ")"
		if note := clip(sanitizeLine(item.Note), 160); note != "" && item.Status != TraitStatusAccepted {
			line += ": " + note
		}
		switch {
		case item.Verdict == string(CandidateVerdictAccepted), item.Status == TraitStatusAccepted:
			// A measured improvement stays good even when the planner did not
			// promote it; a retained champion trait is what the loop runs.
			good = append(good, line)
		case item.Verdict == string(CandidateVerdictRejected):
			bad = append(bad, line)
		case item.Status == TraitStatusDropped:
			neutral = append(neutral, line)
		}
	}
	if len(good) == 0 && len(bad) == 0 && len(neutral) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("Traits measured in this loop (do not re-test a known-bad trait unchanged; build on a known-good one):")
	if len(good) > 0 {
		fmt.Fprintf(&b, "\nKnown good (measured improvement or retained champion): %s", strings.Join(limitStrings(good, 6), "; "))
	}
	if len(bad) > 0 {
		fmt.Fprintf(&b, "\nKnown bad (measured regression): %s", strings.Join(limitStrings(bad, 8), "; "))
	}
	if len(neutral) > 0 {
		fmt.Fprintf(&b, "\nDropped inside the noise band (no measured regression): %s", strings.Join(limitStrings(neutral, 8), "; "))
	}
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
	for _, candidate := range result.Candidates {
		// A build, a preflight, or a sandbox run that never produced a usable
		// scan is not evidence for the trait. Recording it as a loss tells a
		// later planner the technique was tested and failed, so a family that
		// never ran looks exhausted. Only a verified execution, a blocked
		// endpoint scan, or a static-mode scan is a measurement.
		if candidate.Candidate.State == CandidateStateInvalid ||
			(!candidate.Verified && candidate.Execution != executionBlocked && candidate.Execution != executionStatic) {
			continue
		}
		win, loss := 0, 0
		switch candidate.Verdict {
		case CandidateVerdictAccepted:
			win = 1
		case CandidateVerdictRejected:
			loss = 1
		default:
			continue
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
				note = strings.TrimSpace(fmt.Sprintf("%s measured %.3f (%s, %d scans)",
					note, candidate.Summary.Median, headerOrNone(string(candidate.Verdict)), candidate.Summary.N))
			}
			name := clipUTF8("trait|"+sanitizeMemoryText(traitName, 120), 180)
			if _, err := e.db.db.ExecContext(ctx, `
			INSERT INTO loop_memory_techniques
				(mechanism, name, module, files, note, samples, wins, losses, avg_score, best_score, last_score,
				 last_loop, last_iteration, last_trace, last_execution, last_ml_score, best_ml_score, updated_at)
			VALUES('round-trait', ?, '', ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)
			ON CONFLICT(mechanism, name) DO UPDATE SET
				samples = samples + 1,
				wins = wins + excluded.wins,
				losses = losses + excluded.losses,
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
				name, sanitizeMemoryText(strings.Join(trait.Files, ","), 500), note,
				win, loss, candidate.Summary.Median, candidate.Summary.Median, candidate.Summary.Median,
				loopID, result.Round, headerOrNone(candidate.Execution),
				candidate.Summary.Median, candidate.Summary.Median, now); err != nil {
				e.logClass(logging.ClassWarning, "round memory: technique %s: %v", traitName, err)
				continue
			}
			e.linkMemoryFinding(ctx, "round-trait", name, target, loopID, result.Round, now)
			if win > 0 {
				e.linkRoundTraitEdits(ctx, "round-trait", name, loopID, result.Round, trait)
			}
		}
	}
}

// linkRoundTraitEdits attaches the source edits a trait declared to its memory
// row, so LoopMemory returns the exact winning change instead of a prose note
// the editor has to reconstruct from the round's logs. Edits are recorded under
// the round in which the editor made them, and the trait names its own files,
// so the match is the loop, the round, and the file (with or without the
// module prefix the edit may carry).
func (e *evolver) linkRoundTraitEdits(ctx context.Context, mechanism, name, loopID string, round int, trait Trait) {
	if len(trait.Files) == 0 {
		return
	}
	if trait.Round > 0 {
		round = trait.Round
	}
	var techniqueID int64
	if err := e.db.db.QueryRowContext(ctx,
		`SELECT id FROM loop_memory_techniques WHERE mechanism = ? AND name = ?`,
		mechanism, name).Scan(&techniqueID); err != nil {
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
func (e *evolver) linkMemoryFinding(ctx context.Context, mechanism, technique string, target memoryFinding, loopID string, iteration int, now int64) {
	if target.Rule == "" && target.Indicator == "" {
		return
	}
	target = sanitizeMemoryFinding(target)
	var techniqueID int64
	if err := e.db.db.QueryRowContext(ctx,
		`SELECT id FROM loop_memory_techniques WHERE mechanism = ? AND name = ?`,
		mechanism, technique).Scan(&techniqueID); err != nil {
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

// loopMemoryBrief surfaces the most relevant verified and endpoint-scored
// techniques in the planner and editor briefs so the model does not have to
// discover the table.
func (e *evolver) loopMemoryBrief() string {
	if e == nil || e.db == nil || e.db.db == nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	view := "Loop memory (verified and endpoint-scored local techniques; query it with rule=<exact rule>):"
	var lines []string
	seen := map[string]bool{}
	state := e.loadRoundState(ctx)
	var candidates []memoryFinding
	for _, finding := range state.champion.Findings {
		if parsed, ok := parseMemoryFinding(finding); ok && parsed.Rule != "" {
			candidates = append(candidates, parsed)
		}
	}
	for _, finding := range candidates {
		techniques, err := e.memorySearch(ctx, finding.Rule, "", "", 1)
		if err != nil || len(techniques) == 0 {
			continue
		}
		technique := techniques[0]
		if seen[technique.Name] {
			continue
		}
		seen[technique.Name] = true
		line := fmt.Sprintf("- %s: `%s` (%s): %d win(s)/%d run(s)",
			finding.Rule, technique.Name, technique.Mechanism,
			technique.Wins, technique.Samples)
		if outcome := memoryOutcome(technique); outcome != "" {
			line += "; " + outcome
		}
		line += "; " + clipUTF8(technique.Note, 220)
		if len(technique.Examples) > 0 {
			if reason := strings.TrimSpace(technique.Examples[0].Reason); reason != "" {
				line += "; measured edit: " + clipUTF8(reason, 160)
			}
		}
		lines = append(lines, line)
		if len(lines) >= 3 {
			break
		}
	}
	if len(lines) == 0 {
		techniques, err := e.memorySearch(ctx, "", "", "", 2)
		if err == nil {
			for _, technique := range techniques {
				line := fmt.Sprintf("- `%s` (%s): %d win(s)/%d run(s)",
					technique.Name, technique.Mechanism, technique.Wins, technique.Samples)
				if outcome := memoryOutcome(technique); outcome != "" {
					line += "; " + outcome
				}
				line += "; " + clipUTF8(technique.Note, 200)
				if len(technique.Examples) > 0 {
					if reason := strings.TrimSpace(technique.Examples[0].Reason); reason != "" {
						line += "; measured edit: " + clipUTF8(reason, 160)
					}
				}
				lines = append(lines, line)
			}
		}
	}
	if len(lines) == 0 {
		return ""
	}
	return view + "\n" + strings.Join(lines, "\n")
}

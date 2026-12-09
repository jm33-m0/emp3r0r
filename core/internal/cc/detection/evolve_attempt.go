package detection

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

// ErrCycleBudgetExhausted means the logical loop has used its whole budget
// across attempts and a restart cannot run another baseline.
var ErrCycleBudgetExhausted = errors.New("detection loop cycle budget exhausted")

// loadAttemptState seeds a restart with the prior attempts' cycles, answer,
// pending edits, and last executing payload. Without this, every restart looks
// like cycle 1 of a fresh 20-cycle experiment.
func (e *evolver) loadAttemptState(ctx context.Context) error {
	prior, err := e.db.CyclesForLogicalLoop(ctx, e.baseLoopID, e.cfg.LoopID, e.attempt)
	if err != nil {
		return err
	}
	e.priorCycles = prior
	e.globalUsed = len(prior)
	for i := range e.priorCycles {
		e.priorCycles[i].Attempt = logicalAttempt(e.baseLoopID, e.priorCycles[i].LoopID)
		e.priorCycles[i].GlobalIteration = i + 1
		var summary cycleSummary
		if json.Unmarshal([]byte(e.priorCycles[i].Summary), &summary) == nil {
			if summary.Shellcode != "" {
				e.testedShellcodes.Store(summary.Shellcode, struct{}{})
			}
			if summary.SourceTreeHash != "" {
				e.priorSourceHash = summary.SourceTreeHash
			}
			if e.edrSelected() && summary.MLScore > 0 && (e.bestEDR == nil || summary.MLScore < e.bestEDRScore) {
				e.bestEDR = &e.priorCycles[i]
				e.bestEDRScore = summary.MLScore
			}
		}
	}
	for i := len(prior) - 1; i >= 0; i-- {
		if prior[i].Execution == executionVerified || (prior[i].Execution == "" && prior[i].Executed) {
			e.priorLastGood = &prior[i]
			break
		}
	}
	if e.priorLastGood != nil {
		// A resumed attempt needs a restore target before its first cycle
		// records one. The source tree is the saved attempt state, so this
		// baseline is exactly what a build rollback should return to.
		e.lastExecuting = e.priorLastGood
	}
	for i := len(prior) - 1; i >= 0; i-- {
		if prior[i].Execution != executionVerified && !(prior[i].Execution == "" && prior[i].Executed) {
			continue
		}
		var summary cycleSummary
		if json.Unmarshal([]byte(prior[i].Summary), &summary) == nil && coverageComplete(summary) {
			e.lastComparable = &prior[i]
			break
		}
	}

	loopIDs := uniqueLoopIDs(prior)
	if len(loopIDs) > 0 {
		answer, err := e.db.LastAnswerForLoops(ctx, loopIDs)
		if err != nil {
			e.logClass(logging.ClassWarning, "read prior attempt answer: %v", err)
		} else if answer != nil {
			e.priorAnswer = answer
			if uuid, ok := answer["expected_agent_uuid"].(string); ok && strings.TrimSpace(uuid) != "" {
				e.testedAgentUUIDs.Store(uuid, struct{}{})
			}
		}
	}

	for _, loopID := range loopIDs {
		edits, err := e.db.UncycledEdits(ctx, loopID)
		if err != nil {
			e.logClass(logging.ClassWarning, "read pending edits for %s: %v", loopID, err)
			continue
		}
		e.pendingEdits = append(e.pendingEdits, edits...)
	}
	sort.SliceStable(e.pendingEdits, func(i, j int) bool {
		return e.pendingEdits[i].CreatedAt.After(e.pendingEdits[j].CreatedAt)
	})
	// Restore the build state of the payload later cycles can actually return
	// to, not the newest attempted cycle. A rejected or offline last cycle must
	// not seed the resumed attempt with options that never executed.
	restoreCycle := e.priorLastGood
	if restoreCycle == nil && len(e.priorCycles) > 0 {
		restoreCycle = &e.priorCycles[len(e.priorCycles)-1]
	}
	if restoreCycle != nil {
		var summary cycleSummary
		if json.Unmarshal([]byte(restoreCycle.Summary), &summary) == nil {
			e.summaryBuildOptions(&summary)
		}
		e.retainedBaseline = restoreCycle
		if e.lastExecuting != nil {
			e.setPreservedShellcode(cycleShellcode(e.lastExecuting))
		} else if e.bestEDR != nil {
			e.setPreservedShellcode(cycleShellcode(e.bestEDR))
		}
	}
	e.log("attempt %d (%s): carried %d prior cycles, %d pending edits, last executing payload %s, build options %s",
		e.attempt, attemptLabel(e.attempt), len(e.priorCycles), len(e.pendingEdits), lastGoodRef(e.priorLastGood),
		formatBuildOptions(e.buildOptionsSnapshot()))
	return nil
}

func (e *evolver) usedCycles() int {
	return e.globalUsed + e.iter
}

// mechanismAttempts is the number of detection attempts one mechanism/technique
// may run without measurable progress. Negative disables the cap; zero uses
// the default.
func (e *evolver) mechanismAttempts() int {
	switch {
	case e.cfg.MechanismAttempts < 0:
		return 0
	case e.cfg.MechanismAttempts == 0:
		return defaultMechanismAttempts
	default:
		return e.cfg.MechanismAttempts
	}
}

// predictionAttempts is the separate budget for consecutive missed
// predictions under one mechanism/technique. Negative disables the cap; zero
// uses the default.
func (e *evolver) predictionAttempts() int {
	switch {
	case e.cfg.PredictionAttempts < 0:
		return 0
	case e.cfg.PredictionAttempts == 0:
		return defaultPredictionAttempts
	default:
		return e.cfg.PredictionAttempts
	}
}

// mechanismWideAttempts is the total verified-cycle budget for one mechanism
// across all its techniques. It is wider than the per-technique budget so a
// broad mechanism can host several independent techniques, but finite so
// relabelling a failure cannot extend it without bound.
func (e *evolver) mechanismWideAttempts() int {
	perTechnique := e.mechanismAttempts()
	if perTechnique == 0 {
		return 0
	}
	return perTechnique * mechanismTechniqueFactor
}

// progressKey is the progress-budget identity of a hypothesis. A mechanism
// alone is too coarse: producer, agent, and stager each host several
// independent techniques, and one failed technique must not spend the budget
// of another. An empty technique keys on the mechanism alone.
func progressKey(mechanism, technique string) string {
	mechanism = normalizeMechanismKey(mechanism)
	technique = normalizeTechnique(technique)
	if mechanism == "" {
		return ""
	}
	if technique == "" {
		return mechanism
	}
	return mechanism + "/" + technique
}

// normalizeMechanismKey reduces a mechanism label to a stable key. It does not
// validate against the catalog: the baseline and a planner label must keep
// their own identity instead of collapsing into "other".
func normalizeMechanismKey(value string) string {
	return clip(strings.ToLower(strings.TrimSpace(value)), 80)
}

// normalizeTechnique reduces a free-form technique label to a stable key. The
// planner may phrase it as prose; the key must survive a round trip through
// stored summaries.
func normalizeTechnique(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	var b strings.Builder
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-', r == '_', r == ' ', r == '/', r == '.':
			b.WriteRune('-')
		}
	}
	key := strings.Trim(b.String(), "-")
	for strings.Contains(key, "--") {
		key = strings.ReplaceAll(key, "--", "-")
	}
	return clip(key, 60)
}

// cycleHypothesis is one cycle's mechanism and technique, read from its
// stored summary. Cycles written before the technique dimension existed have
// no technique and key on the mechanism alone.
func cycleHypothesis(cycle Cycle) (mechanism, technique string) {
	var summary cycleSummary
	if json.Unmarshal([]byte(cycle.Summary), &summary) != nil {
		return "", ""
	}
	mechanism = normalizeMechanismKey(summary.Mechanism)
	if mechanism == "" {
		return "", ""
	}
	return mechanism, normalizeTechnique(summary.Technique)
}

// attemptRun returns the detection attempts of one hypothesis in the recent
// window, oldest first. A verified, EDR-blocked, or static-only cycle is a
// detection result and spends the budget. Offline and unverified cycles are
// execution repairs: they neither consume the budget nor demonstrate progress.
// Interleaved cycles of other hypotheses are ignored, so alternating between
// two exhausted hypotheses cannot reset either budget.
func (e *evolver) attemptRun(mechanism, technique string) []Cycle {
	key := progressKey(mechanism, technique)
	if key == "" {
		return nil
	}
	cycles := e.recentCycles(maxProgressWindow)
	run := make([]Cycle, 0, len(cycles))
	for _, cycle := range cycles {
		if cycle.Execution != executionVerified && cycle.Execution != executionBlocked && cycle.Execution != executionStatic {
			continue
		}
		cycleMechanism, cycleTechnique := cycleHypothesis(cycle)
		if cycleMechanism == "" || progressKey(cycleMechanism, cycleTechnique) != key {
			continue
		}
		run = append(run, cycle)
	}
	return run
}

// attemptMechanismRun is attemptRun without the technique dimension: it
// counts every detection attempt of one mechanism, so relabelling a failure
// as a new technique cannot buy an unbounded budget.
func (e *evolver) attemptMechanismRun(mechanism string) []Cycle {
	mechanism = normalizeMechanismKey(mechanism)
	if mechanism == "" {
		return nil
	}
	cycles := e.recentCycles(maxProgressWindow)
	run := make([]Cycle, 0, len(cycles))
	for _, cycle := range cycles {
		if cycle.Execution != executionVerified && cycle.Execution != executionBlocked && cycle.Execution != executionStatic {
			continue
		}
		cycleMechanism, _ := cycleHypothesis(cycle)
		if cycleMechanism != mechanism {
			continue
		}
		run = append(run, cycle)
	}
	return run
}

// attemptsSinceProgress counts the detection attempts of a run after its
// last measurable improvement. A run with no improvement counts every cycle.
func attemptsSinceProgress(run []Cycle) int {
	for i := len(run) - 1; i > 0; i-- {
		if progressBetween(run[i-1], run[i]) {
			return len(run) - i
		}
	}
	return len(run)
}

// progressBetween reports whether a detection run made measurable progress: it
// cleared a verdict, lowered the endpoint score or detection severity, reduced
// the comparable finding set, or closed an analyzer coverage gap that made the
// earlier cycle incomparable.
func progressBetween(first, last Cycle) bool {
	var firstSummary, lastSummary cycleSummary
	if json.Unmarshal([]byte(first.Summary), &firstSummary) != nil ||
		json.Unmarshal([]byte(last.Summary), &lastSummary) != nil {
		return false
	}
	if !coverageComplete(lastSummary) {
		// An incomplete last cycle has no comparable result.
		return false
	}
	if !coverageComplete(firstSummary) {
		// Closing the gap that made the earlier cycle incomparable is itself
		// progress.
		return true
	}
	if first.Execution == executionBlocked || last.Execution == executionBlocked {
		// A blocked cycle's result is the endpoint verdict, so a lower ML score
		// is progress and a cleared verdict is progress. Static counts alone
		// are not progress while the endpoint still blocks the file.
		if first.Execution == executionVerified && firstSummary.MLScore <= 0 &&
			last.Execution == executionBlocked && lastSummary.MLScore > 0 {
			return false
		}
		if last.Execution == executionVerified && lastSummary.MLScore <= 0 {
			return true
		}
		if firstSummary.MLScore > 0 && lastSummary.MLScore > 0 {
			return lastSummary.MLScore < firstSummary.MLScore-edrScoreEpsilon
		}
	}
	return findingsImproved(cycleFindingCounts(&first), cycleFindingCounts(&last))
}

// predictionStreak returns the detection attempts of one hypothesis whose
// prediction was graded and not observed, after the last observed prediction.
// "unclear" is not evidence against the hypothesis, and an unverified cycle
// cannot grade a prediction at all.
func (e *evolver) predictionStreak(mechanism, technique string) []Cycle {
	run := e.attemptRun(mechanism, technique)
	graded := make([]Cycle, 0, len(run))
	for _, cycle := range run {
		var summary cycleSummary
		if json.Unmarshal([]byte(cycle.Summary), &summary) != nil {
			continue
		}
		switch summary.PredictionResult {
		case predictionMatched:
			graded = graded[:0]
		case predictionNotObserved:
			graded = append(graded, cycle)
		}
	}
	return graded
}

func (e *evolver) recentCycles(limit int) []Cycle {
	all := make([]Cycle, 0, len(e.priorCycles)+len(e.cycles))
	all = append(all, e.priorCycles...)
	all = append(all, e.cycles...)
	if limit > 0 && len(all) > limit {
		all = all[len(all)-limit:]
	}
	return all
}

// lastProducer reports the shellcode producer of the most recent cycle. It
// distinguishes a source edit inside the current producer from an actual
// producer swap.
func (e *evolver) lastProducer() string {
	cycles := e.recentCycles(1)
	if len(cycles) == 0 {
		return ""
	}
	var summary cycleSummary
	if json.Unmarshal([]byte(cycles[0].Summary), &summary) != nil {
		return ""
	}
	return strings.TrimSpace(summary.Producer)
}

func (e *evolver) pendingEditLines(limit int) []string {
	if len(e.pendingEdits) == 0 {
		return nil
	}
	lines := make([]string, 0, min(limit, len(e.pendingEdits)))
	for _, edit := range e.pendingEdits {
		path := edit.File
		if edit.Module != "" {
			path = edit.Module + "/" + edit.File
		}
		reason := strings.TrimSpace(sanitizeLine(edit.Reason))
		label := "pending source edit"
		if editKind(edit.Kind) == EditKindRestore || strings.HasPrefix(strings.ToLower(reason), "revert to payload") {
			label = "pending revert"
		}
		line := fmt.Sprintf("%s: %s", label, path)
		if reason != "" {
			line += " — " + reason
		}
		line += "; no cycle recorded"
		lines = append(lines, clipUTF8(line, 300))
		if len(lines) >= limit {
			break
		}
	}
	return lines
}

// computeSourceTreeHash hashes the editable source and dependency roots. It
// records the state that produced a payload without storing the tree itself.
func (e *evolver) computeSourceTreeHash() string {
	if e.roots == nil {
		return ""
	}
	names := append([]string(nil), e.roots.names...)
	sort.Strings(names)
	h := sha256.New()
	wrote := false
	for _, name := range names {
		root, ok := e.roots.roots[name]
		if !ok {
			continue
		}
		_ = walkSourceFiles(root.Dir, func(rel, path string) error {
			data, err := os.ReadFile(path)
			if err != nil {
				return nil
			}
			fmt.Fprintf(h, "%s/%s\x00", name, rel)
			_, _ = h.Write(data)
			_, _ = h.Write([]byte{0})
			wrote = true
			return nil
		})
	}
	if !wrote {
		return ""
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// designKey identifies the payload design independently of the shellcode.
// Shellcode rotation is required by TOFU, so it is deliberately excluded; a
// cycle must change source, build options, producer options, producer, agent
// type, or agent tags to be a new hypothesis.
func designKey(sourceHash string, buildOpts, producerOpts map[string]string, producer, agentType string, agentTags []string) string {
	payload, err := json.Marshal(struct {
		SourceTreeHash  string            `json:"source_tree_hash"`
		BuildOptions    map[string]string `json:"build_options"`
		ProducerOptions map[string]string `json:"producer_options"`
		Producer        string            `json:"producer"`
		AgentType       string            `json:"agent_type"`
		AgentTags       []string          `json:"agent_tags"`
	}{
		SourceTreeHash:  sourceHash,
		BuildOptions:    canonicalStringMap(buildOpts),
		ProducerOptions: canonicalStringMap(producerOpts),
		Producer:        strings.ToLower(strings.TrimSpace(producer)),
		AgentType:       strings.ToLower(strings.TrimSpace(agentType)),
		AgentTags:       agentTags,
	})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(payload)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// cloneAgentTags preserves the nil-versus-empty distinction: nil means derive
// the tag set from the operator transport, while an empty non-nil slice means
// build the slim agent.
func cloneAgentTags(tags []string) []string {
	if tags == nil {
		return nil
	}
	return append([]string{}, tags...)
}

// summaryAgentTags returns the tag set recorded with a cycle. A nil pointer is
// an older summary that predates tag tracking; nil tags in a new summary mean
// the derived set.
func summaryAgentTags(summary cycleSummary) []string {
	if summary.AgentTags == nil {
		return nil
	}
	return cloneAgentTags(*summary.AgentTags)
}

func canonicalStringMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}

func (e *evolver) designKey() string {
	return designKey(e.computeSourceTreeHash(), e.buildOptionsSnapshot(),
		e.activeProducerOptions(), e.activeProducer, e.cfg.AgentType, e.cfg.AgentTags)
}

// walkSourceFiles visits source-like regular files under dir. The source hash
// and the git recorder share this filter, so the committed tree and the
// no-op guard always describe the same files.
func walkSourceFiles(dir string, visit func(rel, path string) error) error {
	return filepath.WalkDir(dir, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return nil
		}
		if entry.IsDir() {
			if rel != "." && skipSourceDir(entry.Name()) {
				return fs.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() || !sourceTreeFile(entry.Name()) {
			return nil
		}
		info, err := entry.Info()
		if err != nil || info.Size() > 2<<20 {
			return nil
		}
		return visit(filepath.ToSlash(rel), path)
	})
}

func skipSourceDir(name string) bool {
	switch strings.ToLower(name) {
	case ".git", ".hg", ".svn", "node_modules", "vendor", "__pycache__", ".cache",
		"build", "dist", "out", "target", "bin", "obj":
		return true
	}
	return false
}

func sourceTreeFile(name string) bool {
	switch strings.ToLower(name) {
	case "makefile", "dockerfile", "vagrantfile", "cmakelists.txt":
		return true
	}
	switch strings.ToLower(filepath.Ext(name)) {
	case ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hxx", ".inl", ".inc",
		".go", ".s", ".asm", ".sh", ".py", ".cs", ".java", ".json", ".md",
		".txt", ".mk", ".cmake", ".ld", ".def", ".rc", ".bat", ".ps1",
		".yml", ".yaml", ".toml", ".mod", ".sum":
		return true
	}
	return false
}

func logicalAttempt(base, loopID string) int {
	if loopID == base {
		return 1
	}
	prefix := base + "-r"
	if !strings.HasPrefix(loopID, prefix) {
		return 1
	}
	value, err := strconv.Atoi(strings.TrimPrefix(loopID, prefix))
	if err != nil || value < 1 {
		return 1
	}
	return value
}

func attemptLabel(attempt int) string {
	if attempt <= 1 {
		return "base"
	}
	return fmt.Sprintf("r%d", attempt)
}

func lastGoodRef(cycle *Cycle) string {
	if cycle == nil {
		return "none"
	}
	if cycle.PayloadKey != "" {
		return cycle.PayloadKey
	}
	return shortSHA(cycle.RunID)
}

func uniqueLoopIDs(cycles []Cycle) []string {
	seen := make(map[string]bool, len(cycles))
	var out []string
	for _, cycle := range cycles {
		if cycle.LoopID == "" || seen[cycle.LoopID] {
			continue
		}
		seen[cycle.LoopID] = true
		out = append(out, cycle.LoopID)
	}
	return out
}

// CyclesForLogicalLoop returns cycles from attempts before current, ordered by
// when they ran. Attempts are derived from the loop ID suffix, so older
// databases need no schema change.
func (t *TelemetryDB) CyclesForLogicalLoop(ctx context.Context, base, current string, currentAttempt int) ([]Cycle, error) {
	if strings.TrimSpace(base) == "" {
		return nil, nil
	}
	pattern := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(base) + "-r%"
	rows, err := t.db.QueryContext(ctx, `SELECT `+cycleColumns+` `+cycleFrom+
		` WHERE (c.loop_id = ? OR c.loop_id LIKE ? ESCAPE '\') AND c.loop_id <> ?
		ORDER BY c.created_at, c.id`, base, pattern, current)
	if err != nil {
		return nil, fmt.Errorf("read logical loop cycles: %w", err)
	}
	cycles, err := scanCycleRows(rows)
	if err != nil {
		return nil, err
	}
	if currentAttempt <= 1 {
		return cycles, nil
	}
	out := cycles[:0]
	for _, cycle := range cycles {
		if logicalAttempt(base, cycle.LoopID) < currentAttempt {
			out = append(out, cycle)
		}
	}
	return out, nil
}

// LastAnswerForLoops returns the newest persisted answer among prior attempts.
func (t *TelemetryDB) LastAnswerForLoops(ctx context.Context, loopIDs []string) (map[string]any, error) {
	if len(loopIDs) == 0 {
		return nil, nil
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(loopIDs)), ",")
	args := make([]any, len(loopIDs))
	for i, id := range loopIDs {
		args[i] = id
	}
	var raw string
	err := t.db.QueryRowContext(ctx,
		`SELECT answer FROM loop_results WHERE loop_id IN (`+placeholders+`) ORDER BY created_at DESC LIMIT 1`,
		args...).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read prior attempt answer: %w", err)
	}
	var answer map[string]any
	if err := json.Unmarshal([]byte(raw), &answer); err != nil {
		return nil, fmt.Errorf("decode prior attempt answer: %w", err)
	}
	return answer, nil
}

// UncycledEdits returns edits that were made after the last recorded cycle.
func (t *TelemetryDB) UncycledEdits(ctx context.Context, loopID string) ([]EditRecord, error) {
	rows, err := t.db.QueryContext(ctx, `SELECT `+editColumns+`
		FROM loop_edits WHERE loop_id = ? AND next_payload_id IS NULL AND kind = ?
		ORDER BY id DESC LIMIT 8`, loopID, EditKindModel)
	if err != nil {
		return nil, fmt.Errorf("read pending edits: %w", err)
	}
	return scanEdits(rows)
}

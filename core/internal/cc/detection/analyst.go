package detection

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/hook"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
)

const (
	defaultAnalystTurns = 12
	maxAnalystTokens    = 4096
	maxAnalystPrompt    = 48 << 10
	maxAnalystReadLines = 400
	maxAnalystHits      = 40
)

// AnalystConfig configures the norma-based feedback analyst.
type AnalystConfig struct {
	Provider   llm.Provider
	Model      string
	WorkingDir string
	MaxTurns   int
	Telemetry  *TelemetryDB
	Logger     func(string)
}

// Analyst reviews detection feedback with a read-only norma agent and returns
// concrete source edit proposals. The agent never writes: the module owner
// applies the edits after review.
type Analyst struct {
	provider   llm.Provider
	model      string
	workingDir string
	maxTurns   int
	telemetry  *TelemetryDB
	tools      []tool.CoreTool
	hooks      *hook.Registry
	logf       func(string)
}

var analystSourcePath = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,240}$`)

// NewAnalyst builds the read-only agent session components.
func NewAnalyst(cfg AnalystConfig) (*Analyst, error) {
	if cfg.Provider == nil {
		return nil, fmt.Errorf("analyst provider is required")
	}
	dir := strings.TrimSpace(cfg.WorkingDir)
	if dir == "" {
		return nil, fmt.Errorf("analyst working directory is required")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve analyst directory: %w", err)
	}
	info, err := os.Stat(abs)
	if err != nil {
		return nil, fmt.Errorf("analyst directory: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("analyst directory is not a directory")
	}
	logf := cfg.Logger
	if logf == nil {
		logf = func(string) {}
	}
	maxTurns := cfg.MaxTurns
	if maxTurns <= 0 {
		maxTurns = defaultAnalystTurns
	}
	analyst := &Analyst{
		provider:   cfg.Provider,
		model:      cfg.Model,
		workingDir: abs,
		maxTurns:   maxTurns,
		telemetry:  cfg.Telemetry,
		logf:       logf,
	}
	analyst.tools = []tool.CoreTool{
		analystListTool(abs),
		analystReadTool(abs),
		analystSearchTool(abs),
	}
	if cfg.Telemetry != nil {
		analyst.tools = append(analyst.tools, analystTelemetryTool(cfg.Telemetry))
	}
	analyst.hooks = hook.NewRegistry().On(hook.PreToolUse, func(_ context.Context, event hook.Event) hook.Result {
		switch event.ToolName {
		case "SourceList", "SourceRead", "SourceSearch", "TelemetryQuery":
			return hook.Result{}
		}
		return hook.Result{Decision: "block", Message: "only the read-only source and telemetry tools are available"}
	})
	return analyst, nil
}

// ConfiguredAnalyst builds the analyst from environment variables. It returns
// (nil, nil) when no model is configured, so detection feedback still works
// without an LLM.
func ConfiguredAnalyst(workingDir string, telemetry *TelemetryDB, logf func(string)) (*Analyst, error) {
	llmProvider, model, err := configuredProvider()
	if err != nil {
		return nil, err
	}
	if llmProvider == nil {
		return nil, nil
	}
	return NewAnalyst(AnalystConfig{
		Provider:   llmProvider,
		Model:      model,
		WorkingDir: workingDir,
		Telemetry:  telemetry,
		Logger:     logf,
	})
}

// configuredProvider builds the model backend from the detection environment.
// A missing model or credential returns (nil, "", nil).
func configuredProvider() (llm.Provider, string, error) {
	provider := strings.ToLower(strings.TrimSpace(os.Getenv("EMP3R0R_DETECTION_PROVIDER")))
	if provider == "" {
		provider = "anthropic"
	}
	model := strings.TrimSpace(os.Getenv("EMP3R0R_DETECTION_MODEL"))
	switch provider {
	case "anthropic":
		if model == "" {
			model = strings.TrimSpace(os.Getenv("ANTHROPIC_MODEL"))
		}
		if model == "" || os.Getenv("ANTHROPIC_API_KEY") == "" {
			return nil, "", nil
		}
	case "openai", "openai-responses":
		if model == "" {
			model = strings.TrimSpace(os.Getenv("OPENAI_MODEL"))
		}
		if model == "" || os.Getenv("OPENAI_API_KEY") == "" {
			return nil, "", nil
		}
	default:
		return nil, "", fmt.Errorf("unknown EMP3R0R_DETECTION_PROVIDER %q", provider)
	}
	format := llm.FormatAnthropic
	switch provider {
	case "openai":
		format = llm.FormatOpenAI
	case "openai-responses":
		format = llm.FormatOpenAIResponses
	}
	llmProvider, err := llm.NewProvider(llm.Config{
		Format:          format,
		BaseURL:         strings.TrimSpace(os.Getenv("EMP3R0R_DETECTION_BASE_URL")),
		Model:           model,
		ThinkingType:    strings.TrimSpace(os.Getenv("EMP3R0R_DETECTION_THINKING")),
		ReasoningEffort: strings.TrimSpace(os.Getenv("EMP3R0R_DETECTION_REASONING_EFFORT")),
	})
	if err != nil {
		return nil, "", fmt.Errorf("analyst provider: %w", err)
	}
	return llmProvider, model, nil
}

// ModelConfigured reports whether the environment has a usable detection
// provider and credential. It performs no network request.
func ModelConfigured() bool {
	provider, _, err := configuredProvider()
	return err == nil && provider != nil
}

// Model returns the configured model name.
func (a *Analyst) Model() string { return a.model }

// Analyze turns feedback into source edit proposals. It streams the agent loop
// and returns the final JSON answer.
func (a *Analyst) Analyze(ctx context.Context, feedback Feedback) (json.RawMessage, error) {
	prompt, err := analystPrompt(feedback)
	if err != nil {
		return nil, err
	}
	text, err := agentcore.Run(ctx, agentcore.Options{
		Provider:               a.provider,
		SystemPrompt:           []string{analystSystemPrompt},
		Tools:                  a.tools,
		PermissionMode:         permission.ModePlan,
		Hooks:                  a.hooks,
		WorkingDir:             a.workingDir,
		MaxTurns:               a.maxTurns,
		MaxTokens:              maxAnalystTokens,
		DisableBackgroundTasks: true,
		OnWarn:                 a.logf,
	}, prompt)
	if err != nil {
		return nil, fmt.Errorf("analyst run: %w", err)
	}
	analysis, err := parseAnalystAnswer(text)
	if err != nil {
		return nil, err
	}
	analysis["model"] = a.model
	out, err := json.Marshal(analysis)
	if err != nil {
		return nil, fmt.Errorf("encode analyst answer: %w", err)
	}
	if len(out) > maxAnalystPrompt {
		return trimRaw(out), nil
	}
	return out, nil
}

const analystSystemPrompt = `You are a detection-engineering reviewer for payload module source.

Input is a JSON detection feedback report: sandbox scanners, EDR alerts, and the
module source locations each indicator maps to. Your job is to propose minimal,
concrete module source edits that remove the detected indicators without
breaking the build contract or the module's behavior.

Rules:
- Inspect source with the read-only tools before proposing an edit.
- Never propose a change that adds project, module, technique, or author names to
  shipped artifacts.
- Prefer deriving literals at runtime, splitting signatures, or removing a
  behavior the scanner keys on over deleting functionality.
- Keep the module's flags, config.json schema, and build entrypoint unchanged.
- If a feedback report carries telemetry, run TelemetryQuery before proposing
  an edit. Use the findings table for the deterministic result, then the events
  table for evidence. Events carry actor_pid, target_pid, operation, process,
  target_image, path, image, protection, status, proto, endpoints, stack,
  category, signal, and payload_role. Categories include memory (ETW-TI), hook,
  and module. Filter with trace_pk, ignore signal='noise'/'baseline' unless
  corroborating another finding, and use json_extract(attrs,'$.field') for raw
  ETW fields. Only one SELECT or WITH statement is allowed.
- If an indicator has no source match, say so; it may come from a dependency or
  a build input.
- Answer with one JSON object and nothing else:
  {"summary":"one paragraph","edits":[{"file":"relative/path","line":123,"reason":"why","change":"what to change"}]}
- Omit edits you cannot ground in source you read.`

func analystPrompt(feedback Feedback) (string, error) {
	data, err := json.MarshalIndent(feedback, "", "  ")
	if err != nil {
		return "", fmt.Errorf("encode feedback: %w", err)
	}
	if len(data) > maxAnalystPrompt {
		feedback.Findings = feedback.Findings[:min(24, len(feedback.Findings))]
		feedback.SourceEdits = feedback.SourceEdits[:min(24, len(feedback.SourceEdits))]
		feedback.Notes = append(feedback.Notes, "feedback was trimmed before the analyst review")
		data, err = json.MarshalIndent(feedback, "", "  ")
		if err != nil {
			return "", fmt.Errorf("encode trimmed feedback: %w", err)
		}
	}
	return "Detection feedback:\n```json\n" + string(data) + "\n```\nPropose source edits as instructed.", nil
}

func parseAnalystAnswer(text string) (map[string]any, error) {
	text = strings.TrimSpace(text)
	start := strings.Index(text, "{")
	end := strings.LastIndex(text, "}")
	if start < 0 || end <= start {
		return nil, fmt.Errorf("analyst answer is not a JSON object")
	}
	var answer map[string]any
	if err := json.Unmarshal([]byte(text[start:end+1]), &answer); err != nil {
		return nil, fmt.Errorf("decode analyst answer: %w", err)
	}
	if _, ok := answer["summary"]; !ok {
		answer["summary"] = text
	}
	if _, ok := answer["edits"]; !ok {
		answer["edits"] = []any{}
	}
	return answer, nil
}

// --- read-only source tools ------------------------------------------------

var analystSchemaPath = map[string]any{
	"type":        "string",
	"description": "Path relative to the module source root.",
}

func analystListTool(root string) tool.CoreTool {
	return moduleListTool(newSingleRoot(root))
}

func analystReadTool(root string) tool.CoreTool {
	return moduleReadTool(newSingleRoot(root), nil)
}

func analystSearchTool(root string) tool.CoreTool {
	return moduleSearchTool(newSingleRoot(root))
}

func analystPath(root, supplied string) (string, error) {
	supplied = strings.TrimSpace(supplied)
	if supplied == "" || !analystSourcePath.MatchString(supplied) {
		return "", fmt.Errorf("invalid source path")
	}
	rootReal, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", fmt.Errorf("resolve module directory: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(filepath.Join(rootReal, filepath.FromSlash(supplied)))
	if err != nil {
		return "", fmt.Errorf("resolve source path: %w", err)
	}
	rel, err := filepath.Rel(rootReal, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("source path escapes the module directory")
	}
	return resolved, nil
}

func clipUTF8(text string, limit int) string {
	if limit <= 0 || len(text) <= limit {
		return text
	}
	text = text[:limit]
	for !utf8.ValidString(text) && len(text) > 0 {
		text = text[:len(text)-1]
	}
	return text
}

const telemetrySchemaHint = `Tables:
payloads(id, payload_key, sha256, module, label, artifact_path, table_name,
  parent_id, created_at) — one row per build; table_name is a view containing
  that payload's events only.
traces(id, payload_id, run_id, external_id, module, artifact_sha256, source,
  captured_at, path, meta JSON, payload_pid, payload_image, attribution,
  coverage JSON, event_count, findings_count)
events(id, payload_id, trace_pk, event_key, ts_ns, type, source, event,
  provider, event_id, pid, tid, actor_pid, target_pid, target_tid, parent_pid,
  operation, process, target_image, path, image, address, size, protection,
  access, status, command, proto, src_addr, src_port, dst_addr, dst_port, bytes,
  stack, category, severity, signal, payload_role, attrs JSON)
findings(id, trace_pk, payload_id, stage, tool, severity, rule, indicator,
  detail, signal, created_at)
loop_cycles(loop_id, iteration, payload_id, run_id, score, level, findings,
  verdicts, trace_id, executed, execution, agent_online, network_events,
  summary JSON), loop_feedback(loop_id, iteration,
  payload_id, run_id, body JSON), loop_results(loop_id, answer JSON),
  loop_builds(loop_id, iteration, payload_id,
  artifact, sha256, log), loop_edits(loop_id, iteration, payload_id,
  next_payload_id, file, old, new, reason, kind, reverted)
loop_rounds(loop_id, round, plan, decision, champion_before, champion_after,
  champion_candidate, verdict, note, mechanism, sigma, band, created_at)
loop_candidates(id, loop_id, name, round, base_commit, trait_names JSON,
  trait_ids JSON, composition_commits JSON, tree_sha, build_options JSON,
  producer_options JSON, agent_uuid, agent_type, shellcode_sha, pack_key,
  design_key, state, verdict, reason, updated_at)
loop_evaluations(id, candidate_id, replicate, artifact_sha256, trace_pk,
  ml_model, ml_score, ml_threshold, blocked, execution, detection_high,
  verified, findings JSON, coverage JSON, created_at)
loop_traits(id, loop_id, name, kind, module, files JSON, effect_class, status,
  note, round, base_commit, commit_sha, branch, updated_at)
loop_champion(loop_id, commit_sha, candidate_id, traits JSON, carry JSON,
  measured, score, score_model, detection_high, findings JSON, execution,
  build_options JSON, producer_options JSON, updated_at)
Views:
cycle_history(loop_id, iteration, payload_id, payload_key, run_id, score,
  level, findings, verdicts, trace_id, executed, execution, agent_online,
  network_events, summary JSON, created_at) — includes legacy loop_cycles rows
  and round loop_evaluations joined to loop_candidates, keyed by payload.
payload_view(payload_id, payload_key, sha256, module, label, artifact_path,
  table_name, parent_id, created_at, trace_id, trace_run_id, trace_attribution)
Query cycle_history instead of joining loop_cycles or loop_evaluations by hand;
the round tables above are authoritative for modern round loops.
payload_view for stable payload_id, payload_key, and trace_id names.
Categories: process, image, module, file, network, audit, thread, defender,
query, hook, memory (ETW-TI), other.
payload_role: payload, payload-child, payload-target, payload-scan, ambient, unknown.
signal: signal, verdict, scan, info, unattributed, baseline, noise.
Use trace_pk to scope one trace, or query payloads.table_name for one payload.
Use findings for the deterministic result and events for evidence; ignore
signal='noise' and signal='baseline' unless corroborating another finding.
signal='unattributed' means payload attribution failed but the operation is
high-value; treat it as evidence and inspect the ETW-TI operation, protection,
and size.
execution=verified means the generated agent checked in; offline means the
payload never executed and its score must not be compared with an executing
cycle; unverified means verification was not configured.
json_extract(attrs,'$.field') reads raw ETW fields that have no column.`

func analystTelemetryTool(db *TelemetryDB) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: toolTelemetryQuery,
		Description: "Run one read-only SQL SELECT against the detection telemetry database. " +
			telemetrySchemaHint + `
Examples:
  SELECT id, rule, indicator, severity, signal FROM findings WHERE trace_pk=7 ORDER BY severity LIMIT 60
  SELECT ts_ns, event, operation, protection, size, pid FROM events WHERE trace_pk=7 AND category='memory' ORDER BY ts_ns LIMIT 100
  SELECT * FROM cycle_history WHERE loop_id='loop-id' ORDER BY iteration
  SELECT c.id, c.name, c.trait_names, c.verdict, e.ml_score, e.execution
    FROM loop_candidates c JOIN loop_evaluations e ON e.candidate_id=c.id
    WHERE c.loop_id='loop-id' AND c.round=1 ORDER BY c.id, e.replicate
  SELECT * FROM payload_view ORDER BY payload_id DESC LIMIT 5`,
		Prompt: "Query the sandbox telemetry database.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"sql":   map[string]any{"type": "string", "description": "One SELECT or WITH statement."},
				"limit": map[string]any{"type": "integer", "description": "Maximum rows, at most 500."},
			},
			"required": []string{"sql"},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var args struct {
				SQL   string `json:"sql"`
				Limit int    `json:"limit"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return tool.Errorf("invalid arguments"), nil
			}
			queryCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			result, err := db.Query(queryCtx, args.SQL, args.Limit)
			if err != nil {
				return tool.Errorf(db.explainQueryError(queryCtx, args.SQL, err)), nil
			}
			data, err := json.Marshal(result)
			if err != nil {
				return tool.Errorf("encode query result"), nil
			}
			return tool.Text(string(data)), nil
		},
	})
}

var queryTableRef = regexp.MustCompile(`(?i)\b(?:from|join)\s+([a-z_][a-z0-9_]*)`)

// explainQueryError turns a failed query into a correction the model can act
// on. The schema hint lists every table, but a model still guesses column
// names; returning the actual columns ends the guess-and-retry loop.
func (t *TelemetryDB) explainQueryError(ctx context.Context, statement string, err error) string {
	msg := err.Error()
	var b strings.Builder
	b.WriteString(msg)
	switch {
	case strings.Contains(msg, "sql is required"):
		b.WriteString("\nHint: pass one SELECT or WITH statement. Use findings for the deterministic result, events for raw evidence, and cycle_history/payload_view for history.")
	case strings.Contains(msg, "no such column"):
		seen := map[string]bool{}
		for _, table := range queryTableRef.FindAllStringSubmatch(statement, -1) {
			name := strings.ToLower(table[1])
			if seen[name] || !sourceRootName.MatchString(name) {
				continue
			}
			seen[name] = true
			if columns := t.tableColumns(ctx, name); len(columns) > 0 {
				fmt.Fprintf(&b, "\n%s columns: %s", name, strings.Join(columns, ", "))
			}
		}
		b.WriteString("\nHint: findings has no attrs or source column; events has no tool column; payloads uses id, not payload_id; executed, execution, and agent_online are loop_cycles columns, not traces.")
	case strings.Contains(msg, "no such table"):
		if tables := t.tableNames(ctx); len(tables) > 0 {
			fmt.Fprintf(&b, "\nTables and views: %s", strings.Join(tables, ", "))
		}
	case strings.Contains(msg, "only one SQL statement"), strings.Contains(msg, "is not allowed"),
		strings.Contains(msg, "only SELECT"):
		b.WriteString("\nHint: use exactly one SELECT or WITH statement; no PRAGMA, temp tables, or multiple statements.")
	}
	return clipUTF8(b.String(), 4000)
}

func (t *TelemetryDB) tableColumns(ctx context.Context, table string) []string {
	if t == nil || t.ro == nil || !sourceRootName.MatchString(table) {
		return nil
	}
	rows, err := t.ro.QueryContext(ctx, "PRAGMA table_info("+table+")")
	if err != nil {
		return nil
	}
	defer rows.Close()
	var columns []string
	for rows.Next() {
		var cid int
		var name, typ string
		var notNull, pk int
		var defaultValue any
		if err := rows.Scan(&cid, &name, &typ, &notNull, &defaultValue, &pk); err != nil {
			return columns
		}
		columns = append(columns, name)
	}
	return columns
}

func (t *TelemetryDB) tableNames(ctx context.Context) []string {
	if t == nil || t.ro == nil {
		return nil
	}
	rows, err := t.ro.QueryContext(ctx, `SELECT name FROM sqlite_master
		WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%' ORDER BY name LIMIT 40`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return names
		}
		names = append(names, name)
	}
	return names
}

package report

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/hook"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/sourcetree"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/telemetry"
)

const (
	defaultAnalystTurns = 12
	maxAnalystTokens    = 4096
	maxAnalystPrompt    = 48 << 10
)

// AnalystConfig configures the norma-based feedback analyst.
type AnalystConfig struct {
	Provider   llm.Provider
	Model      string
	WorkingDir string
	MaxTurns   int
	Telemetry  *telemetry.TelemetryDB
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
	telemetry  *telemetry.TelemetryDB
	tools      []tool.CoreTool
	hooks      *hook.Registry
	logf       func(string)
}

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
		analyst.tools = append(analyst.tools, telemetry.QueryTool(cfg.Telemetry))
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
func ConfiguredAnalyst(workingDir string, telemetry *telemetry.TelemetryDB, logf func(string)) (*Analyst, error) {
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

// ConfiguredProvider builds the model backend from the detection environment.
func ConfiguredProvider() (llm.Provider, string, error) { return configuredProvider() }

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
func (a *Analyst) Analyze(ctx context.Context, feedback analysis.Feedback) (json.RawMessage, error) {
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
		return evolvecore.TrimRaw(out), nil
	}
	return out, nil
}

const analystSystemPrompt = `You are a detection-engineering reviewer for payload module source.

Input is a JSON detection feedback report: sandbox scanners, EDR alerts, and the
module source locations each indicator maps to. Your job is to propose minimal,
concrete module source edits that remove the detected indicators without
breaking the build contract or the module's behavior.

Rules:
- Inspect source with the read-only tools before proposing an edit: call SourceList or SourceSearch to get exact absolute paths inside the module directory, then pass those exact absolute paths to SourceRead.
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

func analystPrompt(feedback analysis.Feedback) (string, error) {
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

func analystListTool(root string) tool.CoreTool {
	return sourcetree.ModuleListTool(sourcetree.NewSingleRoot(root))
}

func analystReadTool(root string) tool.CoreTool {
	return sourcetree.ModuleReadTool(sourcetree.NewSingleRoot(root), nil)
}

func analystSearchTool(root string) tool.CoreTool {
	return sourcetree.ModuleSearchTool(sourcetree.NewSingleRoot(root))
}

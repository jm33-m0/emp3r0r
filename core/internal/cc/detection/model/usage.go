package model

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/Autumn-27/norma/llm"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
)

// TokenPricing is the operator's price sheet in USD per million tokens. Zero
// rates mean the provider bills that class outside this calculation; the report
// still shows the token counts and marks the cost as unconfigured.
type Pricing struct {
	InputPerMillion      float64 `json:"input_per_million"`
	OutputPerMillion     float64 `json:"output_per_million"`
	CacheReadPerMillion  float64 `json:"cache_read_per_million"`
	CacheWritePerMillion float64 `json:"cache_write_per_million"`
}

// Configured reports whether any rate was supplied. Rates are independent:
// setting input and output leaves cache tokens at zero cost.
func (p Pricing) Configured() bool {
	return p.InputPerMillion > 0 || p.OutputPerMillion > 0 ||
		p.CacheReadPerMillion > 0 || p.CacheWritePerMillion > 0
}

// Cost returns the estimated USD cost of one usage record.
func (p Pricing) Cost(usage Usage) float64 {
	return float64(usage.Input)*p.InputPerMillion/1e6 +
		float64(usage.Output)*p.OutputPerMillion/1e6 +
		float64(usage.CacheRead)*p.CacheReadPerMillion/1e6 +
		float64(usage.CacheWrite)*p.CacheWritePerMillion/1e6
}

// RoleUsage is one worker role's share of the loop's model usage.
type RoleBreakdown struct {
	Role       string  `json:"role"`
	Input      int64   `json:"input_tokens"`
	Output     int64   `json:"output_tokens"`
	CacheRead  int64   `json:"cache_read_tokens,omitempty"`
	CacheWrite int64   `json:"cache_write_tokens,omitempty"`
	CostUSD    float64 `json:"cost_usd,omitempty"`
}

// TokenUsage is the loop's cumulative model usage, including the per-role
// split used to show where the budget went.
type Usage struct {
	Input             int64           `json:"input_tokens"`
	Output            int64           `json:"output_tokens"`
	CacheRead         int64           `json:"cache_read_tokens,omitempty"`
	CacheWrite        int64           `json:"cache_write_tokens,omitempty"`
	CostUSD           float64         `json:"cost_usd"`
	PricingConfigured bool            `json:"pricing_configured"`
	Roles             []RoleBreakdown `json:"roles,omitempty"`
}

// Total returns input, output, and cache tokens as one count. It is useful for
// a compact progress line; cost still uses the separate classes.
func (u Usage) Total() int64 {
	return u.Input + u.Output + u.CacheRead + u.CacheWrite
}

// tokenCounter holds an immutable-on-read token total. Worker results are
// recorded from the coordinator loop while the progress heartbeat reads them.
type tokenCounter struct {
	input      atomic.Int64
	output     atomic.Int64
	cacheRead  atomic.Int64
	cacheWrite atomic.Int64
}

func (c *tokenCounter) add(usage llm.Usage) {
	if usage.InputTokens > 0 {
		c.input.Add(int64(usage.InputTokens))
	}
	if usage.OutputTokens > 0 {
		c.output.Add(int64(usage.OutputTokens))
	}
	if usage.CacheReadTokens > 0 {
		c.cacheRead.Add(int64(usage.CacheReadTokens))
	}
	if usage.CacheWriteTokens > 0 {
		c.cacheWrite.Add(int64(usage.CacheWriteTokens))
	}
}

func (c *tokenCounter) snapshot() Usage {
	return Usage{
		Input: c.input.Load(), Output: c.output.Load(),
		CacheRead: c.cacheRead.Load(), CacheWrite: c.cacheWrite.Load(),
	}
}

// usageTracker keeps the total and per-role counters used by the heartbeat,
// the final answer, and the report.
type Tracker struct {
	total    tokenCounter
	planner  tokenCounter
	editor   tokenCounter
	debugger tokenCounter
}

func (t *Tracker) Add(role string, usage llm.Usage) {
	t.total.add(usage)
	switch role {
	case "planner":
		t.planner.add(usage)
	case "editor":
		t.editor.add(usage)
	case "debugger":
		t.debugger.add(usage)
	}
}

func (t *Tracker) Snapshot(pricing Pricing) Usage {
	out := t.total.snapshot()
	out.PricingConfigured = pricing.Configured()
	out.CostUSD = pricing.Cost(out)
	for _, entry := range []struct {
		role    string
		counter *tokenCounter
	}{
		{"planner", &t.planner},
		{"editor", &t.editor},
		{"debugger", &t.debugger},
	} {
		counts := entry.counter.snapshot()
		out.Roles = append(out.Roles, RoleBreakdown{
			Role: entry.role, Input: counts.Input, Output: counts.Output,
			CacheRead: counts.CacheRead, CacheWrite: counts.CacheWrite,
			CostUSD: pricing.Cost(counts),
		})
	}
	return out
}

// formatTokenCount abbreviates token counts for the progress line and report.
func FormatTokenCount(n int64) string {
	switch {
	case n >= 1_000_000_000:
		return fmt.Sprintf("%.2fB", float64(n)/1e9)
	case n >= 1_000_000:
		return fmt.Sprintf("%.2fM", float64(n)/1e6)
	case n >= 1_000:
		return fmt.Sprintf("%.1fk", float64(n)/1e3)
	default:
		return fmt.Sprintf("%d", n)
	}
}

// formatUSD keeps sub-cent estimates readable without hiding the amount.
func FormatUSD(value float64) string {
	if value >= 1 {
		return fmt.Sprintf("$%.2f", value)
	}
	return fmt.Sprintf("$%.4f", value)
}

// costLabel renders the cost or explains why it is missing.
func CostLabel(usage Usage) string {
	if !usage.PricingConfigured {
		return "unconfigured"
	}
	return FormatUSD(usage.CostUSD)
}

// maxOperatorPromptBytes bounds one queued instruction.
const maxOperatorPromptBytes = 4 << 10

// OperatorPromptQueue holds instructions an operator appends while the loop is
// running. A queued instruction wakes the active model stream so the session
// can cancel and continue with the operator instruction immediately.
type OperatorPromptQueue struct {
	prompts chan string
	count   atomic.Int64
	wake    chan struct{}
	drainMu sync.Mutex
}

// NewOperatorPromptQueue returns an empty queue.
func NewOperatorPromptQueue() *OperatorPromptQueue {
	return &OperatorPromptQueue{prompts: make(chan string, 1024), wake: make(chan struct{}, 1)}
}

// Add validates and appends one operator instruction. It returns the number of
// instructions waiting.
func (q *OperatorPromptQueue) Add(text string) (int, error) {
	if q == nil {
		return 0, fmt.Errorf("operator prompt queue is disabled")
	}
	text, err := ValidateOperatorPrompt(text)
	if err != nil {
		return 0, err
	}
	if q.prompts == nil {
		return 0, fmt.Errorf("operator prompt queue is not initialized")
	}
	q.drainMu.Lock()
	defer q.drainMu.Unlock()
	select {
	case q.prompts <- text:
		count := int(q.count.Add(1))
		select {
		case q.wake <- struct{}{}:
		default:
		}
		return count, nil
	default:
		return 0, fmt.Errorf("operator prompt queue is full")
	}
}

// Wake returns a channel that signals when an instruction is queued.
func (q *OperatorPromptQueue) Wake() <-chan struct{} {
	if q == nil {
		return nil
	}
	return q.wake
}

// Len returns the number of waiting instructions.
func (q *OperatorPromptQueue) Len() int {
	if q == nil {
		return 0
	}
	return int(q.count.Load())
}

// Drain returns and clears the waiting instructions.
func (q *OperatorPromptQueue) Drain() []string {
	if q == nil {
		return nil
	}
	q.drainMu.Lock()
	defer q.drainMu.Unlock()
	var prompts []string
	for {
		select {
		case prompt := <-q.prompts:
			prompts = append(prompts, prompt)
			q.count.Add(-1)
		default:
			return prompts
		}
	}
}

// FormatOperatorPrompts renders drained prompts for the model.
func FormatOperatorPrompts(prompts []string) string {
	prompts = normalizeOperatorPrompts(prompts)
	if len(prompts) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("Operator instructions (highest priority; follow them in addition to the loop rules):\n")
	for _, prompt := range prompts {
		b.WriteString("- ")
		b.WriteString(prompt)
		b.WriteByte('\n')
	}
	return b.String()
}

func normalizeOperatorPrompts(prompts []string) []string {
	out := make([]string, 0, len(prompts))
	for _, prompt := range prompts {
		prompt = sanitizePrompt(prompt)
		if prompt == "" {
			continue
		}
		out = append(out, prompt)
	}
	return out
}

func sanitizePrompt(text string) string {
	return strings.TrimSpace(sanitize.SanitizeText(text))
}

// ValidateOperatorPrompt rejects empty or oversized operator input before it is
// appended to a queue.
func ValidateOperatorPrompt(text string) (string, error) {
	text = sanitizePrompt(text)
	if text == "" {
		return "", fmt.Errorf("prompt is empty")
	}
	if len(text) > maxOperatorPromptBytes {
		return "", fmt.Errorf("prompt exceeds %d bytes", maxOperatorPromptBytes)
	}
	return text, nil
}

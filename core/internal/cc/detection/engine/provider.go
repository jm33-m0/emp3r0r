package engine

import (
	"context"
	"fmt"
	"iter"
	"os"
	"strconv"
	"strings"
	"time"

	normaCompaction "github.com/Autumn-27/norma/compaction"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

// emptyResponseRetries is the number of times a completed response with no
// text, thinking, or tool call is re-requested. The Responses wire format has
// no empty-response retry of its own, and an empty assistant turn otherwise
// looks like a deliberate stop to the agent loop.
const emptyResponseRetries = 2

// defaultModelStreamIdleTimeout bounds a provider stream that opens but then
// emits nothing. Without an idle bound a stalled connection can sit for the
// entire worker decision window before the host notices.
const defaultModelStreamIdleTimeout = 60 * time.Second

// resilientProvider re-issues a model request when the upstream completes
// without producing any content event. It buffers the non-content preamble so
// a retry does not emit a duplicate message start.
type ResilientProvider struct {
	next        llm.Provider
	logf        func(logging.Class, string, ...any)
	IdleTimeout time.Duration
}

func NewResilientProvider(next llm.Provider, logf func(logging.Class, string, ...any)) *ResilientProvider {
	return &ResilientProvider{next: next, logf: logf, IdleTimeout: resolveStreamIdleTimeout(0)}
}

func resolveStreamIdleTimeout(override time.Duration) time.Duration {
	if override > 0 {
		return override
	}
	if raw := strings.TrimSpace(os.Getenv("EMP3R0R_DETECTION_STREAM_IDLE_TIMEOUT")); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			return d
		}
	}
	return defaultModelStreamIdleTimeout
}

func resolveContextWindow(override int) int {
	if override > 0 {
		return override
	}
	if raw := strings.TrimSpace(os.Getenv("EMP3R0R_DETECTION_CONTEXT_WINDOW")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 8192 {
			return n
		}
	}
	return workerContextWindow
}

func resolveMaxWorkerTokens(override int) int {
	if override > 0 {
		return override
	}
	if raw := strings.TrimSpace(os.Getenv("EMP3R0R_DETECTION_MAX_TOKENS")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 1024 {
			return n
		}
	}
	return maxWorkerTokens
}

type providerStreamResult struct {
	event llm.StreamEvent
	err   error
}

func (p *ResilientProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		idle := p.IdleTimeout
		if idle <= 0 {
			idle = defaultModelStreamIdleTimeout
		}
		for attempt := 0; ; attempt++ {
			var pending []llm.StreamEvent
			emitted := false
			streamCtx, cancel := context.WithCancel(ctx)
			events := make(chan providerStreamResult, 16)
			go func() {
				defer close(events)
				for event, err := range p.next.Stream(streamCtx, req) {
					select {
					case events <- providerStreamResult{event: event, err: err}:
					case <-streamCtx.Done():
						return
					}
					if err != nil {
						return
					}
				}
			}()
			timer := time.NewTimer(idle)
			done := false
			for !done {
				select {
				case result, ok := <-events:
					if !ok {
						done = true
						continue
					}
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					timer.Reset(idle)
					if result.err != nil {
						cancel()
						timer.Stop()
						if !flushEvents(yield, pending) {
							return
						}
						yield(llm.StreamEvent{}, result.err)
						return
					}
					if contentEvent(result.event) {
						if !emitted {
							if !flushEvents(yield, pending) {
								cancel()
								timer.Stop()
								return
							}
							emitted = true
						}
						if !yield(result.event, nil) {
							cancel()
							timer.Stop()
							return
						}
						continue
					}
					if emitted {
						if !yield(result.event, nil) {
							cancel()
							timer.Stop()
							return
						}
						continue
					}
					pending = append(pending, result.event)
				case <-timer.C:
					cancel()
					if !flushEvents(yield, pending) {
						return
					}
					yield(llm.StreamEvent{}, fmt.Errorf("model stream idle for %s: %w", idle, context.DeadlineExceeded))
					return
				case <-ctx.Done():
					cancel()
					timer.Stop()
					if !flushEvents(yield, pending) {
						return
					}
					yield(llm.StreamEvent{}, ctx.Err())
					return
				}
			}
			cancel()
			timer.Stop()
			if emitted {
				return
			}
			if attempt >= emptyResponseRetries {
				flushEvents(yield, pending)
				return
			}
			if p.logf != nil {
				p.logf(logging.ClassWarning, "model returned an empty response; retrying (%d/%d)", attempt+1, emptyResponseRetries)
			}
			select {
			case <-ctx.Done():
				flushEvents(yield, pending)
				return
			case <-time.After(time.Duration(attempt+1) * 250 * time.Millisecond):
			}
		}
	}
}

func (p *ResilientProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return p.next.Complete(ctx, req)
}

// contentEvent reports whether an event is part of an actual assistant turn.
// A thinking-only response counts: the model did work, so retrying would
// duplicate it; the worker's Stop hook handles a missing answer.
func contentEvent(event llm.StreamEvent) bool {
	switch event.Type {
	case llm.SETextDelta, llm.SEThinkingDelta, llm.SEThinkingSignature,
		llm.SEToolUseStart, llm.SEToolInputJSON, llm.SEToolUseSignature:
		return true
	}
	return false
}

func flushEvents(yield func(llm.StreamEvent, error) bool, events []llm.StreamEvent) bool {
	for _, event := range events {
		if !yield(event, nil) {
			return false
		}
	}
	return true
}

const (
	// workerContextWindow is the context window assumed for worker sessions.
	// It mirrors the summarizer reservation below and is the only place the
	// loop declares the window, so a model change updates both.
	workerContextWindow = 200000
	// workerKeepRecent is the number of recent messages AutoCompact preserves.
	workerKeepRecent = 8
	// workerMicroKeep is the number of recent compactable tool results kept
	// before older ones are cleared. A cleared result can be read again.
	workerMicroKeep = 5
	// clearedToolResult replaces a stale tool result body.
	clearedToolResult = "[Old tool result content cleared]"
)

// compactableDetectionTools returns the detection loop's read-only tools (plus
// GuestInspect and DebugAnalyzeDump) whose results can be cleared by
// MicroCompact and re-fetched later.
func buildCompactableDetectionTools() map[string]bool {
	out := make(map[string]bool, len(canonicalReadOnlyTools)+2)
	for _, name := range canonicalReadOnlyTools {
		out[name] = true
	}
	out[model.ToolGuestInspect] = true
	out[model.ToolDebugAnalyzeDump] = true
	return out
}

var compactableDetectionTools = buildCompactableDetectionTools()

// workerCompactor applies MicroCompact to detection tool names, then delegates
// boundary summaries to Norma's AutoCompact. Mutating tool results (edits,
// builds, cycle reports) are never cleared.
type workerCompactor struct {
	inner       harness.Compactor
	keep        int
	compactable map[string]bool
	threshold   int
}

// newWorkerCompactor builds the compactor for one worker session. AutoCompact
// still uses the worker model to summarize, so a cleared tool result does not
// remove the conversation's decisions.
func NewWorkerCompactor(provider llm.Provider, maxOutputTokens int) *workerCompactor {
	return NewWorkerCompactorFor(provider, 0, maxOutputTokens)
}

// NewWorkerCompactorFor builds a compactor using contextWindow (defaulting to
// workerContextWindow or EMP3R0R_DETECTION_CONTEXT_WINDOW) and maxOutputTokens.
func NewWorkerCompactorFor(provider llm.Provider, contextWindow, maxOutputTokens int) *workerCompactor {
	ctxWin := resolveContextWindow(contextWindow)
	cfg := normaCompaction.Config{
		ContextWindow:   ctxWin,
		MaxOutputTokens: maxOutputTokens,
		KeepRecent:      workerKeepRecent,
	}
	inner := normaCompaction.New(cfg, normaCompaction.ProviderSummarizer(provider, maxOutputTokens, false))
	reserve := maxOutputTokens
	if reserve > compactionSummaryReserve || reserve == 0 {
		reserve = compactionSummaryReserve
	}
	if reserve >= ctxWin/2 {
		reserve = ctxWin / 4
	}
	return &workerCompactor{
		inner:       inner,
		keep:        workerMicroKeep,
		compactable: compactableDetectionTools,
		threshold:   (ctxWin - reserve) * 6 / 10,
	}
}

// compactionSummaryReserve is the output space AutoCompact reserves before it
// decides the window is full (Norma caps the reservation at 20000).
const compactionSummaryReserve = 20000

// Pre clears stale detection tool results once the request reaches the same
// 60% working-window mark Norma uses for MicroCompact, then runs AutoCompact.
func (c *workerCompactor) Pre(ctx context.Context, msgs []llm.Message, lastInputTokens int) []llm.Message {
	tok := lastInputTokens
	if tok <= 0 {
		tok = normaCompaction.EstimateTokens(llm.MessagesForAPI(msgs)) * 4 / 3
	}
	if tok > c.threshold {
		if out, changed := clearStaleToolResults(msgs, c.compactable, c.keep); changed {
			// The cleared bodies invalidate lastInputTokens; let AutoCompact
			// estimate the new working set instead of trusting the stale count.
			return c.inner.Pre(ctx, out, 0)
		}
	}
	return c.inner.Pre(ctx, msgs, lastInputTokens)
}

func (c *workerCompactor) Reactive(ctx context.Context, msgs []llm.Message) ([]llm.Message, bool) {
	return c.inner.Reactive(ctx, msgs)
}

func (c *workerCompactor) IsOverflow(err error) bool { return c.inner.IsOverflow(err) }

// clearStaleToolResults replaces the bodies of all compactable tool results
// except the most recent keep, preserving every tool_use/tool_result pair. It
// never mutates the input slice or its messages.
func clearStaleToolResults(msgs []llm.Message, compactable map[string]bool, keep int) ([]llm.Message, bool) {
	if keep < 0 {
		keep = 0
	}
	var ids []string
	for _, m := range msgs {
		for _, b := range m.Content {
			if b.Type == llm.BlockToolUse && compactable[b.Name] {
				ids = append(ids, b.ID)
			}
		}
	}
	if len(ids) <= keep {
		return msgs, false
	}
	clear := make(map[string]bool, len(ids)-keep)
	for _, id := range ids[:len(ids)-keep] {
		clear[id] = true
	}
	out := append([]llm.Message(nil), msgs...)
	changed := false
	for i := range out {
		var content []llm.ContentBlock
		for j, b := range out[i].Content {
			if b.Type != llm.BlockToolResult || !clear[b.ToolUseID] || isClearedToolResult(b.Content) {
				continue
			}
			if content == nil {
				content = append([]llm.ContentBlock(nil), out[i].Content...)
			}
			content[j].Content = []llm.ContentBlock{llm.TextBlock(clearedToolResult)}
			changed = true
		}
		if content != nil {
			out[i].Content = content
		}
	}
	if !changed {
		return msgs, false
	}
	return out, true
}

func isClearedToolResult(content []llm.ContentBlock) bool {
	return len(content) == 1 && content[0].Type == llm.BlockText && content[0].Text == clearedToolResult
}

type loggingProvider struct {
	next     llm.Provider
	logf     func(logging.Class, string, ...any)
	role     evolveRole
	text     strings.Builder
	think    strings.Builder
	tool     strings.Builder
	toolName string
}

func (p *loggingProvider) WithRole(role evolveRole) llm.Provider {
	return &loggingProvider{next: p.next, logf: p.logf, role: role}
}

func (p *loggingProvider) logClass(class logging.Class, format string, a ...any) {
	if label := p.role.Label(); label != "" {
		p.logf(class, label+": "+format, a...)
		return
	}
	p.logf(class, format, a...)
}

func (p *loggingProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		for event, err := range p.next.Stream(ctx, req) {
			p.observe(event)
			if !yield(event, err) {
				return
			}
		}
		p.flush()
	}
}

func (p *loggingProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return p.next.Complete(ctx, req)
}

func (p *loggingProvider) observe(event llm.StreamEvent) {
	switch event.Type {
	case llm.SETextDelta:
		p.text.WriteString(event.Text)
		if strings.Contains(event.Text, "\n") {
			p.flushText()
		}
	case llm.SEThinkingDelta:
		p.think.WriteString(event.Text)
		if strings.Contains(event.Text, "\n") {
			p.flushThinking()
		}
	case llm.SEToolUseStart:
		p.flushText()
		p.flushThinking()
		p.flushTool()
		p.toolName = event.ToolName
	case llm.SEToolInputJSON:
		p.tool.WriteString(event.Text)
	case llm.SEMessageDelta, llm.SEMessageStop:
		p.flush()
	}
}

func (p *loggingProvider) flush() {
	p.flushText()
	p.flushThinking()
	p.flushTool()
}

func (p *loggingProvider) flushText() {
	p.flushBlock(&p.text, logging.ClassModel)
}

func (p *loggingProvider) flushThinking() {
	p.flushBlock(&p.think, logging.ClassThinking)
}

// flushBlock hands the buffered text to the class logger as one block. The
// logger splits it into tagged lines, so indentation and code blocks survive.
func (p *loggingProvider) flushBlock(b *strings.Builder, class logging.Class) {
	text := strings.TrimRight(b.String(), "\r\n")
	b.Reset()
	if strings.TrimSpace(text) == "" {
		return
	}
	if label := p.role.Label(); label != "" {
		lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
		for i, line := range lines {
			lines[i] = label + ": " + line
		}
		p.logf(class, "%s", strings.Join(lines, "\n"))
		return
	}
	p.logf(class, "%s", text)
}

func (p *loggingProvider) flushTool() {
	if p.toolName == "" {
		p.tool.Reset()
		return
	}
	args := strings.TrimSpace(p.tool.String())
	if args == "" {
		p.logClass(logging.ClassTool, "%s", p.toolName)
	} else {
		p.logClass(logging.ClassTool, "%s %s", p.toolName, args)
	}
	p.toolName = ""
	p.tool.Reset()
}

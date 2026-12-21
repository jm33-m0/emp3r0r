package provider

import (
	"context"
	"fmt"
	"iter"
	"time"

	"github.com/Autumn-27/norma/llm"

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
	return &ResilientProvider{next: next, logf: logf, IdleTimeout: defaultModelStreamIdleTimeout}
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

package provider

import (
	"context"
	"errors"
	"iter"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

type stalledProvider struct{}

func (stalledProvider) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		<-ctx.Done()
		yield(llm.StreamEvent{}, ctx.Err())
	}
}

func (stalledProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, errors.New("not used")
}

type activeProvider struct {
	events atomic.Int32
}

func (p *activeProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		for i := 0; i < 4; i++ {
			time.Sleep(10 * time.Millisecond)
			p.events.Add(1)
			if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "x"}, nil) {
				return
			}
		}
	}
}

func (p *activeProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, errors.New("not used")
}

func TestResilientProviderTimesOutIdleStream(t *testing.T) {
	p := &ResilientProvider{next: stalledProvider{}, IdleTimeout: 25 * time.Millisecond}
	started := time.Now()
	var gotErr error
	for _, err := range p.Stream(context.Background(), llm.CompletionRequest{}) {
		if err != nil {
			gotErr = err
			break
		}
	}
	if !errors.Is(gotErr, context.DeadlineExceeded) {
		t.Fatalf("stream error = %v, want context deadline exceeded", gotErr)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("stalled stream took %s, want bounded idle timeout", elapsed)
	}
}

func TestResilientProviderResetsIdleTimerOnEvents(t *testing.T) {
	inner := &activeProvider{}
	p := &ResilientProvider{next: inner, IdleTimeout: 30 * time.Millisecond}
	started := time.Now()
	count := 0
	for event, err := range p.Stream(context.Background(), llm.CompletionRequest{}) {
		if err != nil {
			t.Fatalf("stream error = %v", err)
		}
		if event.Type == llm.SETextDelta {
			count++
		}
	}
	if count != 4 || inner.events.Load() != 4 {
		t.Fatalf("events = %d/%d, want 4", count, inner.events.Load())
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("active stream took %s, want prompt completion", elapsed)
	}
}

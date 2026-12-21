package mcp

import (
	"testing"
	"time"
)

func TestResolveDetectionLoopTimeout(t *testing.T) {
	got, err := resolveDetectionLoopTimeout(0)
	if err != nil || got != defaultDetectionLoopTimeout {
		t.Fatalf("default timeout = (%v, %v), want (%v, nil)", got, err, defaultDetectionLoopTimeout)
	}
	got, err = resolveDetectionLoopTimeout(90)
	if err != nil || got != 90*time.Minute {
		t.Fatalf("explicit timeout = (%v, %v), want 90m", got, err)
	}
	if _, err := resolveDetectionLoopTimeout(-1); err == nil {
		t.Fatal("negative timeout_minutes was accepted")
	}
	if _, err := resolveDetectionLoopTimeout(int(maxDetectionLoopTimeout/time.Minute) + 1); err == nil {
		t.Fatal("oversized timeout_minutes was accepted")
	}
	if _, err := resolveDetectionLoopTimeout(int(^uint(0) >> 1)); err == nil {
		t.Fatal("overflowing timeout_minutes was accepted")
	}
}

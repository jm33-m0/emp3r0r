package detection

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

func TestSandboxHTTPConflictIsInfrastructureFailure(t *testing.T) {
	if !isSandboxInfrastructureError(&SandboxHTTPError{
		Method: http.MethodPost, Path: "/analyze/edr/elastic/abc", Status: http.StatusConflict,
		Body: "lock/acquire returned 409",
	}) {
		t.Fatal("sandbox HTTP 409 lock contention was not classified as infrastructure")
	}
	if isSandboxInfrastructureError(&SandboxHTTPError{Status: http.StatusBadRequest, Body: "bad artifact"}) {
		t.Fatal("sandbox HTTP 400 validation failure was classified as infrastructure")
	}
	if isSandboxInfrastructureError(errors.New("source path missing")) {
		t.Fatal("non-sandbox error was classified as infrastructure")
	}
}

func TestStageDeadlineIsNotSandboxInfrastructureFailure(t *testing.T) {
	deadline := fmt.Errorf("sandbox POST /analyze/dynamic: %w", &url.Error{
		Op: "Post", URL: "http://sandbox/analyze/dynamic", Err: context.DeadlineExceeded,
	})
	if isSandboxInfrastructureError(deadline) {
		t.Fatal("a per-stage analysis deadline was classified as sandbox infrastructure")
	}
	if !isInfrastructureFailure(context.DeadlineExceeded) {
		t.Fatal("a worker session deadline was not classified as retryable infrastructure")
	}
}

func TestRetrySandboxOperationUntilHealthy(t *testing.T) {
	e := &evolver{
		cfg:  EvolveConfig{RetryBase: time.Millisecond},
		logf: func(logging.Class, string, ...any) {},
	}
	attempts := 0
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	err := e.retrySandboxOperation(ctx, "measure candidate test", func() error {
		attempts++
		if attempts < 3 {
			return &SandboxHTTPError{
				Method: http.MethodPost, Path: "/analyze/edr/elastic/test",
				Status: http.StatusConflict, Body: "Resource is already in use",
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("retrySandboxOperation returned %v after sandbox recovered", err)
	}
	if attempts != 3 {
		t.Fatalf("attempts = %d, want the candidate measured again after 2 infrastructure failures", attempts)
	}
}

func TestRetrySandboxOperationStopsOnLoopCancellation(t *testing.T) {
	e := &evolver{
		cfg:  EvolveConfig{RetryBase: time.Millisecond},
		logf: func(logging.Class, string, ...any) {},
	}
	ctx, cancel := context.WithCancel(t.Context())
	attempts := 0
	err := e.retrySandboxOperation(ctx, "measure candidate test", func() error {
		attempts++
		if attempts >= 2 {
			cancel()
		}
		return &SandboxHTTPError{
			Method: http.MethodPost, Path: "/analyze/edr/elastic/test",
			Status: http.StatusServiceUnavailable, Body: "sandbox restarting",
		}
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("retry error = %v, want context.Canceled when the loop stops", err)
	}
	if attempts != 2 {
		t.Fatalf("attempts = %d, want the loop to stop after cancellation", attempts)
	}
}

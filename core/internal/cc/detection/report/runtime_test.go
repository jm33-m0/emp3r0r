package report

import (
	"strings"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

func TestRenderRuntimeValidationRendersChecksFromStructAndJSON(t *testing.T) {
	verification := &model.RuntimeVerification{
		Verified: true,
		Message:  "2/2 runtime checks passed",
		Checks: []model.RuntimeCheckResult{
			{Kind: model.RuntimeCheckBuiltin, Name: "pwd", OK: true, Output: `current working directory: C:\LitterBox`},
			{Kind: model.RuntimeCheckModule, Name: "whoami", OK: true, Output: "NT AUTHORITY\\SYSTEM | admin"},
		},
	}
	for name, answer := range map[string]map[string]any{
		"struct": {"runtime_verification": verification, "runtime_verified": true},
		"json": {"runtime_verification": map[string]any{
			"verified": true,
			"message":  "2/2 runtime checks passed",
			"checks": []any{
				map[string]any{"kind": "builtin", "name": "pwd", "ok": true, "output": `current working directory: C:\LitterBox`},
				map[string]any{"kind": "module", "name": "whoami", "ok": true, "output": "NT AUTHORITY\\SYSTEM | admin"},
			},
		}, "runtime_verified": true},
	} {
		t.Run(name, func(t *testing.T) {
			var b strings.Builder
			RenderRuntimeValidation(&b, answer)
			rendered := b.String()
			for _, want := range []string{
				"## Runtime validation",
				"Runtime validation (informational, non-gating): **passed** (2/2 checks passed)",
				`| builtin | pwd | ok | current working directory: C:\LitterBox |`,
				`| module | whoami | ok | NT AUTHORITY\SYSTEM \| admin |`,
			} {
				if !strings.Contains(rendered, want) {
					t.Fatalf("rendered report missing %q:\n%s", want, rendered)
				}
			}
		})
	}
}

func TestRenderRuntimeValidationShowsFailureAndSkipsMissing(t *testing.T) {
	var b strings.Builder
	RenderRuntimeValidation(&b, map[string]any{})
	if b.Len() != 0 {
		t.Fatalf("report without runtime validation rendered %q", b.String())
	}

	b.Reset()
	RenderRuntimeValidation(&b, map[string]any{
		"runtime_verification": &model.RuntimeVerification{
			Verified: false,
			Message:  "1/2 runtime checks passed",
			Checks: []model.RuntimeCheckResult{
				{Kind: model.RuntimeCheckBuiltin, Name: "pwd", OK: true, Output: `current working directory: C:\LitterBox`},
				{Kind: model.RuntimeCheckModule, Name: "whoami", OK: false, Error: "whoami failed"},
			},
		},
		"runtime_verified": false,
	})
	rendered := b.String()
	for _, want := range []string{
		"Runtime validation (informational, non-gating): **partial** (1/2 checks passed)",
		"Runtime validation is informational and does not reject candidates.",
		"| module | whoami | failed | whoami failed |",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("rendered report missing %q:\n%s", want, rendered)
		}
	}
}

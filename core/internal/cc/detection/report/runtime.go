package report

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
)

// RenderRuntimeValidation appends the runtime validation summary when the
// loop answer carries one. Answers restored from JSON decode the verification
// as a map, while live answers carry the struct.
func RenderRuntimeValidation(b *strings.Builder, answer map[string]any) {
	if b == nil || answer == nil {
		return
	}
	verification := runtimeVerificationFromAnswer(answer)
	if verification == nil {
		if verified, ok := answer["runtime_verified"].(bool); ok {
			status := "not run"
			if verified {
				status = "passed"
			}
			fmt.Fprintf(b, "\n## Runtime validation\n\nRuntime validation (informational, non-gating): **%s** (no per-check details recorded).\n\n", status)
		}
		return
	}
	passed := verification.PassedChecks()
	total := len(verification.Checks)
	status := "not run"
	switch {
	case verification.Verified:
		status = "passed"
	case total > 0 && passed > 0:
		status = "partial"
	case total > 0:
		status = "incomplete"
	}
	fmt.Fprintf(b, "\n## Runtime validation\n\nRuntime validation (informational, non-gating): **%s** (%d/%d checks passed)",
		status, passed, total)
	if message := sanitize.SanitizeOneLine(verification.Message); message != "" {
		fmt.Fprintf(b, " — %s", markdownCell(message))
	}
	b.WriteString("\n\n")
	if !verification.Verified && total > 0 {
		b.WriteString("> Runtime validation is informational and does not reject candidates. Partial probe failures (especially `reconnect/pwd`) are most commonly caused by the sandbox execution window ending before the full probe sequence completes.\n\n")
	}
	if len(verification.Checks) == 0 {
		return
	}
	b.WriteString("| Kind | Check | Result | Output |\n| --- | --- | --- | --- |\n")
	for _, check := range verification.Checks {
		result := "failed"
		detail := check.Error
		if check.OK {
			result = "ok"
			detail = check.Output
		}
		fmt.Fprintf(b, "| %s | %s | %s | %s |\n",
			markdownCell(check.Kind), markdownCell(check.Name), result, markdownCell(detail))
	}
	b.WriteString("\n")
}

func runtimeVerificationFromAnswer(answer map[string]any) *model.RuntimeVerification {
	raw, ok := answer["runtime_verification"]
	if !ok || raw == nil {
		return nil
	}
	switch value := raw.(type) {
	case *model.RuntimeVerification:
		return value
	case model.RuntimeVerification:
		return &value
	}
	encoded, err := json.Marshal(raw)
	if err != nil {
		return nil
	}
	var verification model.RuntimeVerification
	if err := json.Unmarshal(encoded, &verification); err != nil {
		return nil
	}
	return &verification
}

func markdownCell(text string) string {
	text = sanitize.SanitizeOneLine(text)
	text = strings.ReplaceAll(text, "|", "\\|")
	if text == "" {
		return "—"
	}
	return text
}

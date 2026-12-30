package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
	"github.com/jm33-m0/emp3r0r/core/lib/util"
)

const (
	defaultRuntimeReconnectWait = 16 * time.Second
	defaultRuntimeVerifyBudget  = 4 * time.Minute
	runtimePreviewLimit         = 160
)

var sha256HexPattern = regexp.MustCompile(`(?i)\b[0-9a-f]{64}\b`)

type runtimeProbe struct {
	kind string
	name string
	run  func(ctx context.Context, verify VerifyOps, agentUUID string) (preview, jobID string, err error)
}

// latchedRuntimeVerification returns the published runtime verification for
// one agent identity, if the watcher has already completed it.
func (e *evolver) latchedRuntimeVerification(agentUUID string) *model.RuntimeVerification {
	if e == nil {
		return nil
	}
	agentUUID = strings.TrimSpace(agentUUID)
	if agentUUID == "" {
		return nil
	}
	value, ok := e.runtimeResults.Load(agentUUID)
	if !ok {
		return nil
	}
	verification, _ := value.(*model.RuntimeVerification)
	return verification
}

func (e *evolver) reconnectWait() time.Duration {
	switch {
	case e == nil:
		return defaultRuntimeReconnectWait
	case e.runtimeReconnectWait < 0:
		return 0
	case e.runtimeReconnectWait > 0:
		return e.runtimeReconnectWait
	default:
		return defaultRuntimeReconnectWait
	}
}

func (e *evolver) runtimeVerifyTimeout() time.Duration {
	if e != nil && e.runtimeVerifyBudget > 0 {
		return e.runtimeVerifyBudget
	}
	return defaultRuntimeVerifyBudget
}

// runRuntimeVerification runs the platform probe suite against one online
// agent and publishes an immutable result keyed by its UUID. It returns the
// existing result when the watcher already completed the suite.
func (e *evolver) runRuntimeVerification(ctx context.Context, status *VerifyAgentStatus) *model.RuntimeVerification {
	if e == nil || e.cfg.Verify == nil || status == nil {
		return nil
	}
	agentUUID := strings.TrimSpace(status.ExpectedAgent)
	if agentUUID == "" {
		return nil
	}
	if existing := e.latchedRuntimeVerification(agentUUID); existing != nil {
		return existing
	}
	platform := strings.ToLower(strings.TrimSpace(mapString(status.Agent, "goos")))
	if platform == "" {
		platform = e.platform()
	}
	probes := e.runtimeProbes(platform)
	if len(probes) == 0 {
		result := &model.RuntimeVerification{Message: fmt.Sprintf("no runtime probes for platform %q", platform)}
		e.runtimeResults.Store(agentUUID, result)
		return result
	}
	verifyCtx, cancel := context.WithTimeout(ctx, e.runtimeVerifyTimeout())
	defer cancel()
	verification := &model.RuntimeVerification{Verified: true}
	for _, probe := range probes {
		check := model.RuntimeCheckResult{Kind: probe.kind, Name: probe.name}
		if err := verifyCtx.Err(); err != nil {
			check.Error = "not run: " + err.Error()
			verification.Verified = false
			if verification.Message == "" {
				verification.Message = fmt.Sprintf("%s/%s: %s", probe.kind, probe.name, check.Error)
			}
			verification.Checks = append(verification.Checks, check)
			continue
		}
		preview, jobID, err := probe.run(verifyCtx, e.cfg.Verify, agentUUID)
		check.JobID = jobID
		if err != nil {
			check.Error = model.ClipUTF8(sanitize.SanitizeOneLine(err.Error()), 300)
			verification.Verified = false
			if verification.Message == "" {
				verification.Message = fmt.Sprintf("%s/%s: %s", probe.kind, probe.name, check.Error)
			}
			e.logClass(logging.ClassWarning, "runtime validation %s/%s failed: %s", probe.kind, probe.name, check.Error)
		} else {
			check.OK = true
			check.Output = preview
			e.logClass(logging.ClassCycle, "runtime validation %s/%s ok: %s", probe.kind, probe.name, preview)
		}
		verification.Checks = append(verification.Checks, check)
	}
	passed := verification.PassedChecks()
	if verification.Verified {
		verification.Message = fmt.Sprintf("%d/%d runtime checks passed", passed, len(verification.Checks))
		// A reconnect check with a zero wait in tests still counts; production
		// waits for the agent's masked sleep and tunnel reconnect.
	}
	if existing, loaded := e.runtimeResults.LoadOrStore(agentUUID, verification); loaded {
		if prior, ok := existing.(*model.RuntimeVerification); ok && prior != nil {
			return prior
		}
	}
	e.logClass(logging.ClassCycle, "runtime validation for %s: verified=%v passed=%d/%d",
		agentUUID, verification.Verified, passed, len(verification.Checks))
	e.audit("runtime_validate", agentUUID, fmt.Sprintf("verified=%v passed=%d/%d",
		verification.Verified, passed, len(verification.Checks)))
	return verification
}

// finalRuntimeVerification returns the latched verification result, or probes
// the agent now when it is still online at final verification time.
func (e *evolver) finalRuntimeVerification(ctx context.Context) *model.RuntimeVerification {
	if e == nil || e.cfg.Verify == nil {
		return nil
	}
	agentUUID := strings.TrimSpace(e.expectedAgentUUID)
	if agentUUID == "" {
		return nil
	}
	if result := e.latchedRuntimeVerification(agentUUID); result != nil {
		return result
	}
	status, err := e.cfg.Verify.AgentStatus(ctx, agentUUID)
	if err != nil || status == nil || !status.Online {
		return nil
	}
	return e.runRuntimeVerification(ctx, status)
}

func (e *evolver) runtimeProbes(platform string) []runtimeProbe {
	platform = strings.ToLower(strings.TrimSpace(platform))
	switch platform {
	case platformWindows:
		return []runtimeProbe{
			builtinRuntimeProbe("pwd", nil, checkPwdOutput),
			builtinRuntimeProbe("ls", map[string]string{"dst": `C:\Windows\System32\drivers\etc`}, checkLSOutput),
			builtinRuntimeProbe("cat", map[string]string{"dst": `C:\Windows\win.ini`}, checkTextOutput),
			builtinRuntimeProbe("ps", nil, checkPSOutput),
			fileIORuntimeProbe(platformWindows),
			moduleRuntimeProbe("whoami", nil, checkTextOutput),
			moduleRuntimeProbe("routeprint", nil, checkTextOutput),
			moduleRuntimeProbe("ipconfig", nil, checkTextOutput),
			moduleRuntimeProbe("netstat", nil, checkTextOutput),
			moduleRuntimeProbe("reg_query", map[string]string{
				"hive": "2",
				"path": `SOFTWARE\Microsoft\Windows NT\CurrentVersion`,
				"key":  "ProductName",
			}, checkRegistryOutput),
			moduleRuntimeProbe("sha256", map[string]string{"filepath": `C:\Windows\win.ini`}, checkSHA256Output),
			reconnectRuntimeProbe("pwd", e.reconnectWait(), checkPwdOutput),
		}
	case platformLinux:
		return []runtimeProbe{
			builtinRuntimeProbe("pwd", nil, checkPwdOutput),
			builtinRuntimeProbe("ls", map[string]string{"dst": "/etc"}, checkLSOutput),
			builtinRuntimeProbe("cat", map[string]string{"dst": "/etc/hostname"}, checkTextOutput),
			fileIORuntimeProbe(platformLinux),
			moduleRuntimeProbe("sa_linux_whoami", nil, checkTextOutput),
			moduleRuntimeProbe("sa_linux_id", nil, checkTextOutput),
			moduleRuntimeProbe("sa_linux_env", nil, checkTextOutput),
			moduleRuntimeProbe("sa_linux_ifconfig", nil, checkTextOutput),
			moduleRuntimeProbe("sa_linux_tasklist", nil, checkTextOutput),
			moduleRuntimeProbe("sa_linux_uname", nil, checkTextOutput),
			reconnectRuntimeProbe("pwd", e.reconnectWait(), checkPwdOutput),
		}
	default:
		return nil
	}
}

func builtinRuntimeProbe(name string, flags map[string]string, check func(string) (string, error)) runtimeProbe {
	return commandRuntimeProbe(model.RuntimeCheckBuiltin, name, flags, check)
}

func moduleRuntimeProbe(name string, flags map[string]string, check func(string) (string, error)) runtimeProbe {
	return commandRuntimeProbe(model.RuntimeCheckModule, name, flags, check)
}

func commandRuntimeProbe(kind, name string, flags map[string]string, check func(string) (string, error)) runtimeProbe {
	return runtimeProbe{
		kind: kind,
		name: name,
		run: func(ctx context.Context, verify VerifyOps, agentUUID string) (string, string, error) {
			jobID, output, err := runVerifyCommand(ctx, verify, agentUUID, kind, name, flags)
			if err != nil {
				return "", jobID, err
			}
			preview, err := check(output)
			return preview, jobID, err
		},
	}
}

func runVerifyCommand(ctx context.Context, verify VerifyOps, agentUUID, kind, name string, flags map[string]string) (jobID, output string, err error) {
	probeCtx, cancel := context.WithTimeout(ctx, RuntimeProbeTimeout)
	defer cancel()
	result, err := verify.RunVerifyCommand(probeCtx, agentUUID, VerifyCommand{Kind: kind, Name: name, Flags: flags})
	if result != nil {
		jobID = result.JobID
		output = result.Output
	}
	if err != nil {
		return jobID, output, err
	}
	if result == nil {
		return "", "", fmt.Errorf("%s returned no result", name)
	}
	return jobID, output, nil
}

func reconnectRuntimeProbe(name string, wait time.Duration, check func(string) (string, error)) runtimeProbe {
	return runtimeProbe{
		kind: model.RuntimeCheckReconnect,
		name: name,
		run: func(ctx context.Context, verify VerifyOps, agentUUID string) (string, string, error) {
			if wait > 0 {
				timer := time.NewTimer(wait)
				select {
				case <-ctx.Done():
					timer.Stop()
					return "", "", ctx.Err()
				case <-timer.C:
				}
			}
			jobID, output, err := runVerifyCommand(ctx, verify, agentUUID, model.RuntimeCheckBuiltin, name, nil)
			if err != nil {
				return "", jobID, err
			}
			preview, err := check(output)
			if err != nil {
				return "", jobID, err
			}
			if wait > 0 {
				preview = fmt.Sprintf("after %s idle: %s", wait, preview)
			}
			return preview, jobID, nil
		},
	}
}

func fileIORuntimeProbe(platform string) runtimeProbe {
	return runtimeProbe{
		kind: model.RuntimeCheckBuiltin,
		name: "file_io",
		run: func(ctx context.Context, verify VerifyOps, agentUUID string) (string, string, error) {
			suffix, err := randomProbeSuffix()
			if err != nil {
				return "", "", err
			}
			var dir, src, dst string
			if platform == platformWindows {
				dir = `C:\Windows\Temp\rt-` + suffix
				src = `C:\Windows\win.ini`
				dst = dir + `\probe.txt`
			} else {
				dir = "/tmp/rt-" + suffix
				src = "/etc/hostname"
				dst = dir + "/probe.txt"
			}
			runStep := func(builtin string, flags map[string]string, check func(string) (string, error)) (string, error) {
				jobID, output, err := runVerifyCommand(ctx, verify, agentUUID, model.RuntimeCheckBuiltin, builtin, flags)
				if err != nil {
					return jobID, fmt.Errorf("%s: %w", builtin, err)
				}
				if _, err := check(output); err != nil {
					return jobID, fmt.Errorf("%s: %w", builtin, err)
				}
				return jobID, nil
			}
			jobID, err := runStep("mkdir", map[string]string{"dst": dir}, checkTextOutput)
			if err != nil {
				return "", jobID, err
			}
			var stepsErr error
			if id, err := runStep("cp", map[string]string{"src": src, "dst": dst}, checkTextOutput); err != nil {
				stepsErr = err
			} else {
				jobID = id
			}
			if stepsErr == nil {
				if id, err := runStep("cat", map[string]string{"dst": dst}, checkTextOutput); err != nil {
					stepsErr = err
				} else {
					jobID = id
				}
			}
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), RuntimeProbeTimeout)
			defer cancel()
			cleanupJobID, cleanupOutput, cleanupErr := runVerifyCommand(cleanupCtx, verify, agentUUID, model.RuntimeCheckBuiltin, "rm", map[string]string{"dst": dir})
			if cleanupJobID != "" {
				jobID = cleanupJobID
			}
			if cleanupErr == nil {
				if _, err := checkDeletedOutput(cleanupOutput); err != nil {
					cleanupErr = err
				}
			}
			if stepsErr != nil {
				if cleanupErr != nil {
					return "", jobID, fmt.Errorf("%v (cleanup: %v)", stepsErr, cleanupErr)
				}
				return "", jobID, stepsErr
			}
			if cleanupErr != nil {
				return "", jobID, fmt.Errorf("cleanup: %w", cleanupErr)
			}
			return "mkdir, cp, cat, rm ok", jobID, nil
		},
	}
}

func randomProbeSuffix() (string, error) {
	var raw [4]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("random probe name: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

func mapString(values map[string]any, key string) string {
	if values == nil {
		return ""
	}
	value, _ := values[key].(string)
	return strings.TrimSpace(value)
}

func clipRuntimePreview(output string) string {
	return model.ClipUTF8(sanitize.SanitizeOneLine(strings.TrimSpace(output)), runtimePreviewLimit)
}

func rejectRuntimeOutputError(output string) error {
	trimmed := strings.TrimSpace(output)
	if trimmed == "" {
		return errors.New("empty output")
	}
	lower := strings.ToLower(trimmed)
	for _, marker := range []string{
		"unsupported command", "custom_module:", "args error:", "missing args",
		"bad invocation", "out of memory", "read failed", "failed to fetch",
		"is not installed", "no active target",
		"token impersonation failed", "access is denied", "job failed",
		"module loader rc=", "module failed", "loader unavailable",
		"module: run failed",
	} {
		if strings.Contains(lower, marker) {
			return fmt.Errorf("agent reported %q", marker)
		}
	}
	return nil
}

func checkTextOutput(output string) (string, error) {
	if err := rejectRuntimeOutputError(output); err != nil {
		return "", err
	}
	return clipRuntimePreview(output), nil
}

func checkPwdOutput(output string) (string, error) {
	if err := rejectRuntimeOutputError(output); err != nil {
		return "", err
	}
	if !strings.Contains(strings.ToLower(output), "current working directory:") {
		return "", fmt.Errorf("unexpected pwd output: %s", clipRuntimePreview(output))
	}
	return clipRuntimePreview(output), nil
}

func checkLSOutput(output string) (string, error) {
	var entries []util.Dentry
	err := cbor.Unmarshal([]byte(output), &entries)
	if err != nil {
		trimmed := []byte(strings.TrimRight(output, "\r\n"))
		err = cbor.Unmarshal(trimmed, &entries)
		if err != nil {
			if markerErr := rejectRuntimeOutputError(output); markerErr != nil {
				return "", markerErr
			}
			return "", fmt.Errorf("ls output is not a directory listing: %v", err)
		}
	}
	if len(entries) == 0 {
		return "", errors.New("ls returned no entries")
	}
	return fmt.Sprintf("%d entries", len(entries)), nil
}

func checkPSOutput(output string) (string, error) {
	var procs []util.ProcEntry
	if err := cbor.Unmarshal([]byte(output), &procs); err == nil {
		if len(procs) == 0 {
			return "", errors.New("ps returned no processes")
		}
		return fmt.Sprintf("%d processes", len(procs)), nil
	}
	return checkTextOutput(output)
}

func checkRegistryOutput(output string) (string, error) {
	if err := rejectRuntimeOutputError(output); err != nil {
		return "", err
	}
	if !strings.Contains(strings.ToLower(output), "windows") {
		return "", fmt.Errorf("unexpected registry output: %s", clipRuntimePreview(output))
	}
	return clipRuntimePreview(output), nil
}

func checkSHA256Output(output string) (string, error) {
	if err := rejectRuntimeOutputError(output); err != nil {
		return "", err
	}
	digest := sha256HexPattern.FindString(output)
	if digest == "" {
		return "", fmt.Errorf("no SHA-256 digest in output: %s", clipRuntimePreview(output))
	}
	return strings.ToLower(digest), nil
}

func checkDeletedOutput(output string) (string, error) {
	if err := rejectRuntimeOutputError(output); err != nil {
		return "", err
	}
	if !strings.Contains(strings.ToLower(output), "deleted") {
		return "", fmt.Errorf("unexpected rm output: %s", clipRuntimePreview(output))
	}
	return clipRuntimePreview(output), nil
}

func runtimeVerificationSummary(verification *model.RuntimeVerification) string {
	if verification == nil {
		return ""
	}
	passed := verification.PassedChecks()
	total := len(verification.Checks)
	if verification.Verified {
		return fmt.Sprintf("runtime validation passed: %d/%d checks", passed, total)
	}
	prefix := "runtime validation partial"
	if passed == 0 {
		prefix = "runtime validation incomplete"
	}
	if message := strings.TrimSpace(verification.Message); message != "" {
		return fmt.Sprintf("%s (%d/%d checks; informational, non-gating — sandbox execution window may have ended before late probes completed): %s",
			prefix, passed, total, message)
	}
	return fmt.Sprintf("%s (%d/%d checks; informational, non-gating — sandbox execution window may have ended before late probes completed)",
		prefix, passed, total)
}

func conciseRuntimeSummary(verification *model.RuntimeVerification) string {
	if verification == nil || len(verification.Checks) == 0 {
		return ""
	}
	passed := verification.PassedChecks()
	total := len(verification.Checks)
	if verification.Verified {
		return fmt.Sprintf("%d/%d ok", passed, total)
	}
	var failed []string
	for _, check := range verification.Checks {
		if !check.OK {
			label := check.Name
			if check.Kind != "" {
				label = check.Kind + "/" + check.Name
			}
			failed = append(failed, label)
			if len(failed) >= 2 {
				break
			}
		}
	}
	if len(failed) > 0 {
		return fmt.Sprintf("%d/%d (partial: %s)", passed, total, strings.Join(failed, ", "))
	}
	return fmt.Sprintf("%d/%d (partial)", passed, total)
}

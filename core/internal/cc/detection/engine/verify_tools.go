package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
	"github.com/fxamacker/cbor/v2"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
	"github.com/jm33-m0/emp3r0r/core/lib/util"
)

const (
	// DefaultVerifyModule is a small BOF whose output proves the target agent
	// is running code, not merely that a loader process survived the sandbox window.
	DefaultVerifyModule = "whoami"
	// PayloadVerifyTimeout bounds one agent online/module verification check.
	PayloadVerifyTimeout = 15 * time.Second
	// RuntimeProbeTimeout bounds one runtime validation command or module probe.
	// The first BOF module build on a fresh C2 can take most of a minute before
	// the agent receives and executes the command.
	RuntimeProbeTimeout = 90 * time.Second
)

var verifyModules = map[string]struct{}{DefaultVerifyModule: {}}

// IsAllowedVerifyModule reports whether module is permitted for loop verification.
func IsAllowedVerifyModule(module string) bool {
	_, ok := verifyModules[strings.ToLower(strings.TrimSpace(module))]
	return ok
}

type (
	VerifyAgentStatus = model.VerifyAgentStatus
	VerifyCommand     = model.VerifyCommand
	VerifyResult      = model.VerifyResult
	VerifyOps         = model.VerifyOps
)

// agentStatusTool reports whether the payload under test is online. It never
// lists or accepts another agent because loop telemetry is untrusted.
func (e *evolver) agentStatusTool() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: model.ToolAgentStatus,
		Description: "Check whether the agent UUID generated for this loop is connected to the C2. " +
			"Use it to prove the payload under test checked in before editing the loader or claiming success.",
		Prompt: "Check whether the payload under test is online.",
		Schema: map[string]any{
			"type":       "object",
			"properties": map[string]any{},
		},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, _ json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			if e.cfg.Verify == nil {
				e.audit("agent_status_denied", e.expectedAgentUUID, "verification is not configured")
				return tool.Errorf("verification is not configured for this loop"), nil
			}
			if e.expectedAgentUUID == "" {
				e.audit("agent_status_denied", "", "no expected agent UUID")
				return tool.Errorf("no expected agent UUID; call BuildBeacon and BuildShellcode first"), nil
			}
			status, err := e.cfg.Verify.AgentStatus(ctx, e.expectedAgentUUID)
			if err != nil {
				e.audit("agent_status_denied", e.expectedAgentUUID, err.Error())
				return tool.Errorf(fmt.Sprintf("agent status: %v", err)), nil
			}
			if status == nil {
				status = &VerifyAgentStatus{ExpectedAgent: e.expectedAgentUUID}
			}
			e.audit("agent_status", e.expectedAgentUUID, fmt.Sprintf("online=%v", status.Online))
			data, _ := json.Marshal(status)
			return tool.Text(string(data)), nil
		},
	})
}

// runModuleTool lets the model run the verification BOF on its own test
// agent. It deliberately has no target and no options so untrusted telemetry
// cannot turn verification into a general post-exploitation console.
func (e *evolver) runModuleTool() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: model.ToolRunModule,
		Description: "Run the verification BOF (" + DefaultVerifyModule + ") on the payload agent as a diagnostic and return its output. " +
			"A live AgentStatus is the health signal; LitterBox may terminate the beacon before this BOF runs. " +
			"Use AgentStatus first; an agent that is not online cannot run a module.",
		Prompt: "Run the verification BOF on the payload agent.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"module": map[string]any{
					"type":        "string",
					"enum":        []string{DefaultVerifyModule},
					"description": "Verification module; only " + DefaultVerifyModule + " is allowed.",
				},
			},
			"required": []string{"module"},
		},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var args struct {
				Module string `json:"module"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return tool.Errorf("invalid arguments"), nil
			}
			module := strings.ToLower(strings.TrimSpace(args.Module))
			if !IsAllowedVerifyModule(module) {
				e.audit("run_module_denied", e.expectedAgentUUID, "module="+module)
				return tool.Errorf("module is not allowed; use " + DefaultVerifyModule), nil
			}
			if e.cfg.Verify == nil {
				e.audit("run_module_denied", e.expectedAgentUUID, "verification is not configured")
				return tool.Errorf("verification is not configured for this loop"), nil
			}
			if e.expectedAgentUUID == "" {
				e.audit("run_module_denied", "", "no expected agent UUID")
				return tool.Errorf("no expected agent UUID; call BuildBeacon and BuildShellcode first"), nil
			}
			res, err := e.cfg.Verify.RunVerifyCommand(ctx, e.expectedAgentUUID, VerifyCommand{Kind: model.VerifyKindModule, Name: module})
			if err != nil {
				e.audit("run_module_denied", e.expectedAgentUUID, fmt.Sprintf("module=%s error=%v", module, err))
				return tool.Errorf(fmt.Sprintf("run %s: %v", module, err)), nil
			}
			if res == nil {
				res = &VerifyResult{Kind: model.VerifyKindModule, Name: module}
			}
			e.audit("run_module", e.expectedAgentUUID, fmt.Sprintf("module=%s job=%s message=%s", module, res.JobID, res.Message))
			data, _ := json.Marshal(res)
			return tool.Text(string(data)), nil
		},
	})
}

// cleanupAgentTool forgets the loop's own test agent so a rotation does not
// leave stale TOFU records, live entries, or locks behind.
func (e *evolver) cleanupAgentTool() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        model.ToolCleanupAgent,
		Description: "Forget the expected test agent from the C2 (database, live registry, and lock). BuildBeacon, BuildPayload, and DebugRun do this automatically.",
		Prompt:      "Remove the previous test agent from the C2.",
		Schema: map[string]any{
			"type":       "object",
			"properties": map[string]any{},
		},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, _ json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			if e.cfg.Verify == nil {
				e.audit("cleanup_agent_denied", e.expectedAgentUUID, "verification is not configured")
				return tool.Errorf("verification is not configured for this loop"), nil
			}
			uuid := strings.TrimSpace(e.expectedAgentUUID)
			if uuid == "" {
				e.audit("cleanup_agent_denied", "", "no expected agent UUID")
				return tool.Errorf("no test agent to clean up"), nil
			}
			e.runtimeResults.Delete(uuid)
			e.payloadSeenOnline.Store(false)
			e.markActiveAgentUsed()
			if err := e.forgetAgent(ctx, uuid); err != nil {
				if strings.Contains(strings.ToLower(err.Error()), "agent not found") {
					e.audit("cleanup_agent", uuid, "not registered on C2")
					return tool.Text(fmt.Sprintf("test agent %s was not registered on C2", uuid)), nil
				}
				e.audit("cleanup_agent_denied", uuid, err.Error())
				return tool.Errorf(fmt.Sprintf("forget agent: %v", err)), nil
			}
			e.audit("cleanup_agent", uuid, "")
			return tool.Text(fmt.Sprintf("forgot test agent %s", uuid)), nil
		},
	})
}

func (e *evolver) forgetAgent(ctx context.Context, identifier string) error {
	identifier = strings.TrimSpace(identifier)
	if identifier == "" || e.cfg.Verify == nil {
		return nil
	}
	return e.cfg.Verify.ForgetAgent(ctx, identifier)
}

// FindAgentByUUID returns the live agent matching want by UUID only.
func FindAgentByUUID(agents []*def.Emp3r0rAgent, want string) *def.Emp3r0rAgent {
	want = strings.TrimSpace(want)
	if want == "" {
		return nil
	}
	for _, agent := range agents {
		if agent == nil {
			continue
		}
		if strings.EqualFold(agent.UUID, want) {
			return agent
		}
	}
	return nil
}

// AgentSummary formats non-sensitive metadata for an agent under test.
func AgentSummary(agent *def.Emp3r0rAgent) map[string]any {
	if agent == nil {
		return nil
	}
	return map[string]any{
		"tag": agent.Tag, "uuid": agent.UUID, "name": agent.Name,
		"hostname": agent.Hostname, "user": agent.User, "os": agent.OS,
		"goos": agent.GOOS, "arch": agent.GOArch, "impl": agent.AgentImpl,
		"last_seen": agent.LastSeen,
	}
}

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
	return e.runRuntimeVerificationWithWindow(ctx, status, nil)
}

func (e *evolver) runRuntimeVerificationWithWindow(ctx context.Context, status *VerifyAgentStatus, runFinished *atomic.Bool) *model.RuntimeVerification {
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
	agentOffline := false
	for _, probe := range probes {
		check := model.RuntimeCheckResult{Kind: probe.kind, Name: probe.name}
		if agentOffline {
			check.Error = "not run: agent went offline"
			check.InWindowFailure = verification.AgentDied
			verification.Verified = false
			verification.Checks = append(verification.Checks, check)
			continue
		}
		if err := verifyCtx.Err(); err != nil {
			check.Error = "not run: " + err.Error()
			check.InWindowFailure = runFinished == nil || !runFinished.Load()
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
			inWindow := runFinished == nil || !runFinished.Load()
			check.Error = model.ClipUTF8(sanitize.SanitizeOneLine(err.Error()), 300)
			check.InWindowFailure = inWindow
			verification.Verified = false
			if verification.Message == "" {
				verification.Message = fmt.Sprintf("%s/%s: %s", probe.kind, probe.name, check.Error)
			}
			e.logClass(logging.ClassWarning, "runtime validation %s/%s failed: %s", probe.kind, probe.name, check.Error)
			// Check whether the agent died so we fail fast instead of spending
			// the remaining probe budget timing out on an already-dead process.
			if st, stErr := e.cfg.Verify.AgentStatus(verifyCtx, agentUUID); stErr == nil && (st == nil || !st.Online) {
				agentOffline = true
				if inWindow {
					verification.AgentDied = true
				}
			}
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
	e.logClass(logging.ClassCycle, "runtime validation for %s: verified=%v liveness_ok=%v passed=%d/%d",
		agentUUID, verification.Verified, verification.LivenessOK(), passed, len(verification.Checks))
	e.audit("runtime_validate", agentUUID, fmt.Sprintf("verified=%v liveness_ok=%v passed=%d/%d",
		verification.Verified, verification.LivenessOK(), passed, len(verification.Checks)))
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
	suffix := "non-liveness probe failures do not fail payload_verified"
	if !verification.LivenessOK() {
		suffix = "liveness failed: " + verification.LivenessFailureReason()
	}
	if message := strings.TrimSpace(verification.Message); message != "" {
		return fmt.Sprintf("%s (%d/%d checks; %s): %s", prefix, passed, total, suffix, message)
	}
	return fmt.Sprintf("%s (%d/%d checks; %s)", prefix, passed, total, suffix)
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

// finalPayloadVerified treats a check-in from the current payload as healthy
// even when the verification BOF produced no output. LitterBox kills the
// beacon at the capture boundary, so a missing BOF result is not proof of a
// failed payload. The caller passes payloadSeenOnline, never the loop-wide
// agentSeenOnline latch, so a baseline or debugger relaunch cannot vouch for a
// later payload.
func finalPayloadVerified(output string, err error, payloadSeen bool) bool {
	if err == nil && strings.TrimSpace(output) != "" {
		return true
	}
	return payloadSeen
}

// agentWatch is the handle for one payload's C2 watcher. The watcher latches
// the first successful check-in, runs the runtime validation probes while the
// beacon is alive, and publishes the gate result keyed by agent UUID.
type agentWatch struct {
	seen *atomic.Bool
	stop func()
	done <-chan struct{}
}

// watchAgentOnlineMode polls the C2 while one payload runs. When runProbes is
// false (during a short screening run), it only latches check-in and exits
// immediately so runtime validation waits for the extended verified run.
func (e *evolver) watchAgentOnlineMode(ctx context.Context, uuid string, runProbes bool, runFinished *atomic.Bool) *agentWatch {
	seen := &atomic.Bool{}
	uuid = strings.TrimSpace(uuid)
	if e.cfg.Verify == nil || uuid == "" {
		return &agentWatch{seen: seen}
	}
	stopCh := make(chan struct{})
	done := make(chan struct{})
	var stopOnce sync.Once
	stop := func() { stopOnce.Do(func() { close(stopCh) }) }
	go func() {
		defer close(done)
		for {
			status, err := e.cfg.Verify.AgentStatus(ctx, uuid)
			if err == nil && status != nil && status.Online {
				seen.Store(true)
				e.agentSeenOnline.Store(true)
				e.payloadSeenOnline.Store(true)
				if runProbes {
					e.runRuntimeVerificationWithWindow(ctx, status, runFinished)
				}
				return
			}
			select {
			case <-stopCh:
				return
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
		}
	}()
	return &agentWatch{seen: seen, stop: stop, done: done}
}

// checkExecution verifies that a dynamic payload reached the agent runtime. It
// returns the recorded state, the C2 online flag when it was checked, and the
// trace's network event count as corroborating evidence. A latched check-in
// proves the payload ran; only a payload that never checked in and was flagged
// by the EDR is recorded as blocked. The execution state labels the run; the
// round gate still compares measured scores, because a process that checks in
// can be stopped or flagged afterwards.
func (e *evolver) checkExecution(ctx context.Context, traceID int64, dynamic bool, seenOnline *atomic.Bool, edrDetected bool) (string, *bool, int) {
	network := 0
	if e.db != nil && traceID != 0 {
		if count, err := e.db.NetworkEventCount(ctx, traceID); err == nil {
			network = count
		} else {
			e.logClass(logging.ClassWarning, "count network events for trace %d: %v", traceID, err)
		}
	}
	if !dynamic {
		return executionStatic, nil, network
	}
	if seenOnline != nil && seenOnline.Load() {
		online := true
		e.agentSeenOnline.Store(true)
		e.payloadSeenOnline.Store(true)
		return executionVerified, &online, network
	}
	if edrDetected {
		online := false
		return executionBlocked, &online, network
	}
	if e.cfg.Verify == nil || strings.TrimSpace(e.expectedAgentUUID) == "" {
		return executionUnverified, nil, network
	}
	timeout := e.executionCheckTimeout
	if timeout <= 0 {
		timeout = PayloadVerifyTimeout
	}
	deadline := time.Now().Add(timeout)
	for {
		status, err := e.cfg.Verify.AgentStatus(ctx, e.expectedAgentUUID)
		if err != nil {
			// A transient C2 error is not proof that the payload failed to run.
			e.logClass(logging.ClassWarning, "agent status for %s: %v", e.expectedAgentUUID, err)
			return executionUnverified, nil, network
		}
		if status != nil && status.Online {
			online := true
			e.agentSeenOnline.Store(true)
			e.payloadSeenOnline.Store(true)
			return executionVerified, &online, network
		}
		if !time.Now().Before(deadline) {
			break
		}
		wait := time.Second
		if remaining := time.Until(deadline); remaining < wait {
			wait = remaining
		}
		select {
		case <-ctx.Done():
			return executionUnverified, nil, network
		case <-time.After(wait):
		}
	}
	online := false
	return executionOffline, &online, network
}

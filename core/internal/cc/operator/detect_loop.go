package operator

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/builder"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/internal/live"
	"github.com/jm33-m0/emp3r0r/core/lib/cli"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
	"github.com/spf13/cobra"
)

const operatorSubprocessEnv = "EMP3R0R_OPERATOR_SUBPROCESS"

// detectLoopCmd starts the autonomous Norma detection loop in the operator
// process. The console returns immediately; the loop writes one log file and a
// separate tmux window tails it, leaving emp3r0r.log alone.
func completeFlagValues(values ...string) func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	return func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
		return values, cobra.ShellCompDirectiveNoFileComp
	}
}

func completeFlagDirs(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	return nil, cobra.ShellCompDirectiveFilterDirs
}

func completeFlagFiles(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	return nil, cobra.ShellCompDirectiveDefault
}

func detectLoopCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "detect_loop",
		GroupID: "agent",
		Short:   "Autonomously build, detonate, edit, and re-test a payload with Norma",
		Long: `Start the autonomous detection loop for a local payload module whose
config.json declares "detection": true.

The command generates a real agent when --shellcode is omitted, then starts the
loop. For loader_windows it builds a Windows agent and wraps it with a shellcode
producer; a Windows PICO agent (windows_pico, selected automatically for the C
agent) is already the shellcode and needs no producer. For stager_linux it builds the C agent PIC from
the editable c_agent tree and embeds it in an executable stager. The loop builds the module
from --module-dir, detonates it in LitterBox (Windows) or PenguinBox (Linux), and
runs three Norma workers: a planner that chooses one mechanism, its technique, and
one prediction,
an editor that applies every source or producer edit the change needs and
detonates one round, and a debugger that inspects the sandbox when the payload
did not execute. Agent generation and C2 verification use the console's
existing connection.

Select the Linux payload with --module stager_linux and a --module-dir that
points at core/modules/stager_linux. The C agent source defaults to the sibling
core/c_agent and is a writable source root. For loader_windows, the Go agent
source defaults to the sibling go_agent; both are selected with
--agent-source-dir and exposed to the loop for edits. The Linux sandbox API is the
LitterBox-compatible PenguinBox endpoint; point --sandbox at the SSH tunnel, for
example 127.0.0.1:1338, and set --cc to an address the guest can reach
(use host.containers.internal, or its guest-visible address, for a C2 on the
operator host; 10.0.2.2 is the PenguinBox container, not the host). Linux always
uses the shipped malasada module; --producer paths are Windows-only. It does
not use the Windows guest-SSH debugger.

--shellcode accepts any x64 position-independent shellcode for loader_windows,
or the C agent PIC for stager_linux; a supplied shellcode needs no producer.
Without it, the loop generates the matching agent. On Windows the default
--agent-type auto builds a Go agent as a windows_dll and wraps it with
crystal_pack when the Crystal Palace distribution, Java, and its build toolchain
are installed, and with donut otherwise; with the C agent source it builds a
self-contained Crystal Palace PICO directly and runs no producer unless
--producer is set. Donut also wraps a DLL. Pass --agent-type windows_executable
to build an EXE instead; crystal_pack accepts only a DLL, so an EXE uses donut.
Pass --agent-type windows_dll to force the DLL and producer pipeline for a C
agent, or --agent-type windows_pico to request the direct PICO explicitly.
--format selects the loader host container (exe, dll, or service), not the agent
format. A Linux loop always uses --agent-type linux_so. Norma can change the
loader, wrapper, injection
path, Windows shellcode producer, stager, or C agent when telemetry points at
that design.

The loop imports every saved LitterBox analyzer result: RedEdr, Moneta,
pe-sieve, HollowsHunter, HSB, Patriot, Blender, YARA, CheckPlz, HolyGrail, and
every EDR profile. A PenguinBox result is imported as Tracee syscall/LSM events
and Falco alerts, with ELF and YARA static findings. Full feedback, builds, and
per-payload telemetry stay in one SQLite store, tagged with the trace platform.
The loop writes only its instructions and bounded tool results to the model
context.

Enable the debugger with --guest-ssh user@host:port and --guest-ssh-key. There
is no implicit host. The debugger uses public-key SSH into the sandbox guest,
verifies or adds the Defender exclusion for --guest-ssh-exclude (default
C:\\LitterBox\\emp-debug), and may launch an uploaded artifact, read logs and
dumps, and test C2 reachability. It cannot edit module source. The guest is the
sandbox: the debugger may change its detection settings when they block
execution and records every change; such a session is debug-assisted.

--debugger-policy selects whether the guest debugger runs: candidate (default)
runs one pass after a round whose candidates never checked in, final reserves
the pass for a failed final payload verification, and off disables it. A
payload relaunched manually by the debugger does not become a verified
baseline.

Each plan names a mechanism and, for a broad mechanism such as producer or
agent, the concrete technique under it. The measured candidate table, not an
attempt count, decides which traits survive a round.

The loop records source history in a shadow go-git repository under the
detection store; no git binary is required.

The workers can edit module and producer source, and the build scripts and
generators they edit run on this host with operator privileges. Treat the loop
as a code-execution feature controlled by an untrusted model, not as a
sandbox: run it in a dedicated, disposable VM or container with no host
credentials, no production C2 keys, and restricted network egress.

Source-edit review, payload reversion, and the loop prompt reduce exposure but
do not contain the model. build.sh, Makefile, config.json, generated source, and
other build inputs can execute commands with operator privileges. The prompt is
a soft guardrail against prompt injection, not a boundary. Complete isolation
is the only reliable control.

Manage running and on-disk loops with detect_loop list, resume a stopped loop
with detect_loop resume <loop-id>, stop one with detect_loop stop <loop-id> or
--all, and queue an instruction with detect_loop prompt <loop-id> <instruction>.

Set the model through the environment:
  EMP3R0R_DETECTION_PROVIDER=openai-responses
  EMP3R0R_DETECTION_MODEL=<model>
  EMP3R0R_DETECTION_BASE_URL=<url>
  OPENAI_API_KEY=<key>`,
		Example: "detect_loop --module loader_windows --module-dir /path/to/core/modules/loader_windows --iterations 3\n  detect_loop --module stager_linux --module-dir /path/to/core/modules/stager_linux --sandbox 127.0.0.1:1338 --cc host.containers.internal",
		Args:    cobra.NoArgs,
		Run:     runDetectLoopCommand,
	}
	addDetectLoopFlags(cmd)
	cmd.AddCommand(
		KnowledgeSyncCmd(),
		KnowledgeReindexCmd(),
		ElasticRulesSyncCmd(),
		detectLoopRulesCmd(),
		detectLoopStartCmd(),
		detectLoopListCmd(),
		detectLoopResumeCmd(),
		detectLoopStopCmd(),
		detectLoopPromptCmd(),
	)
	return cmd
}

// addDetectLoopFlags registers the build/detonation options shared by
// `detect_loop` and its explicit `start` alias.
func addDetectLoopFlags(cmd *cobra.Command) {
	cmd.Flags().String("module", "", "Payload module; default: derived from --module-dir or the sole installed detection module")
	cmd.Flags().String("module-dir", "", "Module source directory (default: the installed module path)")
	cmd.Flags().String("agent-source-dir", "", "Editable agent source: c_agent for stager_linux and windows_pico, go_agent for Windows Go agents (default: the platform sibling)")
	cmd.Flags().String("shellcode", "", "Windows x64 PIC shellcode or the Linux C agent PIC; generated when omitted")
	cmd.Flags().String("agent-type", "auto", "Agent payload type: auto (windows_pico for the C agent, windows_dll otherwise), windows_dll, windows_executable, windows_pico, or linux_so")
	cmd.Flags().String("agent-runtime", "auto", "Beacon runtime: auto, go, or c; auto reads the source tree")
	cmd.Flags().String("arch", "amd64", "Agent architecture")
	cmd.Flags().String("agent-glibc", "2.17", "Linux C agent oldest glibc ABI: 2.17 or 2.34")
	cmd.Flags().String("agent-dynload", "auto", "Linux C agent dynload mode: auto, libc_dl, or public")
	cmd.Flags().String("agent-libc", "glibc", "Linux C agent libc: glibc or musl")
	cmd.Flags().String("agent-resolver", "", "C agent DNS resolver: empty auto-selects system for internal/container C2 hostnames, otherwise doh; doh or system forces one")
	cmd.Flags().StringSlice("agent-tags", nil, "Exact Windows Go agent feature-tag set; omit to derive from the operator transport, empty for the slim agent")
	cmd.Flags().String("cc", "", "C2 address for the generated agent; defaults to the configured address and is used verbatim")
	cmd.Flags().String("sandbox", "", "LitterBox-compatible lab URL; defaults to the platform entry in labs.json")
	cmd.Flags().Int("iterations", 3, "Maximum detection rounds across attempts")
	cmd.Flags().Int("replicates", 2, "Replicate detonations per candidate (default 2)")
	cmd.Flags().Int("max-attempts", 3, "Maximum verification restart attempts with fresh agents (default 3)")
	cmd.Flags().StringSlice("stages", []string{"static", "dynamic"}, "Stages to run: static, dynamic, edr; dynamic and edr are exclusive")
	cmd.Flags().String("process", "", "Override the sacrificial process; empty uses the module default")
	cmd.Flags().String("format", "exe", "Windows loader host container: exe, dll, or service; stager_linux always builds an executable (the agent format is --agent-type)")
	cmd.Flags().String("inject", "", "Override where the loader runs the payload: self (default), apc, or ct; empty uses the module default")
	cmd.Flags().String("smw", "on", "SilentMoonwalk: on or off")
	cmd.Flags().StringToString("build-opt", nil, "Generic module build option overrides (key=value, repeatable)")
	cmd.Flags().StringSlice("producer", nil, "Shellcode producer as name or name=path (donut, crystal_pack, name=/path); a bare name uses the installed module")
	cmd.Flags().StringSlice("read-root", nil, "Read-only source root the model may inspect (repeatable)")
	cmd.Flags().String("knowledge", "", "Knowledge cache path; defaults to <detection store>/knowledge.db")
	cmd.Flags().String("rules-file", "", "Custom YAML telemetry rules and scoring profile (overrides EMP3R0R_DETECTION_RULES and LitterBox /api/rules)")
	cmd.Flags().Int("turns", 60, "Default per-worker turn cap; overridden by the role flags")
	cmd.Flags().Int("planner-turns", 24, "Maximum planner turns per session")
	cmd.Flags().Duration("planner-timeout", 10*time.Minute, "Hard decision window for one planner decision; the planner is forced to return its JSON plan when it expires")
	cmd.Flags().Int("planner-read-budget", 12, "Read-only calls before the planner must return a plan; negative disables the cap")
	cmd.Flags().Int("editor-read-budget", 24, "Read-only calls without an edit before the editor loses read tools; negative disables the cap")
	cmd.Flags().Duration("editor-timeout", 15*time.Minute, "Decision window for one editor session; the editor is forced to apply the edit and call RoundEvaluate when it expires")
	cmd.Flags().Int("editor-turns", 60, "Maximum editor turns per session")
	cmd.Flags().Int("debugger-turns", 60, "Maximum debugger turns per session")
	cmd.Flags().Duration("debugger-timeout", 30*time.Minute, "Wall-clock limit for one debugger pass")
	cmd.Flags().String("debugger-policy", "candidate", "When the guest debugger runs: candidate (default: one pass after a round with offline or unverified candidates), final (one pass for a failed final payload verification), or off")
	cmd.Flags().Float64("input-price", 0, "USD per 1M input tokens for the cost estimate; 0 leaves the rate unset")
	cmd.Flags().Float64("output-price", 0, "USD per 1M output tokens for the cost estimate; 0 leaves the rate unset")
	cmd.Flags().Float64("cache-read-price", 0, "USD per 1M cache-read tokens for the cost estimate; 0 leaves the rate unset")
	cmd.Flags().Float64("cache-write-price", 0, "USD per 1M cache-write tokens for the cost estimate; 0 leaves the rate unset")
	cmd.Flags().StringToString("worker-model", nil, "Per-worker model override, for example planner=...,editor=...,debugger=...")
	cmd.Flags().String("guest-ssh", "", "Sandbox guest SSH endpoint as user@host:port; defaults to guest_ssh in labs.json")
	cmd.Flags().String("guest-ssh-key", "", "Sandbox-only SSH private key; defaults to guest_ssh_key in labs.json")
	cmd.Flags().String("guest-ssh-exclude", "", "Defender exclusion and debug staging path; defaults to guest_ssh_exclude in labs.json")
	cmd.Flags().String("guest-ssh-known-hosts", "", "TOFU known-hosts file; defaults under the detection store")
	cmd.Flags().String("guest-ssh-fingerprint", "", "Pin the guest host key as SHA256:...")
	cmd.Flags().Bool("guest-ssh-insecure", false, "Disable guest host-key verification (not recommended)")
	cmd.Flags().Duration("guest-ssh-timeout", 60*time.Second, "Guest command timeout")
	cmd.Flags().Duration("sandbox-exec-timeout", detection.DefaultAnalysisExecTimeout, "Extended sandbox payload runtime window sent only for verified candidates and verified champion baselines; unverified/offline screening uses LitterBox defaults")
	cmd.Flags().Duration("timeout", 0, "Loop deadline; 0 means no deadline")
	cmd.Flags().Duration("session-timeout", 2*time.Hour, "Wall-clock deadline for one model session")
	cmd.Flags().Duration("tool-idle-timeout", 30*time.Minute, "Continue a model session that makes no tool call for this long")
	cmd.Flags().Int("context-window", 0, "Worker LLM context window in tokens (0 uses EMP3R0R_DETECTION_CONTEXT_WINDOW or 200000)")
	cmd.Flags().Int("max-worker-tokens", 0, "Worker LLM max output tokens per turn (0 uses EMP3R0R_DETECTION_MAX_TOKENS or 32768)")
	cmd.Flags().Duration("stream-idle-timeout", 0, "Abort an idle model stream after this duration (0 uses EMP3R0R_DETECTION_STREAM_IDLE_TIMEOUT or 60s)")
	cmd.Flags().Bool("tmux", true, "Open a separate tmux window tailing the loop log")
	cmd.Flags().String("goal", "", "High-level loop goal shown to the model")

	_ = cmd.RegisterFlagCompletionFunc("inject", completeFlagValues("self", "apc", "ct"))
	_ = cmd.RegisterFlagCompletionFunc("format", completeFlagValues("exe", "dll", "service"))
	_ = cmd.RegisterFlagCompletionFunc("agent-type", completeFlagValues("auto", builder.PayloadTypeWindowsExecutable, builder.PayloadTypeWindowsDLL, builder.PayloadTypeWindowsPICO, "linux_so"))
	_ = cmd.RegisterFlagCompletionFunc("agent-runtime", completeFlagValues("auto", "go", "c"))
	_ = cmd.RegisterFlagCompletionFunc("agent-tags", completeFlagValues(builder.AllAgentTags()...))
	_ = cmd.RegisterFlagCompletionFunc("arch", completeFlagValues("amd64"))
	_ = cmd.RegisterFlagCompletionFunc("smw", completeFlagValues("on", "off"))
	_ = cmd.RegisterFlagCompletionFunc("stages", completeFlagValues("static", "dynamic", "edr"))
	_ = cmd.RegisterFlagCompletionFunc("debugger-policy", completeFlagValues("final", "candidate", "off"))
	_ = cmd.RegisterFlagCompletionFunc("process", completeFlagValues("dllhost.exe", "notepad.exe", "svchost.exe", "explorer.exe", "rundll32.exe"))
	var producerNames []string
	seenProd := map[string]bool{}
	for _, plat := range []string{"windows", "linux"} {
		for _, name := range detection.ProducerNames(detection.DefaultProducerDirs(plat)) {
			if !seenProd[name] {
				seenProd[name] = true
				producerNames = append(producerNames, name)
			}
		}
	}
	if len(producerNames) > 0 {
		_ = cmd.RegisterFlagCompletionFunc("producer", completeFlagValues(producerNames...))
	}
	detectionModules := detection.DetectionModules()
	if len(detectionModules) > 0 {
		_ = cmd.RegisterFlagCompletionFunc("module", completeFlagValues(detectionModules...))
	}
	_ = cmd.RegisterFlagCompletionFunc("agent-source-dir", completeFlagDirs)
	_ = cmd.RegisterFlagCompletionFunc("module-dir", completeFlagDirs)
	_ = cmd.RegisterFlagCompletionFunc("read-root", completeFlagDirs)
	_ = cmd.RegisterFlagCompletionFunc("shellcode", completeFlagFiles)
	_ = cmd.RegisterFlagCompletionFunc("knowledge", completeFlagFiles)
	_ = cmd.RegisterFlagCompletionFunc("rules-file", completeFlagFiles)
}

func detectLoopStartCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "start",
		Aliases: []string{"launch"},
		Short:   "Start a detection loop (same options as detect_loop)",
		Args:    cobra.NoArgs,
		Run:     runDetectLoopCommand,
	}
	addDetectLoopFlags(cmd)
	return cmd
}

type detectLoopOptions struct {
	Module         string
	ModuleDir      string
	Platform       string
	AgentSourceDir string
	Shellcode      string
	// AgentArtifact is the agent executable or DLL wrapped into Shellcode.
	// The loop deletes it when it rotates the test agent.
	AgentArtifact string
	// ShellcodeGenerated marks Shellcode as a loop artifact, not an
	// operator-supplied file, so rotation may delete it.
	ShellcodeGenerated bool
	// ShellcodeProducer is the module that generated Shellcode when the
	// parent process built it, so the loop can tell the model which
	// producer source describes the blob.
	ShellcodeProducer string
	// AgentUUID is the identity of the generated baseline agent. The loop
	// uses it to prove that this payload checked in and can run a module.
	AgentUUID           string
	AgentType           string
	AgentRuntime        string
	AgentKind           string
	Arch                string
	AgentGlibc          string
	AgentDynload        string
	AgentLibc           string
	AgentResolver       string
	AgentTags           []string
	CC                  string
	Sandbox             string
	Iterations          int
	Replicates          int
	MaxAttempts         int
	Stages              []string
	Process             string
	Format              string
	Inject              string
	SMW                 string
	BuildOptions        map[string]string
	Producers           []string
	ReadRoots           []string
	Knowledge           string
	RulesFile           string
	Turns               int
	PlannerTurns        int
	PlannerTimeout      time.Duration
	PlannerReadBudget   int
	EditorReadBudget    int
	EditorTimeout       time.Duration
	EditorTurns         int
	DebuggerTurns       int
	DebuggerTimeout     time.Duration
	DebuggerPolicy      string
	WorkerModels        map[string]string
	Pricing             detection.TokenPricing
	GuestSSH            string
	GuestSSHKey         string
	GuestSSHExclude     string
	GuestSSHKnownHosts  string
	GuestSSHFingerprint string
	GuestSSHInsecure    bool
	GuestSSHTimeout     time.Duration
	SandboxExecTimeout  time.Duration
	Timeout             time.Duration
	SessionTimeout      time.Duration
	ToolIdleTimeout     time.Duration
	ContextWindow       int
	MaxWorkerTokens     int
	StreamIdleTimeout   time.Duration
	Tmux                bool
	Goal                string
	RenderWidth         int
}

// applyDetectLoopLabs fills the loop's lab and guest settings from the
// operator file. Resume paths use it too, because saved manifests predate a lab
// entry or carry an empty guest field.
func applyDetectLoopLabs(opts *detectLoopOptions) error {
	labs, err := detection.LoadLabs(filepath.Join(live.EmpWorkSpace, "detection"))
	if err != nil {
		return err
	}
	lab := labs.ForPlatform(opts.Platform)
	if strings.TrimSpace(opts.Sandbox) == "" {
		opts.Sandbox = lab.URL
	}
	if strings.TrimSpace(opts.GuestSSH) == "" {
		opts.GuestSSH = lab.GuestSSH
	}
	if strings.TrimSpace(opts.GuestSSHKey) == "" {
		opts.GuestSSHKey = lab.GuestSSHKey
	}
	if strings.TrimSpace(opts.GuestSSHExclude) == "" {
		opts.GuestSSHExclude = lab.GuestSSHExclude
	}
	if strings.TrimSpace(opts.GuestSSHKnownHosts) == "" {
		opts.GuestSSHKnownHosts = lab.GuestSSHKnownHosts
	}
	if strings.TrimSpace(opts.GuestSSHFingerprint) == "" {
		opts.GuestSSHFingerprint = lab.GuestSSHFingerprint
	}
	if !opts.GuestSSHInsecure {
		opts.GuestSSHInsecure = lab.GuestSSHInsecure
	}
	return nil
}

// detectLoopWindowTitle gives each loop its own tmux window name. The loop ID
// is the stable identity; values from resume arguments are reduced to a safe
// tmux label instead of being passed through as format syntax.
func detectLoopWindowTitle(loopID string) string {
	label := sanitize.SanitizeOneLine(strings.TrimSpace(loopID))
	label = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			return r
		case r == '-', r == '_', r == '.':
			return r
		default:
			return '-'
		}
	}, label)
	label = strings.Trim(label, "-.")
	if label == "" {
		label = "loop"
	}
	if len(label) > 48 {
		label = label[:48]
	}
	return "detect " + label
}

// resolveDetectLoopBeacon resolves the beacon stage for a loop start or
// resume. On Windows the C agent builds a self-contained Crystal Palace PICO
// directly, so an auto agent type selects windows_pico when no producer or
// operator-supplied shellcode pins the pipeline to a DLL or EXE.
func resolveDetectLoopBeacon(opts detectLoopOptions) (detection.BeaconPlan, error) {
	hasOperatorShellcode := strings.TrimSpace(opts.Shellcode) != "" && !opts.ShellcodeGenerated
	return detection.ResolveLoopBeacon(opts.Platform, opts.AgentRuntime, opts.AgentType,
		opts.AgentSourceDir, opts.ModuleDir, len(opts.Producers) > 0, hasOperatorShellcode)
}

// validateDetectLoopBuildOptions rejects operator-supplied loader options the
// payload manifest does not declare or allow. A nil changed function validates
// every non-empty saved option for a resumed Windows loop.
func validateDetectLoopBuildOptions(opts detectLoopOptions, changed func(string) bool) error {
	values := map[string]string{}
	for k, v := range opts.BuildOptions {
		key := strings.ToLower(strings.TrimSpace(k))
		if key != "" && strings.TrimSpace(v) != "" {
			values[key] = strings.TrimSpace(v)
		}
	}
	for name, raw := range map[string]string{
		"format":  opts.Format,
		"inject":  opts.Inject,
		"smw":     opts.SMW,
		"process": opts.Process,
	} {
		if changed != nil && !changed(name) {
			continue
		}
		if _, already := values[name]; !already {
			values[name] = raw
		}
	}
	return detection.ValidateLoopBuildOptions(opts.ModuleDir, opts.Module, opts.Platform, values, "--format", "--agent-type windows_pico")
}

func runDetectLoopCommand(cmd *cobra.Command, _ []string) {
	// The console loads operator.env at startup, but a long-lived console
	// must see guest SSH values added for a new loop. The loader never
	// overrides an existing environment variable.
	if loaded, err := live.LoadOperatorEnv(); err != nil {
		logging.Warningf("detect_loop: load operator env: %v", err)
	} else if loaded > 0 {
		logging.Infof("detect_loop: loaded %d operator env values", loaded)
	}
	opts := detectLoopOptions{}
	opts.Module, _ = cmd.Flags().GetString("module")
	opts.ModuleDir, _ = cmd.Flags().GetString("module-dir")
	opts.AgentSourceDir, _ = cmd.Flags().GetString("agent-source-dir")
	opts.Shellcode, _ = cmd.Flags().GetString("shellcode")
	opts.AgentType, _ = cmd.Flags().GetString("agent-type")
	opts.AgentRuntime, _ = cmd.Flags().GetString("agent-runtime")
	opts.Arch, _ = cmd.Flags().GetString("arch")
	opts.AgentGlibc, _ = cmd.Flags().GetString("agent-glibc")
	opts.AgentDynload, _ = cmd.Flags().GetString("agent-dynload")
	opts.AgentLibc, _ = cmd.Flags().GetString("agent-libc")
	opts.AgentResolver, _ = cmd.Flags().GetString("agent-resolver")
	if cmd.Flags().Changed("agent-tags") {
		rawTags, _ := cmd.Flags().GetStringSlice("agent-tags")
		tags, tagErr := builder.NormalizeAgentTags(rawTags)
		if tagErr != nil {
			logging.Errorf("detect_loop: %v", tagErr)
			return
		}
		opts.AgentTags = tags
	}
	opts.CC, _ = cmd.Flags().GetString("cc")
	opts.Sandbox, _ = cmd.Flags().GetString("sandbox")
	opts.Iterations, _ = cmd.Flags().GetInt("iterations")
	opts.Replicates, _ = cmd.Flags().GetInt("replicates")
	opts.MaxAttempts, _ = cmd.Flags().GetInt("max-attempts")
	opts.Stages, _ = cmd.Flags().GetStringSlice("stages")
	if err := detection.ValidateStages(opts.Stages); err != nil {
		logging.Errorf("detect_loop: %v", err)
		return
	}
	opts.Process, _ = cmd.Flags().GetString("process")
	opts.Format, _ = cmd.Flags().GetString("format")
	opts.Inject, _ = cmd.Flags().GetString("inject")
	opts.SMW, _ = cmd.Flags().GetString("smw")
	opts.BuildOptions, _ = cmd.Flags().GetStringToString("build-opt")
	opts.Producers, _ = cmd.Flags().GetStringSlice("producer")
	opts.ReadRoots, _ = cmd.Flags().GetStringSlice("read-root")
	opts.Knowledge, _ = cmd.Flags().GetString("knowledge")
	opts.RulesFile, _ = cmd.Flags().GetString("rules-file")
	opts.Turns, _ = cmd.Flags().GetInt("turns")
	opts.PlannerTurns, _ = cmd.Flags().GetInt("planner-turns")
	opts.PlannerTimeout, _ = cmd.Flags().GetDuration("planner-timeout")
	opts.PlannerReadBudget, _ = cmd.Flags().GetInt("planner-read-budget")
	opts.EditorReadBudget, _ = cmd.Flags().GetInt("editor-read-budget")
	opts.EditorTimeout, _ = cmd.Flags().GetDuration("editor-timeout")
	opts.EditorTurns, _ = cmd.Flags().GetInt("editor-turns")
	opts.DebuggerTurns, _ = cmd.Flags().GetInt("debugger-turns")
	opts.DebuggerTimeout, _ = cmd.Flags().GetDuration("debugger-timeout")
	opts.DebuggerPolicy, _ = cmd.Flags().GetString("debugger-policy")
	opts.Pricing.InputPerMillion, _ = cmd.Flags().GetFloat64("input-price")
	opts.Pricing.OutputPerMillion, _ = cmd.Flags().GetFloat64("output-price")
	opts.Pricing.CacheReadPerMillion, _ = cmd.Flags().GetFloat64("cache-read-price")
	opts.Pricing.CacheWritePerMillion, _ = cmd.Flags().GetFloat64("cache-write-price")
	opts.WorkerModels, _ = cmd.Flags().GetStringToString("worker-model")
	opts.GuestSSH, _ = cmd.Flags().GetString("guest-ssh")
	opts.GuestSSHKey, _ = cmd.Flags().GetString("guest-ssh-key")
	opts.GuestSSHExclude, _ = cmd.Flags().GetString("guest-ssh-exclude")
	opts.GuestSSHKnownHosts, _ = cmd.Flags().GetString("guest-ssh-known-hosts")
	opts.GuestSSHFingerprint, _ = cmd.Flags().GetString("guest-ssh-fingerprint")
	opts.GuestSSHInsecure, _ = cmd.Flags().GetBool("guest-ssh-insecure")
	opts.GuestSSHTimeout, _ = cmd.Flags().GetDuration("guest-ssh-timeout")
	opts.SandboxExecTimeout, _ = cmd.Flags().GetDuration("sandbox-exec-timeout")
	opts.Timeout, _ = cmd.Flags().GetDuration("timeout")
	opts.SessionTimeout, _ = cmd.Flags().GetDuration("session-timeout")
	opts.ToolIdleTimeout, _ = cmd.Flags().GetDuration("tool-idle-timeout")
	opts.ContextWindow, _ = cmd.Flags().GetInt("context-window")
	opts.MaxWorkerTokens, _ = cmd.Flags().GetInt("max-worker-tokens")
	opts.StreamIdleTimeout, _ = cmd.Flags().GetDuration("stream-idle-timeout")
	opts.Tmux, _ = cmd.Flags().GetBool("tmux")
	opts.Goal, _ = cmd.Flags().GetString("goal")
	if strings.TrimSpace(opts.CC) == "" {
		opts.CC = strings.TrimSpace(live.GetRuntimeConfig().CCAddress)
	}

	module, err := detection.ResolveLoopModule(opts.Module, opts.ModuleDir)
	if err != nil {
		logging.Errorf("detect_loop: %v", err)
		return
	}
	opts.Module = module
	if opts.ModuleDir == "" {
		if mod, ok := def.GetModule(opts.Module); ok && mod != nil {
			opts.ModuleDir = mod.Path
		}
	}
	opts.Platform = detection.PlatformForModuleDir(opts.Module, opts.ModuleDir)
	if err := applyDetectLoopLabs(&opts); err != nil {
		logging.Errorf("detect_loop: load labs: %v", err)
		return
	}
	opts.AgentRuntime = strings.ToLower(strings.TrimSpace(opts.AgentRuntime))
	if opts.AgentType = strings.ToLower(strings.TrimSpace(opts.AgentType)); opts.AgentType == "" {
		opts.AgentType = "auto"
	}
	if opts.SandboxExecTimeout < 0 || opts.SandboxExecTimeout > detection.MaxAnalysisExecTimeout {
		logging.Errorf("detect_loop: --sandbox-exec-timeout must be between 0 and %s", detection.MaxAnalysisExecTimeout)
		return
	}
	if opts.Arch != "amd64" {
		logging.Errorf("detect_loop: this payload is built for amd64; use --arch amd64")
		return
	}
	switch policy := strings.ToLower(strings.TrimSpace(opts.DebuggerPolicy)); policy {
	case "":
		opts.DebuggerPolicy = "candidate"
	case "final", "candidate", "off":
		opts.DebuggerPolicy = policy
	default:
		logging.Errorf("detect_loop: debugger policy must be final, candidate, or off")
		return
	}
	if opts.ModuleDir == "" {
		logging.Errorf("detect_loop: pass --module-dir or install %s", opts.Module)
		return
	}
	if info, err := os.Stat(opts.ModuleDir); err != nil || !info.IsDir() {
		logging.Errorf("detect_loop: module directory %q is not readable", opts.ModuleDir)
		return
	}
	if err := validateDetectLoopBuildOptions(opts, cmd.Flags().Changed); err != nil {
		logging.Errorf("detect_loop: %v", err)
		return
	}
	plan, err := resolveDetectLoopBeacon(opts)
	if err != nil {
		logging.Errorf("detect_loop: %v", err)
		return
	}
	if opts.Platform == "linux" && detection.ModuleRequiresShellcode(opts.Module, opts.ModuleDir, opts.Platform) && plan.Kind != builder.BeaconKindSO {
		logging.Errorf("detect_loop: %s embeds a linux_so beacon; use --agent-type linux_so", opts.Module)
		return
	}
	opts.AgentRuntime = plan.Runtime
	opts.AgentSourceDir = plan.SourceDir
	opts.AgentType = plan.AgentType()
	opts.AgentKind = plan.Kind
	resolver, resolverErr := detection.ValidateAgentResolver(opts.AgentResolver, opts.AgentRuntime)
	if resolverErr != nil {
		logging.Errorf("detect_loop: %v", resolverErr)
		return
	}
	opts.AgentResolver = resolver

	if opts.Platform == "linux" {
		if len(opts.Producers) > 0 {
			logging.Errorf("detect_loop: the Linux producer is installed, not selected; remove --producer")
			return
		}
		producer, producerDir := detection.SoleProducer(opts.Platform)
		if producerDir == "" {
			logging.Errorf("detect_loop: no Linux shellcode producer is installed")
			return
		}
		opts.Producers = []string{producer + "=" + producerDir}
	} else {
		// A raw shellcode or a self-contained PICO already is the payload,
		// so discovering producers would only add an unused build stage.
		if len(opts.Producers) == 0 && strings.TrimSpace(opts.Shellcode) == "" &&
			detection.BeaconKindFromType(opts.AgentType) != builder.BeaconKindPICO {
			for name, dir := range detection.DefaultProducerDirs(opts.Platform) {
				opts.Producers = append(opts.Producers, name+"="+dir)
			}
		}
	}
	// The loader links shared sources outside its own directory; make the
	// complete modules tree readable, plus any operator-supplied read roots.
	opts.ReadRoots = detectLoopReadRoots(opts.ModuleDir, opts.ReadRoots)

	logging.EnableColor()
	if opts.RenderWidth > 0 {
		logging.SetRenderWidth(opts.RenderWidth)
	}
	logDir := filepath.Join(live.EmpWorkSpace, "detection")
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		logging.Errorf("detect_loop: create log directory: %v", err)
		return
	}
	loopStamp := time.Now().UTC().Format("20060102-150405")
	loopID := "loop-" + loopStamp
	logPath := filepath.Join(logDir, "detect-loop-"+loopStamp+".log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		logging.Errorf("detect_loop: open log: %v", err)
		return
	}
	logger := newLoopLogger(logFile)
	logf := logger.printf

	if opts.Tmux {
		window, tmuxErr := cli.TmuxNewPane(detectLoopWindowTitle(loopID), "", "", 0, loopTailCommand(logPath))
		if tmuxErr != nil {
			logging.Warningf("detect_loop: tmux window: %v", tmuxErr)
		} else {
			opts.RenderWidth = window.Width
			logging.Infof("Detection loop log: %s (tmux %s)", logPath, window.ID)
		}
	}
	if !detection.ModelConfigured() {
		logging.Errorf("detect_loop: no detection model configured; set EMP3R0R_DETECTION_MODEL and the configured provider API key")
		logf("no detection model configured; set EMP3R0R_DETECTION_MODEL and the provider API key")
		return
	}
	prompts := detection.NewOperatorPromptQueue()
	run, err := registerDetectRun(loopID, prompts, logPath, logger)
	if err != nil {
		logging.Errorf("detect_loop: register loop: %v", err)
		logger.close()
		return
	}
	saveLoopManifest(loopID, loopID, 1, "running", opts, run)
	logging.Infof("Detection loop %s started; log: %s", loopID, logPath)
	logging.Warningf("detect_loop: source and build edits execute on this host; review and prompt rules do not contain the model. Use complete isolation.")
	logging.Infof("Manage with: detect_loop list | detect_loop resume %s | detect_loop stop %s | detect_loop prompt %s <instruction>", loopID, loopID, loopID)

	go func() {
		shellcode := strings.TrimSpace(opts.Shellcode)
		if shellcode == "" {
			logf("generating agent shellcode (%s/%s)", opts.AgentType, opts.Arch)
			generated, agentArtifact, producer, agentType, agentUUID, genErr := generateAgentShellcode(opts, logf)
			if genErr != nil {
				logf("shellcode generation failed: %v", genErr)
				run.setError(genErr)
				saveLoopManifest(loopID, loopID, 1, "failed", opts, run)
				run.finish()
				return
			}
			shellcode = generated
			opts.AgentArtifact = agentArtifact
			opts.ShellcodeGenerated = true
			opts.AgentType = agentType
			opts.ShellcodeProducer = producer
			opts.AgentUUID = agentUUID
			opts.Shellcode = generated
			saveLoopManifest(loopID, loopID, 1, "running", opts, run)
			label := producer
			if label == "" {
				label = agentType
			}
			logf("generated %s shellcode: %s", label, shellcode)
		}
		maxAttempts := opts.MaxAttempts
		if maxAttempts <= 0 {
			maxAttempts = 3
		}
		opts.Shellcode = shellcode
		runDetectLoop(run, opts, shellcode, loopID, 1, maxAttempts)
	}()
}

// detectLoopReadRoots keeps the default module and common read roots even when
// the operator adds extra --read-root directories.
func detectLoopReadRoots(moduleDir string, extra []string) []string {
	return detection.MergeReadRoots(moduleDir, extra)
}

func envOr(value, key string) string {
	if strings.TrimSpace(value) != "" {
		return strings.TrimSpace(value)
	}
	return strings.TrimSpace(os.Getenv(key))
}

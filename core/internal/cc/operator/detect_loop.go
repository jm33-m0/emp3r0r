package operator

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/api/client"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/builder"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/modules"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/internal/live"
	"github.com/jm33-m0/emp3r0r/core/internal/transport"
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
		ElasticRulesSyncCmd(),
		detectLoopStartCmd(),
		detectLoopListCmd(),
		detectLoopMemoryBackfillCmd(),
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
	cmd.Flags().StringSlice("stages", []string{"static", "dynamic"}, "Stages to run: static, dynamic, edr; dynamic and edr are exclusive")
	cmd.Flags().String("process", "", "Override the sacrificial process; empty uses the module default")
	cmd.Flags().String("format", "exe", "Windows loader host container: exe, dll, or service; stager_linux always builds an executable (the agent format is --agent-type)")
	cmd.Flags().String("inject", "", "Override where the loader runs the payload: self (default), apc, or ct; empty uses the module default")
	cmd.Flags().String("smw", "on", "SilentMoonwalk: on or off")
	cmd.Flags().StringSlice("producer", nil, "Shellcode producer as name or name=path (donut, crystal_pack, name=/path); a bare name uses the installed module")
	cmd.Flags().StringSlice("read-root", nil, "Read-only source root the model may inspect (repeatable)")
	cmd.Flags().String("knowledge", "", "Knowledge cache path; defaults to <detection store>/knowledge.db")
	cmd.Flags().Int("turns", 60, "Default per-worker turn cap; overridden by the role flags")
	cmd.Flags().Int("planner-turns", 24, "Maximum planner turns per session")
	cmd.Flags().Duration("planner-timeout", 10*time.Minute, "Hard decision window for one planner decision; the planner is forced to return its JSON plan when it expires")
	cmd.Flags().Int("planner-read-budget", 12, "Read-only calls before the planner must return a plan; negative disables the cap")
	cmd.Flags().Int("editor-read-budget", 24, "Read-only calls without an edit before the editor loses read tools; negative disables the cap")
	cmd.Flags().Duration("editor-timeout", 15*time.Minute, "Decision window for one editor session; the editor is forced to apply the edit and call RoundEvaluate when it expires")
	cmd.Flags().Int("editor-turns", 60, "Maximum editor turns per session")
	cmd.Flags().Int("debugger-turns", 24, "Maximum debugger turns per session")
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
	if names := detection.ProducerNames(detection.DefaultProducerDirs("windows")); len(names) > 0 {
		_ = cmd.RegisterFlagCompletionFunc("producer", completeFlagValues(names...))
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

func detectLoopListCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List running and on-disk detection loops, attempts, status, and logs",
		Args:    cobra.NoArgs,
		Run: func(cmd *cobra.Command, _ []string) {
			infos := listDetectRunInfos()
			asJSON, _ := cmd.Flags().GetBool("json")
			if asJSON {
				data, err := json.MarshalIndent(infos, "", "  ")
				if err != nil {
					logging.Errorf("detect_loop list: %v", err)
					return
				}
				cmd.Println(string(data))
				return
			}
			if len(infos) == 0 {
				logging.Infof("detect_loop: no loops are running or on disk")
				return
			}
			for _, row := range detectRunInfoRows(infos) {
				cmd.Println(row)
			}
		},
	}
	cmd.Flags().Bool("json", false, "Print the loop registry as JSON")
	return cmd
}

// detectLoopMemoryBackfillCmd rebuilds loop memory for historical cycles.
// Cycles recorded before blocked outcomes and verified wins were stored have
// no evidence row, so a planner cannot query their recipe. The backfill
// replays each loop through the execution-gate state machine and records the
// observations it would have stored. It is idempotent; --dry-run reports the
// scope without writing.
func detectLoopMemoryBackfillCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "memory-backfill [loop-id...]",
		Aliases: []string{"backfill-memory"},
		Short:   "Reconstruct loop memory for historical cycles that were never recorded",
		Long: `Reconstruct loop memory for historical cycles that were never recorded.

Cycles from older builds stored no technique memory: a blocked cycle that
lowered the endpoint malware score and a verified cycle whose baseline was
blocked were both discarded. This command replays every cycle in iteration
order through the same execution gate the detection loop uses and stores the
observation, including the exact source edits, so a planner can query the
proven recipe instead of rediscovering it. With no arguments it scans every
loop in the telemetry database. The pass is idempotent: a cycle that already
has memory evidence is never recorded twice.`,
		Example: "detect_loop memory-backfill\ndetect_loop memory-backfill loop-20261209-024135\ndetect_loop memory-backfill --dry-run",
		Args:    cobra.ArbitraryArgs,
		Run: func(cmd *cobra.Command, args []string) {
			db, err := detection.OpenTelemetryDB(filepath.Join(live.EmpWorkSpace, "detection", "telemetry.db"))
			if err != nil {
				logging.Errorf("detect_loop memory-backfill: %v", err)
				return
			}
			defer func() { _ = db.Close() }()
			dryRun, _ := cmd.Flags().GetBool("dry-run")
			stats, err := detection.BackfillLoopMemory(context.Background(), db, args, dryRun, nil)
			if err != nil {
				logging.Errorf("detect_loop memory-backfill: %v", err)
				return
			}
			if dryRun {
				cmd.Printf("dry run: %d loop(s), %d cycle(s), %d eligible, %d already recorded\n",
					stats.Loops, stats.Cycles, stats.Eligible, stats.AlreadyIn)
				return
			}
			cmd.Printf("backfilled %d observation(s) from %d cycle(s) across %d loop(s); %d already recorded, %d not recordable\n",
				stats.Recorded, stats.Cycles, stats.Loops, stats.AlreadyIn, stats.Skipped)
		},
	}
	cmd.Flags().Bool("dry-run", false, "Report what would be recorded without writing")
	return cmd
}

func detectLoopResumeCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "resume <loop-id>",
		Aliases: []string{"continue"},
		Short:   "Resume a stopped or interrupted loop from its on-disk state",
		Args:    cobra.ExactArgs(1),
		Run: func(_ *cobra.Command, args []string) {
			if loaded, err := live.LoadOperatorEnv(); err != nil {
				logging.Warningf("detect_loop resume: load operator env: %v", err)
			} else if loaded > 0 {
				logging.Infof("detect_loop resume: loaded %d operator env values", loaded)
			}
			manifest, err := readDetectLoopManifest(args[0])
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					logging.Errorf("detect_loop resume: no on-disk state for %s; only loops started with a saved manifest can resume", args[0])
					return
				}
				logging.Errorf("detect_loop resume: %v", err)
				return
			}
			if manifest.Verified || !detectLoopResumable(manifest.Status) {
				logging.Errorf("detect_loop resume: loop %s is already %s; start a new loop instead", args[0], manifest.Status)
				return
			}
			baseID := strings.TrimSpace(manifest.BaseLoopID)
			if baseID == "" {
				baseID = manifest.LoopID
			}
			nextAttempt := manifest.Attempt + 1
			if nextAttempt < 2 {
				nextAttempt = 2
			}
			if run := findDetectRun(baseID); run != nil {
				if !run.isDone() {
					logging.Errorf("detect_loop resume: loop %s is still %s", baseID, run.status())
					return
				}
				if !detectLoopResumable(run.status()) {
					logging.Errorf("detect_loop resume: loop %s is already %s; start a new loop instead", baseID, run.status())
					return
				}
			}
			if err := removeFinishedDetectRun(baseID); err != nil {
				logging.Errorf("detect_loop resume: %v", err)
				return
			}
			if run := findDetectRun(baseID); run != nil {
				logging.Errorf("detect_loop resume: loop %s is still %s", baseID, run.status())
				return
			}
			opts := manifest.Options
			if opts.Iterations <= 0 {
				opts.Iterations = 3
			}
			if opts.Module == "" {
				opts.Module = detection.ModuleNameForDir(opts.ModuleDir)
			}
			if opts.Module == "" {
				opts.Module = filepath.Base(filepath.Clean(opts.ModuleDir))
			}
			opts.Module = strings.ToLower(strings.TrimSpace(opts.Module))
			if strings.TrimSpace(opts.ModuleDir) == "" {
				logging.Errorf("detect_loop resume: the saved loop has no module directory")
				return
			}
			if info, err := os.Stat(opts.ModuleDir); err != nil || !info.IsDir() {
				logging.Errorf("detect_loop resume: module directory %q is not readable", opts.ModuleDir)
				return
			}
			opts.ReadRoots = detectLoopReadRoots(opts.ModuleDir, opts.ReadRoots)
			opts.Platform = detection.PlatformForModuleDir(opts.Module, opts.ModuleDir)
			plan, planErr := resolveDetectLoopBeacon(opts)
			if planErr != nil {
				logging.Errorf("detect_loop resume: %v", planErr)
				return
			}
			opts.AgentRuntime = plan.Runtime
			opts.AgentSourceDir = plan.SourceDir
			opts.AgentType = plan.AgentType()
			opts.AgentKind = plan.Kind
			if err := applyDetectLoopLabs(&opts); err != nil {
				logging.Errorf("detect_loop resume: load labs: %v", err)
				return
			}
			if opts.Platform == "windows" {
				if err := validateDetectLoopBuildOptions(opts, nil); err != nil {
					logging.Errorf("detect_loop resume: %v", err)
					return
				}
			}
			if !detection.ModelConfigured() {
				logging.Errorf("detect_loop resume: no detection model configured; set EMP3R0R_DETECTION_MODEL and the provider API key")
				return
			}
			currentID := fmt.Sprintf("%s-r%d", baseID, nextAttempt)
			if resumeRoundBudgetExhausted(baseID, currentID, nextAttempt, opts.Iterations) {
				logging.Errorf("detect_loop resume: loop %s has used its round budget (%d); start a new loop", baseID, opts.Iterations)
				return
			}
			logPath := detectLoopLogPath(manifest.LogPath)
			if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
				logging.Errorf("detect_loop resume: create log directory: %v", err)
				return
			}
			logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
			if err != nil {
				logging.Errorf("detect_loop resume: open log: %v", err)
				return
			}
			if err := logFile.Chmod(0o600); err != nil {
				_ = logFile.Close()
				logging.Errorf("detect_loop resume: secure log: %v", err)
				return
			}
			logger := newLoopLogger(logFile)
			logf := logger.printf
			if opts.Tmux {
				if _, tmuxErr := cli.TmuxNewPane(detectLoopWindowTitle(currentID), "", "", 0, loopTailCommand(logPath)); tmuxErr != nil {
					logging.Warningf("detect_loop resume: tmux window: %v", tmuxErr)
				}
			}
			prompts := detection.NewOperatorPromptQueue()
			run, err := registerDetectRun(baseID, prompts, logPath, logger)
			if err != nil {
				logger.close()
				logging.Errorf("detect_loop resume: %v", err)
				return
			}
			run.setCurrent(currentID, nextAttempt)
			saveLoopManifest(baseID, currentID, nextAttempt, "running", opts, run)
			logf("resuming loop %s at attempt %d", baseID, nextAttempt)
			logging.Infof("Detection loop %s resumed at attempt %d; log: %s", baseID, nextAttempt, logPath)
			go func() {
				shellcode := strings.TrimSpace(opts.Shellcode)
				if shellcode == "" || !fileExists(shellcode) {
					if shellcode != "" && !opts.ShellcodeGenerated {
						run.setError(fmt.Errorf("resume: operator-supplied shellcode %s is missing", shellcode))
						saveLoopManifest(baseID, currentID, nextAttempt, "failed", opts, run)
						run.finish()
						return
					}
					logf("resuming without a usable shellcode; generating a fresh agent")
					generated, agentArtifact, producer, agentType, agentUUID, genErr := generateAgentShellcode(opts, logf)
					if genErr != nil {
						run.setError(fmt.Errorf("resume shellcode generation: %w", genErr))
						saveLoopManifest(baseID, currentID, nextAttempt, "failed", opts, run)
						run.finish()
						return
					}
					shellcode = generated
					opts.Shellcode = generated
					opts.AgentArtifact = agentArtifact
					opts.ShellcodeGenerated = true
					opts.AgentType = agentType
					opts.ShellcodeProducer = producer
					opts.AgentUUID = agentUUID
					saveLoopManifest(baseID, currentID, nextAttempt, "running", opts, run)
				}
				runDetectLoop(run, opts, shellcode, baseID, nextAttempt, nextAttempt)
			}()
		},
	}
}

// resumeRoundBudgetExhausted checks the saved round budget before generating a
// new agent and shellcode. RunEvolve performs the same check later; doing it
// here avoids touching the builder and C2 for a resumed loop that cannot run.
func resumeRoundBudgetExhausted(baseID, currentID string, attempt, total int) bool {
	if total <= 0 || strings.TrimSpace(baseID) == "" {
		return false
	}
	db, err := detection.OpenTelemetryDB(filepath.Join(live.EmpWorkSpace, "detection", "telemetry.db"))
	if err != nil {
		return false
	}
	defer func() { _ = db.Close() }()
	cycles, err := db.CyclesForLogicalLoop(context.Background(), baseID, currentID, attempt)
	if err != nil {
		return false
	}
	return len(cycles) >= total
}

func fileExists(path string) bool {
	info, err := os.Stat(strings.TrimSpace(path))
	return err == nil && info.Mode().IsRegular()
}

func detectLoopStopCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "stop <loop-id> | --all",
		Short: "Cancel one detection loop or every running loop",
		Args:  cobra.MaximumNArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			all, _ := cmd.Flags().GetBool("all")
			if all && len(args) > 0 {
				logging.Errorf("detect_loop stop: pass either a loop id or --all, not both")
				return
			}
			if !all && len(args) == 0 {
				logging.Errorf("detect_loop stop: pass a loop id or --all")
				return
			}
			if all {
				runs := listDetectRuns()
				stopped := 0
				for _, run := range runs {
					if run.isDone() {
						continue
					}
					info, wasRunning, err := stopDetectRun(run.id, 5*time.Second)
					if err != nil {
						logging.Warningf("detect_loop stop %s: %v", run.id, err)
						continue
					}
					if wasRunning {
						stopped++
					}
					logging.Infof("detect_loop: stopped %s (%s)", info.LoopID, info.Status)
				}
				logging.Infof("detect_loop: stop requested for %d loop(s)", stopped)
				return
			}
			info, wasRunning, err := stopDetectRun(args[0], 5*time.Second)
			if err != nil {
				logging.Errorf("detect_loop stop: %v", err)
				return
			}
			if wasRunning {
				logging.Warningf("detect_loop: stopped %s (%s)", info.LoopID, info.Status)
			} else {
				logging.Infof("detect_loop: %s was already finished (%s)", info.LoopID, info.Status)
			}
		},
	}
	cmd.Flags().Bool("all", false, "Cancel every detection loop")
	return cmd
}

func detectLoopPromptCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "prompt <loop-id> <instruction...>",
		Short: "Append an operator instruction to a detection loop",
		Long: `Append an instruction to a loop's prompt queue.

The loop reads new instructions at the next model turn or session start. It
cannot interrupt an in-flight model turn or sandbox run, so use detect_loop stop
for immediate termination.`,
		Args: cobra.MinimumNArgs(2),
		Run: func(_ *cobra.Command, args []string) {
			text := strings.Join(args[1:], " ")
			info, err := appendDetectRunPrompt(args[0], text)
			if err != nil {
				logging.Errorf("detect_loop prompt: %v", err)
				return
			}
			logging.Successf("detect_loop: prompt queued for %s (attempt %d, %d pending)",
				info.LoopID, info.Attempt, info.Prompts)
		},
	}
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
	Stages              []string
	Process             string
	Format              string
	Inject              string
	SMW                 string
	Producers           []string
	ReadRoots           []string
	Knowledge           string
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
	for _, name := range []string{"format", "inject", "smw", "process"} {
		if changed != nil && !changed(name) {
			continue
		}
		var value string
		switch name {
		case "format":
			value = opts.Format
		case "inject":
			value = opts.Inject
		case "smw":
			value = opts.SMW
		case "process":
			value = opts.Process
		}
		if value = strings.TrimSpace(value); value != "" {
			values[name] = value
		}
	}
	if len(values) == 0 {
		return nil
	}
	platform := strings.ToLower(strings.TrimSpace(opts.Platform))
	if platform == "" {
		platform = detection.PlatformForModuleDir(opts.Module, opts.ModuleDir)
	}
	if platform == "linux" {
		if format, ok := values["format"]; ok && !strings.EqualFold(format, "executable") {
			return fmt.Errorf("%s always builds format=executable; remove --format", opts.Module)
		}
	}
	if err := detection.ValidateModuleOptions(opts.ModuleDir, opts.Module, values); err != nil {
		if platform == "windows" && strings.EqualFold(values["format"], "pico") {
			return fmt.Errorf("--format selects the loader host container, not the agent format; use --agent-type windows_pico for a direct PICO agent: %w", err)
		}
		return err
	}
	return nil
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
	opts.Stages, _ = cmd.Flags().GetStringSlice("stages")
	if err := detection.ValidateStages(opts.Stages); err != nil {
		logging.Errorf("detect_loop: %v", err)
		return
	}
	opts.Process, _ = cmd.Flags().GetString("process")
	opts.Format, _ = cmd.Flags().GetString("format")
	opts.Inject, _ = cmd.Flags().GetString("inject")
	opts.SMW, _ = cmd.Flags().GetString("smw")
	opts.Producers, _ = cmd.Flags().GetStringSlice("producer")
	opts.ReadRoots, _ = cmd.Flags().GetStringSlice("read-root")
	opts.Knowledge, _ = cmd.Flags().GetString("knowledge")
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
	opts.Tmux, _ = cmd.Flags().GetBool("tmux")
	opts.Goal, _ = cmd.Flags().GetString("goal")
	if strings.TrimSpace(opts.CC) == "" {
		opts.CC = strings.TrimSpace(live.GetRuntimeConfig().CCAddress)
	}

	if opts.Module == "" && opts.ModuleDir != "" {
		opts.Module = detection.ModuleNameForDir(opts.ModuleDir)
	}
	opts.Module = strings.ToLower(strings.TrimSpace(opts.Module))
	if opts.Module == "" {
		if modules := detection.DetectionModules(); len(modules) == 1 {
			opts.Module = modules[0]
		}
	}
	if opts.Module == "" {
		logging.Errorf("detect_loop: pass --module or a module directory whose manifest declares a detection module")
		return
	}
	if !detection.ModuleCovered(opts.Module, opts.ModuleDir) {
		logging.Errorf("detect_loop: module %q is not covered by the detection loop", opts.Module)
		return
	}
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
	if opts.Platform == "linux" && plan.Kind != builder.BeaconKindSO {
		logging.Errorf("detect_loop: stager_linux embeds a linux_so beacon; use --agent-type linux_so")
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
		logging.Errorf("detect_loop: no detection model configured; set EMP3R0R_DETECTION_MODEL and OPENAI_API_KEY or ANTHROPIC_API_KEY")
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
		opts.Shellcode = shellcode
		runDetectLoop(run, opts, shellcode, loopID, 1, 3)
	}()
}

// guestConfig resolves the debugger's sandbox SSH endpoint. The operator must
// opt in with a flag or the environment; there is no implicit default host.
func (opts detectLoopOptions) guestConfig() (*detection.GuestSSHConfig, error) {
	endpoint := envOr(opts.GuestSSH, "EMP3R0R_DETECTION_GUEST_SSH")
	key := envOr(opts.GuestSSHKey, "EMP3R0R_DETECTION_GUEST_SSH_KEY")
	if endpoint == "" && key == "" {
		return nil, nil
	}
	if endpoint == "" || key == "" {
		return nil, fmt.Errorf("guest SSH requires both --guest-ssh user@host:port and --guest-ssh-key")
	}
	user, host, port, err := detection.ParseGuestSSHEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	key = detection.ExpandHomePath(key)
	if info, err := os.Stat(key); err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("guest SSH key %q is not readable", key)
	}
	exclude := envOr(opts.GuestSSHExclude, "EMP3R0R_DETECTION_GUEST_SSH_EXCLUDE")
	return &detection.GuestSSHConfig{
		Platform: opts.Platform, Host: host, Port: port, User: user, KeyPath: key,
		KnownHostsPath: detection.ExpandHomePath(opts.GuestSSHKnownHosts),
		Fingerprint:    strings.TrimSpace(opts.GuestSSHFingerprint),
		Insecure:       opts.GuestSSHInsecure,
		ExcludePath:    exclude,
		Timeout:        opts.GuestSSHTimeout,
	}, nil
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

// parseGuestSSHEndpoint keeps the operator test surface stable; the parser
// itself lives in the detection package so MCP uses the same rules.
func parseGuestSSHEndpoint(value string) (user, host string, port int, err error) {
	return detection.ParseGuestSSHEndpoint(value)
}

func generateAgentShellcode(opts detectLoopOptions, logf func(string, ...any)) (shellcode, agentArtifact, producer, agentType, agentUUID string, err error) {
	plan, err := resolveDetectLoopBeacon(opts)
	if err != nil {
		return "", "", "", "", "", err
	}
	logf("beacon: %s %s/%s from %s", plan.Runtime, plan.Platform, plan.Kind, plan.SourceDir)
	// The builder mutates shared runtime and on-disk config; serialize with
	// the manual generate commands and the model's BuildBeacon tool.
	generationMu.Lock()
	result, err := detection.BuildBeaconArtifact(opts.CC, detection.AgentBuildOptions{
		Type: plan.AgentType(), Runtime: plan.Runtime, Kind: plan.Kind,
		Arch: opts.Arch, Platform: plan.Platform, SourceDir: plan.SourceDir,
		Resolver: opts.AgentResolver, BuildTags: opts.AgentTags,
		Glibc: opts.AgentGlibc, Dynload: opts.AgentDynload, Libc: opts.AgentLibc,
		Spoof: detection.AgentSpoofProvider(plan.Platform, opts.Arch, opts.SMW),
	}, client.SignAgent)
	generationMu.Unlock()
	if err != nil {
		return "", "", "", "", "", err
	}
	if result == nil || strings.TrimSpace(result.ArtifactPath) == "" {
		return "", "", "", "", "", fmt.Errorf("beacon build produced no artifact")
	}

	if plan.Platform == "linux" {
		pic, err := buildMalasadaShellcode(opts, result.ArtifactPath, result.AgentUUID, logf)
		if err != nil {
			return "", "", "", "", "", err
		}
		producer, _ := detection.SoleProducer(opts.Platform)
		return pic, result.ArtifactPath, producer, plan.AgentType(), result.AgentUUID, nil
	}

	if plan.Kind == builder.BeaconKindPICO {
		shellcode := strings.TrimSpace(result.ShellcodePath)
		if shellcode == "" {
			shellcode = result.ArtifactPath
		}
		return shellcode, result.ArtifactPath, "", plan.AgentType(), result.AgentUUID, nil
	}

	producers, err := detection.ParseProducerDirs(opts.Producers)
	if err != nil {
		return "", "", "", "", "", err
	}
	producer, producerDir, agentType := chooseShellcodeProducer(producers, plan.AgentType())
	if producer == "" {
		return "", "", "", "", "", fmt.Errorf("no configured producer accepts beacon type %s (configured: %s); pass --shellcode or add a matching --producer entry",
			plan.AgentType(), strings.Join(detection.ProducerNames(producers), ", "))
	}
	if err := detection.ValidateProducerInput(producer, result.ArtifactPath); err != nil {
		return "", "", "", "", "", err
	}
	logf("agent type: %s; producer: %s", agentType, producer)
	wrap, err := detection.LoadProducer(producers, producer)
	if err != nil {
		return "", "", "", "", "", err
	}
	output := result.ArtifactPath + "." + detection.ProducerShellcodeExt(producerDir)
	flags := wrap.WrapFlags(result.ArtifactPath, output, nil)
	buildLog, err := modules.BuildLocalModuleAt(producerDir, producer, flags)
	if err != nil {
		return "", "", "", "", "", fmt.Errorf("%s producer: %w\n%s", producer, err, lastLogLines(buildLog, 20))
	}
	payloads := detection.ParseGeneratedPayloads(buildLog)
	if len(payloads) == 0 {
		return "", "", "", "", "", fmt.Errorf("%s producer did not report a generated payload", producer)
	}
	return payloads[len(payloads)-1].Path, result.ArtifactPath, producer, agentType, result.AgentUUID, nil
}

// buildMalasadaShellcode runs the installed malasada module on a C agent
// shared object. The module builds from its editable source, so a source edit
// changes the next blob.
func buildMalasadaShellcode(opts detectLoopOptions, soPath, agentUUID string, logf func(string, ...any)) (string, error) {
	producer, dir := detection.SoleProducer(opts.Platform)
	if dir == "" {
		return "", fmt.Errorf("no Linux shellcode producer is installed")
	}
	outDir := filepath.Join(live.EmpWorkSpace, "detection", "shellcode")
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return "", fmt.Errorf("create shellcode directory: %w", err)
	}
	output := filepath.Join(outDir, producer+"-"+strings.TrimSpace(agentUUID)+".bin")
	logf("%s producer: %s -> %s", producer, soPath, output)
	artifact, buildLog, err := detection.WrapWithProducer(
		map[string]string{producer: dir}, producer, soPath, output, nil)
	if err != nil {
		return "", fmt.Errorf("%s producer: %w\n%s", producer, err, lastLogLines(buildLog, 20))
	}
	return artifact, nil
}

// chooseShellcodeProducer maps an agent type to a producer: donut wraps a
// Windows EXE, crystal_pack wraps a DLL as Crystal Palace PICO and is used when
// that module can link on this host. The producer also fixes the agent type
// because crystal_pack only accepts a DLL.
func chooseShellcodeProducer(producers map[string]string, requested string) (producer, dir, agentType string) {
	kind := "dll"
	agentType = builder.PayloadTypeWindowsDLL
	switch strings.ToLower(strings.TrimSpace(requested)) {
	case builder.PayloadTypeWindowsExecutable:
		kind, agentType = "exe", builder.PayloadTypeWindowsExecutable
	case builder.PayloadTypeWindowsDLL:
		kind, agentType = "dll", builder.PayloadTypeWindowsDLL
	case builder.PayloadTypeLinuxSO:
		kind, agentType = "so", builder.PayloadTypeLinuxSO
	}
	for _, name := range detection.ProducerNames(producers) {
		dir := strings.TrimSpace(producers[name])
		if dir == "" || !detection.ProducerAvailable(dir) || !detection.ProducerAccepts(producers, name, kind) {
			continue
		}
		return name, dir, agentType
	}
	return "", "", ""
}

func lastLogLines(log string, n int) string {
	lines := strings.Split(strings.TrimSpace(log), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// loopLogger serializes progress and class-tagged lines through one writer
// goroutine. Callers never hold a lock while the log file is written.
type loopLogger struct {
	w         io.Writer
	entries   chan logEntry
	stop      chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

type logEntry struct {
	class    logging.Class
	progress bool
	format   string
	args     []any
}

func newLoopLogger(w io.Writer) *loopLogger {
	logger := &loopLogger{
		w: w, entries: make(chan logEntry, 256),
		stop: make(chan struct{}), done: make(chan struct{}),
	}
	go logger.run()
	return logger
}

func (l *loopLogger) run() {
	defer close(l.done)
	for {
		select {
		case entry := <-l.entries:
			l.write(entry)
		case <-l.stop:
			for {
				select {
				case entry := <-l.entries:
					l.write(entry)
				default:
					return
				}
			}
		}
	}
}

func (l *loopLogger) write(entry logEntry) {
	if entry.progress {
		line := sanitize.SanitizeText(fmt.Sprintf(entry.format, entry.args...))
		fmt.Fprintf(l.w, "%s %s\n", time.Now().Format("15:04:05"), line)
		return
	}
	logging.ClassfToPlain(l.w, entry.class, entry.format, entry.args...)
}

func (l *loopLogger) close() {
	l.closeOnce.Do(func() {
		close(l.stop)
		<-l.done
		if closer, ok := l.w.(io.Closer); ok {
			_ = closer.Close()
		}
	})
}

func (l *loopLogger) enqueue(entry logEntry) {
	select {
	case l.entries <- entry:
	case <-l.stop:
	}
}

func (l *loopLogger) printf(format string, args ...any) {
	l.enqueue(logEntry{progress: true, format: format, args: args})
}

func (l *loopLogger) logf(class logging.Class, format string, args ...any) {
	l.enqueue(logEntry{class: class, format: format, args: args})
}

// forgetLoopAgent drops the prior test identity so a restart never reuses a
// TOFU-pinned UUID.
func forgetLoopAgent(uuid string, logf func(string, ...any)) {
	uuid = strings.TrimSpace(uuid)
	if uuid == "" {
		return
	}
	if _, err := client.SendCBORRequest(transport.OperatorForgetAgent, def.Operation{
		AgentTag: uuid, Action: "forget_agent",
	}); err != nil {
		if logf != nil {
			logf("forget previous agent %s: %v", uuid, err)
			return
		}
		logging.Warningf("detect_loop: forget previous agent %s: %v", uuid, err)
	}
}

// readLoopSummary returns the compact summary next to the full report.
func readLoopSummary(reportPath string) (string, string) {
	summaryPath := strings.TrimSuffix(reportPath, ".md") + "-summary.md"
	if summary, err := os.ReadFile(summaryPath); err == nil && strings.TrimSpace(string(summary)) != "" {
		return string(summary), summaryPath
	}
	report, err := os.ReadFile(reportPath)
	if err != nil {
		return "", ""
	}
	text := string(report)
	if cut := strings.Index(text, "\n## Cycles"); cut > 0 {
		text = text[:cut]
	}
	return strings.TrimSpace(text), reportPath
}

func shellQuotePath(path string) string {
	return "'" + strings.ReplaceAll(path, "'", `'\''`) + "'"
}

// loopTailCommand tails the plain log and colors its class tags in the tmux
// pane. The file on disk stays free of ANSI escapes.
func loopTailCommand(path string) string {
	if os.Getenv("NO_COLOR") != "" || strings.EqualFold(os.Getenv("TERM"), "dumb") {
		return "tail -F " + shellQuotePath(path)
	}
	const colorizer = `{
		tag = $2
		color = ""
		if (tag == "[thinking]") color = "\033[2m"
		else if (tag == "[model]") color = "\033[36m"
		else if (tag == "[tool]") color = "\033[93m"
		else if (tag == "[result]") color = "\033[32m"
		else if (tag == "[build]") color = "\033[94m"
		else if (tag == "[cycle]") color = "\033[1;35m"
		else if (tag == "[edit]") color = "\033[96m"
		else if (tag == "[answer]") color = "\033[1;92m"
		else if (tag == "[report]") color = "\033[1;97m"
		else if (tag == "[warn]") color = "\033[1;33m"
		else if (tag == "[error]") color = "\033[1;31m"
		else if (tag == "[progress]") color = "\033[90m"
		if (color != "") printf "%s%s\033[0m\n", color, $0
		else print
	}`
	return "tail -F " + shellQuotePath(path) + " | awk '" + colorizer + "'"
}

// KnowledgeSyncCmd refreshes the offline reference cache. The loop itself
// never makes network calls, so this command is the only writer.
func KnowledgeSyncCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "knowledge-sync",
		Short: "Refresh the offline reference notebook used by the detection loop",
		Long: `Download document summaries from a notebook MCP server into the detection
store's SQLite FTS cache. The loop reads this cache; it does not have network
access. Add --content to cache full document text as well.`,
		Args: cobra.NoArgs,
		Run:  runKnowledgeSyncCommand,
	}
	cmd.Flags().String("url", "https://archeotech.r00ted.ch/mcp", "Notebook MCP endpoint")
	cmd.Flags().String("db", "", "Cache path; defaults to <detection store>/knowledge.db")
	cmd.Flags().String("notebook", "", "Only sync one notebook")
	cmd.Flags().Bool("content", false, "Also cache full document content")
	return cmd
}

// runKnowledgeSyncCommand keeps console input responsive by syncing in a child process.
func runKnowledgeSyncCommand(cmd *cobra.Command, _ []string) {
	if cli.OutputPane == nil {
		runKnowledgeSync(cmd)
		return
	}
	if err := startOutputPaneSubprocess("knowledge-sync", knowledgeSyncArgs(cmd)...); err != nil {
		logging.Errorf("knowledge-sync: %v", err)
		return
	}
	logging.Infof("knowledge-sync started in the background; output follows in this pane")
}

// knowledgeSyncOptions is the resolved knowledge-sync request. The parent and
// its child process read the flags through this one type so both write the same
// cache.
type knowledgeSyncOptions struct {
	URL      string
	DB       string
	Notebook string
	Content  bool
}

func readKnowledgeSyncOptions(cmd *cobra.Command) knowledgeSyncOptions {
	opts := knowledgeSyncOptions{}
	opts.URL, _ = cmd.Flags().GetString("url")
	opts.DB, _ = cmd.Flags().GetString("db")
	opts.Notebook, _ = cmd.Flags().GetString("notebook")
	opts.Content, _ = cmd.Flags().GetBool("content")
	if opts.DB == "" {
		opts.DB = defaultKnowledgePath()
	}
	return opts
}

func (opts knowledgeSyncOptions) args() []string {
	args := []string{"knowledge-sync", "--url", opts.URL, "--db", opts.DB}
	if opts.Notebook != "" {
		args = append(args, "--notebook", opts.Notebook)
	}
	if opts.Content {
		args = append(args, "--content")
	}
	return args
}

func runKnowledgeSync(cmd *cobra.Command) {
	if os.Getenv(operatorSubprocessEnv) == "1" {
		// The console parent captures this process's stdout and mirrors it to
		// the output pane. Send logger messages there as well as to the file.
		logging.AddWriter(os.Stdout)
	}
	opts := readKnowledgeSyncOptions(cmd)
	db, err := detection.OpenKnowledgeDB(opts.DB, true)
	if err != nil {
		logging.Errorf("knowledge-sync: %v", err)
		return
	}
	defer func() { _ = db.Close() }()
	stats, err := detection.SyncKnowledge(context.Background(), db, detection.KnowledgeSyncOptions{
		URL: opts.URL, Notebook: opts.Notebook, Content: opts.Content,
		Logf: func(line string) { fmt.Println(line) },
	})
	if err != nil {
		logging.Errorf("knowledge-sync: %v", err)
		return
	}
	logging.Successf("Knowledge cache %s: %d summaries, %d contents from %d notebooks",
		opts.DB, stats.Summaries, stats.Contents, stats.Notebooks)
}

// knowledgeSyncArgs rebuilds the child's argv from the parsed command. The
// database path is resolved here so the child writes the same cache.
func knowledgeSyncArgs(cmd *cobra.Command) []string {
	return readKnowledgeSyncOptions(cmd).args()
}

// startOutputPaneSubprocess mirrors this executable's output to the pane.
func startOutputPaneSubprocess(label string, args ...string) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable: %w", err)
	}
	child := exec.Command(exe, args...)
	child.Env = append(os.Environ(), operatorSubprocessEnv+"=1")
	stdout, err := child.StdoutPipe()
	if err != nil {
		return fmt.Errorf("open %s stdout: %w", label, err)
	}
	stderr, err := child.StderrPipe()
	if err != nil {
		return fmt.Errorf("open %s stderr: %w", label, err)
	}
	if err := child.Start(); err != nil {
		return fmt.Errorf("start %s: %w", label, err)
	}

	stream := func(r io.Reader) {
		reader := bufio.NewReader(r)
		for {
			line, readErr := reader.ReadString('\n')
			if line = strings.TrimRight(line, "\r\n"); line != "" {
				logging.Infof("%s", line)
			}
			if readErr != nil {
				if readErr != io.EOF {
					logging.Errorf("%s: read output: %v", label, readErr)
				}
				return
			}
		}
	}

	var readers sync.WaitGroup
	readers.Add(2)
	go func() {
		defer readers.Done()
		stream(stdout)
	}()
	go func() {
		defer readers.Done()
		stream(stderr)
	}()
	go func() {
		readers.Wait()
		if waitErr := child.Wait(); waitErr != nil {
			logging.Errorf("%s exited: %v", label, waitErr)
		}
	}()
	return nil
}

// defaultKnowledgePath resolves the cache location outside an initialized
// console workspace.
func defaultKnowledgePath() string {
	root := strings.TrimSpace(live.EmpWorkSpace)
	if root == "" {
		if home, err := os.UserHomeDir(); err == nil {
			root = filepath.Join(home, ".emp3r0r")
		}
	}
	return detection.KnowledgePath(filepath.Join(root, "detection"))
}

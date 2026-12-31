package operator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/api/client"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/internal/live"
	"github.com/jm33-m0/emp3r0r/core/internal/transport"
	"github.com/jm33-m0/emp3r0r/core/lib/cli"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
	"github.com/spf13/cobra"
)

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
			if resumeRoundBudgetExhausted(baseID, opts.Iterations) {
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
func resumeRoundBudgetExhausted(baseID string, total int) bool {
	if total <= 0 || strings.TrimSpace(baseID) == "" {
		return false
	}
	db, err := detection.OpenTelemetryDB(filepath.Join(live.EmpWorkSpace, "detection", "telemetry.db"))
	if err != nil {
		return false
	}
	defer func() { _ = db.Close() }()
	rounds, err := db.RoundsForLogicalLoop(context.Background(), baseID)
	if err != nil {
		return false
	}
	return len(rounds) >= total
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

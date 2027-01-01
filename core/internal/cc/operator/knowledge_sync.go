package operator

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection"
	"github.com/jm33-m0/emp3r0r/core/internal/live"
	"github.com/jm33-m0/emp3r0r/core/lib/cli"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
	"github.com/spf13/cobra"
)

const defaultKnowledgeMCPURL = "https://archeotech.r00ted.ch/mcp"

// KnowledgeSyncCmd refreshes the offline reference cache. The loop itself
// never makes network calls, so this command is the only writer.
func KnowledgeSyncCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "knowledge-sync",
		Short: "Refresh the offline reference notebook used by the detection loop",
		Long: `Download document summaries from a notebook MCP server into the detection
store's SQLite FTS cache. The loop reads this cache; it does not have network
access. Add --content to cache full document text as well.
Set EMP3R0R_KNOWLEDGE_MCP_URL or --url to point at a custom MCP knowledge server.`,
		Args: cobra.NoArgs,
		Run:  runKnowledgeSyncCommand,
	}
	cmd.Flags().String("url", "", "Notebook MCP endpoint (defaults to EMP3R0R_KNOWLEDGE_MCP_URL or "+defaultKnowledgeMCPURL+")")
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
	if strings.TrimSpace(opts.URL) == "" {
		opts.URL = strings.TrimSpace(os.Getenv("EMP3R0R_KNOWLEDGE_MCP_URL"))
	}
	if strings.TrimSpace(opts.URL) == "" {
		opts.URL = defaultKnowledgeMCPURL
	}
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
	if idxStats, idxErr := db.Reindex(context.Background()); idxErr != nil {
		logging.Warningf("knowledge-sync: reindex v2 failed: %v", idxErr)
	} else {
		logging.Successf("Knowledge index v%d ready: %d/%d documents indexed (fts_rebuilt=%v)",
			idxStats.SchemaTo, idxStats.Indexed, idxStats.Documents, idxStats.FTSRebuilt)
	}
}

// KnowledgeReindexCmd upgrades an existing offline knowledge.db in place to
// schema v2 (porter FTS5 stemming + structured detector/mechanism technique
// index) without making any network calls.
func KnowledgeReindexCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "knowledge-reindex",
		Short: "Rebuild FTS5 (porter) and structured technique index on an existing knowledge.db offline",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, _ []string) {
			dbPath, _ := cmd.Flags().GetString("db")
			if strings.TrimSpace(dbPath) == "" {
				dbPath = defaultKnowledgePath()
			}
			db, err := detection.OpenKnowledgeDB(dbPath, true)
			if err != nil {
				logging.Errorf("knowledge-reindex: %v", err)
				return
			}
			defer func() { _ = db.Close() }()
			stats, err := db.Reindex(context.Background())
			if err != nil {
				logging.Errorf("knowledge-reindex: %v", err)
				return
			}
			logging.Successf("Reindexed %s (schema %s -> v%d): %d/%d docs indexed, fts_rebuilt=%v",
				dbPath, stats.SchemaFrom, stats.SchemaTo, stats.Indexed, stats.Documents, stats.FTSRebuilt)
		},
	}
	cmd.Flags().String("db", "", "Cache path; defaults to <detection store>/knowledge.db")
	return cmd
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

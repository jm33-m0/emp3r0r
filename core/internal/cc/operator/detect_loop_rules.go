package operator

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection"
	"github.com/jm33-m0/emp3r0r/core/internal/live"
	"github.com/jm33-m0/emp3r0r/core/lib/cli"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
	"github.com/spf13/cobra"
)

// ElasticRulesSyncCmd refreshes the public Elastic prebuilt-rule cache. The
// loop reads this cache offline; only this command downloads rules.
func ElasticRulesSyncCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "elastic-rules-sync",
		Short: "Refresh the public Elastic prebuilt detection rules used by the detection loop",
		Long: `Download the public Elastic prebuilt detection rules package and the
Elastic Endpoint protections (behavior and YARA) artifacts into the detection
store's SQLite FTS cache. The rules are public reference material (Elastic
License 2.0); the loop reads the cache offline and never makes a network call.`,
		Args: cobra.NoArgs,
		Run:  runElasticRulesSyncCommand,
	}
	cmd.Flags().String("db", "", "Cache path; defaults to <detection store>/elastic_rules.db")
	cmd.Flags().String("registry", "https://epr.elastic.co", "Elastic package registry URL")
	cmd.Flags().String("package", "security_detection_engine", "Elastic integration package name")
	cmd.Flags().String("version", "", "Package version; empty selects the newest GA release")
	cmd.Flags().String("protections-url", "https://github.com/elastic/protections-artifacts/archive/refs/heads/main.tar.gz", "Endpoint behavior/YARA artifact archive")
	return cmd
}

func runElasticRulesSyncCommand(cmd *cobra.Command, _ []string) {
	if cli.OutputPane == nil {
		runElasticRulesSync(cmd)
		return
	}
	if err := startOutputPaneSubprocess("elastic-rules-sync", elasticRulesSyncArgs(cmd)...); err != nil {
		logging.Errorf("elastic-rules-sync: %v", err)
		return
	}
	logging.Infof("elastic-rules-sync started in the background; output follows in this pane")
}

type elasticRulesSyncOptions struct {
	DB             string
	Registry       string
	Package        string
	Version        string
	ProtectionsURL string
}

func readElasticRulesSyncOptions(cmd *cobra.Command) elasticRulesSyncOptions {
	opts := elasticRulesSyncOptions{}
	opts.DB, _ = cmd.Flags().GetString("db")
	opts.Registry, _ = cmd.Flags().GetString("registry")
	opts.Package, _ = cmd.Flags().GetString("package")
	opts.Version, _ = cmd.Flags().GetString("version")
	opts.ProtectionsURL, _ = cmd.Flags().GetString("protections-url")
	if opts.DB == "" {
		opts.DB = defaultElasticRulesPath()
	}
	return opts
}

func (opts elasticRulesSyncOptions) args() []string {
	args := []string{"elastic-rules-sync", "--db", opts.DB, "--registry", opts.Registry, "--package", opts.Package, "--protections-url", opts.ProtectionsURL}
	if opts.Version != "" {
		args = append(args, "--version", opts.Version)
	}
	return args
}

func elasticRulesSyncArgs(cmd *cobra.Command) []string {
	return readElasticRulesSyncOptions(cmd).args()
}

func runElasticRulesSync(cmd *cobra.Command) {
	if os.Getenv(operatorSubprocessEnv) == "1" {
		logging.AddWriter(os.Stdout)
	}
	opts := readElasticRulesSyncOptions(cmd)
	db, err := detection.OpenElasticRulesDB(opts.DB, true)
	if err != nil {
		logging.Errorf("elastic-rules-sync: %v", err)
		return
	}
	defer func() { _ = db.Close() }()
	logf := func(line string) { fmt.Println(line) }
	stats, err := detection.SyncElasticRules(context.Background(), db, detection.ElasticRulesSyncOptions{
		Registry: opts.Registry, Package: opts.Package, Version: opts.Version, Logf: logf,
	})
	if err != nil {
		logging.Errorf("elastic-rules-sync: %v", err)
		return
	}
	endpoint, err := detection.SyncProtectionsArtifacts(context.Background(), db, detection.ProtectionsSyncOptions{
		URL: opts.ProtectionsURL, Logf: logf,
	})
	if err != nil {
		logging.Errorf("elastic-rules-sync: %v", err)
		return
	}
	logging.Successf("Elastic rules cache %s: %d SIEM rules from %s, %d behavior, %d YARA, and %d ransomware artifacts (%d skipped)",
		opts.DB, stats.Rules, stats.PackageVersion, endpoint.BehaviorRules, endpoint.YARARules, endpoint.RansomwareRules, stats.Skipped+endpoint.Skipped)
}

func defaultElasticRulesPath() string {
	root := strings.TrimSpace(live.EmpWorkSpace)
	if root == "" {
		if home, err := os.UserHomeDir(); err == nil {
			root = filepath.Join(home, ".emp3r0r")
		}
	}
	return detection.ElasticRulesPath(filepath.Join(root, "detection"))
}

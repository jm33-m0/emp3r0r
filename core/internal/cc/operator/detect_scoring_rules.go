package operator

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection"
	"github.com/jm33-m0/emp3r0r/core/internal/live"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
	"github.com/spf13/cobra"
)

// detectLoopRulesCmd manages custom YAML telemetry rules and scoring profiles
// on the fly (show active rules, hot-load a YAML file locally and/or push to
// LitterBox, or reset back to defaults).
func detectLoopRulesCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rules",
		Short: "Inspect, load, or reset custom YAML telemetry/scoring rules on the fly",
	}
	cmd.AddCommand(
		detectLoopRulesShowCmd(),
		detectLoopRulesLoadCmd(),
		detectLoopRulesResetCmd(),
	)
	return cmd
}

func detectLoopRulesShowCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "show",
		Short: "Show the active telemetry/scoring YAML ruleset",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, _ []string) {
			raw, _ := cmd.Flags().GetBool("yaml")
			rs := detection.ActiveRuleSet()
			logging.Infof("Active telemetry rules: source=%s sha256=%.12s rules=%d correlations=%d",
				rs.Source, rs.SHA256, len(rs.Rules), len(rs.Correlations))
			if raw && len(rs.RawYAML) > 0 {
				fmt.Println(string(rs.RawYAML))
			}
		},
	}
	cmd.Flags().Bool("yaml", false, "Print full raw YAML contents")
	return cmd
}

func detectLoopRulesLoadCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "load <rules.yaml>",
		Short: "Validate and hot-load a custom YAML telemetry/scoring rules file on the fly",
		Args:  cobra.ExactArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			path := strings.TrimSpace(args[0])
			rs, err := detection.WatchRulesFile(path)
			if err != nil {
				logging.Errorf("detect_loop rules load: %v", err)
				return
			}
			logging.Successf("Loaded custom telemetry rules from %s (sha256=%.12s, %d rules, %d correlations; hot-reload enabled)",
				rs.Source, rs.SHA256, len(rs.Rules), len(rs.Correlations))

			push, _ := cmd.Flags().GetBool("push")
			persist, _ := cmd.Flags().GetBool("persist")
			sandboxURL, _ := cmd.Flags().GetString("sandbox")
			platform, _ := cmd.Flags().GetString("platform")
			if push || strings.TrimSpace(sandboxURL) != "" {
				client, err := rulesSandboxClient(sandboxURL, platform)
				if err != nil {
					logging.Errorf("detect_loop rules load: sandbox client: %v", err)
					return
				}
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if err := client.PushRules(ctx, rs.RawYAML, persist); err != nil {
					logging.Errorf("detect_loop rules load: push to sandbox: %v", err)
					return
				}
				logging.Successf("Pushed custom rules to sandbox %s (persist=%v)", client.BaseURL(), persist)
			}
		},
	}
	cmd.Flags().Bool("push", false, "Also push the loaded ruleset to the configured sandbox via PUT /api/rules")
	cmd.Flags().Bool("persist", false, "When pushing to the sandbox, persist the YAML to disk")
	cmd.Flags().String("platform", "windows", "Target lab platform from labs.json (windows or linux)")
	cmd.Flags().String("sandbox", "", "Sandbox URL override (defaults to labs.json platform endpoint)")
	_ = cmd.RegisterFlagCompletionFunc("platform", completeFlagValues("windows", "linux"))
	_ = cmd.RegisterFlagCompletionFunc("sandbox", completeLabSandboxURLs)
	return cmd
}

func detectLoopRulesResetCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "reset",
		Short: "Reset active telemetry/scoring rules back to defaults (locally and optionally on LitterBox)",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, _ []string) {
			detection.ResetActiveRuleSet()
			rs := detection.ActiveRuleSet()
			logging.Successf("Reset local telemetry rules to %s (sha256=%.12s)", rs.Source, rs.SHA256)

			push, _ := cmd.Flags().GetBool("push")
			sandboxURL, _ := cmd.Flags().GetString("sandbox")
			platform, _ := cmd.Flags().GetString("platform")
			if push || strings.TrimSpace(sandboxURL) != "" {
				client, err := rulesSandboxClient(sandboxURL, platform)
				if err != nil {
					logging.Errorf("detect_loop rules reset: sandbox client: %v", err)
					return
				}
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if err := client.ResetRules(ctx); err != nil {
					logging.Errorf("detect_loop rules reset: sandbox reset: %v", err)
					return
				}
				logging.Successf("Reset sandbox %s rules to disk default", client.BaseURL())
			}
		},
	}
	cmd.Flags().Bool("push", false, "Also reset any live API override on the configured sandbox")
	cmd.Flags().String("platform", "windows", "Target lab platform from labs.json (windows or linux)")
	cmd.Flags().String("sandbox", "", "Sandbox URL override")
	_ = cmd.RegisterFlagCompletionFunc("platform", completeFlagValues("windows", "linux"))
	_ = cmd.RegisterFlagCompletionFunc("sandbox", completeLabSandboxURLs)
	return cmd
}

func completeLabSandboxURLs(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	labs, err := detection.LoadLabs(defaultDetectionStoreRoot())
	if err != nil {
		return []string{detection.DefaultSandboxURL}, cobra.ShellCompDirectiveNoFileComp
	}
	var urls []string
	if u := strings.TrimSpace(labs.Windows.URL); u != "" {
		urls = append(urls, u)
	}
	if u := strings.TrimSpace(labs.Linux.URL); u != "" && (len(urls) == 0 || urls[0] != u) {
		urls = append(urls, u)
	}
	return urls, cobra.ShellCompDirectiveNoFileComp
}

func rulesSandboxClient(explicit, platform string) (*detection.Client, error) {
	storeRoot := defaultDetectionStoreRoot()
	url := strings.TrimSpace(explicit)
	if strings.TrimSpace(platform) == "" {
		platform = "windows"
	}
	if url == "" {
		if labs, err := detection.LoadLabs(storeRoot); err == nil {
			url = strings.TrimSpace(labs.ForPlatform(platform).URL)
		}
	}
	if url == "" {
		url = detection.DefaultSandboxURL
	}
	return detection.NewClient(url)
}

func defaultDetectionStoreRoot() string {
	root := strings.TrimSpace(live.EmpWorkSpace)
	if root == "" {
		if home, err := os.UserHomeDir(); err == nil {
			root = filepath.Join(home, ".emp3r0r")
		}
	}
	return filepath.Join(root, "detection")
}

package operator

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/carapace-sh/carapace"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/api/client"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/base/agents"
	c2context "github.com/jm33-m0/emp3r0r/core/internal/cc/context"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/modules"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/internal/live"
	"github.com/jm33-m0/emp3r0r/core/lib/cli"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
	"github.com/spf13/cobra"
)

// Module option values live for a single invocation only. The console
// regenerates the module command tree (flags defaulting to the module's JSON
// defaults) before every run, and runModuleByName reads flag values into a
// per-run map without ever writing them back into the shared module config.
// Omitting a flag therefore always falls back to its JSON default, never to
// the previous run's value.
//
// NOTE: modules are invoked as top-level commands with per-option flags
// (e.g. `sa_whoami --pid 1234`). There is no `use`/`set`/`run` module
// console — do not reintroduce docs or code that assume one.

func addModuleCommands(rootCmd *cobra.Command) {
	mods := make([]*def.ModuleConfig, 0)
	def.Modules.Range(func(_, value any) bool {
		if mod, ok := value.(*def.ModuleConfig); ok && mod != nil {
			mods = append(mods, mod)
		}
		return true
	})
	sort.Slice(mods, func(i, j int) bool {
		return mods[i].Name < mods[j].Name
	})

	for _, mod := range mods {
		func() {
			defer func() {
				if r := recover(); r != nil {
					logging.Errorf("Failed to register command for module %s: %v. Rolling back registration.", mod.Name, r)
					def.Modules.Delete(mod.Name)
				}
			}()

			mod := mod
			flagActions := carapace.ActionMap{}
			cmd := &cobra.Command{
				Use:     mod.Name,
				GroupID: "module",
				Short:   mod.Comment,
				Long:    fmt.Sprintf("Run module %s", mod.Name),
				Args:    cobra.NoArgs,
				Run: func(cmd *cobra.Command, _ []string) {
					runModuleByName(cmd, mod.Name)
				},
			}

			keys := make([]string, 0, len(mod.Options))
			for key := range mod.Options {
				keys = append(keys, key)
			}
			sort.Strings(keys)

			for _, key := range keys {
				opt := mod.Options[key]
				if opt == nil {
					continue
				}
				// Internal parameters are filled in by the C2 before the
				// invocation is packed, so they get no console flag.
				if opt.Internal {
					continue
				}
				help := strings.TrimSpace(opt.Desc)
				if len(opt.Vals) > 0 {
					help = fmt.Sprintf("%s (choices: %s)", help, strings.Join(opt.Vals, ", "))
				}
				if opt.Required {
					help = strings.TrimSpace(help + " [required]")
				}
				// Boolean options are real switches (`--riscv`), not
				// `--riscv 1`; `--riscv=false` remains available.
				if strings.EqualFold(opt.Type, "bool") {
					cmd.Flags().Bool(opt.Name, moduleBoolDefault(opt.Val), help)
				} else {
					cmd.Flags().String(opt.Name, opt.Val, help)
				}
				if len(opt.Vals) > 0 {
					vals := append([]string(nil), opt.Vals...)
					flagActions[opt.Name] = carapace.ActionValues(vals...)
				} else if opt.Name == "token" {
					flagActions[opt.Name] = carapace.ActionCallback(listTokens)
				}
			}
			if len(flagActions) > 0 {
				carapace.Gen(cmd).FlagCompletion(flagActions)
			}

			rootCmd.AddCommand(cmd)
		}()
	}
}

func runModuleByName(cmd *cobra.Command, modName string) {
	modules.SetActiveModule(modName)
	if live.ActiveModule == nil {
		logging.Errorf("No such module: %s", modName)
		return
	}
	mod := live.ActiveModule

	if agents.MustGetActiveAgent() == nil && !mod.IsLocal {
		logging.Errorf("No active agent")
		return
	}

	runtimeFlags := make(map[string]string)
	for optName, opt := range mod.Options {
		flag := cmd.Flags().Lookup(optName)
		if flag == nil {
			// No registered flag (should not happen) — fall back to the JSON default.
			runtimeFlags[optName] = opt.Val
			continue
		}
		// Parameter values live for this run only. The command tree is freshly
		// regenerated before each invocation, so an omitted flag already holds
		// its JSON default; we read it and never write it back into the shared
		// module config (Options.Val stays pristine).
		if flag.Value.Type() == "bool" {
			// Leave untouched injected switches (such as --riscv) unset so the
			// dispatcher picks the target-appropriate default (RVVM on Linux C
			// agents, native COFF on Go/Windows agents) while explicit
			// --riscv / --riscv=false overrides still take effect.
			if !flag.Changed && def.OptionWasInjected(mod.Name, optName) {
				continue
			}
			b, err := cmd.Flags().GetBool(optName)
			if err != nil {
				logging.Errorf("module %s: read flag %s: %v", mod.Name, optName, err)
				continue
			}
			runtimeFlags[optName] = strconv.FormatBool(b)
			continue
		}
		val, err := cmd.Flags().GetString(optName)
		if err != nil {
			logging.Errorf("module %s: read flag %s: %v", mod.Name, optName, err)
			continue
		}
		runtimeFlags[optName] = val
	}

	ctx := &c2context.C2Context{
		Target:    agents.MustGetActiveAgent(),
		Flags:     runtimeFlags,
		OpSession: client.SessionID,
	}
	modules.ModuleRun(ctx)
	if mod.IsLocal {
		logging.Infof("Module %s is local-only; execution remains on C2", mod.Name)
	}
}

func cmdListModules(_ *cobra.Command, _ []string) {
	// table output
	rows := [][]string{}
	def.ForEachModule(func(_ string, mod *def.ModuleConfig) {
		rows = append(rows, []string{mod.Name, mod.Comment})
	})
	tableStr := cli.BuildTable([]string{"Module", "Description"}, rows)
	cli.AdaptiveTable(tableStr)
	logging.Infof("\n%s", tableStr)
}

func cmdSearchModule(cmd *cobra.Command, args []string) {
	results := modules.ModuleSearch(args[0])
	row := [][]string{}
	for _, mod := range results {
		row = append(row, []string{mod.Name, mod.Comment})
	}
	tableStr := cli.BuildTable([]string{"Module", "Description"}, row)
	cli.AdaptiveTable(tableStr)
	logging.Infof("\n%s", tableStr)
}

// moduleBoolDefault turns a manifest's boolean default string into a bool.
func moduleBoolDefault(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

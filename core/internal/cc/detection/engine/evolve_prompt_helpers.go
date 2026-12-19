package engine

import (
	"fmt"
	"sort"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/prompts"
	"github.com/jm33-m0/emp3r0r/core/internal/def"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/mechanisms"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/pe"
)

const (
	peSoundnessPrompt       = prompts.PESoundness
	debuggerSystemPrompt    = prompts.Debugger
	debugEditorSystemPrompt = prompts.DebugEditor
)

var (
	linuxPlannerSystemPrompt  = prompts.LinuxPlanner
	linuxEditorSystemPrompt   = prompts.LinuxEditor
	linuxDebuggerSystemPrompt = prompts.LinuxDebugger
)

func composePrompt(parts ...string) string {
	return strings.Join(parts, "\n\n")
}

func executionStateFor(edr bool) string {
	return prompts.ExecutionState(edr)
}

func plannerSystemPrompt(stages []string) string {
	return plannerSystemPromptFor(stages, true)
}

func plannerSystemPromptFor(stages []string, hasProducer bool) string {
	return prompts.PlannerFor(stages, hasProducer, mechanisms.PromptListFor(platformWindows, hasProducer))
}

func editorSystemPrompt(stages []string) string {
	return editorSystemPromptFor(stages, true)
}

func editorSystemPromptFor(stages []string, hasProducer bool) string {
	return prompts.EditorFor(stages, hasProducer)
}

func roleSystemPrompt(role evolveRole, stages []string) string {
	switch role {
	case rolePlanner:
		return roundPromptFor(plannerSystemPrompt(stages), role)
	case roleEditor:
		return roundPromptFor(editorSystemPrompt(stages), role)
	case roleDebugger:
		return debuggerSystemPrompt
	case roleDebugEditor:
		return debugEditorSystemPrompt
	default:
		return roundPromptFor(editorSystemPrompt(stages), role)
	}
}

func roundPromptFor(base string, role evolveRole) string {
	switch role {
	case roleEditor:
		return base + "\n\n" + prompts.RoundEditorRules
	case rolePlanner:
		return base + "\n\n" + prompts.RoundPlannerRules
	}
	return base
}

// pePolicyBrief renders the module's configured preflight so the model sees
// exactly which checks the host enforces instead of an assumed identity
// template.
func pePolicyBrief(policy pe.PEValidationPolicy) string {
	if policy == (pe.PEValidationPolicy{}) {
		return ""
	}
	state := func(on bool) string {
		if on {
			return "required"
		}
		return "optional"
	}
	level := strings.TrimSpace(policy.ManifestLevel)
	if level == "" {
		level = "any"
	}
	limit := "disabled"
	if policy.MaxBase64Run > 0 {
		limit = fmt.Sprintf("%d bytes", policy.MaxBase64Run)
	}
	subsystem := "any"
	if policy.SubsystemRaw != "" {
		subsystem = fmt.Sprintf("%s (%d)", policy.SubsystemRaw, policy.Subsystem)
	}
	lines := []string{
		"PE carrier preflight policy (module manifest):",
		"- timestamp: " + state(policy.RequireTimestamp),
		"- checksum: " + state(policy.RequireChecksum),
		"- resource directory: " + state(policy.RequireResources),
		"- version info identity: " + state(policy.RequireVersionInfo),
		"- application manifest: " + state(policy.RequireManifest),
		"- manifest execution level: " + level,
		"- maximum uninterrupted base64 run: " + limit,
		"- subsystem: " + subsystem,
	}
	return strings.Join(lines, "\n")
}

// moduleOptionsBrief renders the active module's declared build options so a
// custom loader's controls reach the model without a module name in the
// prompt.
func moduleOptionsBrief(mod *def.ModuleConfig) string {
	if mod == nil || len(mod.Options) == 0 {
		return ""
	}
	names := make([]string, 0, len(mod.Options))
	for name := range mod.Options {
		names = append(names, name)
	}
	sort.Strings(names)
	lines := []string{"Module build options (" + mod.Name + ", from its manifest):"}
	for _, name := range names {
		opt := mod.Options[name]
		if opt == nil {
			continue
		}
		item := "- " + name
		if opt.Type != "" {
			item += " (" + opt.Type + ")"
		}
		if len(opt.Vals) > 0 {
			item += "; choices: " + strings.Join(opt.Vals, ", ")
		}
		if opt.Val != "" {
			item += "; default: " + opt.Val
		}
		if opt.Desc != "" {
			item += ": " + opt.Desc
		}
		lines = append(lines, model.ClipUTF8(item, 500))
	}
	if len(lines) == 1 {
		return ""
	}
	return strings.Join(lines, "\n")
}

func (e *evolver) systemPrompt(role evolveRole) string {
	var prompt string
	if e.platform() == platformLinux {
		prompt = e.linuxSystemPrompt(role)
	} else {
		switch role {
		case roleEditor:
			prompt = roundPromptFor(editorSystemPromptFor(e.cfg.Stages, e.hasProducerPipeline()), role)
		case rolePlanner:
			prompt = roundPromptFor(plannerSystemPromptFor(e.cfg.Stages, e.hasProducerPipeline()), role)
		default:
			prompt = roleSystemPrompt(role, e.cfg.Stages)
		}
		if role != roleDebugger && role != roleDebugEditor {
			prompt = composePrompt(prompt, peSoundnessPrompt)
			if brief := pePolicyBrief(e.peValidationPolicy()); brief != "" {
				prompt = composePrompt(prompt, brief)
			}
		}
	}
	if options := moduleOptionsBrief(e.moduleConfig()); options != "" {
		prompt = composePrompt(prompt, options)
	}
	return prompt
}

// linuxSystemPrompt keeps the shared Linux prompt text but swaps in the
// configured execution states and adds the EDR policy only when the edr stage
// runs.
func (e *evolver) linuxSystemPrompt(role evolveRole) string {
	var prompt string
	switch role {
	case rolePlanner:
		prompt = prompts.LinuxPlanner
	case roleDebugger:
		prompt = prompts.LinuxDebugger
	case roleDebugEditor:
		return prompts.DebugEditor
	default:
		prompt = prompts.LinuxEditor
	}
	if role == roleDebugger {
		return prompt
	}
	prompt = roundPromptFor(prompt, role)
	edr := e.edrSelected()
	if !edr {
		return prompt
	}
	prompt = strings.Replace(prompt, prompts.ExecutionState(false), prompts.ExecutionState(edr), 1)
	marker := "Decision rules:"
	if role == roleEditor {
		marker = "Work loop:"
	}
	return strings.Replace(prompt, marker, prompts.EDRVerdict+"\n\n"+marker, 1)
}

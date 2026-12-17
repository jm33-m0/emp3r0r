package detection

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/Autumn-27/norma/tool"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
	"github.com/jm33-m0/emp3r0r/core/lib/modconfig"
)

type buildOptionsRequest struct {
	Module  string            `json:"module"`
	Options map[string]string `json:"options"`
	Reset   []string          `json:"reset"`
}

func decodeBuildOptionsRequest(raw json.RawMessage) (buildOptionsRequest, error) {
	var args buildOptionsRequest
	if err := json.Unmarshal(raw, &args); err != nil {
		return buildOptionsRequest{}, err
	}
	return args, nil
}

func (e *evolver) resolveBuildOptionsTarget(moduleArg string) (string, def.ModOptions, bool, error) {
	moduleName := strings.ToLower(strings.TrimSpace(moduleArg))
	if moduleName == "" {
		moduleName = e.cfg.Module
	}
	root, err := e.root(moduleName)
	if err != nil {
		return "", nil, false, err
	}
	if !root.Writable {
		return "", nil, false, fmt.Errorf("source root %s is read-only", root.Name)
	}
	declared, err := moduleOptions(root.Dir, moduleName)
	if err != nil {
		return "", nil, false, err
	}
	return moduleName, declared, !strings.EqualFold(moduleName, e.cfg.Module), nil
}

func (e *evolver) deleteBuildOption(moduleName, name string, isProducer bool) {
	if isProducer {
		e.producerOpts.Delete(producerOptionKey(moduleName, name))
		return
	}
	e.buildOpts.Delete(name)
}

func (e *evolver) storeBuildOption(moduleName, name, value string, isProducer bool) {
	if isProducer {
		e.producerOpts.Store(producerOptionKey(moduleName, name), value)
		return
	}
	e.buildOpts.Store(name, value)
}

func (e *evolver) applyBuildOptionSets(moduleName string, declared def.ModOptions, options map[string]string, isProducer bool, current map[string]string) (bool, error) {
	changed := false
	for name, value := range options {
		name = strings.ToLower(strings.TrimSpace(name))
		opt, ok := declared[name]
		if !ok || opt == nil {
			return false, fmt.Errorf("%s has no build option %q; available: %s",
				moduleName, name, producerOptionNames(declared))
		}
		if opt.Internal {
			return false, fmt.Errorf("%s option %q is filled in by the C2", moduleName, name)
		}
		if e.hostOwnedBuildOption(moduleName, declared, name) {
			return false, fmt.Errorf("%s option %q is filled in by the host", moduleName, name)
		}
		value = strings.TrimSpace(value)
		if err := modconfig.ValidateOption(opt, value); err != nil {
			return false, fmt.Errorf("%s option %q: %w", moduleName, name, err)
		}
		if !isProducer && strings.EqualFold(moduleName, e.cfg.Module) {
			if err := e.validateDetonationOption(name, value); err != nil {
				return false, err
			}
		}
		if value == "" {
			e.deleteBuildOption(moduleName, name, isProducer)
			delete(current, name)
		} else {
			e.storeBuildOption(moduleName, name, value, isProducer)
			current[name] = value
		}
		changed = true
	}
	return changed, nil
}

func (e *evolver) applyBuildOptionResets(moduleName string, declared def.ModOptions, resets []string, isProducer bool, current map[string]string) (bool, error) {
	changed := false
	for _, name := range resets {
		name = strings.ToLower(strings.TrimSpace(name))
		if _, ok := declared[name]; !ok {
			return false, fmt.Errorf("%s has no build option %q; available: %s",
				moduleName, name, producerOptionNames(declared))
		}
		e.deleteBuildOption(moduleName, name, isProducer)
		delete(current, name)
		changed = true
	}
	return changed, nil
}

func (e *evolver) buildOptionViews(moduleName string, declared def.ModOptions, current map[string]string, origin string) ([]optionView, []string) {
	views := make([]optionView, 0, len(declared))
	hostManaged := make([]string, 0, 3)
	names := make([]string, 0, len(declared))
	for name := range declared {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		opt := declared[name]
		if opt == nil || opt.Internal {
			continue
		}
		view := optionView{
			Name:        name,
			Default:     clipOptionText(opt.Val, 300),
			Choices:     opt.Vals,
			Description: clipOptionText(opt.Desc, 300),
			Origin:      origin,
		}
		if value, ok := current[name]; ok {
			view.Value = clipOptionText(value, 300)
		} else {
			view.Value = view.Default
			view.Origin = "module-default"
		}
		if e.hostOwnedBuildOption(moduleName, declared, name) {
			view.HostManaged = true
			view.Origin = "host"
			hostManaged = append(hostManaged, name)
		}
		views = append(views, view)
	}
	return views, hostManaged
}

func (e *evolver) buildOptionsToolDescriptions() (description, moduleDescription string) {
	description = "List or change build options for the next build. Options are the parameters declared in the module's config.json; " +
		"unknown names, invalid choices, and host-filled values are rejected. Module options change the host container, " +
		"injection path, sacrificial process, or call-stack spoofing; producer options change the wrapper, for example Crystal Palace " +
		"link options. Call with no options to list effective values and choices. `reset` removes an override so the module's own " +
		"default applies. Build options are not traits: they apply to the next round's candidate builds and are restored when the round ends."
	moduleDescription = "Writable source root: the payload module (default), donut, or crystal_pack."
	if e.platform() == platformLinux {
		description = "List or change stager_linux build options. The module's config.json declares transport, unpacker, sleep mask, " +
			"dynload mode, hash style, ECH, and supervision. format and agent-pic are host-owned: PenguinBox executes an ELF and the host " +
			"embeds the generated C agent PIC. Call with no options to list effective values and choices; `reset` restores one default. " +
			"Build options are not traits: they apply to the next round's candidate builds and are restored when the round ends."
		moduleDescription = "Writable source root: the payload module (default) or malasada."
	}
	return description, moduleDescription
}

func buildOptionsToolSchema(moduleDescription string) map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"module": map[string]any{
				"type":        "string",
				"description": moduleDescription,
			},
			"options": map[string]any{
				"type":                 "object",
				"description":          "Build options to set for the next build; values are strings.",
				"additionalProperties": map[string]any{"type": "string"},
			},
			"reset": map[string]any{
				"type":        "array",
				"description": "Option names to remove so the module's own default applies.",
				"items":       map[string]any{"type": "string"},
			},
		},
	}
}

func (e *evolver) runBuildOptionsTool(raw json.RawMessage) (tool.Result, error) {
	args, err := decodeBuildOptionsRequest(raw)
	if err != nil {
		return tool.Errorf("invalid arguments"), nil
	}
	moduleName, declared, isProducer, err := e.resolveBuildOptionsTarget(args.Module)
	if err != nil {
		return tool.Errorf(fmt.Sprintf("%v", err)), nil
	}
	current := e.buildOptionsSnapshot()
	origin := "override"
	if isProducer {
		current = e.producerOptionsSnapshot(moduleName)
	}
	optionsChanged, err := e.applyBuildOptionSets(moduleName, declared, args.Options, isProducer, current)
	if err != nil {
		return tool.Errorf(fmt.Sprintf("%v", err)), nil
	}
	resetsChanged, err := e.applyBuildOptionResets(moduleName, declared, args.Reset, isProducer, current)
	if err != nil {
		return tool.Errorf(fmt.Sprintf("%v", err)), nil
	}
	views, hostManaged := e.buildOptionViews(moduleName, declared, current, origin)
	message := "these are the build options the next round's candidates use"
	if optionsChanged || resetsChanged {
		e.logClass(logging.ClassEdit, "build options %s: %s", moduleName, formatBuildOptions(current))
		message = "build options applied; the next round's candidates use them, and the round restores the previous values when it ends"
	}
	out := map[string]any{
		"module":       moduleName,
		"options":      current,
		"available":    views,
		"host_managed": hostManaged,
		"message":      message,
	}
	data, _ := json.Marshal(out)
	return tool.Text(string(data)), nil
}

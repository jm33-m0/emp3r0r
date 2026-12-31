package mcp

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/lib/modconfig"
)

// ObjectSchema builds the JSON schema for a tool's arguments. It is shared
// with the MCP tool definitions so both surfaces advertise the same shapes.
func ObjectSchema(props map[string]any, required ...string) map[string]any {
	s := map[string]any{
		"type":                 "object",
		"properties":           props,
		"additionalProperties": false,
	}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

// StringProp describes a string tool argument.
func StringProp(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

// IntegerProp describes an integer tool argument.
func IntegerProp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

// BooleanProp describes a boolean tool argument.
func BooleanProp(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}

// NormalizeModuleFlags validates flags, applies required defaults, and returns
// the exact console command plus the normalized flag map used for dispatch.
func NormalizeModuleFlags(mod *def.ModuleConfig, flags map[string]string) (string, []string, map[string]string) {
	values := make(map[string]any, len(flags))
	for k, v := range flags {
		values[k] = v
	}
	return renderModuleCommand(mod, values)
}

// ValidateCommandLine rejects control characters in a proposed shell command.
func ValidateCommandLine(s string) error {
	return validateSingleLine(s)
}

// validateSingleLine rejects control characters that could turn one proposed
// command into several or corrupt the console rendering.
func validateSingleLine(s string) error {
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == 0:
			return fmt.Errorf("command must be a single line without control characters")
		case r < 0x20 && r != '\t':
			return fmt.Errorf("command contains a control character")
		case unicode.Is(unicode.Cf, r):
			return fmt.Errorf("command contains a formatting character")
		}
	}
	return nil
}

// renderModuleCommand validates flag values and renders the exact console
// command. It also returns the normalized flag map for a real dispatch.
func renderModuleCommand(mod *def.ModuleConfig, values map[string]any) (string, []string, map[string]string) {
	supplied := make(map[string]string, len(values))
	var problems []string
	for key, value := range values {
		opt, exists := mod.Options[key]
		if !exists || opt == nil {
			problems = append(problems, fmt.Sprintf("unknown option --%s", key))
			continue
		}
		if opt.Internal {
			problems = append(problems, fmt.Sprintf("--%s is filled in by the C2 and has no console flag", key))
			continue
		}
		val := stringifyFlag(value)
		if err := modconfig.ValidateOption(opt, val); err != nil {
			problems = append(problems, err.Error())
			continue
		}
		supplied[key] = val
	}
	for key, opt := range mod.Options {
		if opt == nil || opt.Internal || !opt.Required {
			continue
		}
		val, ok := supplied[key]
		if !ok {
			val = opt.Val
		}
		if strings.TrimSpace(val) == "" {
			problems = append(problems, fmt.Sprintf("required option --%s is missing", key))
		}
	}

	names := make([]string, 0, len(mod.Options))
	for key := range mod.Options {
		names = append(names, key)
	}
	sort.Strings(names)
	parts := []string{mod.Name}
	for _, key := range names {
		opt := mod.Options[key]
		if opt == nil || opt.Internal {
			continue
		}
		val, explicit := supplied[key]
		if !explicit {
			if !opt.Required || strings.TrimSpace(opt.Val) == "" {
				continue
			}
			val = opt.Val
		}
		if strings.EqualFold(opt.Type, "bool") {
			b, _ := strconv.ParseBool(val)
			if b {
				parts = append(parts, "--"+key)
			} else {
				parts = append(parts, "--"+key+"=false")
			}
			continue
		}
		parts = append(parts, "--"+key, shellQuote(val))
	}
	return strings.Join(parts, " "), problems, supplied
}

func stringifyFlag(value any) string {
	switch v := value.(type) {
	case nil:
		return ""
	case string:
		return v
	case bool:
		return strconv.FormatBool(v)
	case float64:
		if v == math.Trunc(v) {
			return strconv.FormatInt(int64(v), 10)
		}
		return strconv.FormatFloat(v, 'f', -1, 64)
	case json.Number:
		return v.String()
	default:
		return fmt.Sprint(v)
	}
}

func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	safe := true
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case strings.ContainsRune("_./:=@%+-,", r):
		default:
			safe = false
		}
		if !safe {
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

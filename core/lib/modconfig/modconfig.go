// Package modconfig parses emp3r0r module manifests (config.json) and turns
// operator-supplied flag values into a fully resolved invocation. It is the
// single source of truth for module parameter typing: the C2 and the
// standalone debugging tools (cmd/bofrunner) both build their arguments
// through it, so a parameter declared once behaves identically everywhere.
package modconfig

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/lib/coffloader"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

var moduleParameterName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// ReadConfigs reads config.json which may define one or more modules.
//
// JSON format (unified)
// ─────────────────────
//
//	{
//	  "name": "hello_linux",
//	  "parameters": [
//	    { "name":"who", "description":"...", "default":"World",
//	      "type":"cstr", "required":false }
//	  ],
//	  "agent_config": { "type":"coff", ... },
//	  "invocation":  { "coff_export":"go" }
//	}
//
// The "type" field in each parameter is the single source of truth for both
// input validation (C2 side) and COFF wire-packing (agent side).
func ReadConfigs(file string) (configs []*def.ModuleConfig, err error) {
	// optionJSON is the unified parameter declaration.
	type optionJSON struct {
		Name     string   `json:"name"`
		Desc     string   `json:"description"`
		Val      string   `json:"default"`
		Vals     []string `json:"choices"`
		Type     string   `json:"type"`
		Required bool     `json:"required"`
		Min      *float64 `json:"min"`
		Max      *float64 `json:"max"`
		ArgvFlag string   `json:"argv_flag"`
		Internal bool     `json:"internal"`
	}

	type invocationArgJSON struct {
		Literal string `json:"literal"`
		Flag    string `json:"flag"`
	}

	type invocationJSON struct {
		Argv         []invocationArgJSON `json:"argv"`
		CoffExport   string              `json:"coff_export"`
		DllEntry     string              `json:"dll_entry"`
		DllFileParam string              `json:"dll_file_param"`
	}

	type agentConfigJSON struct {
		Exec         string   `json:"exec"`
		Files        []string `json:"files"`
		Type         string   `json:"type"`
		CoffExport   string   `json:"coff_export"`
		DllEntry     string   `json:"dll_entry"`
		DllFileParam string   `json:"dll_file_param"`
	}

	type moduleConfigJSON struct {
		Name         string                     `json:"name"`
		Build        string                     `json:"build"`
		Author       string                     `json:"author"`
		Date         string                     `json:"date"`
		Comment      string                     `json:"comment"`
		IsLocal      bool                       `json:"is_local"`
		Platform     string                     `json:"platform"`
		Detection    bool                       `json:"detection"`
		Path         string                     `json:"path"`
		AgentConfig  agentConfigJSON            `json:"agent_config"`
		AgentConfigs map[string]agentConfigJSON `json:"agent_configs"`
		Parameters   []optionJSON               `json:"parameters"`
		Invocation   invocationJSON             `json:"invocation"`
		Dependencies []string                   `json:"dependencies"`
		// ModuleFilesMemFS uploads and caches all companion files in
		// encrypted memfs so multi-file starlark modules can read them via
		// read_file("memfs:///...").
		ModuleFilesMemFS bool     `json:"module_files_memfs"`
		RiscvLibraries   []string `json:"riscv_libraries"`
		// Optional operator-facing help: ready-to-run examples and a longer
		// description. They are metadata only and never change invocation.
		Examples []string `json:"examples"`
		Help     string   `json:"help"`
		// Opsec describes the module's operational footprint for the
		// deterministic reviewer. Metadata only.
		Opsec *def.OpsecProfile `json:"opsec"`
		// Preflight declares the host checks a local build must pass. It is
		// per-module configuration, not a loader-name allowlist.
		Preflight        *def.ModulePreflight `json:"preflight"`
		ShellcodeExt     string               `json:"shellcode_ext"`
		Producer         bool                 `json:"producer"`
		BeaconKinds      []string             `json:"beacon_kinds"`
		ContractDocs     []string             `json:"contract_docs"`
		ContractPrefixes []string             `json:"contract_prefixes"`
		ContractQuery    []string             `json:"contract_query"`
		RequiresFiles    []string             `json:"requires_files"`
		RequiresTools    []string             `json:"requires_tools"`
	}

	jsonData, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("read %s: %v", file, err)
	}

	var rawList []moduleConfigJSON
	if err = json.Unmarshal(jsonData, &rawList); err != nil {
		var raw moduleConfigJSON
		if err = json.Unmarshal(jsonData, &raw); err != nil {
			return nil, fmt.Errorf("failed to unmarshal JSON config: %v", err)
		}
		rawList = []moduleConfigJSON{raw}
	}

	for _, raw := range rawList {
		config := def.ModuleConfig{
			Name:      raw.Name,
			Build:     raw.Build,
			Author:    raw.Author,
			Date:      raw.Date,
			Comment:   raw.Comment,
			IsLocal:   raw.IsLocal,
			Platform:  raw.Platform,
			Detection: raw.Detection,
			Path:      raw.Path,
			Options:   def.ModOptions{},
			AgentConfig: def.AgentModuleConfig{
				Exec:  raw.AgentConfig.Exec,
				Files: raw.AgentConfig.Files,
				Type:  raw.AgentConfig.Type,
			},
			ModuleFilesMemFS: raw.ModuleFilesMemFS,
			Examples:         raw.Examples,
			Help:             raw.Help,
			Opsec:            raw.Opsec,
			Preflight:        raw.Preflight,
			ShellcodeExt:     raw.ShellcodeExt,
			Producer:         raw.Producer,
			BeaconKinds:      raw.BeaconKinds,
			ContractDocs:     raw.ContractDocs,
			ContractPrefixes: raw.ContractPrefixes,
			ContractQuery:    raw.ContractQuery,
			RequiresFiles:    raw.RequiresFiles,
			RequiresTools:    raw.RequiresTools,
		}

		config.Invocation.CoffExport = raw.Invocation.CoffExport
		config.Invocation.DllEntry = raw.Invocation.DllEntry
		config.Invocation.DllFileParam = raw.Invocation.DllFileParam
		config.Dependencies = raw.Dependencies
		config.RiscvLibraries = raw.RiscvLibraries

		// Reject payload kinds the agent cannot run in-process. Only coff,
		// starlark and dll are loadable from config.json; built-in Go modules
		// are registered internally in def.populateModules and never parsed
		// from a manifest. Local C2 plugins carry no agent payload, so they are
		// exempt.
		if !config.IsLocal {
			switch strings.ToLower(strings.TrimSpace(config.AgentConfig.Type)) {
			case "coff", "starlark", "dll", "so":
			default:
				return nil, fmt.Errorf("module %q: unsupported agent_config.type %q (supported: coff, starlark, dll, so)", config.Name, config.AgentConfig.Type)
			}
		}

		seenParams := make(map[string]bool)
		for _, p := range raw.Parameters {
			if p.Name == "" {
				continue
			}
			if !moduleParameterName.MatchString(p.Name) {
				return nil, fmt.Errorf("module %q: invalid parameter name %q", raw.Name, p.Name)
			}
			if seenParams[p.Name] {
				logging.Warningf("Module '%s' config warning: duplicate parameter '%s' defined", raw.Name, p.Name)
			}
			seenParams[p.Name] = true

			// Check for conflicts with reserved command-line flags
			if p.Name == "help" {
				logging.Warningf("Module '%s' config warning: parameter '%s' conflicts with the reserved --help flag", raw.Name, p.Name)
			}

			// The C2 fills internal parameters and the console exposes no flag
			// for them, so requiring one could only ever fail before a dispatch
			// that would have supplied it.
			required := p.Required && !p.Internal
			config.Options[p.Name] = &def.ModOption{
				Name:     p.Name,
				Desc:     p.Desc,
				Val:      p.Val,
				Vals:     p.Vals,
				Type:     p.Type,
				Required: required,
				Min:      p.Min,
				Max:      p.Max,
				ArgvFlag: p.ArgvFlag,
				Internal: p.Internal,
			}
		}

		isCOFF := strings.EqualFold(raw.AgentConfig.Type, "coff")
		isDLL := strings.EqualFold(raw.AgentConfig.Type, "dll")

		// DLL defaults (in-memory DLL loader convention)
		if isDLL {
			if config.Invocation.DllEntry == "" {
				config.Invocation.DllEntry = "go"
			}
			if config.Invocation.DllFileParam == "" {
				config.Invocation.DllFileParam = "file"
			}
		}

		// Literal-only argv prefix entries
		for _, a := range raw.Invocation.Argv {
			config.Invocation.Argv = append(config.Invocation.Argv, def.InvocationArg{
				Literal: a.Literal,
				Flag:    a.Flag,
			})
		}

		// Derive argv entries from ordered parameters
		for _, p := range raw.Parameters {
			if p.Name == "" {
				continue
			}
			config.Invocation.Argv = append(config.Invocation.Argv, def.InvocationArg{
				Flag:  p.ArgvFlag,
				Param: p.Name,
			})
		}

		// Derive CoffInvocation from parameters.
		// COFF modules pack their exported entry (usually "go"). DLL loader
		// modules use DllEntry as the BOF entry name instead.
		coffExport := raw.Invocation.CoffExport
		if isDLL {
			coffExport = config.Invocation.DllEntry
		}
		if (isCOFF || isDLL) && coffExport != "" {
			coff := def.CoffInvocation{Export: coffExport}
			for _, p := range raw.Parameters {
				if p.Name == "" {
					continue
				}
				// The BOF file path is a control parameter for DLL modules,
				// not a BOF argument.
				if isDLL && config.Invocation.DllFileParam != "" && p.Name == config.Invocation.DllFileParam {
					continue
				}
				coff.Args = append(coff.Args, def.CoffArgSpec{
					Param: p.Name,
				})
			}
			config.Invocation.Coff = &coff
		}

		// Implementation-specific payloads. A module may ship a Starlark
		// implementation for Go agents and a BOF implementation for C agents
		// under the same name; the dispatcher selects one by AgentImpl.
		if len(raw.AgentConfigs) > 0 {
			config.AgentVariants = make(map[string]def.AgentModuleVariant, len(raw.AgentConfigs))
			seenImpl := make(map[string]bool, len(raw.AgentConfigs))
			for impl, vac := range raw.AgentConfigs {
				key := strings.ToLower(strings.TrimSpace(impl))
				if seenImpl[key] {
					return nil, fmt.Errorf("module %q: duplicate agent_configs entry %q", config.Name, key)
				}
				seenImpl[key] = true
				if key != "go" && key != "c" {
					return nil, fmt.Errorf("module %q: unsupported agent_configs key %q (supported: go, c)", config.Name, impl)
				}
				if !config.IsLocal {
					switch strings.ToLower(strings.TrimSpace(vac.Type)) {
					case "coff", "starlark", "dll", "so":
					default:
						return nil, fmt.Errorf("module %q: agent_configs[%s] has unsupported type %q (supported: coff, starlark, dll, so)", config.Name, key, vac.Type)
					}
				}
				variant := def.AgentModuleVariant{
					AgentConfig: def.AgentModuleConfig{
						Exec:  vac.Exec,
						Files: vac.Files,
						Type:  vac.Type,
					},
				}
				vIsCOFF := strings.EqualFold(vac.Type, "coff")
				vIsDLL := strings.EqualFold(vac.Type, "dll")
				variant.DllEntry = vac.DllEntry
				variant.DllFileParam = vac.DllFileParam
				if vIsDLL {
					if variant.DllEntry == "" {
						variant.DllEntry = raw.Invocation.DllEntry
					}
					if variant.DllEntry == "" {
						variant.DllEntry = "go"
					}
					if variant.DllFileParam == "" {
						variant.DllFileParam = raw.Invocation.DllFileParam
					}
					if variant.DllFileParam == "" {
						variant.DllFileParam = "file"
					}
				}
				vExport := vac.CoffExport
				if vExport == "" {
					vExport = raw.Invocation.CoffExport
				}
				if vIsDLL {
					vExport = variant.DllEntry
				}
				if (vIsCOFF || vIsDLL) && vExport != "" {
					vcoff := def.CoffInvocation{Export: vExport}
					for _, p := range raw.Parameters {
						if p.Name == "" {
							continue
						}
						if vIsDLL && variant.DllFileParam != "" && p.Name == variant.DllFileParam {
							continue
						}
						vcoff.Args = append(vcoff.Args, def.CoffArgSpec{Param: p.Name})
					}
					variant.Coff = &vcoff
				}
				config.AgentVariants[key] = variant
			}
		}

		// BOF modules map their loader as an in-memory dependency: the
		// COFFLoader DLL on Windows, the coffloader_linux shared object on
		// Linux. Add the right one automatically; appendDependency keeps any
		// dependency the manifest already declares rather than duplicating it.
		if isCOFF {
			switch {
			case def.IsWindowsPlatform(raw.Platform):
				appendDependency(&config, "coffloader")
			case def.IsLinuxPlatform(raw.Platform):
				appendDependency(&config, "coffloader_linux")
			}
		}

		configs = append(configs, &config)
	}

	return configs, nil
}

// appendDependency adds a module dependency unless it is already present
// (case-insensitively, since module names are compared case-insensitively).
func appendDependency(config *def.ModuleConfig, name string) {
	for _, dep := range config.Dependencies {
		if strings.EqualFold(dep, name) {
			return
		}
	}
	config.Dependencies = append(config.Dependencies, name)
}

// typeToWireToken maps the unified parameter type to a COFFLoader wire token.
// Returns "" for non-COFF types (starlark, string, int, …); the caller should
// only pass COFF-relevant types.
//
// Wire token conventions follow the COFFLoader beacon_generate.py standard:
//
//	z      – UTF-8 C-string (addString)
//	Z      – UTF-16LE wide string (addWString)
//	i      – 32-bit integer (addint)
//	s      – 16-bit short integer (addshort)
//	b      – length-prefixed binary blob (base64 input)
func typeToWireToken(typeName string) string {
	// Canonical single-char tokens are case-sensitive: z is narrow, Z is wide,
	// s is short.
	switch typeName {
	case "z":
		return "z"
	case "Z":
		return "Z"
	case "i":
		return "i"
	case "s":
		return "s"
	case "b":
		return "b"
	}

	switch strings.ToLower(typeName) {
	case "cstr", "string", "str", "lpstr":
		return "z"
	case "wstr", "wstring", "lpwstr", "w":
		return "Z"
	case "int", "dword", "uint32", "uint", "int32", "port", "bool":
		return "i"
	case "short", "word", "int16":
		return "s"
	case "binary", "base64":
		return "b"
	default:
		return ""
	}
}

// coffArgNeedsZero reports whether a rendered COFF argument value must be
// replaced with a zero value: numeric wire types (i/s) reject an empty string
// when packed on the agent side.
func coffArgNeedsZero(typed any, wireTyp string) bool {
	if s, ok := typed.(string); ok && s == "" {
		return wireTyp == "i" || wireTyp == "s"
	}
	return false
}

// coffArgZeroValue returns a valid zero value for a COFF wire token so a
// declared BOF argument is always packed even when the operator left it empty.
func coffArgZeroValue(wireTyp string) any {
	switch wireTyp {
	case "i", "s":
		return float64(0)
	default:
		return ""
	}
}

// ResolveInvocation renders an invocation with concrete values from module options.
//
// For COFF modules the WireType on each ResolvedCoffArg is derived from the
// parameter's unified "type" field via typeToWireToken.
func ResolveInvocation(config *def.ModuleConfig, flags map[string]string) (def.ResolvedInvocation, error) {
	resolved := def.ResolvedInvocation{}

	// ── token (Windows impersonation) ─────────────────────────────────────
	// The "token" option is special: it is not passed as argv but wired
	// directly into ResolvedInvocation.Token for the agent's ExecuteAsToken.
	if tokenSID, ok := flags["token"]; ok {
		resolved.Token = strings.TrimSpace(tokenSID)
	}

	// ── --user netlogon session + Kerberos ticket (Windows) ────────────────
	// Injected options: --user creates/reuses a netlogon session for the user
	// and --ticket imports a KRB-CRED into the resolved session before the
	// module runs. Only wired when the option was injected (i.e. the module
	// did not declare its own "user"/"ticket" parameter).
	if def.OptionWasInjected(config.Name, "user") {
		if user, ok := flags["user"]; ok {
			resolved.SessionUser = strings.TrimSpace(user)
		}
	}
	if def.OptionWasInjected(config.Name, "ticket") {
		if ticket, ok := flags["ticket"]; ok {
			resolved.Ticket = strings.TrimSpace(ticket)
		}
	}

	// ── dependencies & DLL invocation ─────────────────────────────────────
	resolved.Dependencies = config.Dependencies
	resolved.DllEntry = config.Invocation.DllEntry

	lookupOpt := func(name string) (*def.ModOption, string, error) {
		if config.Options != nil {
			if opt, ok := config.Options[name]; ok && opt != nil {
				if val, ok := flags[name]; ok {
					return opt, val, nil
				}
				return opt, opt.Val, nil
			}
		}
		return nil, "", fmt.Errorf("option %s not defined", name)
	}

	coerceVal := func(name string) (string, any, error) {
		opt, val, err := lookupOpt(name)
		if err != nil {
			return "", nil, err
		}
		return renderOptionValue(opt, val)
	}

	// Starlark modules receive a positional argument list: scripts coerce
	// values themselves. BOF arg packing (type validation, zero-filling,
	// dropping empty args) must not apply here, because dropping an empty
	// optional arg would shift every subsequent positional argument.
	isPositional := strings.EqualFold(config.AgentConfig.Type, "starlark")
	rawVal := func(name string) (string, error) {
		opt, val, err := lookupOpt(name)
		if err != nil {
			return "", err
		}
		if strings.TrimSpace(val) == "" && opt.Required {
			return "", fmt.Errorf("option %s is required", opt.Name)
		}
		return val, nil
	}

	// ── argv ──────────────────────────────────────────────────────────────
	for _, arg := range config.Invocation.Argv {
		switch {
		case arg.Literal != "":
			resolved.Argv = append(resolved.Argv, arg.Literal)
		case arg.Flag != "" && arg.Param != "":
			var strVal string
			var err error
			if isPositional {
				strVal, err = rawVal(arg.Param)
			} else {
				strVal, _, err = coerceVal(arg.Param)
			}
			if err != nil {
				return resolved, err
			}
			if !isPositional && strVal == "" {
				continue
			}
			resolved.Argv = append(resolved.Argv, arg.Flag, strVal)
		case arg.Param != "":
			var strVal string
			var err error
			if isPositional {
				strVal, err = rawVal(arg.Param)
			} else {
				strVal, _, err = coerceVal(arg.Param)
			}
			if err != nil {
				return resolved, err
			}
			if !isPositional && strVal == "" {
				continue
			}
			resolved.Argv = append(resolved.Argv, strVal)
		}
	}

	// ── COFF packing ─────────────────────────────────────────────────────
	// Wire type comes from the parameter's unified "type" field.
	// Every declared BOF argument is always packed, even when the operator
	// did not supply a value, so the BOF always receives a well-formed arg
	// list and never dereferences a NULL BeaconDataExtract result.
	if config.Invocation.Coff != nil {
		coffInv := &def.ResolvedCoffInvocation{Export: config.Invocation.Coff.Export}
		for _, arg := range config.Invocation.Coff.Args {
			opt, val, lookupErr := lookupOpt(arg.Param)
			if lookupErr != nil {
				return resolved, lookupErr
			}
			wireTyp := typeToWireToken(opt.Type)
			_, typed, renderErr := renderOptionValue(opt, val)
			if renderErr != nil || coffArgNeedsZero(typed, wireTyp) {
				logging.Warningf("BOF arg '%s' (%s) not supplied, packing zero value", arg.Param, wireTyp)
				typed = coffArgZeroValue(wireTyp)
			}
			coffInv.Args = append(coffInv.Args, def.ResolvedCoffArg{
				WireType: wireTyp,
				Value:    typed,
			})
		}
		resolved.Coff = coffInv
	}

	// ── DLL file parameter ────────────────────────────────────────────────
	// The named parameter points at the BOF object file on the agent
	// (memfs:/// or disk). It is resolved here but not packed as a BOF arg.
	if config.Invocation.DllFileParam != "" {
		fileVal, _, err := coerceVal(config.Invocation.DllFileParam)
		if err != nil {
			return resolved, err
		}
		resolved.DllFileValue = fileVal
	}

	return resolved, nil
}

// renderOptionValue validates and returns both string and typed representations.
// The unified "type" field covers both non-COFF validation types (string, int,
// uint, bool, port, base64) and COFF wire types (cstr, wstr, dword, short,
// binary).  COFF-specific types fall through to the nearest generic equivalent.
func renderOptionValue(opt *def.ModOption, val string) (string, any, error) {
	val = strings.TrimSpace(val)
	if val == "" {
		if opt.Required {
			return "", nil, fmt.Errorf("option %s is required", opt.Name)
		}
		return "", "", nil
	}

	if len(opt.Vals) > 0 {
		found := false
		for _, v := range opt.Vals {
			if v == val {
				found = true
				break
			}
		}
		if !found {
			return "", nil, fmt.Errorf("option %s must be one of %v", opt.Name, opt.Vals)
		}
	}

	switch strings.ToLower(opt.Type) {
	// ── Boolean ────────────────────────────────────────────────────────
	case "bool":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return "", nil, fmt.Errorf("option %s expects bool: %w", opt.Name, err)
		}
		return strconv.FormatBool(b), b, nil

	// ── Signed / unsigned integers ─────────────────────────────────────
	// Generic:        int, uint, port
	// COFF aliases:   dword/i/uint32/int32, short/word/int16
	case "int", "dword", "i", "uint32", "int32":
		num, err := strconv.ParseInt(val, 10, 64)
		if err != nil {
			return "", nil, fmt.Errorf("option %s expects int: %w", opt.Name, err)
		}
		if opt.Min != nil && float64(num) < *opt.Min {
			return "", nil, fmt.Errorf("option %s below min", opt.Name)
		}
		if opt.Max != nil && float64(num) > *opt.Max {
			return "", nil, fmt.Errorf("option %s above max", opt.Name)
		}
		return fmt.Sprintf("%d", num), float64(num), nil

	case "uint", "port":
		num, err := strconv.ParseUint(val, 10, 64)
		if err != nil {
			return "", nil, fmt.Errorf("option %s expects uint: %w", opt.Name, err)
		}
		if opt.Min != nil && float64(num) < *opt.Min {
			return "", nil, fmt.Errorf("option %s below min", opt.Name)
		}
		if opt.Max != nil && float64(num) > *opt.Max {
			return "", nil, fmt.Errorf("option %s above max", opt.Name)
		}
		return fmt.Sprintf("%d", num), float64(num), nil

	case "short", "word", "int16":
		num, err := strconv.ParseInt(val, 10, 16)
		if err != nil {
			return "", nil, fmt.Errorf("option %s expects int16: %w", opt.Name, err)
		}
		if opt.Min != nil && float64(num) < *opt.Min {
			return "", nil, fmt.Errorf("option %s below min", opt.Name)
		}
		if opt.Max != nil && float64(num) > *opt.Max {
			return "", nil, fmt.Errorf("option %s above max", opt.Name)
		}
		return fmt.Sprintf("%d", num), float64(num), nil

	// ── String variants ────────────────────────────────────────────────
	// Generic:       string
	// COFF aliases:  cstr/s/lpstr (UTF-8), wstr/w/lpwstr (UTF-16LE)
	// Both are treated as plain Go strings on the C2 side; the agent's
	// coffloader handles the actual encoding difference.
	case "string", "cstr", "s", "lpstr", "wstr", "w", "lpwstr", "wstring":
		return val, val, nil

	// ── Binary / base64 ───────────────────────────────────────────────
	// Accepted as-is (base64 string); agent unpacks.
	case "binary", "b", "base64":
		return val, val, nil

	default:
		return val, val, nil
	}
}

// ValidateOption checks one operator-supplied value against its declaration
// without packing it. Callers that only render or vet a command line (help
// output, the MCP toolset) use it to reject unknown choices and
// malformed numbers before the operator runs anything.
func ValidateOption(opt *def.ModOption, val string) error {
	if opt == nil {
		return fmt.Errorf("unknown option")
	}
	_, _, err := renderOptionValue(opt, val)
	return err
}

// CoffArgsFromResolved converts a resolved COFF invocation into the
// coffloader representation consumed by the in-memory loader. It never
// mutates the input.
func CoffArgsFromResolved(coff *def.ResolvedCoffInvocation) []coffloader.CoffArg {
	if coff == nil {
		return nil
	}
	args := make([]coffloader.CoffArg, 0, len(coff.Args))
	for _, a := range coff.Args {
		args = append(args, coffloader.CoffArg{WireType: a.WireType, Value: a.Value})
	}
	return args
}

// ResolveCoffArgs resolves operator-supplied flag values against a COFF
// module's declared parameters and returns the packed-argument list ready
// for the COFFLoader. It is a convenience wrapper around ResolveInvocation
// for callers that only care about the BOF arguments.
func ResolveCoffArgs(config *def.ModuleConfig, flags map[string]string) ([]coffloader.CoffArg, error) {
	if config == nil {
		return nil, fmt.Errorf("nil module config")
	}
	invocation, err := ResolveInvocation(config, flags)
	if err != nil {
		return nil, err
	}
	if invocation.Coff == nil {
		return nil, fmt.Errorf("module %q has no COFF invocation", config.Name)
	}
	return CoffArgsFromResolved(invocation.Coff), nil
}

// FindConfigFile locates the config.json that describes the module a BOF
// belongs to. It checks the BOF's own directory and its parent, which covers
// both the flat layout (<module>/config.json + <module>/x.o) and the usual
// suite layout (<module>/config.json + <module>/_bin/x.o).
func FindConfigFile(bofPath string) (string, error) {
	dir := filepath.Dir(bofPath)
	candidates := []string{
		filepath.Join(dir, "config.json"),
		filepath.Join(dir, "..", "config.json"),
	}
	for _, candidate := range candidates {
		if fi, err := os.Stat(candidate); err == nil && !fi.IsDir() {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("no config.json found next to %s", bofPath)
}

// SelectModule picks one module from a parsed config.json. When name is
// non-empty it must match a module name exactly. Otherwise payloadName (the
// BOF basename) is matched against every module's agent_config.files, which
// disambiguates suites that share a single manifest. A manifest declaring a
// single module is returned without further matching.
func SelectModule(configs []*def.ModuleConfig, name, payloadName string) (*def.ModuleConfig, error) {
	if len(configs) == 0 {
		return nil, fmt.Errorf("config declares no modules")
	}

	if name != "" {
		for _, config := range configs {
			if config != nil && config.Name == name {
				return config, nil
			}
		}
		return nil, fmt.Errorf("module %q not found in config", name)
	}

	if payloadName != "" {
		base := filepath.Base(payloadName)
		var matches []*def.ModuleConfig
		for _, config := range configs {
			if config == nil {
				continue
			}
			files := append([]string(nil), config.AgentConfig.Files...)
			for _, variant := range config.AgentVariants {
				files = append(files, variant.AgentConfig.Files...)
			}
			for _, file := range files {
				if strings.EqualFold(filepath.Base(file), base) {
					matches = append(matches, config)
					break
				}
			}
		}
		switch len(matches) {
		case 1:
			return matches[0], nil
		case 0:
			// No payload match: fall back to the single-module case below.
		default:
			names := make([]string, 0, len(matches))
			for _, match := range matches {
				names = append(names, match.Name)
			}
			return nil, fmt.Errorf("payload %s matches multiple modules %v; pass -module", base, names)
		}
	}

	if len(configs) == 1 {
		return configs[0], nil
	}
	return nil, fmt.Errorf("config declares %d modules; pass -module to pick one", len(configs))
}

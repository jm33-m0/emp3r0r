package def

import (
	"strings"
	"sync"
)

// built-in module names
const (
	ModListener   = "listener"
	ModDownloader = "file_downloader"

	// ModStealToken steals an access token from a running process on Windows.
	// The stolen token is cached in the agent's priv.TokenMap under its SID
	// and can then be referenced by the universal "token" module option.
	ModStealToken = "steal_token"

	// ModListTokens lists all tokens currently cached in the agent's priv.TokenMap,
	// displaying each entry as "DOMAIN/User (SID)" for easy reference.
	ModListTokens = "list_tokens"

	// ModListSessions lists all netlogon logon sessions created by the
	// universal "user" module option.
	ModListSessions = "list_sessions"
)

// ModOption represents a module parameter.
//
// The "type" field unifies validation (C2-side) and wire-packing (agent-side
// for COFF/BOF) into a single declaration.  The loader uses the type for both
// input validation and, when the module is a COFF/BOF, for determining the
// COFFLoader wire-packing token.
//
// Starlark modules are dynamically typed: their parameters are passed to
// main(*args) as positional strings without type coercion.
//
// Type vocabulary
// ───────────────
// Generic (all module kinds):
//
//	string  – UTF-8 text; no numeric constraint.
//	int     – signed 64-bit integer.
//	uint    – unsigned 64-bit integer.
//	bool    – "true"/"false".
//	port    – uint in [1,65535].
//	base64  – arbitrary bytes, user supplies base64-encoded string.
//
// COFF/BOF wire types (also accepted for non-COFF as aliases to the generic
// types above; the extra packing semantics are just ignored). Wire tokens
// follow the COFFLoader beacon_generate.py standard:
//
//	z       – NUL-terminated UTF-8 C-string; aliases: cstr, string, str, lpstr.
//	Z       – NUL-terminated UTF-16LE wide string; aliases: wstr, wstring, lpwstr, w.
//	i       – 32-bit integer; aliases: int, dword, uint32, uint, int32, port, bool.
//	s       – 16-bit short integer; aliases: short, word, int16.
//	b       – length-prefixed binary blob (base64 input); aliases: binary, base64.
//
// ArgvFlag, when non-empty, prefixes the resolved string value in the argv
// list, e.g. "-p" produces ["-p", "<value>"].  Ignored for COFF modules
// (COFF args are passed via the Coff sub-invocation, not argv).
type ModOption struct {
	Name     string   `cbor:"1,keyasint"` // option name
	Desc     string   `cbor:"2,keyasint"` // option description
	Val      string   `cbor:"3,keyasint"` // option value (current / default)
	Vals     []string `cbor:"4,keyasint"` // allowed values for enum-like options
	Type     string   `cbor:"5,keyasint"` // unified type (see above)
	Required bool     `cbor:"6,keyasint"` // whether the option is required
	Min      *float64 `cbor:"7,keyasint"` // numeric lower bound (int/uint/short)
	Max      *float64 `cbor:"8,keyasint"` // numeric upper bound (int/uint/short)
	// ArgvFlag, when non-empty, prefixes the value in the argv list.
	// e.g. "-p" produces ["-p", "<value>"].
	ArgvFlag string `cbor:"9,keyasint"`
	// Internal marks a parameter the C2 fills in: it is still packed as a BOF
	// argument, but it gets no console flag, so operators are never asked for a
	// value they cannot know (upload stream tokens, hosted file names).
	Internal bool `cbor:"10,keyasint"`
}

// ModOptions represents multiple module options
type ModOptions map[string]*ModOption

// InvocationArg models a single argv element (literal or param reference).
// Used internally; in JSON only literal/flag entries need to be listed.
type InvocationArg struct {
	Literal string // raw value
	Flag    string // flag prefix, eg. -I
	Param   string // reference to option name
}

// CoffArgSpec defines a COFF argument derived from a parameter.
type CoffArgSpec struct {
	Param string
}

// CoffInvocation defines how to invoke a COFF/BOF export
type CoffInvocation struct {
	Export string
	Args   []CoffArgSpec
}

// InvocationSpec defines how to run a module.
//
// The parameter list drives argv ordering and COFF argument packing.
type InvocationSpec struct {
	CoffExport string
	Argv       []InvocationArg
	Coff       *CoffInvocation // populated internally from parameters

	// DLL module invocation (agent_config.type == "dll"). The in-memory loader
	// always calls the DLL's LoadAndRun export; DllEntry names the BOF entry
	// point and DllFileParam names the parameter holding the BOF path.
	DllEntry     string
	DllFileParam string
}

// ResolvedInvocation is the rendered form sent to the agent
type ResolvedInvocation struct {
	Argv []string                `cbor:"1,keyasint"`
	Coff *ResolvedCoffInvocation `cbor:"4,keyasint"`
	// Token is the SID string key into priv.TokenMap for token impersonation.
	// When non-empty on Windows, module execution runs under that token context.
	// It may also be a netlogon session name (sessions are registered in
	// TokenMap under their name).
	Token string `cbor:"5,keyasint"`
	// Dependencies are module names that must be loaded before this module.
	// Windows COFF modules use the "coffloader" DLL dependency automatically.
	Dependencies []string `cbor:"6,keyasint"`
	// DLL invocation fields (agent_config.type == "dll").
	DllEntry     string `cbor:"8,keyasint"` // BOF entry function name
	DllFileValue string `cbor:"9,keyasint"` // resolved BOF file path (agent local/memfs)

	// ModuleFiles lists companion files of a multi-file module that must be
	// uploaded and cached in encrypted memfs before the module executes
	// (when config.ModuleFilesMemFS is enabled). Starlark modules can then
	// read them transparently via read_file("memfs:///...").
	ModuleFiles []ResolvedModuleFile `cbor:"10,keyasint"`

	// SessionUser is the username (optionally DOMAIN/user) of a netonly
	// netlogon session to create (or reuse) and run this module under.
	// Windows-only; used when Token is empty. The agent creates the session
	// with a dummy password if it does not exist yet.
	SessionUser string `cbor:"11,keyasint"`

	// Ticket is a base64-encoded KRB-CRED (.kirbi) Kerberos ticket to import
	// into the module's logon session before it runs: the session selected by
	// Token/SessionUser, or the current logon session when neither is set.
	// Windows-only.
	Ticket string `cbor:"12,keyasint"`
}

// ResolvedModuleFile describes one companion file of a multi-file module.
type ResolvedModuleFile struct {
	Name     string `cbor:"1,keyasint"` // hosted basename on C2 (used as file_to_download)
	MemPath  string `cbor:"2,keyasint"` // destination memfs path, e.g. memfs:///<module>/<basename>
	Checksum string `cbor:"3,keyasint"` // SHA256 of the hosted (compressed) file
}

// ResolvedCoffInvocation contains packed COFF args with concrete values
type ResolvedCoffInvocation struct {
	Export string            `cbor:"1,keyasint"`
	Args   []ResolvedCoffArg `cbor:"2,keyasint"`
}

// ResolvedCoffArg holds a typed value to be packed into the COFFLoader BOF
// argument buffer.
// WireType is derived from the parameter's unified Type field.
type ResolvedCoffArg struct {
	WireType string `cbor:"1,keyasint"`
	Value    any    `cbor:"2,keyasint"`
}

// AgentModuleConfig stores configuration data for the agent side.
//
// Only in-process payload kinds are supported: coff (BOF), starlark, dll and
// so (Linux shared-library dependency). Built-in Go modules (listener,
// file_downloader, ...) use Type "go" with Exec "built-in" and are registered
// internally, never loaded from config.json. Everything is executed in memory;
// there is no on-disk/fork-and-run mode.
type AgentModuleConfig struct {
	Exec  string   `cbor:"1,keyasint"` // "built-in" for Go modules; unused by payload modules
	Files []string `cbor:"2,keyasint"` // Files to be uploaded to agent
	Type  string   `cbor:"3,keyasint"` // "coff", "starlark", "dll", or "go" (built-in)
}

// AgentModuleVariant is one implementation-specific payload for a module.
// AgentVariants keys are AgentImpl values ("go", "c"); a module without a
// matching variant falls back to AgentConfig. Coff and the DLL fields are
// derived from the manifest at load time so selecting a variant is a plain
// map lookup at dispatch time.
type AgentModuleVariant struct {
	AgentConfig  AgentModuleConfig `cbor:"1,keyasint"`
	Coff         *CoffInvocation   `cbor:"2,keyasint,omitempty"`
	DllEntry     string            `cbor:"3,keyasint,omitempty"`
	DllFileParam string            `cbor:"4,keyasint,omitempty"`
}

// ForAgent returns the module view for the target agent implementation. When
// the manifest provides a variant for impl it is returned as a shallow copy
// with its payload, invocation and loader dependency selected; otherwise the
// module itself is returned unchanged.
func (m *ModuleConfig) ForAgent(impl string) *ModuleConfig {
	if m == nil || len(m.AgentVariants) == 0 {
		return m
	}
	key := strings.ToLower(strings.TrimSpace(impl))
	if key == "" {
		key = "go"
	}
	variant, ok := m.AgentVariants[key]
	if !ok {
		return m
	}
	cp := *m
	cp.AgentConfig = variant.AgentConfig
	cp.Invocation = m.Invocation
	cp.Invocation.Coff = variant.Coff
	if variant.DllEntry != "" {
		cp.Invocation.DllEntry = variant.DllEntry
	}
	if variant.DllFileParam != "" {
		cp.Invocation.DllFileParam = variant.DllFileParam
	}
	deps := append([]string(nil), m.Dependencies...)
	if strings.EqualFold(variant.AgentConfig.Type, "coff") {
		loader := ""
		switch {
		case IsWindowsPlatform(cp.Platform):
			loader = "coffloader"
		case IsLinuxPlatform(cp.Platform):
			loader = "coffloader_linux"
		}
		if loader != "" {
			found := false
			for _, dep := range deps {
				if strings.EqualFold(dep, loader) {
					found = true
					break
				}
			}
			if !found {
				deps = append(deps, loader)
			}
		}
	}
	cp.Dependencies = deps
	return &cp
}

// ModuleConfig stores the complete module config data
type ModuleConfig struct {
	Name        string            `cbor:"1,keyasint"`  // Display name
	Build       string            `cbor:"2,keyasint"`  // C2 build command
	Author      string            `cbor:"3,keyasint"`  // Author
	Date        string            `cbor:"4,keyasint"`  // Module date
	Comment     string            `cbor:"5,keyasint"`  // One-line description
	IsLocal     bool              `cbor:"6,keyasint"`  // C2-only module; Build names its command
	Platform    string            `cbor:"7,keyasint"`  // Target OS: linux, windows, or generic
	Path        string            `cbor:"8,keyasint"`  // Module directory
	Options     ModOptions        `cbor:"10,keyasint"` // Console flags
	AgentConfig AgentModuleConfig `cbor:"11,keyasint"` // Configuration for agent side
	// AgentVariants overrides AgentConfig per agent implementation ("go", "c").
	// When a module ships both a Starlark and a BOF payload, Go agents get the
	// Starlark variant and C agents get the COFF variant.
	AgentVariants map[string]AgentModuleVariant `cbor:"29,keyasint,omitempty"`
	Invocation    InvocationSpec                `cbor:"12,keyasint"` // how to turn options into argv/BOF/DLL arguments
	Dependencies  []string                      `cbor:"13,keyasint"` // module names that must be loaded before this one (e.g. "coffloader")

	// ModuleFilesMemFS uploads and caches every module file in encrypted
	// memfs (memfs:///) so multi-file starlark modules can read their companion
	// files transparently via read_file().
	ModuleFilesMemFS bool `cbor:"14,keyasint"`
	// RiscvLibraries are companion RISC-V objects loaded into guest RAM by
	// the interpreter when the module runs with --riscv. They are hosted and
	// delivered through the normal module-files path (memfs only).
	RiscvLibraries []string `cbor:"15,keyasint"`

	// Examples are ready-to-run console invocations. Optional metadata for
	// help output and the MCP toolset; they are never executed.
	Examples []string `cbor:"16,keyasint"`
	// Help is a longer operator-facing description of the module. Optional.
	Help string `cbor:"17,keyasint"`
	// Opsec is optional operational-footprint metadata used by the
	// deterministic reviewer for suggestions. It never changes execution.
	Opsec *OpsecProfile `cbor:"18,keyasint"`
	// Detection marks a local payload module whose builds the detection lab
	// may detonate. It replaces a hardcoded module-name allowlist.
	Detection bool `cbor:"19,keyasint"`
	// Preflight declares the host checks a local build must pass before the
	// detection loop detonates it. A nil or zero policy disables the check, so
	// a custom loader opts in through its own config.json.
	Preflight *ModulePreflight `cbor:"20,keyasint,omitempty"`
	// ShellcodeExt is the artifact suffix a producer module writes. The
	// detection loop appends it to the wrapped shellcode path.
	ShellcodeExt string `cbor:"21,keyasint,omitempty" json:"shellcode_ext,omitempty"`
	// Producer marks a local module that wraps a beacon into shellcode. The
	// detection loop discovers producers from this flag, not from a name.
	Producer bool `cbor:"22,keyasint,omitempty" json:"producer,omitempty"`
	// BeaconKinds lists the beacon kinds a producer accepts, for example
	// "dll" or "so". Empty means the producer accepts any input.
	BeaconKinds []string `cbor:"23,keyasint,omitempty" json:"beacon_kinds,omitempty"`
	// ContractDocs lists documents a worker must read before editing a file
	// that matches ContractPrefixes.
	ContractDocs []string `cbor:"24,keyasint,omitempty" json:"contract_docs,omitempty"`
	// ContractPrefixes lists files or path prefixes that require the contract
	// docs to be read first.
	ContractPrefixes []string `cbor:"25,keyasint,omitempty" json:"contract_prefixes,omitempty"`
	// ContractQuery lists tokens that mark a knowledge query as satisfying the
	// contract.
	ContractQuery []string `cbor:"26,keyasint,omitempty" json:"contract_query,omitempty"`
	// RequiresFiles lists files, relative to the module directory, that must
	// exist before the module can build.
	RequiresFiles []string `cbor:"27,keyasint,omitempty" json:"requires_files,omitempty"`
	// RequiresTools lists executables that must resolve on PATH before the
	// module can build.
	RequiresTools []string `cbor:"28,keyasint,omitempty" json:"requires_tools,omitempty"`
}

// ModulePreflight is the optional build-preflight contract a module declares
// in config.json. It is metadata: the C2 reads it, the build script does not.
type ModulePreflight struct {
	PE *PEPreflight `cbor:"1,keyasint,omitempty" json:"pe,omitempty"`
}

// PEPreflight describes the benign-identity properties a PE build must carry.
// Every field is opt-in; the zero value checks only structural soundness.
type PEPreflight struct {
	// RequireTimestamp rejects a zero or pre-1970 COFF TimeDateStamp.
	RequireTimestamp bool `cbor:"1,keyasint,omitempty" json:"require_timestamp,omitempty"`
	// RequireChecksum rejects a zero or mismatched PE checksum.
	RequireChecksum bool `cbor:"2,keyasint,omitempty" json:"require_checksum,omitempty"`
	// RequireResources rejects an image with no resource directory.
	RequireResources bool `cbor:"3,keyasint,omitempty" json:"require_resources,omitempty"`
	// RequireVersionInfo requires RT_VERSION with a non-empty StringFileInfo
	// identity value.
	RequireVersionInfo bool `cbor:"4,keyasint,omitempty" json:"require_version_info,omitempty"`
	// RequireManifest requires RT_MANIFEST.
	RequireManifest bool `cbor:"5,keyasint,omitempty" json:"require_manifest,omitempty"`
	// ManifestLevel is the requestedExecutionLevel value the manifest must
	// declare. Empty accepts any non-elevated level.
	ManifestLevel string `cbor:"6,keyasint,omitempty" json:"manifest_level,omitempty"`
	// MaxBase64Run reports an uninterrupted base64 run longer than this many
	// bytes. Zero disables the layout check.
	MaxBase64Run int `cbor:"7,keyasint,omitempty" json:"max_base64_run,omitempty"`
	// Subsystem requires one PE subsystem value. Accepts "console"/"cui" (3),
	// "gui"/"windows" (2), or the numeric value. Empty accepts any subsystem.
	Subsystem string `cbor:"8,keyasint,omitempty" json:"subsystem,omitempty"`
}

// Module help info and options
var Modules sync.Map // map[string]*ModuleConfig

// GetModule returns the registered module with the given name. The second
// return is false when the module is absent or holds an unexpected value, so
// callers never need an unchecked type assertion on the module map.
func GetModule(name string) (*ModuleConfig, bool) {
	v, ok := Modules.Load(name)
	if !ok {
		return nil, false
	}
	mod, ok := v.(*ModuleConfig)
	return mod, ok && mod != nil
}

// ForEachModule calls fn for every registered module. Entries whose key or
// value has an unexpected type are skipped rather than panicking.
func ForEachModule(fn func(name string, mod *ModuleConfig)) {
	Modules.Range(func(k, v any) bool {
		name, ok := k.(string)
		if !ok {
			return true
		}
		mod, ok := v.(*ModuleConfig)
		if !ok || mod == nil {
			return true
		}
		fn(name, mod)
		return true
	})
}

// CountModules returns the number of registered modules.
func CountModules() int {
	count := 0
	ForEachModule(func(string, *ModuleConfig) { count++ })
	return count
}

func init() {
	populateModules()
}

func populateModules() {
	builtIn := map[string]*ModuleConfig{
		ModListener: {
			Name:     ModListener,
			Build:    "",
			Date:     "2020-01-25",
			Comment:  "Start a listener to serve stagers or regular files",
			IsLocal:  false,
			Platform: "Generic",
			Path:     "",
			Options: ModOptions{
				"action": &ModOption{
					Name: "action",
					Desc: "Listener action: start, list, or stop",
					Val:  "start",
					Vals: []string{"start", "list", "stop"},
				},
				"stager": &ModOption{
					Name: "stager",
					Desc: "Path to the stager file to serve, eg. ./stager",
				},
				"port": &ModOption{
					Name: "port",
					Desc: "Port to listen on, eg. 8080",
					Val:  "8080",
				},
				"key": &ModOption{
					Name: "key",
					Desc: "Key to encrypt the stager file",
					Val:  "my_secret_key",
				},
				"type": &ModOption{
					Name: "type",
					Desc: "Listener type: http, tcp, or udp",
					Val:  "http",
					Vals: []string{"http", "tcp", "udp"},
				},
			},
			AgentConfig: AgentModuleConfig{
				Exec:  "built-in",
				Files: []string{},
				Type:  "go",
			},
		},
		ModDownloader: {
			Name:     ModDownloader,
			Build:    "",
			Date:     "2020-01-25",
			Comment:  "Download a file from peers or CC over P2P mesh",
			IsLocal:  false,
			Platform: "Generic",
			Path:     "",
			Options: ModOptions{
				"peer": &ModOption{
					Name: "peer",
					Desc: "Peer agent IP to download from, eg 10.1.1.1",
					Val:  "",
				},
				"path": &ModOption{
					Name: "path",
					Desc: "Path to the file (on server) to download, eg. /tmp/agent.exe",
					Val:  "",
				},
				"checksum": &ModOption{
					Name: "checksum",
					Desc: "SHA256 checksum of the file, used to verify integrity, wont't check if empty",
					Val:  "",
				},
			},
			AgentConfig: AgentModuleConfig{
				Exec:  "built-in",
				Files: []string{},
				Type:  "go",
			},
		},
	}

	// steal_token – Windows built-in to steal a process token and cache it
	builtIn[ModStealToken] = &ModuleConfig{
		Name:     ModStealToken,
		Build:    "",
		Date:     "2026-08-09",
		Comment:  "Steal a Windows access token from a running process and cache it for impersonation",
		IsLocal:  false,
		Platform: "Windows",
		Path:     "",
		Options: ModOptions{
			"pid": &ModOption{
				Name:     "pid",
				Desc:     "PID of the process to steal the token from",
				Val:      "",
				Type:     "uint",
				Required: true,
			},
		},
		AgentConfig: AgentModuleConfig{
			Exec:  "built-in",
			Files: []string{},
			Type:  "go",
		},
	}

	// list_tokens – Windows built-in to list all cached impersonation tokens
	builtIn[ModListTokens] = &ModuleConfig{
		Name:     ModListTokens,
		Build:    "",
		Date:     "2026-08-09",
		Comment:  "List all Windows access tokens currently cached in the agent's token store (DOMAIN/User + SID)",
		IsLocal:  false,
		Platform: "Windows",
		Path:     "",
		Options:  ModOptions{},
		AgentConfig: AgentModuleConfig{
			Exec:  "built-in",
			Files: []string{},
			Type:  "go",
		},
	}

	// list_sessions – Windows built-in to list all netlogon logon sessions
	// created by the universal "user" module option.
	builtIn[ModListSessions] = &ModuleConfig{
		Name:     ModListSessions,
		Build:    "",
		Date:     "2026-09-01",
		Comment:  "List all netlogon logon sessions created by the --user module option (name, user, logon LUID)",
		IsLocal:  false,
		Platform: "Windows",
		Path:     "",
		Options:  ModOptions{},
		AgentConfig: AgentModuleConfig{
			Exec:  "built-in",
			Files: []string{},
			Type:  "go",
		},
	}

	for k, v := range builtIn {
		InjectTokenOption(v)
		Modules.Store(k, v)
	}
}

// InjectTokenOption adds the universal "token", "user" and "ticket" options
// to a module's Options map if they are not already present (module-declared
// options always win). This allows operators to:
//
//   - set --token <SID|session> so module execution runs under an
//     impersonation token or a netlogon logon session;
//   - set --user <USER> so the agent creates/reuses a netonly netlogon
//     session for that user and runs the module under it;
//   - set --ticket <BASE64> so a KRB-CRED ticket is imported into the
//     resolved logon session before the module runs.
//
// Injection is context-aware, so the flags only surface where they can
// actually do something:
//
//   - C2-local plugins (IsLocal) never execute on an agent, so nothing is
//     injected.
//   - Token impersonation, netlogon sessions and Kerberos ticket import are
//     Windows-only agent-side machinery, so non-Windows modules get nothing.
//   - Among Windows agent modules, only the kinds the agent executes inside
//     its own process under the impersonated token (starlark, coff, dll)
//     receive the options.
//
// The Windows token-management built-ins declare their own dedicated flags
// and runners instead: steal_token keeps the universal "token" option (an
// existing cached token/session to impersonate while opening the victim
// process), while list_tokens and list_sessions get nothing injected — a
// --token/--user/--ticket flag there would be silently dropped by their
// runners.
func InjectTokenOption(mod *ModuleConfig) {
	if mod == nil || mod.IsLocal || !IsWindowsPlatform(mod.Platform) {
		return
	}

	if mod.Options == nil {
		mod.Options = make(ModOptions)
	}

	inject := func(name, desc string) {
		if _, exists := mod.Options[name]; exists {
			return
		}
		mod.Options[name] = &ModOption{
			Name: name,
			Desc: desc,
			Val:  "",
			Type: "string",
		}
		markOptionInjected(mod.Name, name)
	}

	switch mod.Name {
	case ModStealToken:
		inject("token", "(Windows) SID of a stolen token, or the name of a netlogon session (created with --user), to impersonate while opening the target process; leave empty to steal under the current identity")
		return
	case ModListTokens, ModListSessions:
		return
	}

	if !moduleHasAgentType(mod, tokenContextType) {
		return
	}

	inject("token", "(Windows) SID of a stolen token, or the name of a netlogon session (created with --user), to impersonate when running this module; leave empty to run as the current user")
	inject("user", "(Windows) create/reuse a netonly netlogon session for this user (DOMAIN/user or plain) and run the module under it; ignored when --token is set")
	inject("ticket", "(Windows) base64 KRB-CRED (.kirbi) to import into the module's logon session (the --token/--user session, or the current session) before it runs")
}

// IsWindowsPlatform reports whether a module's Platform field targets
// Windows. Comparison is case-insensitive and tolerant of surrounding spaces
// because JSON module configs spell the value either way; any other value
// (linux, generic, empty, …) is treated as not Windows.
func IsWindowsPlatform(platform string) bool {
	return strings.EqualFold(strings.TrimSpace(platform), "windows")
}

// IsLinuxPlatform reports whether a module's Platform field targets Linux.
// Like IsWindowsPlatform it is case-insensitive and tolerant of surrounding
// spaces.
func IsLinuxPlatform(platform string) bool {
	return strings.EqualFold(strings.TrimSpace(platform), "linux")
}

// tokenContextType reports whether a module kind executes inside the agent
// process (or its loader) under an impersonated token, i.e. whether the
// agent's ModuleHandler actually honors the universal token context.
// Starlark builtins impersonate around individual syscalls, COFF/BOF payloads
// and DLL modules run through the in-memory loader with a PreExecHook
// impersonation.
func tokenContextType(t string) bool {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "starlark", "coff", "dll":
		return true
	default:
		return false
	}
}

// InjectRiscvOption adds the universal "riscv" option to COFF modules. When
// set, the C2 recompiles the BOF for RV32 and runs it in the interpreter
// dependency instead of the native loader. Module-declared options always win.
func InjectRiscvOption(mod *ModuleConfig) {
	if mod == nil || mod.IsLocal || !moduleHasAgentType(mod, func(t string) bool {
		return strings.EqualFold(strings.TrimSpace(t), "coff")
	}) {
		return
	}
	if mod.Options == nil {
		mod.Options = make(ModOptions)
	}
	if _, exists := mod.Options["riscv"]; exists {
		return
	}
	mod.Options["riscv"] = &ModOption{
		Name: "riscv",
		Desc: "Recompile this BOF for RISC-V and run it in the in-memory interpreter",
		Val:  "0",
		Type: "bool",
	}
	markOptionInjected(mod.Name, "riscv")
}

// moduleHasAgentType reports whether the default payload or any
// implementation-specific variant matches pred.
func moduleHasAgentType(mod *ModuleConfig, pred func(string) bool) bool {
	if mod == nil || pred == nil {
		return false
	}
	if pred(mod.AgentConfig.Type) {
		return true
	}
	for _, variant := range mod.AgentVariants {
		if pred(variant.AgentConfig.Type) {
			return true
		}
	}
	return false
}

// injectedOptions tracks which options InjectTokenOption added per module, so
// callers (e.g. the C2 module resolver) can tell injected options apart from
// options the module declared itself in config.json.
var (
	injectedOptionsMu sync.Mutex
	injectedOptions   = map[string]map[string]bool{}
)

func markOptionInjected(modName, optName string) {
	injectedOptionsMu.Lock()
	defer injectedOptionsMu.Unlock()
	if injectedOptions[modName] == nil {
		injectedOptions[modName] = make(map[string]bool)
	}
	injectedOptions[modName][optName] = true
}

// OptionWasInjected reports whether optName was added by InjectTokenOption
// (rather than declared by the module's own config.json).
func OptionWasInjected(modName, optName string) bool {
	injectedOptionsMu.Lock()
	defer injectedOptionsMu.Unlock()
	return injectedOptions[modName][optName]
}

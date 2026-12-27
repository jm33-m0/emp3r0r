package modconfig

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/lib/coffloader"
)

// writeConfig writes a module manifest into a temp dir and returns its path.
func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

const twoModuleConfig = `[
  {
    "name": "mod_a",
    "platform": "Windows",
    "agent_config": {"type": "coff", "files": ["_bin/a.x64.o", "_bin/a.x86.o"]},
    "parameters": [
      {"name": "params", "description": "raw params", "type": "cstr", "default": ""},
      {"name": "pid", "description": "process id", "type": "int", "default": "7"},
      {"name": "mask", "description": "optional short", "type": "short"},
      {"name": "wide", "description": "wide string", "type": "wstr"},
      {"name": "blob", "description": "binary", "type": "binary"}
    ],
    "invocation": {"coff_export": "go"}
  },
  {
    "name": "mod_b",
    "platform": "Windows",
    "agent_config": {"type": "coff", "files": ["_bin/b.x64.o"]},
    "parameters": [
      {"name": "params", "description": "raw params", "type": "cstr"}
    ],
    "invocation": {"coff_export": "go"}
  }
]`

func TestReadConfigsDerivesCoffInvocation(t *testing.T) {
	configs, err := ReadConfigs(writeConfig(t, twoModuleConfig))
	if err != nil {
		t.Fatalf("ReadConfigs: %v", err)
	}
	if len(configs) != 2 {
		t.Fatalf("expected 2 modules, got %d", len(configs))
	}

	a := configs[0]
	if a.Name != "mod_a" {
		t.Fatalf("first module is %q, want mod_a", a.Name)
	}
	if a.Invocation.Coff == nil {
		t.Fatal("mod_a has no COFF invocation")
	}
	if a.Invocation.Coff.Export != "go" {
		t.Errorf("export = %q, want go", a.Invocation.Coff.Export)
	}
	if len(a.Invocation.Coff.Args) != 5 {
		t.Fatalf("mod_a has %d COFF args, want 5 (in declaration order)", len(a.Invocation.Coff.Args))
	}
	wantParams := []string{"params", "pid", "mask", "wide", "blob"}
	for i, want := range wantParams {
		if got := a.Invocation.Coff.Args[i].Param; got != want {
			t.Errorf("arg %d = %s, want %s", i, got, want)
		}
	}

	// Windows COFF modules automatically depend on the COFFLoader DLL.
	foundDep := false
	for _, dep := range a.Dependencies {
		if dep == "coffloader" {
			foundDep = true
			break
		}
	}
	if !foundDep {
		t.Errorf("mod_a dependencies = %v, want to include coffloader", a.Dependencies)
	}
}

const linuxCOFFConfig = `[
  {
    "name": "mod_linux",
    "platform": "Linux",
    "agent_config": {"type": "coff", "files": ["_bin/a.o"]},
    "parameters": [],
    "invocation": {"coff_export": "go"}
  },
  {
    "name": "mod_linux_explicit",
    "platform": "Linux",
    "dependencies": ["coffloader_linux"],
    "agent_config": {"type": "coff", "files": ["_bin/b.o"]},
    "parameters": [],
    "invocation": {"coff_export": "go"}
  }
]`

// TestReadConfigsLinuxBOFDependency pins that Linux COFF modules do not
// auto-inject coffloader_linux (they default to RVVM on Linux C agents, and
// native runs resolve coffloader_linux on demand), never depend on the Windows
// coffloader, and preserve an explicit coffloader_linux declaration if present.
func TestReadConfigsLinuxBOFDependency(t *testing.T) {
	configs, err := ReadConfigs(writeConfig(t, linuxCOFFConfig))
	if err != nil {
		t.Fatalf("ReadConfigs: %v", err)
	}
	if len(configs) != 2 {
		t.Fatalf("expected 2 modules, got %d", len(configs))
	}

	wantDeps := map[string]int{
		"mod_linux":          0,
		"mod_linux_explicit": 1,
	}
	for _, config := range configs {
		linuxDeps := 0
		for _, dep := range config.Dependencies {
			switch dep {
			case "coffloader_linux":
				linuxDeps++
			case "coffloader":
				t.Errorf("%s must not depend on the Windows coffloader: %v", config.Name, config.Dependencies)
			}
		}
		if want := wantDeps[config.Name]; linuxDeps != want {
			t.Errorf("%s dependencies = %v, want %d coffloader_linux", config.Name, config.Dependencies, want)
		}
	}
}

func TestResolveCoffArgsTypesAndOrder(t *testing.T) {
	configs, err := ReadConfigs(writeConfig(t, twoModuleConfig))
	if err != nil {
		t.Fatalf("ReadConfigs: %v", err)
	}
	config := configs[0]

	args, err := ResolveCoffArgs(config, map[string]string{
		"params": "/luid:3ea8 /server:krbtgt",
		"pid":    "42",
		"wide":   "host",
		"blob":   "aGk=",
		// mask intentionally omitted: the empty short must be zero-filled.
	})
	if err != nil {
		t.Fatalf("ResolveCoffArgs: %v", err)
	}

	want := []coffloader.CoffArg{
		{WireType: "z", Value: "/luid:3ea8 /server:krbtgt"},
		{WireType: "i", Value: float64(42)},
		{WireType: "s", Value: float64(0)},
		{WireType: "Z", Value: "host"},
		{WireType: "b", Value: "aGk="},
	}
	if len(args) != len(want) {
		t.Fatalf("got %d args, want %d", len(args), len(want))
	}
	for i := range want {
		if args[i].WireType != want[i].WireType || args[i].Value != want[i].Value {
			t.Errorf("arg %d = %#v, want %#v", i, args[i], want[i])
		}
	}
}

func TestResolveCoffArgsDefaults(t *testing.T) {
	configs, err := ReadConfigs(writeConfig(t, twoModuleConfig))
	if err != nil {
		t.Fatalf("ReadConfigs: %v", err)
	}

	// No flags supplied: declared defaults must still be packed, and
	// non-required empty strings/numerics must not error.
	args, err := ResolveCoffArgs(configs[1], nil)
	if err != nil {
		t.Fatalf("ResolveCoffArgs: %v", err)
	}
	if len(args) != 1 || args[0].WireType != "z" || args[0].Value != "" {
		t.Fatalf("mod_b default args = %#v, want one empty z arg", args)
	}
}

func TestResolveCoffArgsRejectsBadNumber(t *testing.T) {
	configs, err := ReadConfigs(writeConfig(t, twoModuleConfig))
	if err != nil {
		t.Fatalf("ReadConfigs: %v", err)
	}
	if _, err := ResolveCoffArgs(configs[0], map[string]string{"pid": "not-a-number"}); err == nil {
		t.Fatal("expected an error for a non-numeric int parameter")
	}
}

func TestResolveCoffArgsRejectsNonCoff(t *testing.T) {
	path := writeConfig(t, `{
	  "name": "script_only",
	  "agent_config": {"type": "starlark", "files": ["run.star"]},
	  "parameters": [{"name": "arg", "description": "an arg", "type": "cstr"}],
	  "invocation": {"argv": [{"literal": "run.star"}]}
	}`)
	configs, err := ReadConfigs(path)
	if err != nil {
		t.Fatalf("ReadConfigs: %v", err)
	}
	if _, err := ResolveCoffArgs(configs[0], nil); err == nil {
		t.Fatal("expected an error for a non-COFF module")
	}
}

func TestSelectModule(t *testing.T) {
	configs, err := ReadConfigs(writeConfig(t, twoModuleConfig))
	if err != nil {
		t.Fatalf("ReadConfigs: %v", err)
	}

	byName, err := SelectModule(configs, "mod_b", "")
	if err != nil {
		t.Fatalf("SelectModule by name: %v", err)
	}
	if byName.Name != "mod_b" {
		t.Errorf("by name = %q, want mod_b", byName.Name)
	}

	byPayload, err := SelectModule(configs, "", "a.x64.o")
	if err != nil {
		t.Fatalf("SelectModule by payload: %v", err)
	}
	if byPayload.Name != "mod_a" {
		t.Errorf("by payload = %q, want mod_a", byPayload.Name)
	}

	if _, err := SelectModule(configs, "missing", ""); err == nil {
		t.Error("expected an error for an unknown module name")
	}
	if _, err := SelectModule(configs, "", ""); err == nil {
		t.Error("expected an error when an ambiguous config needs -module")
	}
}

func TestSelectModuleSingleFallback(t *testing.T) {
	configs, err := ReadConfigs(writeConfig(t, twoModuleConfig))
	if err != nil {
		t.Fatalf("ReadConfigs: %v", err)
	}
	// A payload that matches nothing still resolves when the manifest has
	// exactly one module.
	selected, err := SelectModule(configs[1:], "", "unrelated.o")
	if err != nil {
		t.Fatalf("SelectModule single fallback: %v", err)
	}
	if selected.Name != "mod_b" {
		t.Errorf("selected = %q, want mod_b", selected.Name)
	}
}

func TestFindConfigFile(t *testing.T) {
	root := t.TempDir()
	binDir := filepath.Join(root, "_bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	cfg := filepath.Join(root, "config.json")
	if err := os.WriteFile(cfg, []byte(`{"name":"x","agent_config":{"type":"coff","files":["_bin/x.x64.o"]}}`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	found, err := FindConfigFile(filepath.Join(binDir, "x.x64.o"))
	if err != nil {
		t.Fatalf("FindConfigFile: %v", err)
	}
	absFound, _ := filepath.Abs(found)
	absWant, _ := filepath.Abs(cfg)
	if absFound != absWant {
		t.Errorf("found %s, want %s", absFound, absWant)
	}

	if _, err := FindConfigFile(filepath.Join(t.TempDir(), "nothing.o")); err == nil {
		t.Error("expected an error when no config.json exists")
	}
}

func TestTypeToWireToken(t *testing.T) {
	cases := map[string]string{
		"cstr": "z", "string": "z", "str": "z", "lpstr": "z",
		"wstr": "Z", "wstring": "Z", "lpwstr": "Z",
		"int": "i", "dword": "i", "uint32": "i", "bool": "i", "port": "i",
		"short": "s", "word": "s", "int16": "s",
		"binary": "b", "base64": "b",
		"z": "z", "Z": "Z", "i": "i", "s": "s", "b": "b",
		"unknown": "",
	}
	for in, want := range cases {
		if got := typeToWireToken(in); got != want {
			t.Errorf("typeToWireToken(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestResolveInvocationShortBounds verifies that numeric bounds apply to the
// short wire type, not only to int/uint.
func TestResolveInvocationShortBounds(t *testing.T) {
	path := writeConfig(t, `{
		"name": "short_bounds",
		"platform": "Windows",
		"agent_config": {"type": "coff", "files": ["a.x64.o"]},
		"parameters": [
			{"name": "mask", "description": "short", "type": "short", "min": 1, "max": 10, "default": "5"}
		],
		"invocation": {"coff_export": "go"}
	}`)
	configs, err := ReadConfigs(path)
	if err != nil {
		t.Fatalf("ReadConfigs: %v", err)
	}
	cfg := configs[0]

	if _, err := ResolveInvocation(cfg, map[string]string{"mask": "0"}); err == nil {
		t.Fatal("expected below-min error for short")
	}
	if _, err := ResolveInvocation(cfg, map[string]string{"mask": "11"}); err == nil {
		t.Fatal("expected above-max error for short")
	}
	inv, err := ResolveInvocation(cfg, map[string]string{"mask": "7"})
	if err != nil {
		t.Fatalf("in-range short rejected: %v", err)
	}
	if inv.Coff == nil || len(inv.Coff.Args) != 1 || inv.Coff.Args[0].WireType != "s" {
		t.Fatalf("unexpected coff args: %+v", inv.Coff)
	}
}

// TestResolveInvocationStarlarkOnlyRequires locks in the documented split:
// Starlark parameters are passed through as raw strings, so choices/type/min
// are not enforced; only required is.
func TestResolveInvocationStarlarkOnlyRequires(t *testing.T) {
	path := writeConfig(t, `{
		"name": "star_val",
		"platform": "Windows",
		"agent_config": {"type": "starlark", "files": ["run.star"]},
		"parameters": [
			{"name": "mode", "description": "mode", "type": "string", "choices": ["a", "b"], "default": "a", "required": true},
			{"name": "num", "description": "num", "type": "int", "min": 10, "default": "5"}
		]
	}`)
	configs, err := ReadConfigs(path)
	if err != nil {
		t.Fatalf("ReadConfigs: %v", err)
	}
	cfg := configs[0]

	inv, err := ResolveInvocation(cfg, map[string]string{"mode": "zzz", "num": "not-a-number"})
	if err != nil {
		t.Fatalf("starlark must not enforce choices/type/min: %v", err)
	}
	if len(inv.Argv) != 2 || inv.Argv[0] != "zzz" || inv.Argv[1] != "not-a-number" {
		t.Fatalf("unexpected argv: %v", inv.Argv)
	}

	if _, err := ResolveInvocation(cfg, map[string]string{"mode": "", "num": "1"}); err == nil {
		t.Fatal("expected required error for empty starlark parameter")
	}
}

// TestReadConfigsInternalParameter checks that a parameter the C2 fills in keeps
// its place in the BOF argument list without being exposed to the operator.
func TestReadConfigsInternalParameter(t *testing.T) {
	const manifest = `{
	  "name": "get_file",
	  "platform": "Linux",
	  "agent_config": {"type": "coff", "files": ["get_file.o"]},
	  "parameters": [
	    {"name": "path", "description": "remote path", "type": "cstr", "required": true},
	    {"name": "stream", "description": "upload stream token", "type": "cstr", "internal": true}
	  ],
	  "invocation": {"coff_export": "go"}
	}`

	configs, err := ReadConfigs(writeConfig(t, manifest))
	if err != nil {
		t.Fatalf("ReadConfigs: %v", err)
	}
	config := configs[0]

	if config.Options["stream"] == nil || !config.Options["stream"].Internal {
		t.Fatalf("stream option = %#v, want an internal parameter", config.Options["stream"])
	}
	if config.Options["path"].Internal {
		t.Error("path option is marked internal, want an operator parameter")
	}

	// The C2-supplied value is packed in declaration order with the rest.
	args, err := ResolveCoffArgs(config, map[string]string{
		"path":   "/etc/hosts",
		"stream": "token-abc",
	})
	if err != nil {
		t.Fatalf("ResolveCoffArgs: %v", err)
	}
	want := []coffloader.CoffArg{
		{WireType: "z", Value: "/etc/hosts"},
		{WireType: "z", Value: "token-abc"},
	}
	if len(args) != len(want) {
		t.Fatalf("got %d args, want %d", len(args), len(want))
	}
	for i := range want {
		if args[i].WireType != want[i].WireType || args[i].Value != want[i].Value {
			t.Errorf("arg %d = %#v, want %#v", i, args[i], want[i])
		}
	}
}

// An internal parameter is filled by the C2 and gets no console flag, so a
// manifest cannot make it required: that could only fail a run before the
// dispatch that would have supplied the value.
func TestReadConfigsInternalParameterIsNeverRequired(t *testing.T) {
	const body = `[
  {
    "name": "relay",
    "platform": "Linux",
    "agent_config": {"type": "coff", "files": ["relay.o"]},
    "parameters": [
      {"name": "token", "description": "stream token", "type": "cstr", "internal": true, "required": true},
      {"name": "path", "description": "file", "type": "cstr", "required": true}
    ],
    "invocation": {"coff_export": "go"}
  }
]`
	configs, err := ReadConfigs(writeConfig(t, body))
	if err != nil {
		t.Fatalf("ReadConfigs: %v", err)
	}
	if len(configs) != 1 {
		t.Fatalf("expected 1 module, got %d", len(configs))
	}
	token := configs[0].Options["token"]
	if token == nil {
		t.Fatal("token option missing")
	}
	if token.Required {
		t.Error("internal parameter token is required; the console exposes no flag for it")
	}
	path := configs[0].Options["path"]
	if path == nil || !path.Required {
		t.Error("operator-facing parameter lost its required flag")
	}
}

func TestReadConfigsSelectsAgentVariant(t *testing.T) {
	path := writeConfig(t, `{
		"name": "dual_payload",
		"platform": "Windows",
		"agent_config": {"type": "starlark", "exec": "run.star", "files": ["run.star"]},
		"agent_configs": {
			"go": {"type": "starlark", "exec": "run.star", "files": ["run.star"]},
			"c": {"type": "coff", "files": ["probe.x64.o", "probe.x86.o"]}
		},
		"parameters": [
			{"name": "value", "description": "value", "type": "cstr", "default": "v"}
		],
		"invocation": {"coff_export": "go"}
	}`)
	configs, err := ReadConfigs(path)
	if err != nil {
		t.Fatalf("ReadConfigs: %v", err)
	}
	cfg := configs[0]

	goView := cfg.ForAgent("go")
	if goView.AgentConfig.Type != "starlark" || len(goView.AgentConfig.Files) != 1 || goView.AgentConfig.Files[0] != "run.star" {
		t.Fatalf("go variant = %+v", goView.AgentConfig)
	}
	if goView.Invocation.Coff != nil {
		t.Fatalf("go starlark variant unexpectedly has COFF invocation: %+v", goView.Invocation.Coff)
	}
	for _, dep := range goView.Dependencies {
		if dep == "coffloader" {
			t.Fatalf("go starlark variant depends on coffloader: %v", goView.Dependencies)
		}
	}
	goInv, err := ResolveInvocation(goView, map[string]string{"value": "x"})
	if err != nil {
		t.Fatalf("resolve go variant: %v", err)
	}
	if len(goInv.Argv) != 1 || goInv.Argv[0] != "x" || goInv.Coff != nil {
		t.Fatalf("go invocation = %+v", goInv)
	}

	cView := cfg.ForAgent("c")
	if cView.AgentConfig.Type != "coff" || len(cView.AgentConfig.Files) != 2 || cView.AgentConfig.Files[0] != "probe.x64.o" {
		t.Fatalf("c variant = %+v", cView.AgentConfig)
	}
	if cView.Invocation.Coff == nil || cView.Invocation.Coff.Export != "go" || len(cView.Invocation.Coff.Args) != 1 {
		t.Fatalf("c COFF invocation = %+v", cView.Invocation.Coff)
	}
	foundLoader := false
	for _, dep := range cView.Dependencies {
		if dep == "coffloader" {
			foundLoader = true
		}
	}
	if !foundLoader {
		t.Fatalf("c coff variant dependencies = %v, want coffloader", cView.Dependencies)
	}
	cInv, err := ResolveInvocation(cView, map[string]string{"value": "x"})
	if err != nil {
		t.Fatalf("resolve c variant: %v", err)
	}
	if cInv.Coff == nil || len(cInv.Coff.Args) != 1 || cInv.Coff.Args[0].WireType != "z" || cInv.Coff.Args[0].Value != "x" {
		t.Fatalf("c invocation = %+v", cInv)
	}

	// Selection returns a view; the registered manifest stays intact.
	if cfg.AgentConfig.Type != "starlark" || len(cfg.Dependencies) != 0 {
		t.Fatalf("selection mutated the original module: %+v", cfg)
	}
	if unknown := cfg.ForAgent("other"); unknown.AgentConfig.Type != "starlark" {
		t.Fatalf("unknown impl fell back to %q, want base starlark", unknown.AgentConfig.Type)
	}
}

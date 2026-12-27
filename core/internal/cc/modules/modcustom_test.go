package modules

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/base/ftp"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/base/network"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/base/paths"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/context"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/internal/live"
	"github.com/jm33-m0/emp3r0r/core/lib/crypto"
	"github.com/jm33-m0/emp3r0r/core/lib/script"
	"github.com/jm33-m0/emp3r0r/core/lib/util"
)

func TestReadModConfig(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "emp3r0r-test")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	jsonConfig := `{
		"name": "test_module",
		"build": "go build",
		"author": "tester",
		"date": "2023-10-27",
		"comment": "A test module",
		"is_local": true,
		"platform": "Linux",
		"path": "/tmp/test_module",
		"agent_config": {
			"exec": "test_exec",
			"files": ["file1", "file2"],
			"type": "go"
		},
		"parameters": [
			{
				"name": "option1",
				"description": "Description 1",
				"default": "value1",
				"choices": ["value1", "value2"],
				"type": "string",
				"required": true
			}
		],
		"invocation": {
			"argv": [
				{"literal": "test_exec"}
			]
		}
	}`

	configFile := filepath.Join(tmpDir, "config.json")
	err = os.WriteFile(configFile, []byte(jsonConfig), 0o644)
	if err != nil {
		t.Fatalf("Failed to write config file: %v", err)
	}

	config, err := readModCondig(configFile)
	if err != nil {
		t.Fatalf("readModCondig failed: %v", err)
	}

	if config.Name != "test_module" {
		t.Errorf("Expected Name 'test_module', got '%s'", config.Name)
	}
	if config.Build != "go build" {
		t.Errorf("Expected Build 'go build', got '%s'", config.Build)
	}
	if config.Author != "tester" {
		t.Errorf("Expected Author 'tester', got '%s'", config.Author)
	}
	if !config.IsLocal {
		t.Errorf("Expected IsLocal true, got false")
	}
	if config.AgentConfig.Exec != "test_exec" {
		t.Errorf("Expected AgentConfig.Exec 'test_exec', got '%s'", config.AgentConfig.Exec)
	}
	if len(config.AgentConfig.Files) != 2 {
		t.Errorf("Expected 2 files, got %d", len(config.AgentConfig.Files))
	}

	opt, ok := config.Options["option1"]
	if !ok {
		t.Fatalf("Expected option1 to exist")
	}
	if opt.Val != "value1" {
		t.Errorf("Expected option1 value 'value1', got '%s'", opt.Val)
	}
}

func TestReadModConfigPartial(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "emp3r0r-test-partial")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	jsonConfig := `{
		"name": "test_module_partial",
		"agent_config": {"type": "starlark"},
		"parameters": [],
		"invocation": {"argv": []}
	}`

	configFile := filepath.Join(tmpDir, "config.json")
	err = os.WriteFile(configFile, []byte(jsonConfig), 0o644)
	if err != nil {
		t.Fatalf("Failed to write config file: %v", err)
	}

	config, err := readModCondig(configFile)
	if err != nil {
		t.Fatalf("readModCondig failed: %v", err)
	}

	if config.Name != "test_module_partial" {
		t.Errorf("Expected Name 'test_module_partial', got '%s'", config.Name)
	}
	if config.Build != "" {
		t.Errorf("Expected Build '', got '%s'", config.Build)
	}
	if config.IsLocal {
		t.Errorf("Expected IsLocal false, got true")
	}
	if config.AgentConfig.Type != "starlark" {
		t.Errorf("Expected AgentConfig.Type 'starlark', got '%s'", config.AgentConfig.Type)
	}
}

func TestReadModConfigRejectsForkRunPayloads(t *testing.T) {
	for _, payloadType := range []string{"bash", "python", "powershell", "elf", "exe", "go", ""} {
		t.Run(payloadType, func(t *testing.T) {
			jsonConfig := `{
				"name": "bad_mod",
				"is_local": false,
				"agent_config": {"type": "` + payloadType + `"}
			}`
			cfgFile := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(cfgFile, []byte(jsonConfig), 0o644); err != nil {
				t.Fatalf("write config: %v", err)
			}
			if _, err := readModCondig(cfgFile); err == nil {
				t.Fatalf("expected payload type %q to be rejected", payloadType)
			}
		})
	}
}

func TestResolveInvocation(t *testing.T) {
	config := &def.ModuleConfig{
		AgentConfig: def.AgentModuleConfig{Type: "coff"},
		Invocation: def.InvocationSpec{
			CoffExport: "Run",
			Argv: []def.InvocationArg{
				{Literal: "runner"},
				{Flag: "-p", Param: "port"},
			},
			Coff: &def.CoffInvocation{
				Export: "Run",
				Args:   []def.CoffArgSpec{{Param: "port"}},
			},
		},
		Options: def.ModOptions{
			"port": {Name: "port", Val: "8080", Type: "uint", Required: true},
		},
	}

	inv, err := resolveInvocation(config, map[string]string{})
	if err != nil {
		t.Fatalf("resolveInvocation: %v", err)
	}

	if len(inv.Argv) != 3 || inv.Argv[0] != "runner" || inv.Argv[1] != "-p" || inv.Argv[2] != "8080" {
		t.Fatalf("unexpected argv: %v", inv.Argv)
	}

	if inv.Coff == nil || len(inv.Coff.Args) != 1 {
		t.Fatalf("expected one COFF arg")
	}
	if inv.Coff.Args[0].WireType != "i" {
		t.Fatalf("wire type mismatch: %s", inv.Coff.Args[0].WireType)
	}
}

func TestResolveInvocationMissingRequired(t *testing.T) {
	config := &def.ModuleConfig{
		AgentConfig: def.AgentModuleConfig{Type: "coff"},
		Invocation:  def.InvocationSpec{Argv: []def.InvocationArg{{Param: "must"}}},
		Options: def.ModOptions{
			"must": {Name: "must", Type: "string", Required: true, Val: ""},
		},
	}

	if _, err := resolveInvocation(config, map[string]string{}); err == nil {
		t.Fatalf("expected error for missing required option")
	}
}

// TestResolveInvocationTokenContext verifies that the injected --user/--ticket
// options are wired into ResolvedInvocation only when they were injected (not
// declared by the module itself), while --token is always honored.
func TestResolveInvocationTokenContext(t *testing.T) {
	// Module with injected options: user/ticket are wired.
	config := &def.ModuleConfig{
		Name:        "test_tok_ctx",
		Platform:    "Windows",
		AgentConfig: def.AgentModuleConfig{Type: "starlark"},
		Invocation:  def.InvocationSpec{Argv: []def.InvocationArg{}},
	}
	def.InjectTokenOption(config)

	inv, err := resolveInvocation(config, map[string]string{
		"token":  "CORP\\jdoe",
		"user":   "CORP\\jdoe",
		"ticket": "doIF8DCCBey...",
	})
	if err != nil {
		t.Fatalf("resolveInvocation: %v", err)
	}
	if inv.Token != "CORP\\jdoe" {
		t.Fatalf("Token = %q, want CORP\\jdoe", inv.Token)
	}
	if inv.SessionUser != "CORP\\jdoe" {
		t.Fatalf("SessionUser = %q, want CORP\\jdoe", inv.SessionUser)
	}
	if inv.Ticket != "doIF8DCCBey..." {
		t.Fatalf("Ticket = %q", inv.Ticket)
	}

	// Module that declares its own "user" option: it is NOT wired to
	// SessionUser (it stays a module parameter), but the injected "ticket"
	// still is.
	own := &def.ModuleConfig{
		Name:        "test_tok_own",
		Platform:    "Windows",
		AgentConfig: def.AgentModuleConfig{Type: "coff"},
		Invocation:  def.InvocationSpec{Argv: []def.InvocationArg{}},
		Options: def.ModOptions{
			"user": {Name: "user", Type: "wstr"},
		},
	}
	def.InjectTokenOption(own)
	inv2, err := resolveInvocation(own, map[string]string{
		"user":   "modulearg",
		"ticket": "abc123",
	})
	if err != nil {
		t.Fatalf("resolveInvocation(own): %v", err)
	}
	if inv2.SessionUser != "" {
		t.Fatalf("SessionUser = %q, want empty for module-declared user", inv2.SessionUser)
	}
	if inv2.Ticket != "abc123" {
		t.Fatalf("Ticket = %q, want abc123", inv2.Ticket)
	}
}

func TestResolveInvocationStarlarkArgsFlexible(t *testing.T) {
	config := &def.ModuleConfig{
		AgentConfig: def.AgentModuleConfig{Type: "starlark"},
		Invocation: def.InvocationSpec{
			Argv: []def.InvocationArg{
				{Param: "filter"},
				{Param: "attributes"},
				{Param: "count"},
				{Param: "scope"},
				{Param: "hostname"},
			},
		},
		Options: def.ModOptions{
			"filter":     {Name: "filter", Type: "string", Val: "(objectclass=*)"},
			"attributes": {Name: "attributes", Type: "string", Val: ""},
			"count":      {Name: "count", Type: "int", Val: "0"},
			"scope":      {Name: "scope", Type: "int", Val: "0"},
			"hostname":   {Name: "hostname", Type: "int", Val: "not-an-int"},
		},
	}

	// Starlark must receive positional args in declaration order, including
	// empty optionals, and must not have typed values coerced/validated.
	inv, err := resolveInvocation(config, map[string]string{})
	if err != nil {
		t.Fatalf("resolveInvocation: %v", err)
	}
	expected := []string{"(objectclass=*)", "", "0", "0", "not-an-int"}
	if len(inv.Argv) != len(expected) {
		t.Fatalf("expected %d argv entries, got %d: %v", len(expected), len(inv.Argv), inv.Argv)
	}
	for i := range expected {
		if inv.Argv[i] != expected[i] {
			t.Fatalf("argv[%d] = %q, want %q (full argv: %v)", i, inv.Argv[i], expected[i], inv.Argv)
		}
	}
}

func TestStarlarkArgPackingEndToEnd(t *testing.T) {
	config := &def.ModuleConfig{
		AgentConfig: def.AgentModuleConfig{Type: "starlark"},
		Invocation: def.InvocationSpec{
			Argv: []def.InvocationArg{
				{Param: "filter"},
				{Param: "attributes"},
				{Param: "count"},
				{Param: "scope"},
				{Param: "hostname"},
			},
		},
		Options: def.ModOptions{
			"filter":     {Name: "filter", Type: "string", Val: "(objectclass=*)"},
			"attributes": {Name: "attributes", Type: "string", Val: ""},
			"count":      {Name: "count", Type: "int", Val: "0"},
			"scope":      {Name: "scope", Type: "int", Val: "0"},
			"hostname":   {Name: "hostname", Type: "int", Val: "not-an-int"},
		},
	}

	inv, err := resolveInvocation(config, map[string]string{})
	if err != nil {
		t.Fatalf("resolveInvocation: %v", err)
	}

	// Run the resolved argv through the real starlark engine and make sure the
	// script sees exactly the positional args we packed, including the empty
	// optional and the un-coerced "not-an-int" value.
	starSrc := `
def main(*args):
    print("ARGS:" + "|".join(args))
    print("ARGV:" + "|".join(argv))
    return "OK"
`
	out, err := script.Run([]byte(starSrc), inv.Argv, nil, 0)
	if err != nil {
		t.Fatalf("script.Run: %v", err)
	}

	expected := "ARGS:" + strings.Join(inv.Argv, "|")
	if !strings.Contains(out, expected) {
		t.Fatalf("starlark main received unexpected args\nwant substring: %q\ngot output:\n%s", expected, out)
	}
	expectedArgv := "ARGV:" + strings.Join(inv.Argv, "|")
	if !strings.Contains(out, expectedArgv) {
		t.Fatalf("starlark argv global has unexpected values\nwant substring: %q\ngot output:\n%s", expectedArgv, out)
	}
	t.Logf("starlark output:\n%s", out)
}

func TestResolveInvocationCOFFArgsAlwaysSatisfied(t *testing.T) {
	config := &def.ModuleConfig{
		AgentConfig: def.AgentModuleConfig{Type: "coff"},
		Invocation: def.InvocationSpec{
			Coff: &def.CoffInvocation{
				Export: "go",
				Args: []def.CoffArgSpec{
					{Param: "privilege"},
					{Param: "pid"},
				},
			},
		},
		Options: def.ModOptions{
			"privilege": {Name: "privilege", Type: "cstr", Required: true, Val: ""},
			"pid":       {Name: "pid", Type: "int", Required: false, Val: ""},
		},
	}

	// A missing required string arg and an empty numeric arg must still be
	// packed (as zero values) so the BOF always receives the full arg list.
	inv, err := resolveInvocation(config, map[string]string{})
	if err != nil {
		t.Fatalf("resolveInvocation: %v", err)
	}
	if inv.Coff == nil || len(inv.Coff.Args) != 2 {
		t.Fatalf("expected 2 packed COFF args, got %+v", inv.Coff)
	}
	if inv.Coff.Args[0].WireType != "z" || inv.Coff.Args[0].Value != "" {
		t.Fatalf("privilege arg not satisfied: %+v", inv.Coff.Args[0])
	}
	if inv.Coff.Args[1].WireType != "i" {
		t.Fatalf("pid wire type mismatch: %+v", inv.Coff.Args[1])
	}
	if _, ok := inv.Coff.Args[1].Value.(float64); !ok {
		t.Fatalf("pid arg should be numeric zero, got %T (%v)", inv.Coff.Args[1].Value, inv.Coff.Args[1].Value)
	}
}

func TestReadModConfigFullInvocationAndAgentConfig(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "emp3r0r-full")
	if err != nil {
		t.Fatalf("temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	jsonConfig := `{
		"name": "coff_mod",
		"build": "make",
		"author": "tester",
		"date": "2025-01-01",
		"comment": "full coverage",
		"is_local": false,
		"platform": "Windows",
		"path": "",
		"agent_config": {
			"exec": "mod.exe",
			"files": ["mod.exe"],
			"type": "coff"
		},
		"parameters": [
			{
				"name": "flagged",
				"description": "flag option",
				"default": "on",
				"choices": ["on", "off"],
				"type": "cstr",
				"required": true,
				"min": 0,
				"max": 1
			}
		],
		"invocation": {
			"argv": [
				{"literal": "runner"}
			],
			"coff_export": "Run"
		}
	}`

	configFile := filepath.Join(tmpDir, "config.json")
	if err := os.WriteFile(configFile, []byte(jsonConfig), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	config, err := readModCondig(configFile)
	if err != nil {
		t.Fatalf("readModCondig: %v", err)
	}

	if config.Invocation.Coff == nil || config.Invocation.Coff.Export != "Run" || len(config.Invocation.Coff.Args) != 1 {
		t.Fatalf("coff invocation parsed incorrectly: %+v", config.Invocation.Coff)
	}
	opt := config.Options["flagged"]
	if opt == nil || opt.Required != true || opt.Min == nil || opt.Max == nil {
		t.Fatalf("option metadata missing: %+v", opt)
	}
}

func TestUpdateModuleHelp(t *testing.T) {
	modName := "help_mod"
	config := &def.ModuleConfig{
		Name: modName,
		Options: def.ModOptions{
			"foo": {Name: "foo", Desc: "bar"},
		},
	}
	def.Modules.Store(modName, config)
	defer def.Modules.Delete(modName)

	if err := updateModuleHelp(config); err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if val, ok := def.Modules.Load(modName); !ok || val.(*def.ModuleConfig).Options["foo"].Desc != "bar" {
		t.Fatalf("help map not applied")
	}

	config.Options["foo"].Desc = ""
	if err := updateModuleHelp(config); err == nil {
		t.Fatalf("expected error when desc missing")
	}
}

func TestInitModulesLoadsLocalModule(t *testing.T) {
	tmpRoot, err := os.MkdirTemp("", "emp3r0r-init")
	if err != nil {
		t.Fatalf("temp root: %v", err)
	}
	defer os.RemoveAll(tmpRoot)

	moduleDir := filepath.Join(tmpRoot, "mods")
	if err := os.MkdirAll(filepath.Join(moduleDir, "foo"), 0o755); err != nil {
		t.Fatalf("mkdir module: %v", err)
	}

	jsonConfig := `{
		"name": "foo",
		"is_local": true,
		"agent_config": {"exec": "", "files": []},
		"invocation": {"argv": []}
	}`
	configFile := filepath.Join(moduleDir, "foo", "config.json")
	if err := os.WriteFile(configFile, []byte(jsonConfig), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	origModules := 0
	def.Modules.Range(func(_, _ any) bool {
		origModules++
		return true
	})
	origRunners := ModuleRunners
	origModuleDirs := live.ModuleDirs
	origWorkspace := live.EmpWorkSpace
	ModuleRunners = make(map[string]func(ctx *context.C2Context))
	for k, v := range origRunners {
		ModuleRunners[k] = v
	}
	defer func() {
		for k := range ModuleRunners {
			delete(ModuleRunners, k)
		}
		for k, v := range origRunners {
			ModuleRunners[k] = v
		}
		def.Modules.Delete("foo")
		live.ModuleDirs = origModuleDirs
		live.EmpWorkSpace = origWorkspace
	}()

	live.EmpWorkSpace = filepath.Join(tmpRoot, "workspace")
	live.ModuleDirs = []string{moduleDir}

	InitModules()

	count := 0
	def.Modules.Range(func(_, _ any) bool {
		count++
		return true
	})
	if count != origModules+1 {
		t.Fatalf("module not loaded")
	}
	if _, ok := ModuleRunners["foo"]; !ok {
		t.Fatalf("custom runner not registered")
	}
	loadedVal, ok := def.Modules.Load("foo")
	if !ok {
		t.Fatalf("module not stored")
	}
	loaded := loadedVal.(*def.ModuleConfig)
	expectedPath := filepath.Join(live.EmpWorkSpace, "modules", "foo")
	if loaded.Path != expectedPath {
		t.Fatalf("path not rewritten for local module: %s", loaded.Path)
	}
}

func TestInitModulesLoadsRepoModules(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("module pack only exists for *nix layout")
	}

	findRepoRoot := func(start string) string {
		dir := filepath.Dir(start)
		for {
			if util.IsExist(filepath.Join(dir, "go.mod")) {
				return dir
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				t.Fatalf("go.mod not found from %s", start)
			}
			dir = parent
		}
	}

	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatalf("unable to resolve caller path")
	}
	repoRoot := findRepoRoot(thisFile)
	modulesRoot := filepath.Join(repoRoot, "modules")

	configFiles, err := filepath.Glob(filepath.Join(modulesRoot, "*", "config.json"))
	if err != nil {
		t.Fatalf("glob configs: %v", err)
	}
	if len(configFiles) == 0 {
		t.Fatalf("no module configs found under %s", modulesRoot)
	}

	tmpWorkspace, err := os.MkdirTemp("", "emp3r0r-modules")
	if err != nil {
		t.Fatalf("temp workspace: %v", err)
	}

	type expectedMod struct {
		Name         string
		ExpectedPath string
	}
	expected := make(map[string]expectedMod)
	for _, cfg := range configFiles {
		configs, err := readModConfigs(cfg)
		if err != nil {
			t.Fatalf("readModConfigs %s: %v", cfg, err)
		}
		dirName := filepath.Base(filepath.Dir(cfg))
		for _, config := range configs {
			expectedPath := filepath.Dir(cfg)
			moduleDir := filepath.Dir(cfg)
			if config.IsLocal || config.Build != "" || util.IsExist(filepath.Join(moduleDir, "make_all.sh")) {
				expectedPath = filepath.Join(tmpWorkspace, "modules", dirName)
			}
			expected[config.Name] = expectedMod{
				Name:         config.Name,
				ExpectedPath: expectedPath,
			}
		}
	}

	// Backup def.Modules
	backupModules := make(map[string]*def.ModuleConfig)
	def.Modules.Range(func(key, value any) bool {
		backupModules[key.(string)] = value.(*def.ModuleConfig)
		return true
	})

	origRunners := ModuleRunners
	origModuleDirs := live.ModuleDirs
	origWorkspace := live.EmpWorkSpace

	// Clear def.Modules for test
	def.Modules.Range(func(key, value any) bool {
		def.Modules.Delete(key)
		return true
	})

	ModuleRunners = make(map[string]func(ctx *context.C2Context), len(origRunners))
	for k, v := range origRunners {
		ModuleRunners[k] = v
	}
	live.ModuleDirs = []string{modulesRoot}
	live.EmpWorkSpace = tmpWorkspace

	defer func() {
		// Restore def.Modules
		def.Modules.Range(func(key, value any) bool {
			def.Modules.Delete(key)
			return true
		})
		for k, v := range backupModules {
			def.Modules.Store(k, v)
		}
		ModuleRunners = origRunners
		live.ModuleDirs = origModuleDirs
		live.EmpWorkSpace = origWorkspace
		_ = os.RemoveAll(tmpWorkspace)
	}()

	InitModules()

	for modName, exp := range expected {
		val, ok := def.Modules.Load(modName)
		if !ok {
			t.Fatalf("module %s not loaded", modName)
		}
		mod := val.(*def.ModuleConfig)
		if _, ok := ModuleRunners[modName]; !ok {
			t.Fatalf("runner not registered for %s", modName)
		}

		if mod.Path != exp.ExpectedPath {
			t.Fatalf("module %s path mismatch: got %s want %s", modName, mod.Path, exp.ExpectedPath)
		}
		if !util.IsDirExist(mod.Path) {
			t.Fatalf("module path missing on disk for %s: %s", modName, mod.Path)
		}
	}
}

func TestReadModConfigsMultiple(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "emp3r0r-test-multiple")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	jsonConfig := `[
		{
			"name": "multi_module_1",
			"build": "go build 1",
			"author": "tester",
			"date": "2023-10-27",
			"comment": "A test module 1",
			"is_local": true,
			"platform": "Linux",
			"path": "/tmp/test_module",
			"agent_config": {
				"exec": "exec1",
				"files": ["file1"],
				"type": "go"
			},
			"parameters": [
				{
					"name": "option1",
					"description": "Description 1",
					"default": "value1",
					"choices": ["value1", "value2"],
					"type": "string",
					"required": true
				}
			],
			"invocation": {
				"argv": [
					{"literal": "exec1"}
				]
			}
		},
		{
			"name": "multi_module_2",
			"build": "go build 2",
			"author": "tester",
			"date": "2023-10-27",
			"comment": "A test module 2",
			"is_local": false,
			"platform": "Windows",
			"path": "/tmp/test_module",
			"agent_config": {
				"exec": "exec2",
				"files": ["file2"],
				"type": "coff"
			},
			"parameters": [
				{
					"name": "option2",
					"description": "Description 2",
					"default": "value2",
					"choices": ["value2", "value3"],
					"type": "string",
					"required": true
				}
			],
			"invocation": {
				"argv": [
					{"literal": "exec2"}
				]
			}
		}
	]`

	configFile := filepath.Join(tmpDir, "config.json")
	err = os.WriteFile(configFile, []byte(jsonConfig), 0o644)
	if err != nil {
		t.Fatalf("Failed to write config file: %v", err)
	}

	configs, err := readModConfigs(configFile)
	if err != nil {
		t.Fatalf("readModConfigs failed: %v", err)
	}

	if len(configs) != 2 {
		t.Fatalf("Expected 2 configurations, got %d", len(configs))
	}

	if configs[0].Name != "multi_module_1" {
		t.Errorf("Expected first config Name 'multi_module_1', got '%s'", configs[0].Name)
	}
	if configs[0].Build != "go build 1" {
		t.Errorf("Expected first config Build 'go build 1', got '%s'", configs[0].Build)
	}
	if !configs[0].IsLocal {
		t.Errorf("Expected first config IsLocal true, got false")
	}

	if configs[1].Name != "multi_module_2" {
		t.Errorf("Expected second config Name 'multi_module_2', got '%s'", configs[1].Name)
	}
	if configs[1].Build != "go build 2" {
		t.Errorf("Expected second config Build 'go build 2', got '%s'", configs[1].Build)
	}
	if configs[1].IsLocal {
		t.Errorf("Expected second config IsLocal false, got true")
	}
}

func TestLoadAllModulesConfigs(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatalf("unable to resolve caller path")
	}
	repoRoot := filepath.Dir(filepath.Dir(filepath.Dir(filepath.Dir(thisFile))))
	modulesRoot := filepath.Join(repoRoot, "modules")

	configCount := 0
	err := filepath.Walk(modulesRoot, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() && info.Name() == "config.json" {
			configs, readErr := readModConfigs(path)
			if readErr != nil {
				t.Errorf("Failed to read config %s: %v", path, readErr)
				return nil
			}
			if len(configs) == 0 {
				t.Errorf("Config file %s produced 0 configurations", path)
				return nil
			}
			for i, c := range configs {
				if c.Name == "" {
					t.Errorf("Config %d in %s has an empty name", i, path)
				}
				configCount++
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("Failed to walk modules directory: %v", err)
	}

	if configCount == 0 {
		t.Fatalf("No module configs found in %s", modulesRoot)
	}
	t.Logf("Successfully loaded %d configurations from all config.json files", configCount)
}

func TestReadModConfigUnifiedCOFF(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "emp3r0r-unified-coff")
	if err != nil {
		t.Fatalf("temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	unified := `{
		"name": "unified_coff",
		"build": "make",
		"author": "tester",
		"date": "2026-01-01",
		"comment": "unified COFF module",
		"is_local": false,
		"platform": "Linux",
		"agent_config": {
			"exec": "",
			"files": ["unified.o"],
			"type": "coff"
		},
		"parameters": [
			{
				"name": "who",
				"description": "Who to greet",
				"default": "World",
				"type": "cstr",
				"required": false
			},
			{
				"name": "count",
				"description": "How many times",
				"default": "1",
				"type": "int",
				"required": true
			}
		],
		"invocation": {
			"coff_export": "go"
		}
	}`

	cfgFile := filepath.Join(tmpDir, "config.json")
	if err := os.WriteFile(cfgFile, []byte(unified), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	config, err := readModCondig(cfgFile)
	if err != nil {
		t.Fatalf("readModCondig: %v", err)
	}

	if config.Invocation.CoffExport != "go" {
		t.Fatalf("CoffExport mismatch: %q", config.Invocation.CoffExport)
	}

	if config.Invocation.Coff == nil {
		t.Fatalf("Coff invocation not synthesised")
	}
	if config.Invocation.Coff.Export != "go" {
		t.Fatalf("Coff.Export mismatch: %q", config.Invocation.Coff.Export)
	}
	if len(config.Invocation.Coff.Args) != 2 {
		t.Fatalf("expected 2 COFF args, got %d", len(config.Invocation.Coff.Args))
	}
	if config.Invocation.Coff.Args[0].Param != "who" {
		t.Fatalf("COFF arg[0] mismatch: %+v", config.Invocation.Coff.Args[0])
	}
	if config.Invocation.Coff.Args[1].Param != "count" {
		t.Fatalf("COFF arg[1] mismatch: %+v", config.Invocation.Coff.Args[1])
	}

	paramArgvCount := 0
	for _, a := range config.Invocation.Argv {
		if a.Param != "" {
			paramArgvCount++
		}
	}
	if paramArgvCount != 2 {
		t.Fatalf("expected 2 param-derived argv entries, got %d", paramArgvCount)
	}

	whoOpt := config.Options["who"]
	if whoOpt == nil || whoOpt.Type != "cstr" {
		t.Fatalf("who option type missing: %+v", whoOpt)
	}
	countOpt := config.Options["count"]
	if countOpt == nil || countOpt.Type != "int" {
		t.Fatalf("count option type missing: %+v", countOpt)
	}
}

func TestReadModConfigUnifiedStarlark(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "emp3r0r-unified-star")
	if err != nil {
		t.Fatalf("temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	unified := `{
		"name": "unified_star",
		"author": "tester",
		"date": "2026-01-01",
		"comment": "unified starlark module",
		"is_local": false,
		"platform": "Windows",
		"agent_config": {
			"exec": "search.star",
			"files": ["search.star"],
			"type": "starlark"
		},
		"parameters": [
			{
				"name": "filter",
				"description": "LDAP filter",
				"default": "(objectclass=*)",
				"type": "string",
				"required": true
			},
			{
				"name": "scope",
				"description": "Search scope",
				"default": "0",
				"type": "int",
				"required": false
			}
		],
		"invocation": {}
	}`

	cfgFile := filepath.Join(tmpDir, "config.json")
	if err := os.WriteFile(cfgFile, []byte(unified), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	config, err := readModCondig(cfgFile)
	if err != nil {
		t.Fatalf("readModCondig: %v", err)
	}

	if config.Invocation.Coff != nil {
		t.Fatalf("unexpected Coff invocation for starlark module")
	}

	filterOpt := config.Options["filter"]
	if filterOpt == nil || filterOpt.Type != "string" {
		t.Fatalf("filter option unexpected: %+v", filterOpt)
	}
	scopeOpt := config.Options["scope"]
	if scopeOpt == nil || scopeOpt.Type != "int" {
		t.Fatalf("scope option unexpected: %+v", scopeOpt)
	}
}

func TestReadModConfigUnifiedArgvFlag(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "emp3r0r-unified-flag")
	if err != nil {
		t.Fatalf("temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	unified := `{
		"name": "unified_flag",
		"author": "tester",
		"date": "2026-01-01",
		"comment": "unified module with argv_flag",
		"is_local": false,
		"platform": "Linux",
		"agent_config": {
			"exec": "tool.star",
			"files": ["tool.star"],
			"type": "starlark"
		},
		"parameters": [
			{
				"name": "port",
				"description": "Port number",
				"default": "8080",
				"type": "uint",
				"argv_flag": "-p",
				"required": true
			},
			{
				"name": "host",
				"description": "Target host",
				"default": "localhost",
				"type": "string",
				"argv_flag": "-h",
				"required": false
			}
		],
		"invocation": {
			"argv": [{"literal": "tool"}]
		}
	}`

	cfgFile := filepath.Join(tmpDir, "config.json")
	if err := os.WriteFile(cfgFile, []byte(unified), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	config, err := readModCondig(cfgFile)
	if err != nil {
		t.Fatalf("readModCondig: %v", err)
	}

	if len(config.Invocation.Argv) != 3 {
		t.Fatalf("expected 3 argv entries, got %d: %+v", len(config.Invocation.Argv), config.Invocation.Argv)
	}
	if config.Invocation.Argv[0].Literal != "tool" {
		t.Fatalf("first argv should be literal 'tool': %+v", config.Invocation.Argv[0])
	}
	if config.Invocation.Argv[1].Flag != "-p" || config.Invocation.Argv[1].Param != "port" {
		t.Fatalf("second argv should be flag -p / param port: %+v", config.Invocation.Argv[1])
	}
	if config.Invocation.Argv[2].Flag != "-h" || config.Invocation.Argv[2].Param != "host" {
		t.Fatalf("third argv should be flag -h / param host: %+v", config.Invocation.Argv[2])
	}

	inv, err := resolveInvocation(config, map[string]string{})
	if err != nil {
		t.Fatalf("resolveInvocation: %v", err)
	}
	expected := []string{"tool", "-p", "8080", "-h", "localhost"}
	if len(inv.Argv) != len(expected) {
		t.Fatalf("resolved argv len mismatch: %v", inv.Argv)
	}
	for i, v := range expected {
		if inv.Argv[i] != v {
			t.Fatalf("argv[%d]: want %q got %q", i, v, inv.Argv[i])
		}
	}
}

func TestReadModConfigDLL(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "emp3r0r-test-dll")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	jsonConfig := `{
		"name": "coffloader",
		"platform": "Windows",
		"agent_config": {
			"exec": "",
			"files": ["COFFLoader.x64.dll"],
			"type": "dll"
		},
		"parameters": [
			{"name": "file", "description": "BOF file to run", "default": "", "type": "string", "required": true},
			{"name": "priv", "description": "Privilege to enable", "default": "SeShutdownPrivilege", "type": "string", "required": false}
		],
		"invocation": {
			"dll_entry": "go",
			"dll_file_param": "file"
		},
		"dependencies": ["coffloader"]
	}`

	configFile := filepath.Join(tmpDir, "config.json")
	if err := os.WriteFile(configFile, []byte(jsonConfig), 0o644); err != nil {
		t.Fatalf("Failed to write config file: %v", err)
	}

	config, err := readModCondig(configFile)
	if err != nil {
		t.Fatalf("readModCondig failed: %v", err)
	}

	if !strings.EqualFold(config.AgentConfig.Type, "dll") {
		t.Fatalf("expected type dll, got %s", config.AgentConfig.Type)
	}
	if config.Invocation.DllEntry != "go" {
		t.Fatalf("expected DllEntry go, got %s", config.Invocation.DllEntry)
	}
	if config.Invocation.DllFileParam != "file" {
		t.Fatalf("expected DllFileParam file, got %s", config.Invocation.DllFileParam)
	}
	if config.Invocation.Coff == nil {
		t.Fatalf("expected Coff invocation to be populated for DLL module")
	}
	if config.Invocation.Coff.Export != "go" {
		t.Fatalf("expected Coff.Export go, got %s", config.Invocation.Coff.Export)
	}
	if len(config.Invocation.Coff.Args) != 1 {
		t.Fatalf("expected only the priv arg to be packed (file excluded), got %d", len(config.Invocation.Coff.Args))
	}
	if config.Invocation.Coff.Args[0].Param != "priv" {
		t.Fatalf("expected first Coff arg to be priv, got %s", config.Invocation.Coff.Args[0].Param)
	}
	if len(config.Dependencies) != 1 || config.Dependencies[0] != "coffloader" {
		t.Fatalf("unexpected dependencies: %v", config.Dependencies)
	}

	inv, err := resolveInvocation(config, map[string]string{"file": "memfs:///get_priv.x64.o", "priv": "SeDebugPrivilege"})
	if err != nil {
		t.Fatalf("resolveInvocation: %v", err)
	}
	if inv.DllFileValue != "memfs:///get_priv.x64.o" {
		t.Fatalf("unexpected DllFileValue: %q", inv.DllFileValue)
	}
	if inv.Coff == nil || len(inv.Coff.Args) != 1 || inv.Coff.Args[0].WireType != "z" {
		t.Fatalf("unexpected resolved Coff args: %+v", inv.Coff)
	}
}

func TestReadModConfigWindowsCOFFAutoDependency(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "emp3r0r-test-coff-dep")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	jsonConfig := `{
		"name": "get_priv",
		"platform": "Windows",
		"agent_config": {
			"files": ["get_priv.x64.o"],
			"type": "coff"
		},
		"parameters": [
			{"name": "priv", "description": "Privilege to enable", "default": "", "type": "string", "required": true}
		],
		"invocation": {"coff_export": "go"}
	}`

	configFile := filepath.Join(tmpDir, "config.json")
	if err := os.WriteFile(configFile, []byte(jsonConfig), 0o644); err != nil {
		t.Fatalf("Failed to write config file: %v", err)
	}

	config, err := readModCondig(configFile)
	if err != nil {
		t.Fatalf("readModCondig failed: %v", err)
	}

	found := false
	for _, dep := range config.Dependencies {
		if dep == "coffloader" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected Windows COFF module to auto-depend on coffloader, got %v", config.Dependencies)
	}
}

func TestReadModConfigModuleFilesMemFS(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "emp3r0r-modfiles")
	if err != nil {
		t.Fatalf("temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	jsonConfig := `{
		"name": "multifile_mod",
		"module_files_memfs": true,
		"agent_config": {
			"files": ["run.star", "data.txt"],
			"type": "starlark"
		},
		"parameters": [],
		"invocation": {}
	}`

	configFile := filepath.Join(tmpDir, "config.json")
	if err := os.WriteFile(configFile, []byte(jsonConfig), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	config, err := readModCondig(configFile)
	if err != nil {
		t.Fatalf("readModCondig: %v", err)
	}
	if !config.ModuleFilesMemFS {
		t.Fatalf("expected ModuleFilesMemFS true, got false")
	}
	if len(config.AgentConfig.Files) != 2 {
		t.Fatalf("expected 2 files, got %d", len(config.AgentConfig.Files))
	}
}

// stubRemoteDownloads replaces the operator-API download registration, which
// needs a live C2, with a no-op for hosting tests.
func stubRemoteDownloads(t *testing.T) {
	t.Helper()
	prev := ftp.RegisterDownloadRemote
	ftp.RegisterDownloadRemote = func(string, string, int64, string, bool) error { return nil }
	t.Cleanup(func() { ftp.RegisterDownloadRemote = prev })
}

func TestHostModuleFile(t *testing.T) {
	stubRemoteDownloads(t)
	origWWWRoot := paths.WWWRoot
	paths.WWWRoot = t.TempDir()
	defer func() { paths.WWWRoot = origWWWRoot }()

	// Companion file content that must survive the gzip round-trip.
	content := []byte("multi-file companion data\n")
	srcDir := t.TempDir()
	srcFile := filepath.Join(srcDir, "data.txt")
	if err := os.WriteFile(srcFile, content, 0o600); err != nil {
		t.Fatalf("write companion: %v", err)
	}

	companion, err := hostModuleFile("MultiFileMod", "data.txt", srcFile)
	if err != nil {
		t.Fatalf("hostModuleFile: %v", err)
	}

	// Memfs destination is deterministic and module-scoped.
	if companion.MemPath != "memfs:///multifilemod/data.txt" {
		t.Fatalf("unexpected MemPath: %q", companion.MemPath)
	}
	// The hosted name is a random token the operator registers for one agent;
	// it must not carry the module or file name.
	if !strings.HasSuffix(companion.Name, ".gz") || len(companion.Name) != len("a549d1850aa317f156e3b542b8b0d528.gz") {
		t.Fatalf("unexpected hosted name: %q", companion.Name)
	}
	if strings.Contains(companion.Name, "data") || strings.Contains(strings.ToLower(companion.Name), "multifilemod") {
		t.Fatalf("hosted name leaks the module or file name: %q", companion.Name)
	}

	hostedPath := filepath.Join(paths.WWWRoot, companion.Name)
	compressed, err := os.ReadFile(hostedPath)
	if err != nil {
		t.Fatalf("hosted file missing: %v", err)
	}
	if crypto.SHA256SumRaw(compressed) != companion.Checksum {
		t.Fatalf("checksum mismatch: %q vs %q", crypto.SHA256SumRaw(compressed), companion.Checksum)
	}

	decompressed, err := util.Decompress(compressed)
	if err != nil {
		t.Fatalf("decompress hosted: %v", err)
	}
	if string(decompressed) != string(content) {
		t.Fatalf("round-trip mismatch: got %q want %q", decompressed, content)
	}
}

func TestPayloadArchHelpers(t *testing.T) {
	// DLL loader payloads
	if got := payloadArch("COFFLoader.x64.dll"); got != "amd64" {
		t.Fatalf("payloadArch x64 dll: got %q", got)
	}
	if got := payloadArch("COFFLoader.x86.dll"); got != "386" {
		t.Fatalf("payloadArch x86 dll: got %q", got)
	}
	// BOF object files
	if got := payloadArch("_bin/asktgt.x64.o"); got != "amd64" {
		t.Fatalf("payloadArch x64 BOF: got %q", got)
	}
	if got := payloadArch("SA/dir/dir.x86.o"); got != "386" {
		t.Fatalf("payloadArch x86 BOF: got %q", got)
	}
	// Non-payload files carry no arch marker
	if got := payloadArch("run.star"); got != "" {
		t.Fatalf("payloadArch non-payload: got %q", got)
	}
	if got := normalizeAgentArch("x64"); got != "amd64" {
		t.Fatalf("normalizeAgentArch x64: got %q", got)
	}
	if got := normalizeAgentArch("x32"); got != "386" {
		t.Fatalf("normalizeAgentArch x32: got %q", got)
	}
	if got := normalizeAgentArch("386"); got != "386" {
		t.Fatalf("normalizeAgentArch 386: got %q", got)
	}

	// DLL loader payload selection
	dllFiles := []string{"COFFLoader.x64.dll", "COFFLoader.x86.dll"}
	if got := selectArchPayload(dllFiles, "386"); got != "COFFLoader.x86.dll" {
		t.Fatalf("selectArchPayload 386 dll: got %q", got)
	}
	if got := selectArchPayload(dllFiles, "amd64"); got != "COFFLoader.x64.dll" {
		t.Fatalf("selectArchPayload amd64 dll: got %q", got)
	}

	// BOF object selection must honor the agent arch too
	bofFiles := []string{"_bin/asktgt.x64.o", "_bin/asktgt.x86.o"}
	if got := selectArchPayload(bofFiles, "386"); got != "_bin/asktgt.x86.o" {
		t.Fatalf("selectArchPayload 386 BOF: got %q", got)
	}
	if got := selectArchPayload(bofFiles, "amd64"); got != "_bin/asktgt.x64.o" {
		t.Fatalf("selectArchPayload amd64 BOF: got %q", got)
	}
	// Unmapped arch falls back to the first file
	if got := selectArchPayload(bofFiles, "arm64"); got != "_bin/asktgt.x64.o" {
		t.Fatalf("selectArchPayload unknown arch: got %q", got)
	}
}

func TestEnsureModuleDependencyHosted(t *testing.T) {
	origWWWRoot := paths.WWWRoot
	paths.WWWRoot = t.TempDir()
	defer func() { paths.WWWRoot = origWWWRoot }()

	// Fake coffloader module with per-arch payloads, as shipped in
	// core/modules/coffloader.
	srcDir := t.TempDir()
	payloads := map[string]string{
		"COFFLoader.x64.dll": "x64-dll-bytes",
		"COFFLoader.x86.dll": "x86-dll-bytes",
	}
	for name, content := range payloads {
		if err := os.WriteFile(filepath.Join(srcDir, name), []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	def.Modules.Store("coffloader", &def.ModuleConfig{
		Name: "coffloader",
		Path: srcDir,
		AgentConfig: def.AgentModuleConfig{
			Type:  "dll",
			Files: []string{"COFFLoader.x64.dll", "COFFLoader.x86.dll"},
		},
	})
	defer def.Modules.Delete("coffloader")

	stubRemoteDownloads(t)

	// 386 agent: coffloader.386.gz must be hosted from the x86 DLL.
	ctx := &context.C2Context{Target: &def.Emp3r0rAgent{UUID: "11111111-1111-4111-8111-111111111111", GOOS: "windows", GOArch: "386"}}
	dep, err := ensureModuleDependencyHosted(ctx, "coffloader")
	if err != nil {
		t.Fatalf("ensureModuleDependencyHosted 386: %v", err)
	}
	if want := crypto.SHA256SumRaw([]byte(payloads["COFFLoader.x86.dll"])); dep.Checksum != want {
		t.Fatalf("dependency checksum = %q, want %q", dep.Checksum, want)
	}
	hostedPath := filepath.Join(paths.WWWRoot, "coffloader.386.gz")
	compressed, err := os.ReadFile(hostedPath)
	if err != nil {
		t.Fatalf("coffloader.386.gz missing: %v", err)
	}
	got, err := util.Decompress(compressed)
	if err != nil {
		t.Fatalf("decompress hosted dependency: %v", err)
	}
	if string(got) != payloads["COFFLoader.x86.dll"] {
		t.Fatalf("coffloader.386.gz content mismatch: got %q", got)
	}

	// Second call is idempotent (file already hosted).
	if _, err := ensureModuleDependencyHosted(ctx, "coffloader"); err != nil {
		t.Fatalf("second ensureModuleDependencyHosted: %v", err)
	}

	// amd64 agent: hosts the x64 payload as well.
	amd64Ctx := &context.C2Context{Target: &def.Emp3r0rAgent{UUID: "22222222-2222-4222-8222-222222222222", GOOS: "windows", GOArch: "amd64"}}
	if _, err := ensureModuleDependencyHosted(amd64Ctx, "coffloader"); err != nil {
		t.Fatalf("ensureModuleDependencyHosted amd64: %v", err)
	}
	if _, err := os.Stat(filepath.Join(paths.WWWRoot, "coffloader.amd64.gz")); err != nil {
		t.Fatalf("coffloader.amd64.gz missing: %v", err)
	}

	// A non-DLL dependency (single arch-agnostic payload) is hosted the same
	// way: dependencies are ordinary modules, not required to be DLLs.
	genericDep := "generic-dep-bytes"
	if err := os.WriteFile(filepath.Join(srcDir, "payload.bin"), []byte(genericDep), 0o600); err != nil {
		t.Fatalf("write payload.bin: %v", err)
	}
	def.Modules.Store("generic_dep", &def.ModuleConfig{
		Name: "generic_dep",
		Path: srcDir,
		AgentConfig: def.AgentModuleConfig{
			Type:  "starlark", // deliberately not a DLL module
			Files: []string{"payload.bin"},
		},
	})
	defer def.Modules.Delete("generic_dep")
	if _, err := ensureModuleDependencyHosted(amd64Ctx, "generic_dep"); err != nil {
		t.Fatalf("ensureModuleDependencyHosted non-DLL dep: %v", err)
	}
	genericCompressed, err := os.ReadFile(filepath.Join(paths.WWWRoot, "generic_dep.amd64.gz"))
	if err != nil {
		t.Fatalf("generic_dep.amd64.gz missing: %v", err)
	}
	genericData, err := util.Decompress(genericCompressed)
	if err != nil {
		t.Fatalf("decompress non-DLL dep: %v", err)
	}
	if string(genericData) != genericDep {
		t.Fatalf("non-DLL dep content mismatch: got %q", genericData)
	}

	// Agent arch with no matching payload => clear error, no dispatch.
	armCtx := &context.C2Context{Target: &def.Emp3r0rAgent{UUID: "33333333-3333-4333-8333-333333333333", GOOS: "windows", GOArch: "arm64"}}
	_, err = ensureModuleDependencyHosted(armCtx, "coffloader")
	if err == nil || !strings.Contains(err.Error(), "no arm64 payload") {
		t.Fatalf("expected no-arm64-payload error, got: %v", err)
	}

	// Unknown dependency module => clear error.
	_, err = ensureModuleDependencyHosted(amd64Ctx, "no_such_dep")
	if err == nil || !strings.Contains(err.Error(), "not loaded") {
		t.Fatalf("expected not-loaded error, got: %v", err)
	}
}

// TestHostDeclaredDependencies pins that startup pre-hosting is driven by the
// `dependencies` modules declare in config.json, not by a payload type: a
// module something depends on is hosted, an undeclared one is left alone.
func TestHostDeclaredDependencies(t *testing.T) {
	origWWWRoot := paths.WWWRoot
	paths.WWWRoot = t.TempDir()
	defer func() { paths.WWWRoot = origWWWRoot }()

	srcDir := t.TempDir()
	content := "linux-loader-bytes"
	if err := os.WriteFile(filepath.Join(srcDir, "coffloader_linux.so"), []byte(content), 0o600); err != nil {
		t.Fatalf("write loader: %v", err)
	}
	def.Modules.Store("coffloader_linux", &def.ModuleConfig{
		Name: "coffloader_linux",
		Path: srcDir,
		AgentConfig: def.AgentModuleConfig{
			Type:  "so",
			Files: []string{"coffloader_linux.so"},
		},
	})
	defer def.Modules.Delete("coffloader_linux")

	// Nothing declares it yet: nothing is hosted.
	hostDeclaredDependencies()
	if _, err := os.Stat(filepath.Join(paths.WWWRoot, "coffloader_linux.amd64.gz")); err == nil {
		t.Fatal("hosted a module that no module depends on")
	}

	// Any module declaring it pulls it in, regardless of its own payload type.
	def.Modules.Store("linux_bof", &def.ModuleConfig{
		Name:         "linux_bof",
		Path:         srcDir,
		Dependencies: []string{"coffloader_linux"},
		AgentConfig:  def.AgentModuleConfig{Type: "coff", Files: []string{"linux_bof.o"}},
	})
	defer def.Modules.Delete("linux_bof")

	hostDeclaredDependencies()

	compressed, err := os.ReadFile(filepath.Join(paths.WWWRoot, "coffloader_linux.amd64.gz"))
	if err != nil {
		t.Fatalf("coffloader_linux.amd64.gz missing: %v", err)
	}
	got, err := util.Decompress(compressed)
	if err != nil {
		t.Fatalf("decompress hosted loader: %v", err)
	}
	if string(got) != content {
		t.Fatalf("hosted loader mismatch: got %q", got)
	}
}

func TestRiscvPayloadPath(t *testing.T) {
	cases := map[string]string{
		"SA/src/pwd.o":           "SA/src/pwd.rv",
		"SA/whoami/whoami.x64.o": "SA/whoami/whoami.rv",
		"SA/whoami/whoami.x86.o": "SA/whoami/whoami.rv",
		"SA/foo/foo.aarch64.o":   "SA/foo/foo.rv",
		"SA/foo/bar.o":           "SA/foo/bar.rv",
	}
	for in, want := range cases {
		if got := riscvPayloadPath(in); got != want {
			t.Errorf("riscvPayloadPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFlagEnabled(t *testing.T) {
	for _, on := range []string{"1", "true", "TRUE", "yes", "on"} {
		if !flagEnabled(on) {
			t.Errorf("flagEnabled(%q) = false, want true", on)
		}
	}
	for _, off := range []string{"", "0", "false", "no", "off", "2"} {
		if flagEnabled(off) {
			t.Errorf("flagEnabled(%q) = true, want false", off)
		}
	}
}

func TestCoffLoaderDependencyName(t *testing.T) {
	win := &context.C2Context{Target: &def.Emp3r0rAgent{UUID: "44444444-4444-4444-8444-444444444444", GOOS: "windows"}}
	if got := coffLoaderDependency(win, "windows"); got != "coffloader" {
		t.Fatalf("Windows loader = %q, want coffloader", got)
	}
	lin := &context.C2Context{Target: &def.Emp3r0rAgent{UUID: "55555555-5555-4555-8555-555555555555", GOOS: "linux"}}
	if got := coffLoaderDependency(lin, "linux"); got != "coffloader_linux" {
		t.Fatalf("Linux loader = %q, want coffloader_linux", got)
	}
	oldWin := &context.C2Context{Target: &def.Emp3r0rAgent{UUID: "66666666-6666-4666-8666-666666666666"}}
	if got := coffLoaderDependency(oldWin, "windows"); got != "coffloader" {
		t.Fatalf("Windows loader without GOOS = %q, want coffloader", got)
	}
}

func TestHandleInMemoryModuleSendsDependencyChecksum(t *testing.T) {
	stubRemoteDownloads(t)
	origRoot, origSender, origActive := paths.WWWRoot, CmdSender, live.ActiveModule
	t.Cleanup(func() {
		paths.WWWRoot = origRoot
		CmdSender = origSender
		live.ActiveModule = origActive
	})

	paths.WWWRoot = t.TempDir()
	live.ActiveModule = &def.ModuleConfig{Name: "probe"}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "probe.x64.o"), []byte("payload"), 0o600); err != nil {
		t.Fatalf("write payload: %v", err)
	}

	var sent string
	CmdSender = func(cmd, _, _ string) error {
		sent = cmd
		return nil
	}
	config := def.ModuleConfig{
		Name: "probe",
		Path: dir,
		AgentConfig: def.AgentModuleConfig{
			Type:  "coff",
			Files: []string{"probe.x64.o"},
		},
	}
	ctx := &context.C2Context{Target: &def.Emp3r0rAgent{UUID: "77777777-7777-4777-8777-777777777777", Tag: "target", GOOS: "linux", GOArch: "amd64"}}
	handleInMemoryModule(ctx, config, "coff", def.ResolvedInvocation{}, "", "",
		nil, &hostedDependency{Checksum: "abc123"})

	if !strings.Contains(sent, "--dep_checksum abc123") {
		t.Fatalf("command %q does not carry the dependency checksum", sent)
	}
}

func TestDispatchModuleRejectsRiscvOnGoAgent(t *testing.T) {
	mod := &def.ModuleConfig{
		Name:     "riscv_go_reject_probe",
		Platform: "Linux",
		AgentConfig: def.AgentModuleConfig{
			Type:  "coff",
			Files: []string{"probe.o"},
		},
	}
	def.InjectRiscvOption(mod)
	def.Modules.Store(mod.Name, mod)
	registerModuleRunner(mod.Name, moduleCustom)
	t.Cleanup(func() {
		def.Modules.Delete(mod.Name)
		deleteModuleRunner(mod.Name)
	})

	goAgent := &def.Emp3r0rAgent{
		UUID:      "88888888-8888-4888-8888-888888888888",
		Tag:       "go-linux-target",
		GOOS:      "linux",
		GOArch:    "amd64",
		AgentImpl: "go",
	}
	jobID, err := DispatchModule(goAgent, mod.Name, map[string]string{"riscv": "1"})
	if err == nil || !strings.Contains(err.Error(), "--riscv requires a C agent") {
		t.Fatalf("DispatchModule(--riscv on Go agent) = (%q, %v), want --riscv requires a C agent", jobID, err)
	}
	if jobID != "" {
		t.Fatalf("rejected dispatch returned non-empty job ID %q", jobID)
	}
}

func TestShouldUseRiscvMatrix(t *testing.T) {
	linuxCOFF := &def.ModuleConfig{Platform: "Linux", AgentConfig: def.AgentModuleConfig{Type: "coff"}}
	winCOFF := &def.ModuleConfig{Platform: "Windows", AgentConfig: def.AgentModuleConfig{Type: "coff"}}
	starlark := &def.ModuleConfig{Platform: "Linux", AgentConfig: def.AgentModuleConfig{Type: "starlark"}}

	linuxC := &def.Emp3r0rAgent{GOOS: "linux", GOArch: "amd64", AgentImpl: "c"}
	linuxGo := &def.Emp3r0rAgent{GOOS: "linux", GOArch: "amd64", AgentImpl: "go"}
	winC := &def.Emp3r0rAgent{GOOS: "windows", GOArch: "amd64", AgentImpl: "c"}

	cases := []struct {
		name         string
		target       *def.Emp3r0rAgent
		mod          *def.ModuleConfig
		flags        map[string]string
		wantUse      bool
		wantExplicit bool
	}{
		{"linux c default", linuxC, linuxCOFF, nil, true, false},
		{"linux c explicit false", linuxC, linuxCOFF, map[string]string{"riscv": "false"}, false, true},
		{"linux c explicit true", linuxC, linuxCOFF, map[string]string{"riscv": "1"}, true, true},
		{"linux go default", linuxGo, linuxCOFF, nil, false, false},
		{"linux go explicit true", linuxGo, linuxCOFF, map[string]string{"riscv": "true"}, true, true},
		{"windows c default", winC, winCOFF, nil, false, false},
		{"linux c starlark default", linuxC, starlark, nil, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotUse, gotExplicit := shouldUseRiscv(tc.target, tc.mod, tc.flags)
			if gotUse != tc.wantUse || gotExplicit != tc.wantExplicit {
				t.Fatalf("shouldUseRiscv = (%v, %v), want (%v, %v)", gotUse, gotExplicit, tc.wantUse, tc.wantExplicit)
			}
		})
	}
}

func TestDispatchLinuxCOFFDefaultAndOptOut(t *testing.T) {
	stubRemoteDownloads(t)
	origRoot, origSender, origActive := paths.WWWRoot, CmdSender, live.ActiveModule
	t.Cleanup(func() {
		paths.WWWRoot = origRoot
		CmdSender = origSender
		live.ActiveModule = origActive
		network.WWWDownloads.Delete(network.LocalWWWDownloadKey("coffloader_linux.amd64.gz"))
	})

	modDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modDir, "probe.o"), []byte("native-obj"), 0o600); err != nil {
		t.Fatalf("write probe.o: %v", err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "probe.rv"), []byte("rv32-guest"), 0o600); err != nil {
		t.Fatalf("write probe.rv: %v", err)
	}
	mod := &def.ModuleConfig{
		Name:        "linux_coff_dispatch_probe",
		Platform:    "Linux",
		Path:        modDir,
		AgentConfig: def.AgentModuleConfig{Type: "coff", Files: []string{"probe.o"}},
		Invocation:  def.InvocationSpec{Coff: &def.CoffInvocation{Export: "go"}},
	}
	def.InjectRiscvOption(mod)
	def.Modules.Store(mod.Name, mod)
	registerModuleRunner(mod.Name, moduleCustom)
	t.Cleanup(func() {
		def.Modules.Delete(mod.Name)
		deleteModuleRunner(mod.Name)
	})

	loaderDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(loaderDir, "coffloader_linux.so"), []byte("linux-loader"), 0o600); err != nil {
		t.Fatalf("write loader: %v", err)
	}
	origLoader, hadLoader := def.GetModule("coffloader_linux")
	def.Modules.Store("coffloader_linux", &def.ModuleConfig{
		Name:        "coffloader_linux",
		Platform:    "Linux",
		Path:        loaderDir,
		AgentConfig: def.AgentModuleConfig{Type: "so", Files: []string{"coffloader_linux.so"}},
	})
	t.Cleanup(func() {
		if hadLoader {
			def.Modules.Store("coffloader_linux", origLoader)
		} else {
			def.Modules.Delete("coffloader_linux")
		}
	})

	linuxC := &def.Emp3r0rAgent{
		UUID: "99999999-9999-4999-8999-999999999991", Tag: "c-linux",
		GOOS: "linux", GOArch: "amd64", AgentImpl: "c",
	}
	linuxGo := &def.Emp3r0rAgent{
		UUID: "99999999-9999-4999-8999-999999999992", Tag: "go-linux",
		GOOS: "linux", GOArch: "amd64", AgentImpl: "go",
	}

	var sent string
	CmdSender = func(cmd, _, _ string) error {
		sent = cmd
		return nil
	}

	// Default Linux C agent dispatch uses RVVM with no coffloader_linux hosted.
	paths.WWWRoot = t.TempDir()
	network.WWWDownloads.Delete(network.LocalWWWDownloadKey("coffloader_linux.amd64.gz"))
	if _, err := DispatchModule(linuxC, mod.Name, nil); err != nil {
		t.Fatalf("DispatchModule(linux C default): %v", err)
	}
	if !strings.Contains(sent, "--type rv") || strings.Contains(sent, "--dep_checksum") {
		t.Fatalf("Linux C default command = %q, want --type rv without --dep_checksum", sent)
	}
	if _, err := os.Stat(filepath.Join(paths.WWWRoot, "coffloader_linux.amd64.gz")); err == nil {
		t.Fatal("coffloader_linux.amd64.gz was hosted for default Linux C RVVM dispatch")
	}

	// Explicit --riscv=false on a Linux C agent opts into native COFF + coffloader_linux.
	paths.WWWRoot = t.TempDir()
	network.WWWDownloads.Delete(network.LocalWWWDownloadKey("coffloader_linux.amd64.gz"))
	sent = ""
	if _, err := DispatchModule(linuxC, mod.Name, map[string]string{"riscv": "false"}); err != nil {
		t.Fatalf("DispatchModule(linux C --riscv=false): %v", err)
	}
	if !strings.Contains(sent, "--type coff") || !strings.Contains(sent, "--dep_checksum") {
		t.Fatalf("Linux C --riscv=false command = %q, want --type coff with --dep_checksum", sent)
	}
	if _, err := os.Stat(filepath.Join(paths.WWWRoot, "coffloader_linux.amd64.gz")); err != nil {
		t.Fatalf("coffloader_linux.amd64.gz missing for --riscv=false: %v", err)
	}

	// Linux Go agent with unset riscv selects native COFF + coffloader_linux.
	paths.WWWRoot = t.TempDir()
	network.WWWDownloads.Delete(network.LocalWWWDownloadKey("coffloader_linux.amd64.gz"))
	sent = ""
	if _, err := DispatchModule(linuxGo, mod.Name, nil); err != nil {
		t.Fatalf("DispatchModule(linux Go default): %v", err)
	}
	if !strings.Contains(sent, "--type coff") || !strings.Contains(sent, "--dep_checksum") {
		t.Fatalf("Linux Go default command = %q, want --type coff with --dep_checksum", sent)
	}
	if _, err := os.Stat(filepath.Join(paths.WWWRoot, "coffloader_linux.amd64.gz")); err != nil {
		t.Fatalf("coffloader_linux.amd64.gz missing for Linux Go dispatch: %v", err)
	}
}

func TestRiscvPayloadStale(t *testing.T) {
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "bof.c")
	rvPath := filepath.Join(dir, "bof.rv")
	if err := os.WriteFile(srcPath, []byte("int go(void){return 0;}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &def.ModuleConfig{Path: dir}

	if !riscvPayloadStale(cfg, rvPath) {
		t.Fatal("missing .rv should be reported stale")
	}
	if err := os.WriteFile(rvPath, []byte("rv-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	older := now.Add(-10 * time.Second)
	if err := os.Chtimes(srcPath, older, older); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(rvPath, now, now); err != nil {
		t.Fatal(err)
	}
	if riscvPayloadStale(cfg, rvPath) {
		t.Fatal("fresh .rv newer than source was reported stale")
	}
	newer := now.Add(10 * time.Second)
	if err := os.Chtimes(srcPath, newer, newer); err != nil {
		t.Fatal(err)
	}
	if !riscvPayloadStale(cfg, rvPath) {
		t.Fatal(".rv older than source was not reported stale")
	}
}

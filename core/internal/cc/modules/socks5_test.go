package modules

// socks5_test.go — the operator-side half of the C-agent SOCKS5 pivot:
// `socks_start` hosts the relay BOF and its loader for the agent, and the agent
// runs that BOF when the C2's listener sends !proxy_start. A Go agent has the
// relay built in, so nothing is hosted for it.

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/base/network"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/base/paths"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
)

// socks5HostedRVModule registers a socks5 module whose prebuilt RV32 guest
// payload exists in a temp dir, so the hosting path builds nothing and
// exercises compression and registration.
func socks5HostedRVModule(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "socks5.rv"), []byte("rv32-socks5-guest"), 0o600); err != nil {
		t.Fatalf("write socks5.rv: %v", err)
	}
	def.Modules.Store(ModSocks5, &def.ModuleConfig{
		Name:        ModSocks5,
		Platform:    "Linux",
		Path:        dir,
		AgentConfig: def.AgentModuleConfig{Type: "coff", Files: []string{"socks5.o"}},
	})
}

// TestHostSocks5RelayForCAgent checks that every Linux C agent architecture
// (including amd64) gets socks5.<arch>.gz hosted from the RV32 guest with no
// coffloader_linux dependency.
func TestHostSocks5RelayForCAgent(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		arch := arch
		t.Run(arch, func(t *testing.T) {
			stubRemoteDownloads(t)
			origRoot := paths.WWWRoot
			paths.WWWRoot = t.TempDir()
			socksName := "socks5." + arch + ".gz"
			loaderName := "coffloader_linux." + arch + ".gz"
			t.Cleanup(func() {
				paths.WWWRoot = origRoot
				network.WWWDownloads.Delete(network.LocalWWWDownloadKey(socksName))
				network.WWWDownloads.Delete(network.LocalWWWDownloadKey(loaderName))
			})
			orig, had := def.GetModule(ModSocks5)
			t.Cleanup(func() {
				if had {
					def.Modules.Store(ModSocks5, orig)
				} else {
					def.Modules.Delete(ModSocks5)
				}
			})
			socks5HostedRVModule(t)

			agent := &def.Emp3r0rAgent{
				UUID: "33333333-3333-4333-8333-333333333333", Tag: "socks5-c-" + arch,
				GOOS: "linux", GOArch: arch, AgentImpl: "c",
			}
			if err := HostSocks5Relay(agent); err != nil {
				t.Fatalf("HostSocks5Relay(%s): %v", arch, err)
			}
			val, ok := network.WWWDownloads.Load(network.LocalWWWDownloadKey(socksName))
			if !ok {
				t.Fatalf("%s was not registered for the agent", socksName)
			}
			if got := val.(*network.WWWDownload).AgentUUID; got != agent.UUID {
				t.Fatalf("%s is registered for %q, want %q", socksName, got, agent.UUID)
			}
			if _, err := os.Stat(filepath.Join(paths.WWWRoot, socksName)); err != nil {
				t.Fatalf("%s was not written to the WWW root: %v", socksName, err)
			}
			if _, ok := network.WWWDownloads.Load(network.LocalWWWDownloadKey(loaderName)); ok {
				t.Fatalf("%s must not be registered for RVVM Linux C agents", loaderName)
			}
			if _, err := os.Stat(filepath.Join(paths.WWWRoot, loaderName)); err == nil {
				t.Fatalf("%s must not be written to the WWW root", loaderName)
			}
		})
	}
}

// TestHostSocks5RelayForGoAgent checks that a Go agent, which has the relay
// built in, gets nothing hosted.
func TestHostSocks5RelayForGoAgent(t *testing.T) {
	stubRemoteDownloads(t)
	origRoot := paths.WWWRoot
	paths.WWWRoot = t.TempDir()
	t.Cleanup(func() { paths.WWWRoot = origRoot })
	// Drop any registration a previous test left behind: this test asserts
	// that nothing is hosted.
	for _, name := range []string{"socks5.amd64.gz", "coffloader_linux.amd64.gz"} {
		network.WWWDownloads.Delete(network.LocalWWWDownloadKey(name))
	}

	agent := &def.Emp3r0rAgent{GOOS: "linux", GOArch: "amd64", AgentImpl: "go"}
	if err := HostSocks5Relay(agent); err != nil {
		t.Fatalf("HostSocks5Relay: %v", err)
	}
	for _, name := range []string{"socks5.amd64.gz", "coffloader_linux.amd64.gz"} {
		if _, ok := network.WWWDownloads.Load(network.LocalWWWDownloadKey(name)); ok {
			t.Fatalf("%s was hosted for a Go agent", name)
		}
	}
}

// TestHostSocks5RelayForWindowsCAgent covers the Windows BOF path: a Windows
// C agent fetches socks5.<arch>.gz and the COFFLoader DLL by stable name.
func TestHostSocks5RelayForWindowsCAgent(t *testing.T) {
	stubRemoteDownloads(t)
	origRoot := paths.WWWRoot
	paths.WWWRoot = t.TempDir()
	t.Cleanup(func() {
		paths.WWWRoot = origRoot
		for _, name := range []string{"socks5.amd64.gz", "coffloader.amd64.gz"} {
			network.WWWDownloads.Delete(network.LocalWWWDownloadKey(name))
		}
	})
	for _, name := range []string{ModSocks5, "coffloader"} {
		name := name
		orig, had := def.GetModule(name)
		t.Cleanup(func() {
			if had {
				def.Modules.Store(name, orig)
			} else {
				def.Modules.Delete(name)
			}
		})
	}
	socksDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(socksDir, "socks5_windows_amd64.o"), []byte("win-socks5"), 0o600); err != nil {
		t.Fatalf("write relay: %v", err)
	}
	def.Modules.Store(ModSocks5, &def.ModuleConfig{
		Name:        ModSocks5,
		Platform:    "Linux",
		Path:        socksDir,
		AgentConfig: def.AgentModuleConfig{Type: "coff", Files: []string{"socks5.o"}},
	})
	depDir := t.TempDir()
	for _, f := range []string{"COFFLoader.x64.dll", "COFFLoader.x86.dll"} {
		if err := os.WriteFile(filepath.Join(depDir, f), []byte(f), 0o600); err != nil {
			t.Fatalf("write loader: %v", err)
		}
	}
	def.Modules.Store("coffloader", &def.ModuleConfig{
		Name:        "coffloader",
		Platform:    "Windows",
		Path:        depDir,
		AgentConfig: def.AgentModuleConfig{Type: "dll", Files: []string{"COFFLoader.x64.dll", "COFFLoader.x86.dll"}},
	})

	agent := &def.Emp3r0rAgent{
		UUID: "44444444-4444-4444-8444-444444444444", Tag: "socks5-c-win",
		GOOS: "windows", GOArch: "amd64", AgentImpl: "c",
	}
	if !CanRunSocks5BOF(agent) {
		t.Fatal("CanRunSocks5BOF rejected a Windows C agent")
	}
	if err := HostSocks5Relay(agent); err != nil {
		t.Fatalf("HostSocks5Relay: %v", err)
	}
	for _, name := range []string{"socks5.amd64.gz", "coffloader.amd64.gz"} {
		val, ok := network.WWWDownloads.Load(network.LocalWWWDownloadKey(name))
		if !ok {
			t.Fatalf("%s was not registered for the Windows agent", name)
		}
		if got := val.(*network.WWWDownload).AgentUUID; got != agent.UUID {
			t.Fatalf("%s is registered for %q, want %q", name, got, agent.UUID)
		}
		if _, err := os.Stat(filepath.Join(paths.WWWRoot, name)); err != nil {
			t.Fatalf("%s was not written to the WWW root: %v", name, err)
		}
	}
}

package builder

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/internal/live"
	"github.com/jm33-m0/emp3r0r/core/lib/util"
)

func createFakeCAgentTree(t *testing.T, dir string, dirs []string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, sub := range dirs {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "Makefile"), []byte("test"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCAgentSourceDirPrefersWorkspace(t *testing.T) {
	oldWS, oldData := live.EmpWorkSpace, live.EmpDataDir
	live.EmpWorkSpace, live.EmpDataDir = t.TempDir(), t.TempDir()
	t.Cleanup(func() { live.EmpWorkSpace, live.EmpDataDir = oldWS, oldData })
	wsDir := filepath.Join(live.EmpWorkSpace, "c_agent")
	dataDir := filepath.Join(live.EmpDataDir, "c_agent")
	createFakeCAgentTree(t, wsDir, cAgentRequiredDirs)
	createFakeCAgentTree(t, dataDir, cAgentRequiredDirs)
	if got := cAgentSourceDir(); got != wsDir {
		t.Fatalf("source dir = %q, want %q", got, wsDir)
	}
}

func TestCAgentSourceDirSkipsIncompleteWorkspace(t *testing.T) {
	oldWS, oldData := live.EmpWorkSpace, live.EmpDataDir
	live.EmpWorkSpace, live.EmpDataDir = t.TempDir(), t.TempDir()
	t.Cleanup(func() { live.EmpWorkSpace, live.EmpDataDir = oldWS, oldData })
	wsDir := filepath.Join(live.EmpWorkSpace, "c_agent")
	dataDir := filepath.Join(live.EmpDataDir, "c_agent")
	// Pre-refactor workspace copy without mk/, vendor/, tools/, or pico/.
	createFakeCAgentTree(t, wsDir, []string{"src", "include"})
	createFakeCAgentTree(t, dataDir, cAgentRequiredDirs)
	if got := cAgentSourceDir(); got != dataDir {
		t.Fatalf("source dir = %q, want fallback %q", got, dataDir)
	}
}

// TestGenerateCAgentReadOnlySource pins that the on-demand build works when the
// installed source tree is read-only (e.g. under /usr): the builder must stage
// a writable copy instead of writing into the install prefix.
func TestGenerateCAgentReadOnlySource(t *testing.T) {
	if _, err := exec.LookPath("zig"); err != nil {
		t.Skip("zig is required to build the C agent")
	}
	coreDir, _ := filepath.Abs(filepath.Join("..", "..", ".."))
	prefix := t.TempDir()
	caDir := filepath.Join(prefix, "c_agent")
	if err := util.Copy(filepath.Join(coreDir, "c_agent"), caDir); err != nil {
		t.Fatal(err)
	}
	_ = os.RemoveAll(filepath.Join(caDir, "build"))
	_ = filepath.WalkDir(caDir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			_ = os.Chmod(p, 0o555)
		}
		return nil
	})
	t.Cleanup(func() {
		_ = filepath.WalkDir(caDir, func(p string, d fs.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				_ = os.Chmod(p, 0o755)
			}
			return nil
		})
	})

	tmp := t.TempDir()
	live.EmpDataDir = prefix
	live.EmpWorkSpace = tmp
	live.EmpConfigFile = filepath.Join(tmp, "emp3r0r.json")
	live.RuntimeConfig = &def.Config{}
	res, err := GenerateCAgentWorkflow(AgentConfig{}, CAgentProviders{}, nil)
	if err != nil {
		t.Fatalf("read-only build failed: %v", err)
	}
	if !util.IsFileExist(res.OutputFile) {
		t.Fatalf("output missing: %s", res.OutputFile)
	}
	t.Logf("built %s from read-only source", res.OutputFile)
}

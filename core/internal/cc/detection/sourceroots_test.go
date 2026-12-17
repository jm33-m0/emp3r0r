package detection

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/def"
)

func TestParseProducerDirsResolvesBareInstalledName(t *testing.T) {
	dir := t.TempDir()
	previous, hadPrevious := def.Modules.Load("crystal_pack")
	def.Modules.Store("crystal_pack", &def.ModuleConfig{Name: "crystal_pack", Path: dir, Producer: true, IsLocal: true, Platform: "generic"})
	t.Cleanup(func() {
		if hadPrevious {
			def.Modules.Store("crystal_pack", previous)
			return
		}
		def.Modules.Delete("crystal_pack")
	})

	got, err := ParseProducerDirs([]string{"crystal_pack"})
	if err != nil {
		t.Fatal(err)
	}
	if got["crystal_pack"] != dir {
		t.Fatalf("crystal_pack dir = %q, want %q", got["crystal_pack"], dir)
	}
}

func TestParseProducerDirsRejectsUnknownBareName(t *testing.T) {
	if _, err := ParseProducerDirs([]string{"not_installed"}); err == nil {
		t.Fatal("an unknown bare producer name was accepted")
	}
}

func TestParseProducerDirsKeepsExplicitDir(t *testing.T) {
	got, err := ParseProducerDirs([]string{"donut=/opt/donut"})
	if err != nil {
		t.Fatal(err)
	}
	if got["donut"] != "/opt/donut" {
		t.Fatalf("donut dir = %q, want /opt/donut", got["donut"])
	}
}

func TestLinuxProducerDirUsesSiblingWhenNotInstalled(t *testing.T) {
	previous, hadPrevious := def.Modules.Load("malasada")
	def.Modules.Delete("malasada")
	t.Cleanup(func() {
		if hadPrevious {
			def.Modules.Store("malasada", previous)
			return
		}
		def.Modules.Delete("malasada")
	})

	root := t.TempDir()
	moduleDir := filepath.Join(root, "core", "modules", "stager_linux")
	malasadaDir := filepath.Join(root, "core", "modules", "malasada")
	if err := os.MkdirAll(moduleDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(malasadaDir, 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := `{"name":"malasada","is_local":true,"producer":true,"platform":"Linux"}`
	if err := os.WriteFile(filepath.Join(malasadaDir, "config.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := LinuxProducerDir(moduleDir); got != malasadaDir {
		t.Fatalf("LinuxProducerDir = %q, want %q", got, malasadaDir)
	}
}

func TestParseProducerDirsResolvesAnyManifestProducer(t *testing.T) {
	dir := t.TempDir()
	previous, hadPrevious := def.Modules.Load("custom_producer")
	def.Modules.Store("custom_producer", &def.ModuleConfig{
		Name: "custom_producer", Path: dir, Producer: true, IsLocal: true, Platform: "generic",
	})
	t.Cleanup(func() {
		if hadPrevious {
			def.Modules.Store("custom_producer", previous)
			return
		}
		def.Modules.Delete("custom_producer")
	})
	got, err := ParseProducerDirs([]string{"custom_producer"})
	if err != nil {
		t.Fatal(err)
	}
	if got["custom_producer"] != dir {
		t.Fatalf("custom producer dir = %q, want %q", got["custom_producer"], dir)
	}
}

func TestModuleSearchUsesResolvedOtherRoot(t *testing.T) {
	mainDir := t.TempDir()
	otherDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(mainDir, "main.c"), []byte("int main(void) { return 0; }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	subDir := filepath.Join(otherDir, "sub")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "helper.c"), []byte("int unique_needle_symbol(void) { return 42; }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	trees, err := newSourceRoots("module",
		sourceRoot{Name: "module", Dir: mainDir, Writable: true},
		sourceRoot{Name: "other", Dir: otherDir, Writable: false},
	)
	if err != nil {
		t.Fatal(err)
	}
	res, err := runModuleSearch(trees, []byte(`{"pattern":"unique_needle_symbol","path":"other/sub"}`))
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("runModuleSearch failed: %s", res.Flatten())
	}
	out := res.Flatten()
	if !strings.Contains(out, "sub/helper.c:1:") {
		t.Fatalf("search output = %q, want sub/helper.c:1:", out)
	}
}

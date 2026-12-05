package modules

import (
	"strings"
	"testing"
)

func TestFsModuleNameOnlyMapsUserCommands(t *testing.T) {
	if got, err := FsModuleName("ls", "windows"); err != nil || got != "fs_ls_windows" {
		t.Fatalf("FsModuleName(ls, windows) = %q, %v", got, err)
	}
	for _, command := range []string{"ls_dir", "stat"} {
		_, err := FsModuleName(command, "windows")
		if err == nil || !strings.Contains(err.Error(), "no fs module") {
			t.Fatalf("FsModuleName(%s, windows) error = %v, want rejected internal command", command, err)
		}
	}
}

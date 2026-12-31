package sysinfo

import (
	"os"
	"runtime"
	"testing"
)

func TestGetOSInfo(t *testing.T) {
	info := GetOSInfo()
	if info == nil {
		t.Fatal("GetOSInfo returned nil")
	}
	if info.Architecture == "" {
		t.Error("OSInfo.Architecture is empty")
	}
	if runtime.GOOS == "linux" {
		if _, err := os.Stat("/etc/os-release"); err == nil {
			if info.Name == "" && info.Vendor == "" {
				t.Errorf("GetOSInfo() left both Name and Vendor empty despite /etc/os-release: %+v", info)
			}
		}
	}
}

func TestHasRoot(t *testing.T) {
	got := HasRoot()
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		want := os.Geteuid() == 0
		if got != want {
			t.Fatalf("HasRoot() = %v, want %v (euid=%d)", got, want, os.Geteuid())
		}
	}
}

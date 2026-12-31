package util

import (
	"os"
	"runtime"
	"strings"
	"testing"
)

func TestGetMemSize(t *testing.T) {
	mem := GetMemSize()
	if runtime.GOOS == "linux" {
		if _, err := os.Stat("/proc/meminfo"); err == nil && mem <= 0 {
			t.Fatalf("GetMemSize() = %d on Linux with /proc/meminfo, want > 0", mem)
		}
	}
	if mem < -1 {
		t.Fatalf("GetMemSize() = %d, want >= -1", mem)
	}
}

func TestGetCPUInfo(t *testing.T) {
	cpu := strings.TrimSpace(GetCPUInfo())
	if runtime.GOOS == "linux" {
		if _, err := os.Stat("/proc/cpuinfo"); err == nil && cpu == "" {
			t.Fatal("GetCPUInfo() returned empty string on Linux with /proc/cpuinfo")
		}
	}
}

func TestGetGPUInfo(t *testing.T) {
	// Container/headless hosts may have no GPU; ensure the result is printable
	// and free of NUL bytes.
	gpu := GetGPUInfo()
	if strings.ContainsRune(gpu, '\x00') {
		t.Fatalf("GetGPUInfo() contains NUL byte: %q", gpu)
	}
}

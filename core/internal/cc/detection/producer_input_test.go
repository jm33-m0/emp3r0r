package detection

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProducerInputKindEnforcesCrystalDLL(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "agent.exe")
	if err := os.WriteFile(exe, []byte("MZ not a real PE"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := producerInputKind("crystal_pack", exe)
	if err == nil || !strings.Contains(err.Error(), "kind=dll") {
		t.Fatalf("crystal_pack accepted a non-DLL input: %v", err)
	}
}

func TestProducerInputKindAcceptsDonutShellcode(t *testing.T) {
	blob := filepath.Join(t.TempDir(), "agent.bin")
	if err := os.WriteFile(blob, []byte{0x90, 0x90}, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := producerInputKind("donut", blob); err != nil {
		t.Fatalf("donut rejected a shellcode file: %v", err)
	}
}

func TestProducerInputKindEnforcesMalasadaELF(t *testing.T) {
	blob := filepath.Join(t.TempDir(), "agent.bin")
	if err := os.WriteFile(blob, []byte{0x7f, 'E', 'L', 'F'}, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := producerInputKind("malasada", blob)
	if err == nil || !strings.Contains(err.Error(), "kind=so") {
		t.Fatalf("malasada accepted a non-ELF input: %v", err)
	}
}

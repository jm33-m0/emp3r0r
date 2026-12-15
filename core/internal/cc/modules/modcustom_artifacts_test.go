package modules

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/def"
)

func TestModuleFilesStaleDetectsNewerSource(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cfg := write("config.json", `{"name":"probe"}`)
	src := write("probe.c", "int probe(void) { return 0; }\n")
	payload := write("probe.o", "object")
	now := time.Now()
	for p, when := range map[string]time.Time{
		cfg:     now.Add(-2 * time.Hour),
		src:     now.Add(-time.Minute),
		payload: now.Add(-time.Hour),
	} {
		if err := os.Chtimes(p, when, when); err != nil {
			t.Fatal(err)
		}
	}
	config := &def.ModuleConfig{
		Name: "probe",
		Path: dir,
		AgentConfig: def.AgentModuleConfig{
			Files: []string{"probe.o"},
		},
	}
	if moduleFilesMissing(config) {
		t.Fatal("existing payload reported missing")
	}
	if !moduleFilesStale(config) {
		t.Fatal("payload older than source was not reported stale")
	}
	removeStalePayloads(config)
	if moduleFilesMissing(config) != true {
		t.Fatal("removeStalePayloads did not remove the stale payload")
	}
	if err := os.WriteFile(payload, []byte("fresh"), 0o600); err != nil {
		t.Fatal(err)
	}
	future := now.Add(time.Hour)
	if err := os.Chtimes(payload, future, future); err != nil {
		t.Fatal(err)
	}
	if moduleFilesStale(config) {
		t.Fatal("fresh payload was reported stale")
	}
}

func TestGeneratedPayloadLines(t *testing.T) {
	out := []byte("compiling...\n" +
		"[+] generated payload: /tmp/stager.bin (1234 bytes)\r\n" +
		"  [+] generated payload: /tmp/loader.exe (5678 bytes)  \n" +
		"unrelated output\n" +
		"[+] generated payload: \n")

	want := []string{
		"/tmp/stager.bin (1234 bytes)",
		"/tmp/loader.exe (5678 bytes)",
	}
	if got := generatedPayloadLines(out); !reflect.DeepEqual(got, want) {
		t.Fatalf("generatedPayloadLines() = %#v, want %#v", got, want)
	}
	if got := generatedPayloadLines(nil); len(got) != 0 {
		t.Fatalf("generatedPayloadLines(nil) = %#v, want empty", got)
	}
}

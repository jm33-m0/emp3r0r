package detection

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

func TestBuildRoundCandidateSwapsAndRestoresLiveSource(t *testing.T) {
	ctx := context.Background()
	store := t.TempDir()
	live := filepath.Join(store, "live")
	if err := os.MkdirAll(live, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"a.c": "a0\n", "b.c": "b0\n", "data.bin": "keep"} {
		if err := os.WriteFile(filepath.Join(live, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	candidate := filepath.Join(store, "candidate")
	if err := os.MkdirAll(candidate, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"a.c": "a1\n", "b.c": "b0\n"} {
		if err := os.WriteFile(filepath.Join(candidate, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	shellcode := filepath.Join(store, "shellcode.bin")
	shellBody := bytes.Repeat([]byte{0x90}, 40<<10)
	if err := os.WriteFile(shellcode, shellBody, 0o644); err != nil {
		t.Fatal(err)
	}
	artifactPath := filepath.Join(store, "artifact.bin")
	db, err := OpenTelemetryDB(filepath.Join(store, "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const loopID = "loop-build"
	if err := db.SetChampion(ctx, ChampionState{LoopID: loopID, CommitSHA: "commit"}); err != nil {
		t.Fatal(err)
	}
	roots, err := newSourceRoots("mod", sourceRoot{Name: "mod", Dir: live, Writable: true})
	if err != nil {
		t.Fatal(err)
	}
	e := &evolver{
		cfg:       EvolveConfig{Module: "mod", ModuleDir: live, StoreRoot: store, LoopID: loopID},
		db:        db,
		roots:     roots,
		shellcode: shellcode,
		loop:      &Loop{Store: NewStore(store)},
		logf:      func(logging.Class, string, ...any) {},
	}
	sawCandidate := false
	e.cfg.Build = func(dir string, _ map[string]string) (string, error) {
		if dir != live {
			return "", fmt.Errorf("build dir = %s, want the live tree", dir)
		}
		a, _ := os.ReadFile(filepath.Join(live, "a.c"))
		b, _ := os.ReadFile(filepath.Join(live, "b.c"))
		if string(a) != "a1\n" || string(b) != "b0\n" {
			return "", fmt.Errorf("build saw a=%q b=%q", a, b)
		}
		if _, err := os.Stat(filepath.Join(live, "data.bin")); err != nil {
			return "", fmt.Errorf("non-source file was removed: %w", err)
		}
		sawCandidate = true
		if err := os.WriteFile(artifactPath, shellBody, 0o644); err != nil {
			return "", err
		}
		return generatedPayloadMarker + artifactPath + fmt.Sprintf(" (%d bytes)\n", len(shellBody)), nil
	}
	built, err := e.buildRoundCandidate(ctx, Candidate{Name: "alpha"}, candidate)
	if err != nil {
		t.Fatal(err)
	}
	if !sawCandidate {
		t.Fatal("the build did not run against the candidate tree")
	}
	if built != artifactPath {
		t.Fatalf("artifact = %q, want %q", built, artifactPath)
	}
	for name, want := range map[string]string{"a.c": "a0\n", "b.c": "b0\n"} {
		body, err := os.ReadFile(filepath.Join(live, name))
		if err != nil {
			t.Fatal(err)
		}
		if string(body) != want {
			t.Fatalf("%s = %q after the build, want %q", name, body, want)
		}
	}
	if _, err := os.Stat(filepath.Join(live, "data.bin")); err != nil {
		t.Fatalf("non-source file was not preserved: %v", err)
	}
}

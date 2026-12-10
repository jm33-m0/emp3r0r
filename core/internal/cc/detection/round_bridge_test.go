package detection

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExtractTraitsCommitsOneTraitPerDeclaredFile(t *testing.T) {
	ctx := context.Background()
	rec, root := newTraitTestRecorder(t)
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	head, err := rec.resolveCommit(root, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	baseSHA := head.String()
	live := filepath.Join(t.TempDir(), "live")
	if err := rec.MaterializeCommit(ctx, root, baseSHA, live); err != nil {
		t.Fatal(err)
	}
	for file, body := range map[string]string{"a.c": "a1\n", "b.c": "b1\n"} {
		if err := os.WriteFile(filepath.Join(live, file), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	traits, err := (traitExtraction{
		rec: rec, root: root, store: db, loopID: "loop-extract", round: 1,
		baseSHA: baseSHA, liveDir: live, storeRoot: t.TempDir(),
	}).extract(ctx, []traitSpec{
		{Name: "alpha", Kind: TraitKindSourcePatch, Files: []string{"a.c"}, Note: "alpha"},
		{Name: "beta", Kind: TraitKindSourcePatch, Files: []string{"b.c"}, Note: "beta"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(traits) != 2 {
		t.Fatalf("traits = %d, want two", len(traits))
	}
	if traits[0].CommitSHA == traits[1].CommitSHA || traits[0].CommitSHA == baseSHA {
		t.Fatalf("trait commits are not distinct: %+v", traits)
	}
	for _, trait := range traits {
		dir := filepath.Join(t.TempDir(), "trait")
		if err := rec.MaterializeCommit(ctx, root, trait.CommitSHA, dir); err != nil {
			t.Fatal(err)
		}
		body, err := os.ReadFile(filepath.Join(dir, trait.Files[0]))
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]string{"alpha": "a1\n", "beta": "b1\n"}[trait.Name]
		if string(body) != want {
			t.Fatalf("%s = %q, want %q", trait.Name, body, want)
		}
	}
	planned := planRoundCandidates(traits)
	if len(planned) != 3 {
		t.Fatalf("planned = %v, want two singles and one pair", planned)
	}
	names := []string{planned[0].Name, planned[1].Name, planned[2].Name}
	if strings.Join(names, ",") != "alpha,beta,alpha+beta" {
		t.Fatalf("planned = %v", names)
	}
	// A dropped trait may be re-declared: its source was never merged.
	if err := db.SetTraitStatus(ctx, "loop-extract", "alpha", TraitStatusDropped); err != nil {
		t.Fatal(err)
	}
	if _, err := (traitExtraction{
		rec: rec, root: root, store: db, loopID: "loop-extract", round: 2,
		baseSHA: baseSHA, liveDir: live, storeRoot: t.TempDir(),
	}).extract(ctx, []traitSpec{
		{Name: "alpha", Kind: TraitKindSourcePatch, Files: []string{"a.c", "b.c"}},
	}); err != nil {
		t.Fatalf("re-declaring a dropped trait failed: %v", err)
	}
	// An accepted trait is part of the champion; its name is not reusable.
	if err := db.SetTraitStatus(ctx, "loop-extract", "alpha", TraitStatusAccepted); err != nil {
		t.Fatal(err)
	}
	_, err = (traitExtraction{
		rec: rec, root: root, store: db, loopID: "loop-extract", round: 3,
		baseSHA: baseSHA, liveDir: live, storeRoot: t.TempDir(),
	}).extract(ctx, []traitSpec{
		{Name: "alpha", Kind: TraitKindSourcePatch, Files: []string{"a.c", "b.c"}},
	})
	if err == nil || !strings.Contains(err.Error(), "retained champion") {
		t.Fatalf("err = %v, want an accepted-name rejection", err)
	}
}

func TestExtractTraitsRejectsUndeclaredEdits(t *testing.T) {
	ctx := context.Background()
	rec, root := newTraitTestRecorder(t)
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	head, err := rec.resolveCommit(root, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	baseSHA := head.String()
	live := filepath.Join(t.TempDir(), "live")
	if err := rec.MaterializeCommit(ctx, root, baseSHA, live); err != nil {
		t.Fatal(err)
	}
	for file, body := range map[string]string{"a.c": "a1\n", "b.c": "b1\n"} {
		if err := os.WriteFile(filepath.Join(live, file), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	_, err = (traitExtraction{
		rec: rec, root: root, store: db, loopID: "loop-extract", round: 1,
		baseSHA: baseSHA, liveDir: live, storeRoot: t.TempDir(),
	}).extract(ctx, []traitSpec{{Name: "alpha", Kind: TraitKindSourcePatch, Files: []string{"a.c"}}})
	if err == nil || !strings.Contains(err.Error(), "b.c") {
		t.Fatalf("err = %v, want an undeclared b.c", err)
	}
}

func TestValidateTraitSpecsRejectsOverlap(t *testing.T) {
	err := validateTraitSpecs([]traitSpec{
		{Name: "alpha", Files: []string{"a.c"}},
		{Name: "beta", Files: []string{"./a.c"}},
	})
	if err == nil || !strings.Contains(err.Error(), "belongs to one trait") {
		t.Fatalf("err = %v, want an overlap", err)
	}
}

func TestExtractTraitsNamesTheRootThatOwnsAnUnmeasurableFile(t *testing.T) {
	ctx := context.Background()
	rec, root := newTraitTestRecorder(t)
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	head, err := rec.resolveCommit(root, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	live := filepath.Join(t.TempDir(), "live")
	if err := rec.MaterializeCommit(ctx, root, head.String(), live); err != nil {
		t.Fatal(err)
	}
	// No file changed, so the round has nothing to attribute to the trait.
	_, err = (traitExtraction{
		rec: rec, root: root, store: db, loopID: "loop-extract", round: 1,
		baseSHA: head.String(), liveDir: live, storeRoot: t.TempDir(),
		rootHint: func(rel string) string {
			if rel == "a.c" {
				return "producer"
			}
			return ""
		},
	}).extract(ctx, []traitSpec{{Name: "alpha", Files: []string{"a.c"}}})
	if err == nil || !strings.Contains(err.Error(), "owns no changed file") {
		t.Fatalf("err = %v, want an unmeasurable-trait rejection", err)
	}
	if !strings.Contains(err.Error(), "producer source root") {
		t.Fatalf("err = %v, want the owning root named", err)
	}
}

func TestForeignRootForFindsTheProducerRoot(t *testing.T) {
	payloadDir := t.TempDir()
	producerDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(producerDir, "config.json"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	roots, err := newSourceRoots("payload",
		sourceRoot{Name: "payload", Dir: payloadDir, Writable: true},
		sourceRoot{Name: "producer", Dir: producerDir, Writable: true},
	)
	if err != nil {
		t.Fatal(err)
	}
	e := &evolver{roots: roots}
	payload := sourceRoot{Name: "payload", Dir: payloadDir}
	if got := e.foreignRootFor(payload, "config.json"); got != "producer" {
		t.Fatalf("foreignRootFor(config.json) = %q, want producer", got)
	}
	if got := e.foreignRootFor(payload, "producer/config.json"); got != "producer" {
		t.Fatalf("foreignRootFor(producer/config.json) = %q, want producer", got)
	}
	if got := e.foreignRootFor(payload, "missing.c"); got != "" {
		t.Fatalf("foreignRootFor(missing.c) = %q, want empty", got)
	}
}

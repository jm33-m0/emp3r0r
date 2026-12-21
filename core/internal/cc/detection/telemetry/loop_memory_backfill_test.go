package telemetry

import (
	"path/filepath"
	"testing"
)

func TestOpenTelemetryDBBackfillsMemoryCommits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "telemetry.db")
	db, err := OpenTelemetryDB(path)
	if err != nil {
		t.Fatal(err)
	}
	const commit = "0123456789abcdef0123456789abcdef01234567"
	if _, err := db.SQL().Exec(`
		INSERT INTO loop_traits
			(loop_id, name, kind, module, files, effect_class, status, round, base_commit, commit_sha, branch, updated_at)
		VALUES ('loop-old', 'alpha', 'source-patch', 'loader_windows', 'a.c', 'detection', 'accepted', 1, 'base', ?, 'traits/alpha', 1)`, commit); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if _, err := db.SQL().Exec(`
		INSERT INTO loop_memory_techniques
			(mechanism, name, score_model, module, files, note, samples, wins, losses, neutral,
			 avg_score, best_score, last_score, last_loop, last_iteration, last_trace,
			 last_execution, last_ml_score, best_ml_score, updated_at)
		VALUES ('round-trait', 'trait|alpha', 'model', 'loader_windows', 'a.c', '', 1, 1, 0, 0,
			0.4, 0.4, 0.4, 'loop-old', 1, 0, 'blocked', 0.4, 0.4, 1)`); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if _, err := db.SQL().Exec(`
		INSERT INTO loop_memory_combinations
			(mechanism, module, traits, commits, score_model, note, samples, wins, losses, neutral,
			 avg_score, best_score, last_score, last_loop, last_iteration, last_execution,
			 last_ml_score, best_ml_score, updated_at)
		VALUES ('round-combo', 'loader_windows', '["alpha"]', 'null', 'model', '', 1, 1, 0, 0,
			0.4, 0.4, 0.4, 'loop-old', 1, 'blocked', 0.4, 0.4, 1)`); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`ALTER TABLE loop_memory_techniques DROP COLUMN commit_sha`,
		`ALTER TABLE loop_memory_techniques DROP COLUMN commit_loop`,
		`ALTER TABLE loop_memory_combinations DROP COLUMN commits`,
		`ALTER TABLE loop_memory_combinations DROP COLUMN commit_loops`,
	} {
		if _, err := db.SQL().Exec(stmt); err != nil {
			_ = db.Close()
			t.Fatalf("prepare legacy schema %q: %v", stmt, err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	db, err = OpenTelemetryDB(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var got string
	if err := db.SQL().QueryRow(`SELECT commit_sha FROM loop_memory_techniques WHERE name = 'trait|alpha'`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != commit {
		t.Fatalf("technique commit_sha = %q, want %q", got, commit)
	}
	var commitLoop string
	if err := db.SQL().QueryRow(`SELECT commit_loop FROM loop_memory_techniques WHERE name = 'trait|alpha'`).Scan(&commitLoop); err != nil {
		t.Fatal(err)
	}
	if commitLoop != "loop-old" {
		t.Fatalf("technique commit_loop = %q, want loop-old", commitLoop)
	}
	var raw, rawLoops string
	if err := db.SQL().QueryRow(`SELECT commits, commit_loops FROM loop_memory_combinations WHERE mechanism = 'round-combo'`).Scan(&raw, &rawLoops); err != nil {
		t.Fatal(err)
	}
	commits := DecodeStored[map[string]string](raw)
	if commits["alpha"] != commit {
		t.Fatalf("combination commits = %v, want alpha=%s", commits, commit)
	}
	commitLoops := DecodeStored[map[string]string](rawLoops)
	if commitLoops["alpha"] != "loop-old" {
		t.Fatalf("combination commit_loops = %v, want alpha=loop-old", commitLoops)
	}
}

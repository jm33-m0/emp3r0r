package telemetry

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

const (
	// maxTelemetryBytes bounds one imported telemetry file. Linux sandbox
	// results with tracee/falco event streams can exceed 64 MiB.
	maxTelemetryBytes = 256 << 20
	// maxTraceFindings bounds the deterministic findings from one trace.
	maxTraceFindings = 32
	// maxDefenderSummaryEvents bounds the Defender threat summaries lifted from
	// one RedEdr analyzer block; the block is target-controlled.
	maxDefenderSummaryEvents = 64
	// maxQueryRows and maxQueryCellBytes bound a model-issued SQL query.
	maxQueryRows      = 500
	maxQueryCellBytes = 8 << 10
)

const telemetrySchema = `
CREATE TABLE IF NOT EXISTS payloads (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	payload_key TEXT NOT NULL UNIQUE,
	sha256 TEXT NOT NULL DEFAULT '',
	module TEXT NOT NULL DEFAULT '',
	label TEXT NOT NULL DEFAULT '',
	artifact_path TEXT NOT NULL DEFAULT '',
	table_name TEXT NOT NULL DEFAULT '',
	parent_id INTEGER REFERENCES payloads(id),
	created_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS payloads_sha ON payloads(sha256);

CREATE TABLE IF NOT EXISTS traces (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	payload_id INTEGER REFERENCES payloads(id),
	run_id TEXT NOT NULL DEFAULT '',
	external_id TEXT NOT NULL DEFAULT '',
	module TEXT NOT NULL DEFAULT '',
	artifact_sha256 TEXT NOT NULL DEFAULT '',
	platform TEXT NOT NULL DEFAULT '',
	source TEXT NOT NULL,
	captured_at INTEGER NOT NULL DEFAULT 0,
	path TEXT NOT NULL DEFAULT '',
	meta TEXT NOT NULL DEFAULT '{}',
	payload_pid INTEGER,
	payload_image TEXT NOT NULL DEFAULT '',
	attribution TEXT NOT NULL DEFAULT '',
	coverage TEXT NOT NULL DEFAULT '{}',
	event_count INTEGER NOT NULL DEFAULT 0,
	findings_count INTEGER NOT NULL DEFAULT 0,
	findings_computed INTEGER NOT NULL DEFAULT 0,
	UNIQUE(run_id, source, external_id)
);
CREATE INDEX IF NOT EXISTS traces_module ON traces(module, captured_at DESC);
CREATE INDEX IF NOT EXISTS traces_run ON traces(run_id);

CREATE TABLE IF NOT EXISTS events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	payload_id INTEGER REFERENCES payloads(id),
	trace_pk INTEGER NOT NULL REFERENCES traces(id) ON DELETE CASCADE,
	event_key TEXT NOT NULL DEFAULT '',
	ts_ns INTEGER,
	type TEXT NOT NULL DEFAULT '',
	source TEXT NOT NULL DEFAULT '',
	event TEXT NOT NULL DEFAULT '',
	provider TEXT NOT NULL DEFAULT '',
	event_id INTEGER,
	pid INTEGER,
	tid INTEGER,
	actor_pid INTEGER,
	target_pid INTEGER,
	target_tid INTEGER,
	parent_pid INTEGER,
	operation TEXT NOT NULL DEFAULT '',
	process TEXT NOT NULL DEFAULT '',
	target_image TEXT NOT NULL DEFAULT '',
	path TEXT NOT NULL DEFAULT '',
	image TEXT NOT NULL DEFAULT '',
	address INTEGER,
	size INTEGER,
	protection TEXT NOT NULL DEFAULT '',
	access INTEGER,
	status TEXT NOT NULL DEFAULT '',
	command TEXT NOT NULL DEFAULT '',
	proto TEXT NOT NULL DEFAULT '',
	src_addr TEXT NOT NULL DEFAULT '',
	src_port INTEGER,
	dst_addr TEXT NOT NULL DEFAULT '',
	dst_port INTEGER,
	bytes INTEGER,
	stack TEXT NOT NULL DEFAULT '',
	category TEXT NOT NULL DEFAULT 'other',
	severity TEXT NOT NULL DEFAULT '',
	signal TEXT NOT NULL DEFAULT '',
	payload_role TEXT NOT NULL DEFAULT '',
	attrs TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS events_trace ON events(trace_pk, id);
CREATE INDEX IF NOT EXISTS events_payload ON events(payload_id, id);
CREATE INDEX IF NOT EXISTS events_category ON events(trace_pk, category);
CREATE INDEX IF NOT EXISTS events_event ON events(trace_pk, event);
CREATE INDEX IF NOT EXISTS events_pid ON events(trace_pk, pid);
CREATE INDEX IF NOT EXISTS events_image ON events(trace_pk, image);
CREATE INDEX IF NOT EXISTS events_path ON events(trace_pk, path);

CREATE TABLE IF NOT EXISTS findings (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	trace_pk INTEGER NOT NULL REFERENCES traces(id) ON DELETE CASCADE,
	payload_id INTEGER REFERENCES payloads(id),
	stage TEXT NOT NULL DEFAULT 'telemetry',
	tool TEXT NOT NULL DEFAULT 'telemetry',
	severity TEXT NOT NULL DEFAULT '',
	rule TEXT NOT NULL DEFAULT '',
	indicator TEXT NOT NULL DEFAULT '',
	detail TEXT NOT NULL DEFAULT '',
	signal TEXT NOT NULL DEFAULT 'signal',
	created_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS loop_cycles (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	loop_id TEXT NOT NULL,
	iteration INTEGER NOT NULL,
	payload_id INTEGER NOT NULL REFERENCES payloads(id),
	run_id TEXT NOT NULL DEFAULT '',
	score REAL NOT NULL DEFAULT 0,
	level TEXT NOT NULL DEFAULT '',
	findings INTEGER NOT NULL DEFAULT 0,
	verdicts INTEGER NOT NULL DEFAULT 0,
	trace_id INTEGER,
	executed INTEGER NOT NULL DEFAULT 0,
	execution TEXT NOT NULL DEFAULT '',
	agent_online INTEGER,
	network_events INTEGER NOT NULL DEFAULT 0,
	summary TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS loop_cycles_loop ON loop_cycles(loop_id, iteration);

CREATE TABLE IF NOT EXISTS loop_feedback (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	loop_id TEXT NOT NULL,
	iteration INTEGER NOT NULL,
	payload_id INTEGER NOT NULL REFERENCES payloads(id),
	run_id TEXT NOT NULL,
	body TEXT NOT NULL,
	created_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS loop_builds (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	loop_id TEXT NOT NULL,
	iteration INTEGER NOT NULL,
	payload_id INTEGER NOT NULL REFERENCES payloads(id),
	artifact TEXT NOT NULL DEFAULT '',
	sha256 TEXT NOT NULL DEFAULT '',
	log TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS loop_results (
	loop_id TEXT PRIMARY KEY,
	answer TEXT NOT NULL,
	report TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS loop_edits (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	loop_id TEXT NOT NULL,
	iteration INTEGER NOT NULL,
	payload_id INTEGER REFERENCES payloads(id),
	next_payload_id INTEGER REFERENCES payloads(id),
	module TEXT NOT NULL DEFAULT '',
	file TEXT NOT NULL,
	old TEXT NOT NULL DEFAULT '',
	new TEXT NOT NULL DEFAULT '',
	created INTEGER NOT NULL DEFAULT 0,
	reason TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL DEFAULT 0,
	reverted INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS loop_shellcodes (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	loop_id TEXT NOT NULL,
	iteration INTEGER NOT NULL DEFAULT 0,
	producer TEXT NOT NULL DEFAULT '',
	path TEXT NOT NULL DEFAULT '',
	sha256 TEXT NOT NULL DEFAULT '',
	size INTEGER NOT NULL DEFAULT 0,
	options TEXT NOT NULL DEFAULT '{}',
	created_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS loop_shellcodes_loop ON loop_shellcodes(loop_id, id);

CREATE TABLE IF NOT EXISTS loop_memory_findings (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	rule TEXT NOT NULL DEFAULT '',
	indicator TEXT NOT NULL DEFAULT '',
	stage TEXT NOT NULL DEFAULT '',
	severity TEXT NOT NULL DEFAULT '',
	occurrences INTEGER NOT NULL DEFAULT 0,
	first_loop TEXT NOT NULL DEFAULT '',
	last_loop TEXT NOT NULL DEFAULT '',
	updated_at INTEGER NOT NULL DEFAULT 0,
	UNIQUE(rule, indicator)
);
CREATE INDEX IF NOT EXISTS loop_memory_findings_rule ON loop_memory_findings(rule);

CREATE TABLE IF NOT EXISTS loop_memory_techniques (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	mechanism TEXT NOT NULL DEFAULT '',
	name TEXT NOT NULL DEFAULT '',
	score_model TEXT NOT NULL DEFAULT '',
	module TEXT NOT NULL DEFAULT '',
	files TEXT NOT NULL DEFAULT '',
	commit_sha TEXT NOT NULL DEFAULT '',
	commit_loop TEXT NOT NULL DEFAULT '',
	note TEXT NOT NULL DEFAULT '',
	samples INTEGER NOT NULL DEFAULT 0,
	wins INTEGER NOT NULL DEFAULT 0,
	losses INTEGER NOT NULL DEFAULT 0,
	neutral INTEGER NOT NULL DEFAULT 0,
	avg_score REAL NOT NULL DEFAULT 0,
	best_score REAL NOT NULL DEFAULT 0,
	last_score REAL NOT NULL DEFAULT 0,
	last_loop TEXT NOT NULL DEFAULT '',
	last_iteration INTEGER NOT NULL DEFAULT 0,
	last_trace INTEGER NOT NULL DEFAULT 0,
	last_execution TEXT NOT NULL DEFAULT '',
	last_ml_score REAL NOT NULL DEFAULT 0,
	best_ml_score REAL NOT NULL DEFAULT 0,
	updated_at INTEGER NOT NULL DEFAULT 0,
	UNIQUE(mechanism, name, score_model)
);
CREATE TABLE IF NOT EXISTS loop_memory_links (
	technique_id INTEGER NOT NULL REFERENCES loop_memory_techniques(id),
	finding_id INTEGER NOT NULL REFERENCES loop_memory_findings(id),
	direction TEXT NOT NULL DEFAULT 'removed',
	count INTEGER NOT NULL DEFAULT 0,
	last_loop TEXT NOT NULL DEFAULT '',
	last_iteration INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (technique_id, finding_id, direction)
);
CREATE TABLE IF NOT EXISTS loop_memory_evidence (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	technique_id INTEGER NOT NULL REFERENCES loop_memory_techniques(id),
	loop_id TEXT NOT NULL DEFAULT '',
	iteration INTEGER NOT NULL DEFAULT 0,
	trace_id INTEGER NOT NULL DEFAULT 0,
	score REAL NOT NULL DEFAULT 0,
	ml_score REAL NOT NULL DEFAULT 0,
	score_model TEXT NOT NULL DEFAULT '',
	execution TEXT NOT NULL DEFAULT '',
	coverage TEXT NOT NULL DEFAULT '',
	note TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS loop_memory_edits (
	technique_id INTEGER NOT NULL REFERENCES loop_memory_techniques(id),
	edit_id INTEGER NOT NULL,
	PRIMARY KEY (technique_id, edit_id)
);
CREATE INDEX IF NOT EXISTS loop_memory_links_finding ON loop_memory_links(finding_id, direction);
CREATE INDEX IF NOT EXISTS loop_memory_evidence_technique ON loop_memory_evidence(technique_id);
CREATE INDEX IF NOT EXISTS loop_memory_edits_technique ON loop_memory_edits(technique_id);

CREATE TABLE IF NOT EXISTS loop_memory_combinations (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	mechanism TEXT NOT NULL DEFAULT '',
	module TEXT NOT NULL DEFAULT '',
	traits TEXT NOT NULL DEFAULT '[]',
	commits TEXT NOT NULL DEFAULT '{}',
	commit_loops TEXT NOT NULL DEFAULT '{}',
	score_model TEXT NOT NULL DEFAULT '',
	note TEXT NOT NULL DEFAULT '',
	samples INTEGER NOT NULL DEFAULT 0,
	wins INTEGER NOT NULL DEFAULT 0,
	losses INTEGER NOT NULL DEFAULT 0,
	neutral INTEGER NOT NULL DEFAULT 0,
	avg_score REAL NOT NULL DEFAULT 0,
	best_score REAL NOT NULL DEFAULT 0,
	last_score REAL NOT NULL DEFAULT 0,
	last_loop TEXT NOT NULL DEFAULT '',
	last_iteration INTEGER NOT NULL DEFAULT 0,
	last_execution TEXT NOT NULL DEFAULT '',
	last_ml_score REAL NOT NULL DEFAULT 0,
	best_ml_score REAL NOT NULL DEFAULT 0,
	updated_at INTEGER NOT NULL DEFAULT 0,
	UNIQUE(mechanism, module, traits, score_model)
);
CREATE TABLE IF NOT EXISTS loop_memory_combination_techniques (
	combination_id INTEGER NOT NULL REFERENCES loop_memory_combinations(id),
	technique_id INTEGER NOT NULL REFERENCES loop_memory_techniques(id),
	PRIMARY KEY (combination_id, technique_id)
);
CREATE TABLE IF NOT EXISTS loop_memory_combination_findings (
	combination_id INTEGER NOT NULL REFERENCES loop_memory_combinations(id),
	finding_id INTEGER NOT NULL REFERENCES loop_memory_findings(id),
	direction TEXT NOT NULL DEFAULT 'removed',
	count INTEGER NOT NULL DEFAULT 0,
	last_loop TEXT NOT NULL DEFAULT '',
	last_iteration INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (combination_id, finding_id, direction)
);
CREATE TABLE IF NOT EXISTS loop_memory_combination_edits (
	combination_id INTEGER NOT NULL REFERENCES loop_memory_combinations(id),
	edit_id INTEGER NOT NULL,
	PRIMARY KEY (combination_id, edit_id)
);
CREATE TABLE IF NOT EXISTS loop_memory_combination_evidence (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	combination_id INTEGER NOT NULL REFERENCES loop_memory_combinations(id),
	loop_id TEXT NOT NULL DEFAULT '',
	iteration INTEGER NOT NULL DEFAULT 0,
	trace_id INTEGER NOT NULL DEFAULT 0,
	score REAL NOT NULL DEFAULT 0,
	ml_score REAL NOT NULL DEFAULT 0,
	score_model TEXT NOT NULL DEFAULT '',
	execution TEXT NOT NULL DEFAULT '',
	coverage TEXT NOT NULL DEFAULT '',
	note TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS loop_memory_combinations_updated ON loop_memory_combinations(updated_at);
CREATE INDEX IF NOT EXISTS loop_memory_combination_techniques_technique ON loop_memory_combination_techniques(technique_id);
CREATE INDEX IF NOT EXISTS loop_memory_combination_findings_finding ON loop_memory_combination_findings(finding_id, direction);
CREATE INDEX IF NOT EXISTS loop_memory_combination_evidence_combination ON loop_memory_combination_evidence(combination_id);

CREATE TABLE IF NOT EXISTS loop_workers (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	loop_id TEXT NOT NULL,
	iteration INTEGER NOT NULL DEFAULT 0,
	role TEXT NOT NULL,
	model TEXT NOT NULL DEFAULT '',
	prompt TEXT NOT NULL DEFAULT '',
	output TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT '',
	error TEXT NOT NULL DEFAULT '',
	reason TEXT NOT NULL DEFAULT '',
	turns INTEGER NOT NULL DEFAULT 0,
	tokens_in INTEGER NOT NULL DEFAULT 0,
	tokens_out INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS loop_workers_loop ON loop_workers(loop_id, id);

CREATE TABLE IF NOT EXISTS loop_traits (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	loop_id TEXT NOT NULL,
	name TEXT NOT NULL,
	kind TEXT NOT NULL,
	module TEXT NOT NULL DEFAULT '',
	files TEXT NOT NULL DEFAULT '',
	effect_class TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'proposed',
	note TEXT NOT NULL DEFAULT '',
	round INTEGER NOT NULL DEFAULT 0,
	base_commit TEXT NOT NULL DEFAULT '',
	commit_sha TEXT NOT NULL DEFAULT '',
	branch TEXT NOT NULL DEFAULT '',
	updated_at INTEGER NOT NULL DEFAULT 0,
	UNIQUE(loop_id, name)
);

CREATE TABLE IF NOT EXISTS loop_candidates (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	loop_id TEXT NOT NULL,
	name TEXT NOT NULL DEFAULT '',
	round INTEGER NOT NULL DEFAULT 0,
	base_commit TEXT NOT NULL,
	trait_names TEXT NOT NULL DEFAULT '',
	trait_ids TEXT NOT NULL DEFAULT '',
	composition_commits TEXT NOT NULL DEFAULT '',
	tree_sha TEXT NOT NULL DEFAULT '',
	build_options TEXT NOT NULL DEFAULT '{}',
	producer_options TEXT NOT NULL DEFAULT '{}',
	agent_uuid TEXT NOT NULL DEFAULT '',
	agent_type TEXT NOT NULL DEFAULT '',
	shellcode_sha TEXT NOT NULL DEFAULT '',
	pack_key TEXT NOT NULL DEFAULT '',
	design_key TEXT NOT NULL DEFAULT '',
	state TEXT NOT NULL DEFAULT '',
	verdict TEXT NOT NULL DEFAULT '',
	reason TEXT NOT NULL DEFAULT '',
	updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS loop_candidates_round ON loop_candidates(loop_id, round);

CREATE TABLE IF NOT EXISTS loop_evaluations (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	candidate_id INTEGER NOT NULL REFERENCES loop_candidates(id),
	replicate INTEGER NOT NULL DEFAULT 0,
	artifact_sha256 TEXT NOT NULL DEFAULT '',
	trace_pk INTEGER NOT NULL DEFAULT 0,
	ml_model TEXT NOT NULL DEFAULT '',
	ml_score REAL NOT NULL DEFAULT 0,
	memory_score REAL NOT NULL DEFAULT 0,
	ml_threshold REAL NOT NULL DEFAULT 0,
	blocked INTEGER NOT NULL DEFAULT 0,
	execution TEXT NOT NULL DEFAULT '',
	detection_high INTEGER NOT NULL DEFAULT 0,
	verified INTEGER NOT NULL DEFAULT 0,
	runtime_summary TEXT NOT NULL DEFAULT '',
	findings TEXT NOT NULL DEFAULT '',
	coverage TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS loop_evaluations_candidate ON loop_evaluations(candidate_id, replicate);

CREATE TABLE IF NOT EXISTS loop_rounds (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	loop_id TEXT NOT NULL,
	round INTEGER NOT NULL,
	plan TEXT NOT NULL DEFAULT '',
	decision TEXT NOT NULL DEFAULT '',
	champion_before TEXT NOT NULL DEFAULT '',
	champion_after TEXT NOT NULL DEFAULT '',
	champion_candidate INTEGER NOT NULL DEFAULT 0,
	verdict TEXT NOT NULL DEFAULT '',
	note TEXT NOT NULL DEFAULT '',
	mechanism TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL DEFAULT 0,
	UNIQUE(loop_id, round)
);

CREATE TABLE IF NOT EXISTS loop_champion (
	loop_id TEXT PRIMARY KEY,
	commit_sha TEXT NOT NULL,
	candidate_id INTEGER NOT NULL DEFAULT 0,
	traits TEXT NOT NULL DEFAULT '',
	carry TEXT NOT NULL DEFAULT '',
	requires TEXT NOT NULL DEFAULT '',
	measured INTEGER NOT NULL DEFAULT 0,
	score REAL NOT NULL DEFAULT 0,
	detection_high INTEGER NOT NULL DEFAULT 0,
	findings TEXT NOT NULL DEFAULT '',
	execution TEXT NOT NULL DEFAULT '',
	updated_at INTEGER NOT NULL DEFAULT 0
);
`

// telemetryIndexesV2 is applied after ensureColumn because older databases do
// not have the columns yet when the base schema runs.
const telemetryIndexesV2 = `
CREATE INDEX IF NOT EXISTS traces_payload_pid ON traces(payload_pid);
CREATE INDEX IF NOT EXISTS events_actor ON events(trace_pk, actor_pid);
CREATE INDEX IF NOT EXISTS events_target ON events(trace_pk, target_pid);
CREATE INDEX IF NOT EXISTS events_operation ON events(trace_pk, category, operation);
CREATE INDEX IF NOT EXISTS events_role ON events(trace_pk, payload_role);
CREATE INDEX IF NOT EXISTS events_signal ON events(trace_pk, signal);
CREATE INDEX IF NOT EXISTS events_key ON events(trace_pk, event_key);
CREATE INDEX IF NOT EXISTS findings_trace ON findings(trace_pk);
CREATE INDEX IF NOT EXISTS findings_payload ON findings(payload_id, severity);
`

// telemetryViews is recreated on every open because existing databases keep
// the old view definitions and CREATE VIEW IF NOT EXISTS never replaces them.
// cycle_history includes both legacy cycle scans and round evaluations, so a
// worker querying it sees current round loops too.
const telemetryViews = `
DROP VIEW IF EXISTS cycle_history;
CREATE VIEW cycle_history AS
SELECT c.loop_id, c.iteration, c.payload_id, COALESCE(p.payload_key, '') AS payload_key,
       c.run_id, c.score, c.level, c.findings, c.verdicts, c.trace_id, c.executed,
       c.execution, c.agent_online, c.network_events, c.summary, c.created_at
FROM loop_cycles c LEFT JOIN payloads p ON p.id = c.payload_id
UNION ALL
SELECT c.loop_id, c.round AS iteration,
       COALESCE(t.payload_id,
                (SELECT p.id FROM payloads p
                 WHERE p.sha256 = REPLACE(e.artifact_sha256, 'sha256:', '')
                 ORDER BY p.id DESC LIMIT 1), 0) AS payload_id,
       COALESCE((SELECT p.payload_key FROM payloads p
                 WHERE p.id = COALESCE(t.payload_id,
                     (SELECT p2.id FROM payloads p2
                      WHERE p2.sha256 = REPLACE(e.artifact_sha256, 'sha256:', '')
                      ORDER BY p2.id DESC LIMIT 1), 0)), '') AS payload_key,
       COALESCE(t.run_id, '') AS run_id,
       e.ml_score AS score,
       CASE WHEN e.detection_high <> 0 THEN 'high' ELSE '' END AS level,
       CASE WHEN json_valid(e.findings) AND json_type(e.findings) = 'array' THEN json_array_length(e.findings) ELSE 0 END AS findings,
       CASE
           WHEN e.trace_pk > 0 AND EXISTS (SELECT 1 FROM findings f WHERE f.trace_pk = e.trace_pk) THEN (
               SELECT COUNT(*) FROM findings f
               WHERE f.trace_pk = e.trace_pk
                 AND f.signal <> 'baseline'
                 AND (f.severity IN ('high', 'critical') OR f.stage = 'edr')
           )
           WHEN e.detection_high <> 0 THEN 1
           ELSE 0
       END AS verdicts,
       e.trace_pk AS trace_id,
       e.verified AS executed,
       e.execution AS execution,
       NULL AS agent_online,
       0 AS network_events,
       json_object(
           'loop_id', c.loop_id,
           'iteration', c.round,
           'run_id', COALESCE(t.run_id, ''),
           'sha256', REPLACE(e.artifact_sha256, 'sha256:', ''),
           'score', e.ml_score,
           'level', CASE WHEN e.detection_high <> 0 THEN 'high' ELSE '' END,
           'findings', CASE WHEN json_valid(e.findings) AND json_type(e.findings) = 'array' THEN json_array_length(e.findings) ELSE 0 END,
           'trace_id', e.trace_pk,
           'executed', CASE WHEN e.verified <> 0 THEN json('true') ELSE json('false') END,
           'execution', e.execution,
           'ml_model', e.ml_model,
           'ml_score', e.ml_score,
           'ml_threshold', e.ml_threshold,
           'top_findings', CASE WHEN json_valid(e.findings) AND json_type(e.findings) = 'array' THEN json(e.findings) ELSE json('[]') END
       ) AS summary,
       e.created_at
FROM loop_evaluations e
JOIN loop_candidates c ON c.id = e.candidate_id
LEFT JOIN traces t ON t.id = e.trace_pk;
DROP VIEW IF EXISTS payload_view;
CREATE VIEW payload_view AS
SELECT p.id AS payload_id, p.payload_key, p.sha256, p.module, p.label,
       p.artifact_path, p.table_name, p.parent_id, p.created_at,
       (SELECT t.id FROM traces t WHERE t.payload_id = p.id ORDER BY t.id DESC LIMIT 1) AS trace_id,
       (SELECT t.run_id FROM traces t WHERE t.payload_id = p.id ORDER BY t.id DESC LIMIT 1) AS trace_run_id,
       (SELECT t.attribution FROM traces t WHERE t.payload_id = p.id ORDER BY t.id DESC LIMIT 1) AS trace_attribution
FROM payloads p;
`

// TelemetryDB stores normalized ETW and DefenderObserver telemetry in SQLite.
// The write handle is limited to one connection, so imports and findings
// updates serialize without a process lock held during disk I/O. Queries the
// model issues use a separate read-only connection and a single SELECT guard.
type TelemetryDB struct {
	path string
	db   *sql.DB
	ro   *sql.DB
}

// OpenTelemetryDB opens or creates the telemetry database at path.
func OpenTelemetryDB(path string) (*TelemetryDB, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, fmt.Errorf("telemetry database path is required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create telemetry directory: %w", err)
	}
	dsn := "file:" + (&url.URL{Path: path}).EscapedPath()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open telemetry database: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	for _, pragma := range []string{
		"PRAGMA journal_mode=WAL",
		"PRAGMA synchronous=NORMAL",
		"PRAGMA foreign_keys=ON",
		"PRAGMA busy_timeout=5000",
	} {
		if _, err := db.Exec(pragma); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("configure telemetry database: %w", err)
		}
	}
	if _, err := db.Exec(telemetrySchema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("create telemetry schema: %w", err)
	}
	// Databases created before payload tracking get the columns in place; the
	// per-payload views are created when the next trace is imported.
	for _, column := range []struct{ table, name, typ string }{
		{"traces", "payload_id", "INTEGER REFERENCES payloads(id)"},
		{"traces", "platform", "TEXT NOT NULL DEFAULT ''"},
		{"traces", "payload_pid", "INTEGER"},
		{"traces", "payload_image", "TEXT NOT NULL DEFAULT ''"},
		{"traces", "attribution", "TEXT NOT NULL DEFAULT ''"},
		{"traces", "coverage", "TEXT NOT NULL DEFAULT '{}'"},
		{"traces", "event_count", "INTEGER NOT NULL DEFAULT 0"},
		{"traces", "findings_count", "INTEGER NOT NULL DEFAULT 0"},
		{"traces", "findings_computed", "INTEGER NOT NULL DEFAULT 0"},
		{"events", "payload_id", "INTEGER REFERENCES payloads(id)"},
		{"events", "event_key", "TEXT NOT NULL DEFAULT ''"},
		{"events", "event_id", "INTEGER"},
		{"events", "actor_pid", "INTEGER"},
		{"events", "target_pid", "INTEGER"},
		{"events", "target_tid", "INTEGER"},
		{"events", "parent_pid", "INTEGER"},
		{"events", "operation", "TEXT NOT NULL DEFAULT ''"},
		{"events", "target_image", "TEXT NOT NULL DEFAULT ''"},
		{"events", "protection", "TEXT NOT NULL DEFAULT ''"},
		{"events", "access", "INTEGER"},
		{"events", "status", "TEXT NOT NULL DEFAULT ''"},
		{"events", "command", "TEXT NOT NULL DEFAULT ''"},
		{"events", "proto", "TEXT NOT NULL DEFAULT ''"},
		{"events", "src_addr", "TEXT NOT NULL DEFAULT ''"},
		{"events", "src_port", "INTEGER"},
		{"events", "dst_addr", "TEXT NOT NULL DEFAULT ''"},
		{"events", "dst_port", "INTEGER"},
		{"events", "bytes", "INTEGER"},
		{"events", "stack", "TEXT NOT NULL DEFAULT ''"},
		{"events", "signal", "TEXT NOT NULL DEFAULT ''"},
		{"events", "payload_role", "TEXT NOT NULL DEFAULT ''"},
		{"loop_edits", "next_payload_id", "INTEGER REFERENCES payloads(id)"},
		{"loop_edits", "module", "TEXT NOT NULL DEFAULT ''"},
		{"loop_edits", "kind", "TEXT NOT NULL DEFAULT 'model'"},
		{"loop_edits", "reverted", "INTEGER NOT NULL DEFAULT 0"},
		{"loop_edits", "created", "INTEGER NOT NULL DEFAULT 0"},
		{"loop_workers", "reason", "TEXT NOT NULL DEFAULT ''"},
		{"loop_workers", "turns", "INTEGER NOT NULL DEFAULT 0"},
		{"loop_workers", "tokens_in", "INTEGER NOT NULL DEFAULT 0"},
		{"loop_workers", "tokens_out", "INTEGER NOT NULL DEFAULT 0"},
		{"loop_cycles", "executed", "INTEGER NOT NULL DEFAULT 0"},
		{"loop_cycles", "execution", "TEXT NOT NULL DEFAULT ''"},
		{"loop_cycles", "agent_online", "INTEGER"},
		{"loop_cycles", "network_events", "INTEGER NOT NULL DEFAULT 0"},
		{"loop_memory_techniques", "neutral", "INTEGER NOT NULL DEFAULT 0"},
		{"loop_memory_techniques", "score_model", "TEXT NOT NULL DEFAULT ''"},
		{"loop_memory_techniques", "last_execution", "TEXT NOT NULL DEFAULT ''"},
		{"loop_memory_techniques", "last_ml_score", "REAL NOT NULL DEFAULT 0"},
		{"loop_memory_techniques", "best_ml_score", "REAL NOT NULL DEFAULT 0"},
		{"loop_memory_techniques", "commit_sha", "TEXT NOT NULL DEFAULT ''"},
		{"loop_memory_techniques", "commit_loop", "TEXT NOT NULL DEFAULT ''"},
		{"loop_memory_combinations", "neutral", "INTEGER NOT NULL DEFAULT 0"},
		{"loop_memory_combinations", "score_model", "TEXT NOT NULL DEFAULT ''"},
		{"loop_memory_combinations", "commits", "TEXT NOT NULL DEFAULT '{}'"},
		{"loop_memory_combinations", "commit_loops", "TEXT NOT NULL DEFAULT '{}'"},
		{"loop_memory_evidence", "ml_score", "REAL NOT NULL DEFAULT 0"},
		{"loop_memory_evidence", "score_model", "TEXT NOT NULL DEFAULT ''"},
		{"loop_memory_combination_evidence", "score_model", "TEXT NOT NULL DEFAULT ''"},
		{"loop_results", "report", "TEXT NOT NULL DEFAULT ''"},
		{"loop_candidates", "reason", "TEXT NOT NULL DEFAULT ''"},
		{"loop_champion", "measured", "INTEGER NOT NULL DEFAULT 0"},
		{"loop_champion", "module", "TEXT NOT NULL DEFAULT ''"},
		{"loop_champion", "requires", "TEXT NOT NULL DEFAULT ''"},
		{"loop_champion", "score_model", "TEXT NOT NULL DEFAULT ''"},
		{"loop_champion", "build_options", "TEXT NOT NULL DEFAULT ''"},
		{"loop_champion", "producer_options", "TEXT NOT NULL DEFAULT ''"},
		{"loop_rounds", "sigma", "REAL NOT NULL DEFAULT 0"},
		{"loop_rounds", "band", "REAL NOT NULL DEFAULT 0"},
		{"loop_rounds", "mechanism", "TEXT NOT NULL DEFAULT ''"},
		{"loop_evaluations", "coverage", "TEXT NOT NULL DEFAULT ''"},
		{"loop_evaluations", "memory_score", "REAL NOT NULL DEFAULT 0"},
		{"loop_evaluations", "runtime_summary", "TEXT NOT NULL DEFAULT ''"},
	} {
		if err := ensureColumn(db, column.table, column.name, column.typ); err != nil {
			_ = db.Close()
			return nil, err
		}
	}
	if _, err := db.Exec(telemetryIndexesV2); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("create telemetry indexes: %w", err)
	}
	if _, err := db.Exec(telemetryViews); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("create telemetry views: %w", err)
	}
	if err := migrateTelemetrySchema(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := backfillMemoryCommits(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	ro, err := sql.Open("sqlite", dsn+"?mode=ro")
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("open telemetry query connection: %w", err)
	}
	ro.SetMaxOpenConns(1)
	ro.SetMaxIdleConns(1)
	if _, err := ro.Exec("PRAGMA query_only=ON"); err != nil {
		_ = db.Close()
		_ = ro.Close()
		return nil, fmt.Errorf("set telemetry query connection read-only: %w", err)
	}
	return &TelemetryDB{path: path, db: db, ro: ro}, nil
}

// Path returns the database path.
func (t *TelemetryDB) Path() string { return t.path }

func (t *TelemetryDB) SQL() *sql.DB { return t.db }

func (t *TelemetryDB) RO() *sql.DB { return t.ro }

// Close releases both database handles.
func (t *TelemetryDB) Close() error {
	var errs []error
	if t.ro != nil {
		errs = append(errs, t.ro.Close())
	}
	if t.db != nil {
		errs = append(errs, t.db.Close())
	}
	return errors.Join(errs...)
}

// Import parses and stores one telemetry blob. The format is detected from the
// content: a RedEdr JSON array/JSONL, a LitterBox dynamic result that contains
// RedEdr findings, or DefenderObserver JSONL.
func (t *TelemetryDB) Import(ctx context.Context, data []byte, opts ImportOptions) (TelemetryTrace, error) {
	if len(data) == 0 {
		return TelemetryTrace{}, fmt.Errorf("telemetry is empty")
	}
	if len(data) > maxTelemetryBytes {
		return TelemetryTrace{}, fmt.Errorf("telemetry exceeds %d bytes", maxTelemetryBytes)
	}
	parsed, err := parseTelemetry(data, opts.Source)
	if err != nil {
		return TelemetryTrace{}, err
	}
	return t.importParsed(ctx, parsed, opts, data)
}

func (t *TelemetryDB) importParsed(ctx context.Context, parsed parsedTelemetry, opts ImportOptions, seed []byte) (TelemetryTrace, error) {
	if len(parsed.Events) > maxTelemetryEvents {
		return TelemetryTrace{}, fmt.Errorf("telemetry has %d events, limit is %d", len(parsed.Events), maxTelemetryEvents)
	}
	prepareTelemetry(&parsed)
	captured := parsed.First
	if captured.IsZero() {
		captured = time.Now().UTC()
	}
	meta := parsed.Meta
	if meta == nil {
		meta = map[string]any{}
	}
	coverageJSON, err := json.Marshal(parsed.Coverage)
	if err != nil {
		return TelemetryTrace{}, fmt.Errorf("encode telemetry coverage: %w", err)
	}
	meta["source"] = parsed.Source
	if parsed.Platform != "" {
		meta["platform"] = parsed.Platform
	}
	meta["events"] = len(parsed.Events)
	meta["first"] = parsed.First
	meta["last"] = parsed.Last
	meta["payload_pid"] = parsed.PayloadPID
	meta["payload_image"] = parsed.PayloadImage
	meta["attribution"] = parsed.Attribution
	meta["coverage"] = parsed.Coverage
	metaJSON, err := json.Marshal(meta)
	if err != nil {
		return TelemetryTrace{}, fmt.Errorf("encode telemetry meta: %w", err)
	}
	externalID := parsed.ExternalID
	if externalID == "" {
		sum := sha256.Sum256(seed)
		externalID = "sha256:" + hex.EncodeToString(sum[:12])
	}

	tx, err := t.db.BeginTx(ctx, nil)
	if err != nil {
		return TelemetryTrace{}, fmt.Errorf("begin telemetry import: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	payload, err := ensurePayload(ctx, tx, opts, parsed, externalID)
	if err != nil {
		return TelemetryTrace{}, err
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM traces WHERE run_id = ? AND source = ? AND external_id = ?`,
		opts.RunID, parsed.Source, externalID); err != nil {
		return TelemetryTrace{}, fmt.Errorf("replace telemetry trace: %w", err)
	}
	platform := firstNonEmpty(strings.TrimSpace(opts.Platform), parsed.Platform)
	if platform == "" {
		platform = model.PlatformForModule(opts.Module)
	}
	if platform != "" {
		meta["platform"] = platform
	}
	result, err := tx.ExecContext(ctx,
		`INSERT INTO traces(payload_id, run_id, external_id, module, artifact_sha256, platform, source, captured_at, path,
		 meta, payload_pid, payload_image, attribution, coverage, event_count, findings_count, findings_computed)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0)`,
		payload.ID, opts.RunID, externalID, opts.Module, opts.ArtifactSHA256, platform, parsed.Source,
		captured.UnixMilli(), opts.Path, string(metaJSON), nullableInt(parsed.PayloadPID),
		parsed.PayloadImage, parsed.Attribution, string(coverageJSON), len(parsed.Events))
	if err != nil {
		return TelemetryTrace{}, fmt.Errorf("insert telemetry trace: %w", err)
	}
	traceID, err := result.LastInsertId()
	if err != nil {
		return TelemetryTrace{}, fmt.Errorf("telemetry trace id: %w", err)
	}
	stmt, err := tx.PrepareContext(ctx,
		`INSERT INTO events(payload_id, trace_pk, event_key, ts_ns, type, source, event, provider,
		 event_id, pid, tid, actor_pid, target_pid, target_tid, parent_pid, operation,
		 process, target_image, path, image, address, size, protection, access, status,
		 command, proto, src_addr, src_port, dst_addr, dst_port, bytes, stack,
		 category, severity, signal, payload_role, attrs)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return TelemetryTrace{}, fmt.Errorf("prepare telemetry event insert: %w", err)
	}
	defer func() { _ = stmt.Close() }()
	for _, event := range parsed.Events {
		var ts any
		if !event.TS.IsZero() {
			ts = event.TS.UnixNano()
		}
		if _, err := stmt.ExecContext(ctx, payload.ID, traceID, event.EventKey, ts,
			event.Type, event.Source, event.Event, event.Provider,
			nullableInt(event.EventID), nullableInt(event.PID), nullableInt(event.TID),
			nullableInt(event.ActorPID), nullableInt(event.TargetPID), nullableInt(event.TargetTID),
			nullableInt(event.ParentPID), event.Operation, event.Process, event.TargetImage,
			event.Path, event.Image, nullableInt(event.Address), nullableInt(event.Size),
			event.Protection, nullableInt(event.Access), event.Status, event.Command,
			event.Proto, event.SrcAddr, nullableInt(event.SrcPort), event.DstAddr,
			nullableInt(event.DstPort), nullableInt(event.Bytes), event.Stack,
			event.Category, event.Severity, event.Signal, event.Role, event.Attrs); err != nil {
			return TelemetryTrace{}, fmt.Errorf("insert telemetry event: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return TelemetryTrace{}, fmt.Errorf("commit telemetry import: %w", err)
	}
	return TelemetryTrace{
		ID:           traceID,
		PayloadID:    payload.ID,
		PayloadKey:   payload.Key,
		PayloadTable: payload.Table,
		Platform:     platform,
		Source:       parsed.Source,
		ExternalID:   externalID,
		Events:       len(parsed.Events),
		First:        parsed.First,
		Last:         parsed.Last,
		PayloadPID:   parsed.PayloadPID,
		PayloadImage: parsed.PayloadImage,
		Attribution:  parsed.Attribution,
		Coverage:     parsed.Coverage,
		Meta:         meta,
	}, nil
}

// ImportFile reads and imports one local telemetry file.
func (t *TelemetryDB) ImportFile(ctx context.Context, path string, opts ImportOptions) (TelemetryTrace, error) {
	info, err := os.Stat(path)
	if err != nil {
		return TelemetryTrace{}, fmt.Errorf("stat telemetry file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return TelemetryTrace{}, fmt.Errorf("telemetry path is not a regular file")
	}
	if info.Size() > maxTelemetryBytes {
		return TelemetryTrace{}, fmt.Errorf("telemetry file exceeds %d bytes", maxTelemetryBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return TelemetryTrace{}, fmt.Errorf("read telemetry file: %w", err)
	}
	if opts.Path == "" {
		opts.Path = path
	}
	return t.Import(ctx, data, opts)
}

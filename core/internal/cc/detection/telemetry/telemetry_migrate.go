package telemetry

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

// migrateTelemetrySchema backfills v2 attribution fields. The old schema stored
// just enough raw attrs to rebuild every event, so existing traces stay usable
// without detonating the payload again.
func migrateTelemetrySchema(db *sql.DB) error {
	version, err := readTelemetrySchemaVersion(db)
	if err != nil {
		return err
	}
	if version >= TelemetrySchemaVersion {
		return nil
	}
	if version >= 3 {
		return migrateTelemetryMemoryScoreModelOnly(db)
	}
	if version >= 2 {
		// v3 adds traces.platform, v4 partitions LoopMemory by score_model.
		if err := migrateTelemetryPlatformOnly(db); err != nil {
			return err
		}
		return migrateTelemetryMemoryScoreModelOnly(db)
	}
	if err := migrateTelemetryFull(db); err != nil {
		return err
	}
	return migrateTelemetryMemoryScoreModelOnly(db)
}

// backfillMemoryCommits fills commit pointers on memory rows recorded before
// loop memory stored them. Trait commits already live in loop_traits, so the
// historical record maps back to the same shadow repository.
func backfillMemoryCommits(db *sql.DB) error {
	if _, err := db.Exec(`
		UPDATE loop_memory_techniques
		SET commit_sha = (
			SELECT lt.commit_sha FROM loop_traits lt
			WHERE lt.loop_id = loop_memory_techniques.last_loop
			  AND lower('trait|' || lt.name) = lower(loop_memory_techniques.name)
			  AND lt.commit_sha <> ''
			LIMIT 1
		) WHERE commit_sha = '' AND last_loop <> ''
		  AND EXISTS (
			SELECT 1 FROM loop_traits lt
			WHERE lt.loop_id = loop_memory_techniques.last_loop
			  AND lower('trait|' || lt.name) = lower(loop_memory_techniques.name)
			  AND lt.commit_sha <> ''
		  )`); err != nil {
		return fmt.Errorf("backfill technique commits: %w", err)
	}
	if _, err := db.Exec(`
		UPDATE loop_memory_techniques
		SET commit_loop = COALESCE(
			(SELECT lt.loop_id FROM loop_traits lt
			 WHERE lt.commit_sha = loop_memory_techniques.commit_sha
			 ORDER BY lt.updated_at DESC LIMIT 1),
			last_loop)
		WHERE commit_loop = '' AND commit_sha <> ''`); err != nil {
		return fmt.Errorf("backfill technique commit loops: %w", err)
	}
	commitLoopsBySHA := map[string]string{}
	traitLoopRows, err := db.Query(`SELECT loop_id, commit_sha FROM loop_traits WHERE commit_sha <> ''`)
	if err != nil {
		return fmt.Errorf("load trait commit loops: %w", err)
	}
	for traitLoopRows.Next() {
		var loopID, commit string
		if err := traitLoopRows.Scan(&loopID, &commit); err != nil {
			_ = traitLoopRows.Close()
			return fmt.Errorf("scan trait commit loop: %w", err)
		}
		if valid := model.NormalizeCommitSHA(commit); valid != "" {
			loopID = strings.TrimSpace(loopID)
			if loopID != "" {
				commitLoopsBySHA[valid] = loopID
			}
		}
	}
	if err := traitLoopRows.Err(); err != nil {
		_ = traitLoopRows.Close()
		return fmt.Errorf("read trait commit loops: %w", err)
	}
	_ = traitLoopRows.Close()
	type comboRow struct {
		id          int64
		traits      string
		commits     string
		commitLoops string
		lastLoop    string
	}
	rows, err := db.Query(`
		SELECT id, traits, commits, commit_loops, last_loop FROM loop_memory_combinations
		WHERE last_loop <> ''`)
	if err != nil {
		return fmt.Errorf("query combination commits: %w", err)
	}
	var pending []comboRow
	for rows.Next() {
		var row comboRow
		if err := rows.Scan(&row.id, &row.traits, &row.commits, &row.commitLoops, &row.lastLoop); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan combination commits: %w", err)
		}
		pending = append(pending, row)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("read combination commits: %w", err)
	}
	_ = rows.Close()
	byLoop := map[string]map[string]string{}
	for _, row := range pending {
		traits := DecodeStored[[]string](row.traits)
		if len(traits) == 0 {
			continue
		}
		commits, ok := byLoop[row.lastLoop]
		if !ok {
			commits = map[string]string{}
			traitRows, err := db.Query(`SELECT name, commit_sha FROM loop_traits WHERE loop_id = ? AND commit_sha <> ''`, row.lastLoop)
			if err != nil {
				return fmt.Errorf("load loop trait commits: %w", err)
			}
			for traitRows.Next() {
				var name, commit string
				if err := traitRows.Scan(&name, &commit); err != nil {
					_ = traitRows.Close()
					return fmt.Errorf("scan loop trait commit: %w", err)
				}
				if valid := model.NormalizeCommitSHA(commit); valid != "" {
					commits[strings.TrimSpace(name)] = valid
				}
			}
			if err := traitRows.Err(); err != nil {
				_ = traitRows.Close()
				return fmt.Errorf("read loop trait commits: %w", err)
			}
			_ = traitRows.Close()
			byLoop[row.lastLoop] = commits
		}
		existing := DecodeStored[map[string]string](row.commits)
		existingLoops := DecodeStored[map[string]string](row.commitLoops)
		selected := make(map[string]string, len(traits))
		selectedLoops := make(map[string]string, len(traits))
		for _, trait := range traits {
			trait = strings.TrimSpace(trait)
			if trait == "" {
				continue
			}
			commit := model.NormalizeCommitSHA(existing[trait])
			if commit == "" {
				commit = commits[trait]
			}
			if commit == "" {
				continue
			}
			selected[trait] = commit
			loopID := strings.TrimSpace(existingLoops[trait])
			if loopID == "" {
				loopID = commitLoopsBySHA[commit]
			}
			if loopID == "" {
				loopID = row.lastLoop
			}
			if loopID != "" {
				selectedLoops[trait] = loopID
			}
		}
		encoded := "{}"
		encodedLoops := "{}"
		if len(selected) > 0 {
			encoded = EncodeStored(selected)
		}
		if len(selectedLoops) > 0 {
			encodedLoops = EncodeStored(selectedLoops)
		}
		if strings.TrimSpace(row.commits) == encoded && strings.TrimSpace(row.commitLoops) == encodedLoops {
			continue
		}
		if _, err := db.Exec(`UPDATE loop_memory_combinations SET commits = ?, commit_loops = ? WHERE id = ?`,
			encoded, encodedLoops, row.id); err != nil {
			return fmt.Errorf("backfill combination commits: %w", err)
		}
	}
	return nil
}

func migrateTelemetryMemoryScoreModelOnly(db *sql.DB) error {
	// Rebuilding parent tables referenced by foreign keys requires foreign key
	// enforcement off outside the transaction on this single-connection handle.
	if _, err := db.Exec(`PRAGMA foreign_keys=OFF`); err != nil {
		return fmt.Errorf("disable foreign keys for v4 migration: %w", err)
	}
	defer func() { _, _ = db.Exec(`PRAGMA foreign_keys=ON`) }()

	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("begin v4 telemetry migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := rebuildMemoryTechniquesForScoreModel(tx); err != nil {
		return err
	}
	if err := rebuildMemoryCombinationsForScoreModel(tx); err != nil {
		return err
	}
	if err := writeTelemetrySchemaVersion(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit v4 telemetry migration: %w", err)
	}
	return nil
}

func rebuildMemoryTechniquesForScoreModel(tx *sql.Tx) error {
	var ddl string
	if err := tx.QueryRow(`SELECT COALESCE(sql, '') FROM sqlite_master WHERE type = 'table' AND name = 'loop_memory_techniques'`).Scan(&ddl); err != nil {
		return fmt.Errorf("inspect loop_memory_techniques ddl: %w", err)
	}
	if strings.Contains(ddl, "UNIQUE(mechanism, name, score_model)") {
		return nil
	}
	stmts := []string{
		`CREATE TABLE loop_memory_techniques_v4 (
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
		)`,
		`INSERT INTO loop_memory_techniques_v4
			(id, mechanism, name, score_model, module, files, commit_sha, commit_loop, note, samples, wins, losses, neutral,
			 avg_score, best_score, last_score, last_loop, last_iteration, last_trace,
			 last_execution, last_ml_score, best_ml_score, updated_at)
		SELECT id, mechanism, name, score_model, module, files, commit_sha, commit_loop, note, samples, wins, losses, neutral,
		       avg_score, best_score, last_score, last_loop, last_iteration, last_trace,
		       last_execution, last_ml_score, best_ml_score, updated_at
		FROM loop_memory_techniques`,
		`DROP TABLE loop_memory_techniques`,
		`ALTER TABLE loop_memory_techniques_v4 RENAME TO loop_memory_techniques`,
	}
	for _, stmt := range stmts {
		if _, err := tx.Exec(stmt); err != nil {
			return fmt.Errorf("migrate loop_memory_techniques: %w", err)
		}
	}
	return nil
}

func rebuildMemoryCombinationsForScoreModel(tx *sql.Tx) error {
	var ddl string
	if err := tx.QueryRow(`SELECT COALESCE(sql, '') FROM sqlite_master WHERE type = 'table' AND name = 'loop_memory_combinations'`).Scan(&ddl); err != nil {
		return fmt.Errorf("inspect loop_memory_combinations ddl: %w", err)
	}
	if strings.Contains(ddl, "UNIQUE(mechanism, module, traits, score_model)") {
		return nil
	}
	stmts := []string{
		`CREATE TABLE loop_memory_combinations_v4 (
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
		)`,
		`INSERT INTO loop_memory_combinations_v4
			(id, mechanism, module, traits, commits, commit_loops, score_model, note, samples, wins, losses, neutral,
			 avg_score, best_score, last_score, last_loop, last_iteration,
			 last_execution, last_ml_score, best_ml_score, updated_at)
		SELECT id, mechanism, module, traits, commits, commit_loops, score_model, note, samples, wins, losses, neutral,
		       avg_score, best_score, last_score, last_loop, last_iteration,
		       last_execution, last_ml_score, best_ml_score, updated_at
		FROM loop_memory_combinations`,
		`DROP TABLE loop_memory_combinations`,
		`ALTER TABLE loop_memory_combinations_v4 RENAME TO loop_memory_combinations`,
		`CREATE INDEX IF NOT EXISTS loop_memory_combinations_updated ON loop_memory_combinations(updated_at)`,
	}
	for _, stmt := range stmts {
		if _, err := tx.Exec(stmt); err != nil {
			return fmt.Errorf("migrate loop_memory_combinations: %w", err)
		}
	}
	return nil
}

func readTelemetrySchemaVersion(db *sql.DB) (int, error) {
	var version int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		return 0, fmt.Errorf("read telemetry schema version: %w", err)
	}
	return version, nil
}

func migrateTelemetryPlatformOnly(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("begin telemetry migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := backfillTelemetryPlatform(tx); err != nil {
		return err
	}
	if err := writeTelemetrySchemaVersion(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func migrateTelemetryFull(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("begin telemetry migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	traces, err := readTelemetryMigrationTraces(tx)
	if err != nil {
		return err
	}
	for _, trace := range traces {
		if err := migrateTraceEvents(tx, trace.id, trace.source, trace.meta); err != nil {
			return err
		}
	}
	if err := backfillTelemetryPlatform(tx); err != nil {
		return err
	}
	if err := writeTelemetrySchemaVersion(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit telemetry migration: %w", err)
	}
	return nil
}

type telemetryMigrationTrace struct {
	id, source, meta string
}

func readTelemetryMigrationTraces(tx *sql.Tx) ([]telemetryMigrationTrace, error) {
	rows, err := tx.Query(`SELECT id, source, meta FROM traces ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("read traces for migration: %w", err)
	}
	var traces []telemetryMigrationTrace
	for rows.Next() {
		var id int64
		var source, meta string
		if err := rows.Scan(&id, &source, &meta); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("scan trace for migration: %w", err)
		}
		traces = append(traces, telemetryMigrationTrace{id: strconv.FormatInt(id, 10), source: source, meta: meta})
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()
	return traces, nil
}

func backfillTelemetryPlatform(tx *sql.Tx) error {
	if _, err := tx.Exec(`UPDATE traces SET platform = 'linux' WHERE module = 'stager_linux' AND platform = ''`); err != nil {
		return fmt.Errorf("backfill telemetry platform: %w", err)
	}
	return nil
}

func writeTelemetrySchemaVersion(tx *sql.Tx) error {
	if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, TelemetrySchemaVersion)); err != nil {
		return fmt.Errorf("write telemetry schema version: %w", err)
	}
	return nil
}

func migrateTraceEvents(tx *sql.Tx, traceID, source, metaRaw string) error {
	var payloadID int64
	if err := tx.QueryRow(`SELECT COALESCE(payload_id, 0) FROM traces WHERE id = ?`, traceID).Scan(&payloadID); err != nil {
		return fmt.Errorf("load trace %s: %w", traceID, err)
	}
	stored, events, err := loadTelemetryStoredEvents(tx, traceID, source)
	if err != nil {
		return err
	}
	parsed := parsedTelemetry{Source: source, Events: events, Meta: map[string]any{}}
	if metaRaw != "" {
		dec := json.NewDecoder(strings.NewReader(metaRaw))
		dec.UseNumber()
		_ = dec.Decode(&parsed.Meta)
	}
	prepareTelemetry(&parsed)
	applyClassifiedTelemetryEvents(stored, parsed.Events)
	if err := updateMigratedTrace(tx, traceID, parsed); err != nil {
		return err
	}
	return writeMigratedEvents(tx, traceID, payloadID, source, stored)
}

type telemetryStoredEvent struct {
	id      int64
	attrs   string
	derived []telemetryEvent
}

func loadTelemetryStoredEvents(tx *sql.Tx, traceID, source string) ([]telemetryStoredEvent, []telemetryEvent, error) {
	rows, err := tx.Query(`SELECT id, attrs FROM events WHERE trace_pk = ? ORDER BY id`, traceID)
	if err != nil {
		return nil, nil, fmt.Errorf("load trace %s events: %w", traceID, err)
	}
	var stored []telemetryStoredEvent
	var events []telemetryEvent
	for rows.Next() {
		var row telemetryStoredEvent
		if err := rows.Scan(&row.id, &row.attrs); err != nil {
			_ = rows.Close()
			return nil, nil, fmt.Errorf("scan trace %s event: %w", traceID, err)
		}
		row.derived = deriveTelemetryFromStored(source, row.attrs)
		stored = append(stored, row)
		events = append(events, row.derived...)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, nil, err
	}
	_ = rows.Close()
	return stored, events, nil
}

// applyClassifiedTelemetryEvents maps the classified result back onto each
// stored row before writing, since prepareTelemetry copies events while
// deduplicating and classifying them.
func applyClassifiedTelemetryEvents(stored []telemetryStoredEvent, events []telemetryEvent) {
	classified := make(map[string]telemetryEvent, len(events))
	for _, event := range events {
		classified[event.EventKey] = event
	}
	for index := range stored {
		for pos := range stored[index].derived {
			if event, ok := classified[stored[index].derived[pos].EventKey]; ok {
				stored[index].derived[pos] = event
			}
		}
	}
}

func updateMigratedTrace(tx *sql.Tx, traceID string, parsed parsedTelemetry) error {
	coverage, _ := json.Marshal(parsed.Coverage)
	parsed.Meta["payload_pid"] = parsed.PayloadPID
	parsed.Meta["payload_image"] = parsed.PayloadImage
	parsed.Meta["attribution"] = parsed.Attribution
	parsed.Meta["coverage"] = parsed.Coverage
	meta, _ := json.Marshal(parsed.Meta)
	if _, err := tx.Exec(`UPDATE traces SET payload_pid = ?, payload_image = ?, attribution = ?,
		coverage = ?, event_count = ?, findings_count = 0, findings_computed = 0, meta = ? WHERE id = ?`,
		nullableInt(parsed.PayloadPID), parsed.PayloadImage, parsed.Attribution, string(coverage),
		len(parsed.Events), string(meta), traceID); err != nil {
		return fmt.Errorf("update trace %s: %w", traceID, err)
	}
	if _, err := tx.Exec(`DELETE FROM findings WHERE trace_pk = ?`, traceID); err != nil {
		return fmt.Errorf("clear trace %s findings: %w", traceID, err)
	}
	return nil
}

func writeMigratedEvents(tx *sql.Tx, traceID string, payloadID int64, source string, stored []telemetryStoredEvent) error {
	update, err := tx.Prepare(`UPDATE events SET source = ?, event_key = ?, ts_ns = ?, type = ?,
		event = ?, provider = ?, event_id = ?, pid = ?, tid = ?, actor_pid = ?, target_pid = ?,
		target_tid = ?, parent_pid = ?, operation = ?, process = ?, target_image = ?, path = ?,
		image = ?, address = ?, size = ?, protection = ?, access = ?, status = ?, command = ?,
		proto = ?, src_addr = ?, src_port = ?, dst_addr = ?, dst_port = ?, bytes = ?, stack = ?,
		category = ?, severity = ?, signal = ?, payload_role = ? WHERE id = ?`)
	if err != nil {
		return err
	}
	defer func() { _ = update.Close() }()
	insert, err := tx.Prepare(`INSERT INTO events(payload_id, trace_pk, source, event_key, ts_ns,
		type, event, provider, event_id, pid, tid, actor_pid, target_pid, target_tid, parent_pid,
		operation, process, target_image, path, image, address, size, protection, access, status,
		command, proto, src_addr, src_port, dst_addr, dst_port, bytes, stack, category, severity,
		signal, payload_role, attrs) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
		?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer func() { _ = insert.Close() }()
	for _, row := range stored {
		if len(row.derived) == 0 {
			if _, err := tx.Exec(`UPDATE events SET signal = 'noise', payload_role = 'unknown' WHERE id = ?`, row.id); err != nil {
				return err
			}
			continue
		}
		if err := updateMigratedEvent(update, row, source); err != nil {
			return err
		}
		for _, extra := range row.derived[1:] {
			if err := insertMigratedEvent(insert, traceID, payloadID, source, extra); err != nil {
				return err
			}
		}
	}
	return nil
}

func updateMigratedEvent(update *sql.Stmt, row telemetryStoredEvent, source string) error {
	first := row.derived[0]
	if _, err := update.Exec(source, first.EventKey, nullableTS(first.TS), first.Type, first.Event,
		first.Provider, nullableInt(first.EventID), nullableInt(first.PID), nullableInt(first.TID),
		nullableInt(first.ActorPID), nullableInt(first.TargetPID), nullableInt(first.TargetTID),
		nullableInt(first.ParentPID), first.Operation, first.Process, first.TargetImage,
		first.Path, first.Image, nullableInt(first.Address), nullableInt(first.Size),
		first.Protection, nullableInt(first.Access), first.Status, first.Command, first.Proto,
		first.SrcAddr, nullableInt(first.SrcPort), first.DstAddr, nullableInt(first.DstPort),
		nullableInt(first.Bytes), first.Stack, first.Category, first.Severity, first.Signal,
		first.Role, row.id); err != nil {
		return fmt.Errorf("update event %d: %w", row.id, err)
	}
	return nil
}

func insertMigratedEvent(insert *sql.Stmt, traceID string, payloadID int64, source string, event telemetryEvent) error {
	if _, err := insert.Exec(payloadID, traceID, source, event.EventKey, nullableTS(event.TS),
		event.Type, event.Event, event.Provider, nullableInt(event.EventID), nullableInt(event.PID),
		nullableInt(event.TID), nullableInt(event.ActorPID), nullableInt(event.TargetPID),
		nullableInt(event.TargetTID), nullableInt(event.ParentPID), event.Operation,
		event.Process, event.TargetImage, event.Path, event.Image, nullableInt(event.Address),
		nullableInt(event.Size), event.Protection, nullableInt(event.Access), event.Status,
		event.Command, event.Proto, event.SrcAddr, nullableInt(event.SrcPort), event.DstAddr,
		nullableInt(event.DstPort), nullableInt(event.Bytes), event.Stack, event.Category,
		event.Severity, event.Signal, event.Role, event.Attrs); err != nil {
		return fmt.Errorf("insert migrated event: %w", err)
	}
	return nil
}

func telemetryEventTimeRange(events []telemetryEvent) (time.Time, time.Time) {
	var first, last time.Time
	for _, event := range events {
		if event.TS.IsZero() {
			continue
		}
		if first.IsZero() || event.TS.Before(first) {
			first = event.TS
		}
		if last.IsZero() || event.TS.After(last) {
			last = event.TS
		}
	}
	return first, last
}

func nullableTS(ts time.Time) any {
	if ts.IsZero() {
		return nil
	}
	return ts.UnixNano()
}

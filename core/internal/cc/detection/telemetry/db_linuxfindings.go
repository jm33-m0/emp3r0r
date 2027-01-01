package telemetry

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

// addLinuxFindings derives the Linux-specific actionable findings from Tracee
// events and Falco alerts. The Windows rules below it stay in place: a trace
// has one platform and the queries are disjoint.
func (t *TelemetryDB) addLinuxFindings(ctx context.Context, traceID int64, add func(severity, rule, indicator, detail string) *Finding) {
	// Falco is the stable, named rule surface. A rule hit is actionable even
	// if the underlying Tracee event is also present.
	falco, err := t.rows(ctx, `SELECT event, severity, pid, path, image, command, attrs FROM events
		WHERE trace_pk = ? AND provider = 'falco' AND signal = 'signal' ORDER BY id LIMIT 200`, traceID)
	if err == nil {
		seen := map[string]struct{}{}
		for _, row := range falco {
			rule := strings.TrimSpace(row.string("event"))
			if rule == "" {
				continue
			}
			if _, ok := seen[rule]; ok {
				continue
			}
			seen[rule] = struct{}{}
			severity := row.string("severity")
			if severity == "" {
				severity = "medium"
			}
			detail := fmt.Sprintf("Falco rule %q fired for pid %d", rule, row.int("pid"))
			if path := row.string("path"); path != "" {
				detail += " path=" + path
			}
			if command := row.string("command"); command != "" {
				detail += " command=" + command
			}
			add(severity, "falco/"+rule, rule, detail)
		}
	}

	rules := model.ActiveRuleSet()

	// Linux memory/injection telemetry evaluated through the shared YAML ruleset
	// (platform: linux rules).
	memory, err := t.rows(ctx, `SELECT event, operation, pid, target_pid, protection, size, path, image
		FROM events WHERE trace_pk = ? AND category = 'memory'
		AND provider <> 'falco'
		AND signal IN ('signal', 'unattributed')
		AND payload_role IN ('payload', 'payload-child') ORDER BY id LIMIT 200`, traceID)
	if err == nil {
		seen := map[string]struct{}{}
		for _, row := range memory {
			evName := row.string("event")
			op := row.string("operation")
			prot := row.string("protection")
			matched, ok := rules.MatchCategory("memory", model.TelemetryEventView{
				Platform:   platformLinux,
				Category:   "memory",
				Event:      evName + " " + op,
				Operation:  op,
				ActorPID:   row.int("pid"),
				TargetPID:  row.int("target_pid"),
				Protection: linuxNormalizedProtection(prot),
				Size:       row.int("size"),
				Path:       row.string("path"),
				Image:      row.string("image"),
			})
			if !ok {
				continue
			}
			rule := matched.ID
			indicator := firstNonEmpty(matched.Indicator, evName, op)
			severity := matched.Severity
			key := rule + "|" + indicator + "|" + strconv.FormatInt(row.int("pid"), 10)
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			detail := fmt.Sprintf("%s observed %s pid=%d", rule, evName, row.int("pid"))
			if target := row.int("target_pid"); target != 0 {
				detail += fmt.Sprintf(" target_pid=%d", target)
			}
			if size := row.int("size"); size > 0 {
				detail += fmt.Sprintf(" size=%d", size)
			}
			if prot != "" {
				detail += " protection=" + prot
			}
			add(severity, rule, indicator, detail)
		}
	}

	kernel, err := t.rows(ctx, `SELECT event, operation, pid, path, image FROM events
		WHERE trace_pk = ? AND category = 'kernel' AND provider <> 'falco'
		AND signal IN ('signal', 'unattributed')
		AND payload_role IN ('payload', 'payload-child') ORDER BY id LIMIT 20`, traceID)
	if err == nil {
		for _, row := range kernel {
			matched, ok := rules.MatchCategory("kernel", model.TelemetryEventView{
				Platform:  platformLinux,
				Category:  "kernel",
				Event:     row.string("event"),
				Operation: row.string("operation"),
				ActorPID:  row.int("pid"),
				Path:      row.string("path"),
				Image:     row.string("image"),
			})
			if !ok {
				continue
			}
			indicator := strings.ReplaceAll(firstNonEmpty(matched.Indicator, "kernel module load"), "{event}", row.string("event"))
			add(matched.Severity, matched.ID, indicator,
				fmt.Sprintf("payload loaded or removed a kernel module: %s pid=%d", row.string("event"), row.int("pid")))
			break
		}
	}
	namespace, err := t.rows(ctx, `SELECT event, operation, pid FROM events
		WHERE trace_pk = ? AND category = 'namespace' AND provider <> 'falco'
		AND signal IN ('signal', 'unattributed')
		AND payload_role IN ('payload', 'payload-child') ORDER BY id LIMIT 20`, traceID)
	if err == nil {
		for _, row := range namespace {
			matched, ok := rules.MatchCategory("namespace", model.TelemetryEventView{
				Platform:  platformLinux,
				Category:  "namespace",
				Event:     row.string("event"),
				Operation: row.string("operation"),
				ActorPID:  row.int("pid"),
			})
			if !ok {
				continue
			}
			indicator := strings.ReplaceAll(firstNonEmpty(matched.Indicator, row.string("event")), "{event}", row.string("event"))
			add(matched.Severity, matched.ID, indicator,
				fmt.Sprintf("payload changed its namespace or mount view: %s pid=%d", row.string("event"), row.int("pid")))
			break
		}
	}

	// A payload that executes from a writable path is a dropped second stage,
	// which is a distinct finding from an ordinary child process.
	execs, err := t.rows(ctx, `SELECT event, pid, image, path, command FROM events
		WHERE trace_pk = ? AND category = 'process' AND operation = 'create'
		AND provider <> 'falco'
		AND payload_role IN ('payload', 'payload-child') ORDER BY id LIMIT 200`, traceID)
	if err == nil {
		seen := map[string]struct{}{}
		for _, row := range execs {
			path := firstNonEmpty(row.string("path"), row.string("image"))
			isWritable := writableExecPath(path)
			matched, ok := rules.MatchCategory("process", model.TelemetryEventView{
				Platform:           platformLinux,
				Category:           "process",
				Event:              row.string("event"),
				Operation:          "create",
				ActorPID:           row.int("pid"),
				Path:               path,
				Image:              row.string("image"),
				IsWritableExecPath: isWritable,
			})
			if !ok {
				continue
			}
			if _, dup := seen[matched.ID+"|"+path]; dup {
				continue
			}
			seen[matched.ID+"|"+path] = struct{}{}
			indicator := strings.ReplaceAll(firstNonEmpty(matched.Indicator, path), "{path}", path)
			add(matched.Severity, matched.ID, indicator,
				"payload executed a file from a writable path: "+path)
		}
	}
}

func linuxNormalizedProtection(protection string) string {
	if protectedExecutable(protection) {
		return "prot_exec " + protection
	}
	return protection
}

func protectedExecutable(protection string) bool {
	protection = strings.ToLower(strings.TrimSpace(protection))
	if protection == "" {
		return false
	}
	if strings.Contains(protection, "exec") || strings.Contains(protection, "x") {
		if strings.Contains(protection, "prot_exec") || protection == "x" || protection == "rx" || protection == "rwx" {
			return true
		}
	}
	value, err := strconv.ParseInt(protection, 0, 64)
	return err == nil && value&0x4 != 0
}

func writableExecPath(path string) bool {
	path = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(path), `\`, "/"))
	prefixes := model.ActiveRuleSet().Filters.WritableExecPaths
	if len(prefixes) == 0 {
		prefixes = []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/root/"}
	}
	for _, prefix := range prefixes {
		p := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(prefix), `\`, "/"))
		if p != "" && strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

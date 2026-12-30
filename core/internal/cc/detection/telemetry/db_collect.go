package telemetry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

// telemetryFindingsCollector carries the per-trace state shared by the
// deterministic finding rules: the trace identity, payload attribution and the
// dedupe/limit state for the findings being accumulated.
type telemetryFindingsCollector struct {
	db           *TelemetryDB
	ctx          context.Context
	traceID      int64
	platform     string
	payloadPID   int64
	payloadImage string
	meta         map[string]any
	findings     []Finding
	seen         map[string]int
}

func newTelemetryFindingsCollector(t *TelemetryDB, ctx context.Context, traceID int64, meta map[string]any) *telemetryFindingsCollector {
	return &telemetryFindingsCollector{
		db:           t,
		ctx:          ctx,
		traceID:      traceID,
		platform:     metaString(meta, "platform"),
		payloadPID:   metaInt(meta, "payload_pid"),
		payloadImage: metaString(meta, "payload_image"),
		meta:         meta,
		seen:         map[string]int{},
	}
}

func (c *telemetryFindingsCollector) addSignal(severity, rule, indicator, detail, signal string) *Finding {
	sev := normalizeSeverity(severity)
	key := strings.ToLower(strings.TrimSpace(rule)) + "|" + strings.ToLower(strings.TrimSpace(indicator))
	if idx, ok := c.seen[key]; ok {
		if severityRank(sev) < severityRank(c.findings[idx].Severity) {
			c.findings[idx].Severity = sev
			c.findings[idx].Detail = clipUTF8(sanitizeMultiline(detail), 500)
			c.findings[idx].Signal = signal
			return &c.findings[idx]
		}
		return nil
	}
	if len(c.findings) >= maxTraceFindings {
		return nil
	}
	c.seen[key] = len(c.findings)
	c.findings = append(c.findings, Finding{
		Stage:     StageTelemetry,
		Tool:      "telemetry",
		Severity:  sev,
		Rule:      clipUTF8(sanitizeMultiline(rule), 200),
		Indicator: clipUTF8(sanitizeMultiline(indicator), 300),
		Signal:    signal,
		Detail:    clipUTF8(sanitizeMultiline(detail), 500),
		Executes:  true,
	})
	return &c.findings[len(c.findings)-1]
}

func (c *telemetryFindingsCollector) add(severity, rule, indicator, detail string) *Finding {
	return c.addSignal(severity, rule, indicator, detail, "signal")
}

var telemetryFindingsSteps = []func(*telemetryFindingsCollector) error{
	(*telemetryFindingsCollector).collectDefender,
	(*telemetryFindingsCollector).collectAnalyzers,
	(*telemetryFindingsCollector).collectAlerts,
	(*telemetryFindingsCollector).collectUnattributedETW,
	(*telemetryFindingsCollector).collectUnattributedProcesses,
	(*telemetryFindingsCollector).collectChildProcesses,
	(*telemetryFindingsCollector).collectFiles,
	(*telemetryFindingsCollector).collectImages,
	(*telemetryFindingsCollector).collectAudits,
	(*telemetryFindingsCollector).collectNetwork,
	(*telemetryFindingsCollector).collectMemory,
	(*telemetryFindingsCollector).collectHooks,
	(*telemetryFindingsCollector).collectRemoteThreads,
	(*telemetryFindingsCollector).collectAntiAnalysis,
	(*telemetryFindingsCollector).collectAttribution,
}

func (c *telemetryFindingsCollector) collect() error {
	if c.platform == platformLinux {
		c.db.addLinuxFindings(c.ctx, c.traceID, c.add)
	}
	for _, step := range telemetryFindingsSteps {
		if err := step(c); err != nil {
			return err
		}
	}
	return nil
}

// collectDefender derives Defender verdicts and scan engagement. Internal Bm*
// plumbing is noise; behavior-monitor engagement is signal about how hard the
// engine looked.
func (c *telemetryFindingsCollector) collectDefender() error {
	defender, err := c.db.rows(c.ctx, `SELECT event, pid, path, image, severity, signal, attrs FROM events
		WHERE trace_pk = ? AND category = 'defender' ORDER BY id LIMIT 2000`, c.traceID)
	if err != nil {
		return err
	}
	scans := 0
	for _, row := range defender {
		if row.string("signal") == "verdict" || row.string("severity") == "critical" {
			name := row.string("event")
			if name == "" {
				name = defenderThreatName(row.string("event"), row.json("attrs"))
			}
			target := firstNonEmpty(row.string("path"), row.string("image"),
				jsonString(row.json("attrs")["imagepath"]), "the uploaded artifact")
			c.add("critical", "defender/verdict", name, "Defender detection "+name+" on "+target)
			continue
		}
		if row.string("signal") == "scan" {
			scans++
		}
	}
	if scans > 0 {
		c.add("low", "defender/scan", "Defender scan activity",
			fmt.Sprintf("Defender behavior monitoring engaged the payload %d times", scans))
	}
	return nil
}

// collectAnalyzers lifts LitterBox analyzer events: Moneta, pe-sieve,
// HollowsHunter, HSB, Patriot, Blender, YARA, CheckPlz, HolyGrail, and EDR
// profiles. The aggregate row is coverage context; the analyzer's own findings
// come from the event payload so the planner's queries target rules and evidence.
func (c *telemetryFindingsCollector) collectAnalyzers() error {
	analyzers, err := c.db.rows(c.ctx, `SELECT event, severity, attrs FROM events
		WHERE trace_pk = ? AND category = 'analysis'
		ORDER BY id LIMIT 200`, c.traceID)
	if err != nil {
		return err
	}
	seenAnalyzer := map[string]bool{}
	for _, row := range analyzers {
		name := row.string("event")
		severity := row.string("severity")
		if name == "" {
			continue
		}
		if severity == "critical" || severity == "high" || severity == "medium" {
			key := name + "|" + severity
			if !seenAnalyzer[key] {
				seenAnalyzer[key] = true
				detail := "LitterBox analyzer " + name + " reported " + severity + " findings; this row is the analyzer result summary, not a per-finding rule"
				if parsedAnalyzer(name) {
					detail += "; the analyzer's own findings are imported separately with its rule and region evidence"
				}
				if finding := c.addSignal(severity, "analyzer/"+name, name, detail, "info"); finding != nil {
					finding.Source = "litterbox"
					finding.SeveritySource = "analyzer"
				}
			}
		}
		for _, detail := range analyzerDetailFindings(name, row.raw("attrs")) {
			if finding := c.addSignal(detail.Severity, detail.Rule, detail.Indicator, detail.Detail, detail.Signal); finding != nil {
				if detail.Stage != "" {
					finding.Stage = detail.Stage
				}
				if detail.Tool != "" {
					finding.Tool = detail.Tool
				}
				finding.Executes = detail.Executes
				if detail.SourceHint != "" {
					finding.SourceHint = detail.SourceHint
				}
				finding.Source = "litterbox"
			}
		}
	}
	return nil
}

// collectAlerts lifts EDR alert events, which carry the analyzer's structured
// detections; the aggregate analyzer row is coverage context only.
func (c *telemetryFindingsCollector) collectAlerts() error {
	edrAlerts, err := c.db.rows(c.ctx, `SELECT event, provider, severity, pid, process, path, command, attrs
		FROM events WHERE trace_pk = ? AND category = 'alert' AND signal = 'signal'
		ORDER BY id LIMIT 32`, c.traceID)
	if err != nil {
		return err
	}
	for _, row := range edrAlerts {
		name := row.string("event")
		if name == "" {
			continue
		}
		provider := firstNonEmpty(row.string("provider"), "edr")
		alert, _ := row.json("attrs")["alert"].(map[string]any)
		details, _ := alert["details"].(map[string]any)
		if finding := c.addSignal(row.string("severity"), analyzerRule(provider, name), name,
			edrAlertDetail(provider, name, row, details), "signal"); finding != nil {
			finding.Source = "litterbox"
			finding.SeveritySource = "analyzer"
		}
	}
	return nil
}

func edrAlertDetail(provider, name string, row telemetryRow, details map[string]any) string {
	detail := provider + " reported " + name
	risk := int64(0)
	if value, ok := numberValue(details["risk_score"]); ok {
		risk = elasticRiskScore(value)
	}
	if risk > 0 {
		detail += fmt.Sprintf(" risk=%d", risk)
	}
	if code := stringField(details, "event_code"); code != "" {
		detail += " code=" + code
	}
	if pid := row.int("pid"); pid != 0 {
		detail += fmt.Sprintf(" pid=%d", pid)
	}
	if process := row.string("process"); process != "" {
		detail += " process=" + process
	}
	if path := row.string("path"); path != "" {
		detail += " file=" + path
	}
	if command := row.string("command"); command != "" {
		detail += " cmd=" + command
	}
	if file, ok := details["file"].(map[string]any); ok {
		if sha := stringField(file, "sha256"); sha != "" {
			detail += " sha256=" + sha
		}
	}
	return detail
}

// collectUnattributedETW keeps ETW-TI memory operations that the capture could
// not attribute to the payload. They are not findings about a confirmed payload
// action, but they are too specific to discard as ambient noise. Keep them as
// low-severity unattributed evidence so the loop can inspect the
// protection/size sequence.
func (c *telemetryFindingsCollector) collectUnattributedETW() error {
	etwti, err := c.db.rows(c.ctx, `SELECT event, operation, protection, pid, count(*) AS n,
		max(size) AS max_size
		FROM events WHERE trace_pk = ? AND provider LIKE 'Microsoft-Windows-Threat-Intelligence%'
		AND category = 'memory' AND signal = 'unattributed'
		GROUP BY event, operation, protection, pid
		ORDER BY max_size DESC LIMIT 5`, c.traceID)
	if err != nil {
		return err
	}
	for _, row := range etwti {
		event := row.string("event")
		operation := row.string("operation")
		protection := row.string("protection")
		pid := row.int("pid")
		indicator := firstNonEmpty(event, operation)
		if operation != "" && !strings.EqualFold(operation, event) {
			indicator += " " + operation
		}
		if protection != "" {
			indicator += " " + protection
		}
		indicator += fmt.Sprintf(" pid %d", pid)
		detail := fmt.Sprintf("ETW-TI observed %s %s on %d region(s), largest %d bytes, pid %d; the capture has no payload PEB, so payload attribution is unavailable",
			firstNonEmpty(operation, event), protection, row.int("n"), row.int("max_size"), pid)
		c.addSignal("low", "telemetry/unattributed-etwti", indicator, detail, "unattributed")
	}
	return nil
}

// collectUnattributedProcesses keeps process creation that cannot be attributed
// to the payload as low-severity evidence so an unknown creator is still visible.
func (c *telemetryFindingsCollector) collectUnattributedProcesses() error {
	unattributedProcesses, err := c.db.rows(c.ctx, `SELECT pid, image, command, count(*) AS n
		FROM events WHERE trace_pk = ? AND category = 'process' AND operation = 'create'
		AND signal = 'unattributed'
		GROUP BY pid, image, command ORDER BY n DESC LIMIT 5`, c.traceID)
	if err != nil {
		return err
	}
	for _, row := range unattributedProcesses {
		pid := row.int("pid")
		image := row.string("image")
		command := row.string("command")
		// The query groups by (pid, image, command). Include a digest of the
		// full group in the indicator so addSignal's rule|indicator dedupe does
		// not collapse two different images or command lines for the same PID.
		group := sha256.Sum256([]byte(image + "\x00" + command))
		indicator := fmt.Sprintf("CreateProcessW pid %d", pid)
		if image != "" {
			indicator += " " + filepath.Base(strings.ReplaceAll(image, `\`, "/"))
		}
		indicator += " " + hex.EncodeToString(group[:4])
		detail := fmt.Sprintf("ETW observed process %d created from %s; the capture has no payload PEB, so payload attribution is unavailable",
			pid, firstNonEmpty(image, "an unknown image"))
		if command != "" {
			detail += ": " + command
		}
		c.addSignal("low", "telemetry/unattributed-process", indicator, detail, "unattributed")
	}
	return nil
}

// collectChildProcesses reports child process creation and its image path.
func (c *telemetryFindingsCollector) collectChildProcesses() error {
	processes, err := c.db.rows(c.ctx, `SELECT event, pid, image, command, payload_role FROM events
		WHERE trace_pk = ? AND category = 'process' AND operation = 'create'
		AND payload_role IN ('payload', 'payload-child') ORDER BY id LIMIT 20`, c.traceID)
	if err != nil {
		return err
	}
	seenProcess := map[string]struct{}{}
	for _, row := range processes {
		child := row.int("pid")
		if child == c.payloadPID {
			continue
		}
		image := row.string("image")
		key := fmt.Sprintf("%d|%s", child, image)
		if _, ok := seenProcess[key]; ok {
			continue
		}
		seenProcess[key] = struct{}{}
		severity := "medium"
		detail := fmt.Sprintf("payload created process %d from %s", child, firstNonEmpty(image, "an unknown image"))
		if command := row.string("command"); command != "" {
			detail += ": " + command
		}
		indicator := "CreateProcessW"
		if c.platform == platformLinux {
			indicator = "execve"
		}
		c.add(severity, "telemetry/child-process", indicator, detail)
	}
	return nil
}

// collectFiles reports file activity outside Windows directories.
func (c *telemetryFindingsCollector) collectFiles() error {
	files, err := c.db.rows(c.ctx, `SELECT event, operation, path FROM events
		WHERE trace_pk = ? AND category = 'file' AND path <> '' AND signal = 'signal'
		AND payload_role IN ('payload', 'payload-child')
		ORDER BY id LIMIT 500`, c.traceID)
	if err != nil {
		return err
	}
	seenFiles := map[string]struct{}{}
	for _, row := range files {
		path := row.string("path")
		if isSystemImage(path) {
			continue
		}
		key := strings.ToLower(path)
		if _, ok := seenFiles[key]; ok {
			continue
		}
		seenFiles[key] = struct{}{}
		operation := row.string("operation")
		indicator := "CreateFileW"
		switch operation {
		case "write":
			indicator = "WriteFile"
		case "delete":
			indicator = "DeleteFileW"
		case "rename":
			indicator = "MoveFileExW"
		}
		if c.platform == platformLinux {
			switch operation {
			case "write", "delete", "rename":
			default:
				continue
			}
			indicator = operation
		}
		c.add("medium", "telemetry/file-write", indicator,
			fmt.Sprintf("payload performed %s on %s", row.string("event"), path))
		if len(seenFiles) >= 5 {
			break
		}
	}
	return nil
}

// collectImages reports images and modules loaded outside the system directories.
func (c *telemetryFindingsCollector) collectImages() error {
	images, err := c.db.rows(c.ctx, `SELECT event, category, image, payload_role, stack FROM events
		WHERE trace_pk = ? AND category IN ('image', 'module') AND image <> ''
		AND signal = 'signal' AND payload_role IN ('payload', 'payload-child')
		ORDER BY id LIMIT 200`, c.traceID)
	if err != nil {
		return err
	}
	// RedEdr's loaded_dll inventory reports bare module names while kernel
	// image events carry the resolved path. Resolve an inventory name through
	// this trace's system paths first: a System32 DLL must not read as a
	// user-writable load just because its inventory entry has no directory.
	systemModules, err := c.db.systemModuleBasenames(c.ctx, c.traceID)
	if err != nil {
		return err
	}
	origName, md5Prefix := payloadInfoHints(c.meta)
	seenImages := map[string]struct{}{}
	signalImages := 0
	for _, row := range images {
		image := row.string("image")
		if sameWindowsPath(image, c.payloadImage) || isSystemImage(image) {
			continue
		}
		base := filepath.Base(strings.ReplaceAll(image, `\`, "/"))
		baseLow := strings.ToLower(base)
		if baseLow == "dll_runner.exe" || baseLow == "whiskers.exe" {
			continue
		}
		if origName != "" {
			if baseLow == origName || (md5Prefix != "" && baseLow == md5Prefix+"_"+origName) {
				continue
			}
		}
		if !strings.ContainsAny(image, `\/`) {
			if _, ok := systemModules[moduleBaseName(image)]; ok {
				continue
			}
		}
		if _, ok := seenImages[strings.ToLower(image)]; ok {
			continue
		}
		seenImages[strings.ToLower(image)] = struct{}{}
		rule := "telemetry/user-image"
		if row.string("category") == "module" {
			rule = "telemetry/user-module"
		}
		severity := "medium"
		signal := "signal"
		detail := "payload loaded an image from a user-writable path: " + image
		if !strings.ContainsAny(image, `\/`) {
			detail = fmt.Sprintf("payload loaded module %s by bare name (%s); no system-path image was recorded for it",
				base, firstNonEmpty(row.string("event"), "module inventory"))
		}
		if isAmbientImage(image, row.string("payload_role"), row.string("stack")) {
			severity = "info"
			signal = "noise"
			detail = "sandbox or system image loaded into the payload process: " + image
		}
		c.addSignal(severity, rule, base, detail, signal)
		if signal == "signal" {
			signalImages++
		}
		if signalImages >= 5 {
			break
		}
	}
	return nil
}

// collectAudits reports audit API calls initiated by the payload. A target PID
// different from the caller is remote process access; high desired-access masks
// are also notable.
func (c *telemetryFindingsCollector) collectAudits() error {
	audits, err := c.db.rows(c.ctx, `SELECT event, event_id, pid, target_pid, target_tid, access, attrs
		FROM events WHERE trace_pk = ? AND category = 'audit' AND payload_role = 'payload'
		ORDER BY id LIMIT 100`, c.traceID)
	if err != nil {
		return err
	}
	seenAudit := map[string]struct{}{}
	for _, row := range audits {
		target := row.int("target_pid")
		targetThread := row.int("target_tid")
		access := row.int("access")
		caller := row.int("pid")
		eventID := row.int("event_id")
		remote := target != 0 && caller != 0 && target != caller
		switch eventID {
		case 3:
			if _, ok := seenAudit["symlink"]; !ok {
				seenAudit["symlink"] = struct{}{}
				c.add("medium", "telemetry/symlink", "CreateSymbolicLink",
					fmt.Sprintf("audit-visible symbolic link creation by payload (event=%s)", row.string("event")))
			}
		case 4:
			sev := "medium"
			key := "setcontext-local"
			if remote || target == 0 {
				sev = "high"
				key = "setcontext-remote"
			}
			if _, ok := seenAudit[key]; !ok {
				seenAudit[key] = struct{}{}
				c.add(sev, "telemetry/thread-context", "SetContextThread",
					fmt.Sprintf("audit-visible thread context change: caller=%d target_pid=%d target_tid=%d",
						caller, target, targetThread))
			}
		case 6:
			sev := "low"
			key := "openthread-local"
			if remote {
				sev = "medium"
				key = "openthread-remote"
			}
			if _, ok := seenAudit[key]; !ok {
				seenAudit[key] = struct{}{}
				c.add(sev, "telemetry/thread-access", "OpenThread",
					fmt.Sprintf("audit-visible thread handle: caller=%d target_pid=%d access=0x%x",
						caller, target, access))
			}
		case 5:
			// PROCESS_VM_WRITE (0x20) | PROCESS_VM_OPERATION (0x08) |
			// PROCESS_CREATE_THREAD (0x02) | PROCESS_ALL_ACCESS (0x1F0FFF).
			risky := access != 0 && ((access&0x1F0FFF) == 0x1F0FFF || (access&0x002A) != 0)
			if !remote {
				continue
			}
			key := "openprocess-query"
			if risky {
				key = "openprocess-risky"
			}
			if _, ok := seenAudit[key]; ok {
				continue
			}
			seenAudit[key] = struct{}{}
			if risky {
				c.add("high", "telemetry/process-access", "OpenProcess",
					fmt.Sprintf("audit-visible process handle: caller=%d target=%d access=0x%x event=%s",
						caller, target, access, row.string("event")))
			} else {
				c.add("low", "telemetry/process-query", "OpenProcess",
					fmt.Sprintf("audit-visible process query handle: caller=%d target=%d access=0x%x event=%s",
						caller, target, access, row.string("event")))
			}
		default:
			key := fmt.Sprintf("audit-%d", eventID)
			if _, ok := seenAudit[key]; ok {
				continue
			}
			seenAudit[key] = struct{}{}
			c.add("low", "telemetry/audit", "AuditAPI",
				fmt.Sprintf("payload invoked an audited API: event_id=%d target_pid=%d event=%s",
					eventID, target, row.string("event")))
		}
	}
	return nil
}

// collectNetwork reports outbound network activity, one finding per unique
// payload flow. Ambient Defender traffic is excluded by payload_role.
func (c *telemetryFindingsCollector) collectNetwork() error {
	network, err := c.db.rows(c.ctx, `SELECT event, proto, src_addr, src_port, dst_addr, dst_port, bytes
		FROM events WHERE trace_pk = ? AND category = 'network' AND signal = 'signal'
		AND provider <> 'falco'
		AND payload_role IN ('payload', 'payload-child') ORDER BY id LIMIT 200`, c.traceID)
	if err != nil {
		return err
	}
	seenNetwork := map[string]struct{}{}
	for _, row := range network {
		local := displayEndpoint(firstNonEmpty(row.string("src_addr"), "?"), row.int("src_port"))
		remote := displayEndpoint(firstNonEmpty(row.string("dst_addr"), "?"), row.int("dst_port"))
		proto := row.string("proto")
		key := proto + "|" + local + "->" + remote
		if _, ok := seenNetwork[key]; ok {
			continue
		}
		seenNetwork[key] = struct{}{}
		detail := fmt.Sprintf("payload network %s %s using %s", firstNonEmpty(proto, "flow"), key, row.string("event"))
		if bytes := row.int("bytes"); bytes > 0 {
			detail += fmt.Sprintf(" bytes=%d", bytes)
		}
		c.add("medium", "telemetry/network", "connect", detail)
		if len(seenNetwork) >= 5 {
			break
		}
	}
	return nil
}

type telemetryMemoryGroup struct {
	event, operation string
	actor, target    int64
	image            string
	count            int
	size, bytes      int64
	protection       string
	status, stack    string
}

// collectMemory reports ETW-TI memory operations. Grouping by
// caller/target/operation keeps a READVM flood from producing hundreds of
// identical findings.
func (c *telemetryFindingsCollector) collectMemory() error {
	memory, err := c.db.rows(c.ctx, `SELECT event, operation, pid, target_pid, target_image, size,
		protection, bytes, status, stack FROM events
		WHERE trace_pk = ? AND category = 'memory'
		AND provider LIKE 'Microsoft-Windows-Threat-Intelligence%'
		AND payload_role IN ('payload', 'payload-child') ORDER BY id LIMIT 2000`, c.traceID)
	if err != nil {
		return err
	}
	groups, order := telemetryGroupMemoryEvents(memory)
	seenMemory := map[string]struct{}{}
	for _, key := range order {
		group := groups[key]
		cross := group.target != 0 && group.target != group.actor
		severity, rule, indicator := "low", "telemetry/memory", "VirtualAlloc"
		switch group.operation {
		case "write":
			if cross {
				severity, rule, indicator = "high", "telemetry/cross-process-write", "WriteProcessMemory"
			} else {
				severity, rule, indicator = "low", "telemetry/self-write", "NtWriteVirtualMemory"
			}
		case "protect":
			if cross {
				severity, rule, indicator = "high", "telemetry/cross-process-protect", "VirtualProtectEx"
			} else {
				severity, rule, indicator = "low", "telemetry/self-protect", "VirtualProtect"
			}
		case "suspend":
			if cross {
				severity, rule, indicator = "high", "telemetry/thread-suspend", "SuspendThread"
			} else {
				severity, rule, indicator = "low", "telemetry/self-suspend", "SuspendThread"
			}
		case "allocate":
			if cross {
				severity, rule, indicator = "medium", "telemetry/cross-process-alloc", "VirtualAllocEx"
			} else {
				severity, rule, indicator = "low", "telemetry/self-alloc", "VirtualAlloc"
			}
		case "read":
			severity, rule, indicator = "low", "telemetry/readvm", "ReadProcessMemory"
		case "map":
			if cross {
				severity, rule, indicator = "medium", "telemetry/cross-process-map", "MapViewOfFile"
			} else {
				severity, rule, indicator = "low", "telemetry/map-view", "MapViewOfFile"
			}
		}
		dedupe := rule + "|" + indicator + "|" + strconv.FormatInt(group.target, 10)
		if _, ok := seenMemory[dedupe]; ok {
			continue
		}
		seenMemory[dedupe] = struct{}{}
		detail := fmt.Sprintf("ETW-TI %s caller=%d target=%d", group.operation, group.actor, group.target)
		if group.image != "" {
			detail += " (" + group.image + ")"
		}
		if group.count > 1 {
			detail += fmt.Sprintf(" count=%d", group.count)
		}
		if group.size > 0 {
			detail += fmt.Sprintf(" size=%d", group.size)
		}
		if group.protection != "" {
			detail += " protection=" + group.protection
		}
		if group.bytes > 0 {
			detail += fmt.Sprintf(" bytes=%d", group.bytes)
		}
		if group.status != "" {
			detail += " status=" + group.status
		}
		if group.stack != "" {
			detail += " stack=" + group.stack
		}
		c.add(severity, rule, indicator, detail)
		if len(seenMemory) >= 8 {
			break
		}
	}
	return nil
}

func telemetryGroupMemoryEvents(memory []telemetryRow) (map[string]*telemetryMemoryGroup, []string) {
	groups := map[string]*telemetryMemoryGroup{}
	var order []string
	for _, row := range memory {
		key := fmt.Sprintf("%s|%d", row.string("operation"), row.int("target_pid"))
		group := groups[key]
		if group == nil {
			group = &telemetryMemoryGroup{
				event: row.string("event"), operation: row.string("operation"),
				actor: row.int("pid"), target: row.int("target_pid"),
				image: row.string("target_image"), protection: row.string("protection"),
				status: row.string("status"), stack: row.string("stack"),
			}
			groups[key] = group
			order = append(order, key)
		}
		group.count++
		if size := row.int("size"); size > group.size {
			group.size = size
		}
		if bytes := row.int("bytes"); bytes > group.bytes {
			group.bytes = bytes
			group.stack = firstNonEmpty(row.string("stack"), group.stack)
		}
		if protection := row.string("protection"); protection != "" {
			group.protection = protection
		}
	}
	return groups, order
}

// collectHooks reports ntdll hooks observed by RedEdrDll. The hooked API name
// is directly mappable to the loader source that calls it.
func (c *telemetryFindingsCollector) collectHooks() error {
	hooks, err := c.db.rows(c.ctx, `SELECT event, pid, tid, address, size, protection, status
		FROM events WHERE trace_pk = ? AND category = 'hook' AND signal = 'signal'
		AND payload_role IN ('payload', 'payload-child') ORDER BY id LIMIT 200`, c.traceID)
	if err != nil {
		return err
	}
	seenHooks := map[string]struct{}{}
	for _, row := range hooks {
		api := row.string("event")
		if api == "" {
			continue
		}
		if _, ok := seenHooks[api]; ok {
			continue
		}
		seenHooks[api] = struct{}{}
		severity := "medium"
		lower := strings.ToLower(api)
		for _, sensitive := range []string{"write", "protect", "allocate", "map", "createthread", "queueuserapc", "setcontext"} {
			if strings.Contains(lower, sensitive) {
				severity = "high"
				break
			}
		}
		detail := fmt.Sprintf("ntdll hook observed %s pid=%d tid=%d addr=0x%x size=%d",
			api, row.int("pid"), row.int("tid"), row.int("address"), row.int("size"))
		if protection := row.string("protection"); protection != "" {
			detail += " protect=" + protection
		}
		if status := row.string("status"); status != "" {
			detail += " status=" + status
		}
		c.add(severity, "telemetry/hook", api, detail)
		if len(seenHooks) >= 6 {
			break
		}
	}
	return nil
}

// collectRemoteThreads reports thread creation in a process other than the
// caller, a remote-thread indicator. RedEdr exports Kernel-Process thread
// events as type=etw, so the category/operation pair is the stable filter;
// type=kernel would miss every observed remote thread.
func (c *telemetryFindingsCollector) collectRemoteThreads() error {
	if c.payloadPID == 0 {
		return nil
	}
	threads, err := c.db.rows(c.ctx, `SELECT pid, actor_pid, target_tid, tid, stack FROM events
		WHERE trace_pk = ? AND category = 'thread' AND operation = 'start'
		AND actor_pid = ? AND pid <> ? ORDER BY id LIMIT 20`, c.traceID, c.payloadPID, c.payloadPID)
	if err != nil {
		return err
	}
	if len(threads) == 0 {
		return nil
	}
	row := threads[0]
	tid := row.int("target_tid")
	if tid == 0 {
		tid = row.int("tid")
	}
	c.add("medium", "telemetry/remote-thread", "CreateRemoteThread",
		fmt.Sprintf("ETW observed thread creation in remote process %d (tid=%d) stack=%s",
			row.int("pid"), tid, row.string("stack")))
	return nil
}

// collectAntiAnalysis reports a debugged or protected target: not a detection
// by itself, but it changes what the sandbox can observe.
func (c *telemetryFindingsCollector) collectAntiAnalysis() error {
	if c.payloadPID == 0 {
		return nil
	}
	queries, err := c.db.rows(c.ctx, `SELECT attrs FROM events
		WHERE trace_pk = ? AND type = 'process_query' AND event = 'peb' LIMIT 1`, c.traceID)
	if err == nil && len(queries) == 1 {
		attrs := queries[0].json("attrs")
		for _, key := range []string{"is_debugged", "is_protected_process", "is_protected_process_light"} {
			if v, ok := attrs[key].(json.Number); ok && v.String() != "0" {
				c.add("info", "telemetry/debugged", key,
					"the payload observed its own anti-analysis state: "+key+" is set")
				break
			}
		}
	}
	return nil
}

// collectAttribution records missing payload attribution and missing telemetry
// sources from the trace metadata.
func (c *telemetryFindingsCollector) collectAttribution() error {
	if metaString(c.meta, "attribution") == "unknown" {
		c.add("low", "telemetry/attribution", "payload identity",
			"the capture has no payload PEB; events are stored but cannot be attributed to the sample")
	}
	if coverage, ok := c.meta["coverage"].(map[string]any); ok {
		if missing, ok := coverage["missing"].([]any); ok && len(missing) > 0 {
			names := make([]string, 0, len(missing))
			for _, item := range missing {
				if text, ok := item.(string); ok {
					names = append(names, text)
				}
			}
			if len(names) > 0 {
				c.add("medium", "telemetry/coverage", "missing telemetry",
					"expected telemetry sources produced no events: "+strings.Join(names, ", "))
			}
		}
	}
	return nil
}

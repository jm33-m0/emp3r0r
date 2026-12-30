package telemetry

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/pathutil"
)

// processInfo is the best-known identity of one PID in a trace. It is built
// from PEB queries, process-start events, kernel callbacks, and Defender
// behavior events before event roles are assigned.
type processInfo struct {
	PID      int64
	Parent   int64
	Image    string
	Command  string
	Children map[int64]bool
}

// prepareTelemetry turns the parsed event stream into the attribution model the
// database and the loop consume: payload identity, process images, role, signal,
// and source coverage.
func prepareTelemetry(parsed *parsedTelemetry) {
	if parsed.Meta == nil {
		parsed.Meta = map[string]any{}
	}
	parsed.Events = dedupeTelemetryEvents(parsed.Events)
	if parsed.PayloadPID != 0 {
		if parsed.Attribution == "" {
			parsed.Attribution = "container"
		}
	} else if parsed.Platform == platformLinux || strings.EqualFold(parsed.Source, "penguinbox") {
		parsed.PayloadPID, parsed.PayloadImage = penguinBoxPayloadIdentity(parsed.Events, 0)
		if parsed.PayloadPID != 0 {
			parsed.Attribution = "container"
		} else {
			parsed.Attribution = "unknown"
		}
	} else {
		parsed.PayloadPID, parsed.PayloadImage, parsed.Attribution = identifyPayload(parsed.Events, parsed.Source, parsed.Meta)
	}
	processes, children := buildProcessMap(parsed.Events)
	for i := range parsed.Events {
		event := &parsed.Events[i]
		if event.Process == "" {
			event.Process = processes[event.PID].Image
		}
		if event.TargetImage == "" && event.TargetPID != 0 {
			event.TargetImage = processes[event.TargetPID].Image
		}
	}
	for i := range parsed.Events {
		classifyTelemetryEvent(&parsed.Events[i], parsed.PayloadPID, parsed.PayloadImage, children, processes)
	}
	presetCoverage := parsed.Coverage
	parsed.Coverage = buildTelemetryCoverage(parsed.Events, parsed.Meta)
	mergeTelemetryCoverage(&parsed.Coverage, presetCoverage)
	parsed.First = time.Time{}
	parsed.Last = time.Time{}
	for _, event := range parsed.Events {
		if event.TS.IsZero() {
			continue
		}
		if parsed.First.IsZero() || event.TS.Before(parsed.First) {
			parsed.First = event.TS
		}
		if event.TS.After(parsed.Last) {
			parsed.Last = event.TS
		}
	}
}

func dedupeTelemetryEvents(events []telemetryEvent) []telemetryEvent {
	seen := make(map[string]int, len(events))
	out := make([]telemetryEvent, 0, len(events))
	for _, event := range events {
		if event.EventKey == "" {
			event.EventKey = telemetryObjectKey(event.Attrs, "")
		}
		if index, ok := seen[event.EventKey]; ok {
			if telemetryEventWeight(event) > telemetryEventWeight(out[index]) {
				out[index] = event
			}
			continue
		}
		seen[event.EventKey] = len(out)
		out = append(out, event)
	}
	return out
}

func telemetryEventWeight(event telemetryEvent) int {
	weight := 0
	for _, value := range []string{
		event.Event, event.Provider, event.Process, event.Path, event.Image,
		event.TargetImage, event.Protection, event.Status, event.Stack, event.Command,
	} {
		if value != "" {
			weight++
		}
	}
	if event.PID != 0 {
		weight++
	}
	if event.ActorPID != 0 {
		weight++
	}
	return weight
}

// identifyPayload finds the detonated process from its PEB query. For DLL
// payloads launched via a host process (dll_runner.exe, rundll32.exe,
// regsvr32.exe, Whiskers.exe --load-dll), it falls back to matching the host
// PEB command line against the uploaded payload, then to dynamic
// analysis_metadata.root_pid. There is no fallback to an arbitrary PID.
func identifyPayload(events []telemetryEvent, source string, meta map[string]any) (int64, string, string) {
	type candidate struct {
		pid   int64
		image string
		order int
		hits  int
	}
	pickBest := func(candidates []candidate) (int64, string, bool) {
		if len(candidates) == 0 {
			return 0, "", false
		}
		for index := range candidates {
			for _, event := range events {
				if event.PID == candidates[index].pid || event.ActorPID == candidates[index].pid ||
					event.TargetPID == candidates[index].pid {
					candidates[index].hits++
				}
			}
		}
		sort.SliceStable(candidates, func(i, j int) bool {
			if candidates[i].hits == candidates[j].hits {
				return candidates[i].order < candidates[j].order
			}
			return candidates[i].hits > candidates[j].hits
		})
		return candidates[0].pid, candidates[0].image, true
	}

	var candidates []candidate
	seen := map[int64]int{}
	for index, event := range events {
		if !isPEBEvent(event) {
			continue
		}
		image := strings.TrimSpace(event.Image)
		if image == "" || isSystemImage(image) || looksLikeScanner(image) {
			continue
		}
		if position, ok := seen[event.PID]; ok {
			if candidates[position].image == "" {
				candidates[position].image = image
			}
			continue
		}
		seen[event.PID] = len(candidates)
		candidates = append(candidates, candidate{pid: event.PID, image: image, order: index})
	}
	if pid, image, ok := pickBest(candidates); ok {
		return pid, image, "peb"
	}

	// Pass 2: DLL host-runner PEB fallback (rundll32.exe, regsvr32.exe,
	// dll_runner.exe, whiskers.exe) when its command line references the
	// uploaded payload.
	origName, md5Prefix := payloadInfoHints(meta)
	var hostCandidates []candidate
	hostSeen := map[int64]int{}
	for index, event := range events {
		if !isPEBEvent(event) || event.PID == 0 {
			continue
		}
		image := strings.TrimSpace(event.Image)
		if !isDLLHostImage(image) {
			continue
		}
		if !commandReferencesPayload(event.Command, origName, md5Prefix) {
			continue
		}
		if position, ok := hostSeen[event.PID]; ok {
			if hostCandidates[position].image == "" {
				hostCandidates[position].image = image
			}
			continue
		}
		hostSeen[event.PID] = len(hostCandidates)
		hostCandidates = append(hostCandidates, candidate{pid: event.PID, image: image, order: index})
	}
	if pid, image, ok := pickBest(hostCandidates); ok {
		return pid, image, "peb-host"
	}

	// Pass 3: analysis_metadata.root_pid fallback from LitterBox dynamic JSON.
	if rootPID := metadataRootPID(events); rootPID > 0 {
		processes, _ := buildProcessMap(events)
		image := processes[rootPID].Image
		if image == "" {
			for _, event := range events {
				if event.PID == rootPID && event.Process != "" {
					image = event.Process
					break
				}
			}
		}
		return rootPID, image, "metadata-root-pid"
	}

	if strings.EqualFold(source, "defender_observer") {
		counts := map[int64]int{}
		images := map[int64]string{}
		order := map[int64]int{}
		for index, event := range events {
			if event.PID == 0 || looksLikeScanner(event.Process) {
				continue
			}
			counts[event.PID]++
			if _, ok := order[event.PID]; !ok {
				order[event.PID] = index
			}
			if images[event.PID] == "" && event.Process != "" {
				images[event.PID] = event.Process
			}
		}
		var best int64
		for pid := range counts {
			if best == 0 || counts[pid] > counts[best] ||
				(counts[pid] == counts[best] && order[pid] < order[best]) {
				best = pid
			}
		}
		if best != 0 {
			return best, images[best], "observer"
		}
	}
	return 0, "", "unknown"
}

func payloadInfoHints(meta map[string]any) (origName, md5Prefix string) {
	if meta == nil {
		return "", ""
	}
	info, _ := meta["info"].(map[string]any)
	if info == nil {
		return "", ""
	}
	origName = strings.ToLower(strings.TrimSpace(jsonString(info["original_name"])))
	md5Prefix = strings.ToLower(strings.TrimSpace(jsonString(info["md5"])))
	return origName, md5Prefix
}

func isDLLHostImage(image string) bool {
	base := strings.ToLower(strings.TrimSpace(image))
	if idx := strings.LastIndexAny(base, `\/`); idx >= 0 {
		base = base[idx+1:]
	}
	switch base {
	case "rundll32.exe", "regsvr32.exe", "dll_runner.exe", "whiskers.exe":
		return true
	default:
		return false
	}
}

func commandReferencesPayload(command, origName, md5Prefix string) bool {
	cmd := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(command), "/", `\`))
	if cmd == "" {
		return false
	}
	if origName != "" && strings.Contains(cmd, origName) {
		return true
	}
	if md5Prefix != "" && strings.Contains(cmd, md5Prefix) {
		return true
	}
	if strings.Contains(cmd, `\uploads\`) {
		return true
	}
	if origName != "" || md5Prefix != "" {
		return false
	}
	// Fallback only when no payload metadata is available: require a qualified
	// .dll path (with a directory separator) outside Windows system directories
	// so bare ambient commands like "rundll32.exe shell32.dll,Control_RunDLL"
	// are not attributed as the payload.
	for _, token := range strings.FieldsFunc(cmd, func(r rune) bool {
		return r == ' ' || r == '\t' || r == ',' || r == '"' || r == '\''
	}) {
		if !strings.Contains(token, ".dll") || !strings.Contains(token, `\`) {
			continue
		}
		if strings.Contains(token, `\windows\system32\`) ||
			strings.Contains(token, `\windows\syswow64\`) ||
			strings.Contains(token, `\windows\winsxs\`) {
			continue
		}
		return true
	}
	return false
}

func metadataRootPID(events []telemetryEvent) int64 {
	for _, event := range events {
		if event.Category != "analysis" || !strings.EqualFold(strings.TrimSpace(event.Event), "dynamic/analysis_metadata") {
			continue
		}
		var attrs map[string]any
		dec := json.NewDecoder(strings.NewReader(event.Attrs))
		dec.UseNumber()
		if dec.Decode(&attrs) != nil {
			continue
		}
		if pid := firstInt(attrs, "root_pid"); pid > 0 {
			return pid
		}
	}
	return 0
}

func isPEBEvent(event telemetryEvent) bool {
	if !strings.EqualFold(event.Type, "process_query") && !strings.EqualFold(event.Type, "proces_query") {
		return false
	}
	return strings.EqualFold(event.Event, "peb") || strings.EqualFold(event.Operation, "peb")
}

// buildProcessMap resolves PID to image for event details and target images.
func buildProcessMap(events []telemetryEvent) (map[int64]processInfo, map[int64]bool) {
	processes := map[int64]processInfo{}
	children := map[int64]bool{}
	update := func(pid, parent int64, image, command string) {
		if pid == 0 {
			return
		}
		info := processes[pid]
		info.PID = pid
		if parent != 0 {
			info.Parent = parent
		}
		if image != "" {
			info.Image = image
		}
		if command != "" {
			info.Command = command
		}
		processes[pid] = info
	}
	for _, event := range events {
		switch {
		case isPEBEvent(event):
			update(event.PID, event.ParentPID, event.Image, event.Command)
		case event.Category == "process" && event.Operation == "create":
			update(event.PID, event.ActorPID, event.Image, event.Command)
			if event.ActorPID != 0 && event.PID != 0 {
				children[event.PID] = true
				parent := processes[event.ActorPID]
				if parent.Children == nil {
					parent.Children = map[int64]bool{}
				}
				parent.Children[event.PID] = true
				processes[event.ActorPID] = parent
			}
		case event.Type == "kernel" && event.Image != "":
			update(event.PID, event.ParentPID, event.Image, event.Command)
		case event.Category == "defender" && event.Operation == "create":
			update(event.PID, event.ParentPID, event.Image, event.Command)
		}
	}
	return processes, children
}

func classifyTelemetryEvent(event *telemetryEvent, payloadPID int64, payloadImage string, children map[int64]bool, processes map[int64]processInfo) {
	if event.ActorPID == 0 {
		event.ActorPID = event.PID
	}
	if event.Process == "" {
		event.Process = processes[event.PID].Image
	}
	if event.TargetImage == "" && event.TargetPID != 0 {
		event.TargetImage = processes[event.TargetPID].Image
	}
	if event.Signal == "" {
		event.Signal = "signal"
	}
	if event.Role == "" {
		event.Role = telemetryRole(event, payloadPID, payloadImage, children)
	}
	event.Signal = telemetrySignal(event, payloadPID, payloadImage)
	switch {
	case event.Signal == "verdict":
		// A verdict is actionable even when it came from an ambient engine.
	case event.Role == "unknown" && event.Signal == "signal" && isUnattributedEvidence(event):
		// Attribution failed, but the operation itself is high-value. Keep it
		// visible as unattributed evidence instead of discarding it as noise.
		event.Signal = "unattributed"
	case event.Role == "ambient" || event.Role == "unknown":
		event.Signal = "noise"
	}
}

// isUnattributedEvidence reports whether an event with no payload attribution
// is still specific enough to surface. These are the operations a sandbox
// baseline or an ambient scanner is unlikely to perform continuously, so a
// payload that performs them is worth inspecting even without a payload PEB.
func isUnattributedEvidence(event *telemetryEvent) bool {
	switch event.Category {
	case "memory":
		switch event.Operation {
		case "write", "protect", "map", "alloc", "allocate":
			return true
		}
	case "process":
		return event.Operation == "create"
	}
	return false
}

func telemetryRole(event *telemetryEvent, payloadPID int64, payloadImage string, children map[int64]bool) string {
	if event.Category == "analysis" {
		return "payload"
	}
	if payloadPID == 0 {
		return "unknown"
	}
	subject := event.PID
	actor := event.ActorPID
	image := event.Process
	if image == "" && subject == payloadPID {
		image = payloadImage
	}
	if event.Category == "defender" {
		switch {
		case subject == payloadPID, sameWindowsPath(image, payloadImage):
			return "payload-scan"
		case actor == payloadPID:
			return "payload"
		default:
			return "ambient"
		}
	}
	switch {
	case actor == payloadPID:
		return "payload"
	case subject == payloadPID && (event.Category == "process" || event.Category == "falco"):
		return "payload"
	case subject == payloadPID:
		return "payload-target"
	case children[actor], children[subject]:
		return "payload-child"
	case event.TargetPID == payloadPID:
		return "payload-target"
	default:
		return "ambient"
	}
}

func telemetrySignal(event *telemetryEvent, payloadPID int64, payloadImage string) string {
	switch event.Category {
	case "defender":
		if event.Severity == "critical" || defenderThreatName(event.Event, map[string]any{"name": event.Event}) != "" {
			return "verdict"
		}
		return defenderEventSignal(event.Event)
	case "query":
		return "info"
	case "analysis":
		if event.Severity == "critical" || event.Severity == "high" || event.Severity == "medium" {
			return "signal"
		}
		return "info"
	case "alert":
		if event.Severity == "critical" || event.Severity == "high" || event.Severity == "medium" {
			return "signal"
		}
		return "info"
	case "image", "module":
		if event.Image == "" || isSystemImage(event.Image) || sameWindowsPath(event.Image, payloadImage) {
			return "baseline"
		}
		return "signal"
	case "process":
		if event.Operation == "create" {
			return "signal"
		}
		return "baseline"
	case "thread":
		return "baseline"
	case "memory":
		if event.Operation == "read" {
			return "info"
		}
		return "signal"
	case "audit":
		if event.Role == "payload" || event.Role == "payload-child" {
			return "signal"
		}
		return "scan"
	case "file":
		if event.Role != "payload" && event.Role != "payload-child" {
			return "noise"
		}
		if event.Path == "" || isSystemImage(event.Path) {
			return "baseline"
		}
		return "signal"
	case "network":
		if event.Role != "payload" && event.Role != "payload-child" {
			return "noise"
		}
		return "signal"
	case "hook":
		if event.Role != "payload" && event.Role != "payload-child" {
			return "noise"
		}
		return "signal"
	default:
		if payloadPID != 0 && event.Role == "payload" && event.Event != "" {
			return "signal"
		}
	}
	return "noise"
}

func defenderEventSignal(event string) string {
	lower := strings.ToLower(event)
	for _, noise := range []string{
		"bminternal", "bmetw", "cache ", "moac", "expensiveoperation",
		"processmonitorflags", "stream scan request", "bmnotificationhandlestart", "bmnotificationhandlestop",
	} {
		if strings.Contains(lower, noise) {
			return "noise"
		}
	}
	return "scan"
}

// mergeTelemetryCoverage keeps source-reported expectations and delivery
// counts that the generic event scan cannot infer, such as Tracee and Falco
// coverage from PenguinBox.
func mergeTelemetryCoverage(dst *TelemetryCoverage, src TelemetryCoverage) {
	if dst == nil {
		return
	}
	for _, name := range src.Delivered {
		if !containsFold(dst.Delivered, name) {
			dst.Delivered = append(dst.Delivered, name)
		}
	}
	for _, name := range src.Expected {
		if !containsFold(dst.Expected, name) {
			dst.Expected = append(dst.Expected, name)
		}
	}
	for _, name := range src.Missing {
		if !containsFold(dst.Missing, name) {
			dst.Missing = append(dst.Missing, name)
		}
	}
	if dst.Analyzers == nil && len(src.Analyzers) > 0 {
		dst.Analyzers = map[string]string{}
	}
	for name, status := range src.Analyzers {
		if _, ok := dst.Analyzers[name]; !ok {
			dst.Analyzers[name] = status
		}
	}
	sort.Strings(dst.Delivered)
	sort.Strings(dst.Expected)
	sort.Strings(dst.Missing)
}

func containsFold(values []string, want string) bool {
	for _, value := range values {
		if strings.EqualFold(value, want) {
			return true
		}
	}
	return false
}

func buildTelemetryCoverage(events []telemetryEvent, meta map[string]any) TelemetryCoverage {
	coverage := TelemetryCoverage{
		Providers:  map[string]int{},
		Categories: map[string]int{},
		Roles:      map[string]int{},
		Signals:    map[string]int{},
		Analyzers:  map[string]string{},
	}
	delivered := map[string]bool{}
	for _, event := range events {
		if event.Provider != "" {
			if provider := sanitizeLine(event.Provider); provider != "" {
				coverage.Providers[provider]++
			}
			if strings.Contains(event.Provider, "Microsoft-Windows-Kernel") ||
				strings.Contains(event.Provider, "Microsoft-Antimalware-Engine") ||
				strings.Contains(event.Provider, "Microsoft-Windows-Threat-Intelligence") {
				delivered["etw"] = true
			}
		}
		if strings.EqualFold(event.Provider, "Microsoft-Windows-Threat-Intelligence") ||
			strings.HasPrefix(strings.ToUpper(event.Event), "KERNEL_THREATINT_") {
			delivered["etwti"] = true
		}
		if strings.EqualFold(event.Type, "kernel") {
			delivered["kernel"] = true
		}
		if strings.EqualFold(event.Type, "dll") {
			delivered["hook"] = true
		}
		if strings.Contains(event.Provider, "Antimalware") {
			delivered["antimalware"] = true
		}
		if looksLikeScanner(event.Process) || looksLikeScanner(event.TargetImage) {
			delivered["defender_trace"] = true
		}
		coverage.Categories[event.Category]++
		coverage.Roles[event.Role]++
		coverage.Signals[event.Signal]++
		if event.Category == "analysis" {
			recordAnalyzerCoverage(&coverage, event)
		}
	}
	expected := map[string]bool{}
	for name, key := range map[string]string{
		"etw": "do_etw", "etwti": "do_etwti", "kernel": "do_kernel", "hook": "do_hook",
		"antimalware": "do_antimalwareengine", "defender_trace": "do_defendertrace",
	} {
		if metaBool(meta, key) {
			expected[name] = true
		}
	}
	coverage.Delivered = sortedKeys(delivered)
	coverage.Expected = sortedKeys(expected)
	for name := range expected {
		if !delivered[name] {
			coverage.Missing = append(coverage.Missing, name)
		}
	}
	sort.Strings(coverage.Missing)
	return sanitizeTelemetryCoverage(coverage)
}

// recordAnalyzerCoverage turns analyzer status and errors into a visible
// coverage gap. A failed scan is not evidence that the artifact is clean.
func recordAnalyzerCoverage(coverage *TelemetryCoverage, event telemetryEvent) {
	name := strings.TrimSpace(event.Event)
	if name == "" {
		return
	}
	var attrs map[string]any
	_ = json.Unmarshal([]byte(event.Attrs), &attrs)
	status := "ok"
	if value, ok := attrs["errors"]; ok && value != nil {
		switch typed := value.(type) {
		case []any:
			if len(typed) > 0 {
				status = "failed: " + clip(fmt.Sprintf("%v", typed), 160)
			}
		case map[string]any:
			if len(typed) > 0 {
				status = "failed: " + clip(fmt.Sprintf("%v", typed), 160)
			}
		default:
			text := strings.TrimSpace(fmt.Sprintf("%v", value))
			if text != "" && text != "<nil>" {
				status = "failed: " + clip(text, 160)
			}
		}
	}
	if value, ok := attrs["status"].(string); ok && strings.EqualFold(value, "failed") && status == "ok" {
		status = "failed"
	}
	if name == "dynamic/analysis_metadata" {
		if started, ok := attrs["analysis_started"].(bool); ok && !started {
			status = "not started"
		}
		if early, ok := attrs["early_termination"].(bool); ok && early {
			status = "early termination"
		}
	}
	coverage.Analyzers[name] = status
	if status != "ok" {
		coverage.Missing = append(coverage.Missing, name+": "+status)
	}
}

func metaBool(meta map[string]any, key string) bool {
	switch typed := meta[key].(type) {
	case bool:
		return typed
	case string:
		return strings.EqualFold(typed, "true") || typed == "1"
	case json.Number:
		return typed.String() != "0"
	case int64:
		return typed != 0
	case float64:
		return typed != 0
	}
	return false
}

func sortedKeys(values map[string]bool) []string {
	out := make([]string, 0, len(values))
	for key := range values {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

// normalizeTelemetryObject converts one RedEdr or DefenderObserver JSON object
// into one or more normalized events. One loaded_dll query expands into one
// event per DLL so every module the payload loaded is queryable.
func normalizeTelemetryObject(source string, object map[string]any) []telemetryEvent {
	if strings.EqualFold(strings.TrimSpace(jsonString(object["type"])), "defender_summary") {
		return []telemetryEvent{normalizeDefenderSummaryEvent(object)}
	}
	if strings.Contains(strings.ToLower(source), "defender") || isDefenderObserver(object) {
		return []telemetryEvent{normalizeDefenderObserverEvent(object)}
	}
	eventType := strings.ToLower(strings.TrimSpace(jsonString(object["type"])))
	switch eventType {
	case "meta":
		return nil
	case "process_query", "proces_query":
		return normalizeQueryEvents(object)
	case "kernel":
		return []telemetryEvent{normalizeKernelCallback(object)}
	case "dll":
		return []telemetryEvent{normalizeHookEvent(object)}
	}
	return []telemetryEvent{normalizeETWEvent(object)}
}

// normalizeDefenderSummaryEvent carries a real Defender verdict from the
// analyzer summary into the same event model as the raw ETW stream. Severity
// is critical so telemetrySignal keeps it after attribution, even when the
// capture has no payload PEB.
func normalizeDefenderSummaryEvent(object map[string]any) telemetryEvent {
	name := strings.TrimSpace(jsonString(object["event"]))
	if name == "" {
		name = "Defender threat"
	}
	return telemetryEvent{
		Type:      "defender",
		EventKey:  telemetryObjectKey(encodeObject(object), ""),
		Event:     name,
		Provider:  firstString(object, "provider"),
		Category:  "defender",
		Operation: "scan",
		Severity:  "critical",
		Signal:    "verdict",
		Path:      firstString(object, "scan_target"),
		Attrs:     encodeObject(object),
		TS:        telemetryTime(object),
	}
}

func normalizeQueryEvents(object map[string]any) []telemetryEvent {
	funcName := strings.ToLower(firstString(object, "func", "event"))
	base := telemetryEvent{
		Type:      "process_query",
		EventKey:  telemetryObjectKey(encodeObject(object), ""),
		PID:       firstInt(object, "pid"),
		TID:       firstInt(object, "tid"),
		ParentPID: firstInt(object, "parent_pid"),
		Category:  "query",
		Operation: funcName,
		Event:     funcName,
		Attrs:     encodeObject(object),
		TS:        telemetryTime(object),
	}
	if funcName == "loaded_dll" {
		dlls, _ := object["dlls"].([]any)
		if len(dlls) == 0 {
			base.Category = "module"
			base.Image = ""
			base.Signal = "noise"
			return []telemetryEvent{base}
		}
		out := make([]telemetryEvent, 0, len(dlls))
		for index, item := range dlls {
			dll, ok := item.(map[string]any)
			if !ok {
				continue
			}
			event := base
			event.EventKey = telemetryObjectKey(encodeObject(object), "dll:"+strconv.Itoa(index))
			event.Image = firstString(dll, "name", "path")
			event.Address = firstInt(dll, "addr", "base")
			event.Size = firstInt(dll, "size")
			event.Category = "module"
			out = append(out, event)
		}
		if len(out) == 0 {
			base.Category = "module"
			return []telemetryEvent{base}
		}
		return out
	}
	base.Image = firstString(object, "image_path")
	base.Command = firstString(object, "commandline")
	base.Attrs = encodeObject(object)
	return []telemetryEvent{base}
}

func normalizeKernelCallback(object map[string]any) telemetryEvent {
	funcName := strings.ToLower(strings.TrimSpace(jsonString(object["func"])))
	event := telemetryEvent{
		Type:      "kernel",
		EventKey:  telemetryObjectKey(encodeObject(object), ""),
		Event:     funcName,
		Operation: funcName,
		PID:       firstInt(object, "pid"),
		ActorPID:  firstInt(object, "krn_pid", "ppid"),
		ParentPID: firstInt(object, "ppid"),
		TID:       firstInt(object, "threadid"),
		Image:     firstString(object, "name", "image"),
		Category:  "other",
		Attrs:     encodeObject(object),
		TS:        telemetryTime(object),
	}
	switch {
	case strings.Contains(funcName, "process_create"):
		event.Category, event.Operation = "process", "create"
	case strings.Contains(funcName, "process_exit"), strings.Contains(funcName, "process_stop"):
		event.Category, event.Operation = "process", "exit"
	case strings.Contains(funcName, "thread_create"):
		event.Category, event.Operation = "thread", "start"
	case strings.Contains(funcName, "thread_exit"), strings.Contains(funcName, "thread_stop"):
		event.Category, event.Operation = "thread", "stop"
	case strings.Contains(funcName, "image_load"):
		event.Category, event.Operation = "image", "load"
	case strings.Contains(funcName, "image_unload"):
		event.Category, event.Operation = "image", "unload"
	}
	return event
}

func normalizeHookEvent(object map[string]any) telemetryEvent {
	funcName := strings.TrimSpace(jsonString(object["func"]))
	return telemetryEvent{
		Type:       "dll",
		EventKey:   telemetryObjectKey(encodeObject(object), ""),
		Event:      funcName,
		Operation:  funcName,
		PID:        firstInt(object, "pid"),
		TID:        firstInt(object, "tid"),
		Address:    firstInt(object, "addr", "addr_req"),
		Size:       firstInt(object, "size", "size_req"),
		Protection: jsonString(object["protect"]),
		Status:     jsonString(object["return"]),
		Category:   "hook",
		Attrs:      encodeObject(object),
		TS:         telemetryTime(object),
	}
}

var etwCategoryHandlers = map[string]func(*telemetryEvent, map[string]any, string){
	"process":  applyETWProcessEvent,
	"image":    applyETWImageEvent,
	"thread":   applyETWThreadEvent,
	"file":     applyETWFileEvent,
	"network":  applyETWNetworkEvent,
	"audit":    applyETWAuditEvent,
	"memory":   applyETWMemoryEvent,
	"defender": applyETWDefenderEvent,
}

func normalizeETWEvent(object map[string]any) telemetryEvent {
	eventName := strings.TrimSpace(jsonString(object["event"]))
	provider := jsonString(object["etw_provider_name"])
	eventType := strings.TrimSpace(jsonString(object["type"]))
	event := telemetryEvent{
		Type:       eventType,
		EventKey:   telemetryObjectKey(encodeObject(object), ""),
		Event:      eventName,
		Provider:   provider,
		EventID:    firstInt(object, "etw_event_id"),
		PID:        firstInt(object, "etw_pid", "processid", "pid"),
		TID:        firstInt(object, "etw_tid", "threadid"),
		ActorPID:   firstInt(object, "etw_pid", "pid"),
		Category:   redEdrCategoryV2(provider, eventName, eventType, object),
		Process:    firstString(object, "etw_process", "process_name"),
		Image:      firstString(object, "imagename", "imagepath"),
		Path:       firstString(object, "filename", "filepath"),
		Address:    firstInt(object, "imagebase", "image_base", "baseaddress", "addr"),
		Size:       firstInt(object, "imagesize", "regionsize", "size"),
		Protection: jsonString(object["protectionmask"]),
		Status:     firstString(object, "operationstatus", "returncode", "return", "exitcode"),
		Command:    firstString(object, "commandline"),
		Proto:      networkProto(eventName),
		SrcAddr:    attrString(object, "saddr"),
		SrcPort:    portValue(object, "sport"),
		DstAddr:    attrString(object, "daddr"),
		DstPort:    portValue(object, "dport"),
		Bytes:      firstInt(object, "bytescopied", "size"),
		Access:     firstInt(object, "desiredaccess", "accessmask"),
		TargetPID:  firstInt(object, "targetprocessid", "processid", "targetpid"),
		TargetTID:  firstInt(object, "targetthreadid", "targettid"),
		ParentPID:  firstInt(object, "parentprocessid", "parentpid"),
		Stack:      stackSummary(object),
		Attrs:      encodeObject(object),
	}
	if apply, ok := etwCategoryHandlers[event.Category]; ok {
		apply(&event, object, eventName)
	}
	if event.Path == "" && event.Category != "defender" {
		event.Path = firstString(object, "name")
	}
	if event.TS = telemetryTime(object); event.TS.IsZero() {
		event.TS = telemetryTimeKey(object, "createtime")
	}
	return event
}

func applyETWProcessEvent(event *telemetryEvent, object map[string]any, eventName string) {
	switch {
	case strings.HasPrefix(eventName, "ProcessStart"):
		event.Operation = "create"
		event.PID = firstInt(object, "processid", "pid")
		event.ActorPID = firstInt(object, "parentprocessid", "parentpid", "ppid")
		if event.ActorPID == 0 {
			event.ActorPID = firstInt(object, "etw_pid")
		}
		event.ParentPID = event.ActorPID
	case strings.HasPrefix(eventName, "ProcessStop"):
		event.Operation, event.PID = "exit", firstInt(object, "processid")
	default:
		event.Operation = "process"
	}
}

func applyETWImageEvent(event *telemetryEvent, object map[string]any, eventName string) {
	if strings.HasPrefix(eventName, "ImageUnload") {
		event.Operation = "unload"
	} else {
		event.Operation = "load"
	}
	event.PID = firstInt(object, "processid", "etw_pid")
	event.ActorPID = event.PID
}

func applyETWThreadEvent(event *telemetryEvent, object map[string]any, eventName string) {
	if strings.HasPrefix(eventName, "ThreadStop") {
		event.Operation = "stop"
	} else {
		event.Operation = "start"
	}
	event.PID = firstInt(object, "processid", "etw_pid")
	event.TID = firstInt(object, "threadid", "etw_tid")
	event.Address = firstInt(object, "startaddr", "win32startaddr")
}

func applyETWFileEvent(event *telemetryEvent, object map[string]any, eventName string) {
	event.Operation = fileOperation(eventName)
	event.PID = firstInt(object, "etw_pid")
	event.ActorPID = event.PID
}

func applyETWNetworkEvent(event *telemetryEvent, object map[string]any, eventName string) {
	event.Operation = "connect"
	if strings.Contains(strings.ToLower(eventName), "udp") {
		event.Operation = "datagram"
	}
	event.PID = firstInt(object, "etw_pid", "pid")
	event.ActorPID = event.PID
}

func applyETWAuditEvent(event *telemetryEvent, object map[string]any, eventName string) {
	event.Operation = auditOperation(event.EventID)
	event.PID = firstInt(object, "etw_pid")
	event.ActorPID = event.PID
	event.Event = auditAPIName(event.EventID, eventName)
	event.TargetPID = firstInt(object, "targetprocessid")
	event.TargetTID = firstInt(object, "targetthreadid")
}

func applyETWMemoryEvent(event *telemetryEvent, object map[string]any, eventName string) {
	event.Operation = etwtiOperation(eventName)
	event.PID = firstInt(object, "callingprocessid", "etw_pid")
	event.ActorPID = event.PID
	event.TargetPID = firstInt(object, "targetprocessid")
	event.TargetTID = firstInt(object, "targetthreadid")
	event.Process = strings.Trim(firstString(object, "process_name"), `"`)
	event.Protection = firstString(object, "protectionmask", "vadavallocationprotect")
	event.Status = firstString(object, "operationstatus")
	if strings.EqualFold(eventName, "KERNEL_THREATINT_TASK_WRITEVM") {
		event.Bytes = firstInt(object, "bytescopied")
	}
}

func applyETWDefenderEvent(event *telemetryEvent, object map[string]any, eventName string) {
	event.Operation = "scan"
	event.PID = firstInt(object, "pid", "etw_pid")
	event.ActorPID = firstInt(object, "etw_pid", "pid")
	event.TargetPID = firstInt(object, "targetpid")
	event.Path = firstString(object, "filename", "path", "name", "imagepath", "basepath")
	event.Image = firstString(object, "imagepath", "basepath")
	event.Process = firstString(object, "etw_process", "process_name")
	event.ParentPID = firstInt(object, "parentpid")
	event.Command = firstString(object, "commandline")
	if strings.Contains(strings.ToLower(eventName), "processcreate") {
		event.Operation = "create"
	}
	if name := defenderThreatName(eventName, object); name != "" {
		event.Severity = "critical"
		event.Event = name
	}
}

func normalizeDefenderObserverEvent(object map[string]any) telemetryEvent {
	payload, _ := object["payload"].(map[string]any)
	event := telemetryEvent{
		Type:      "defender_observer",
		EventKey:  telemetryObjectKey(encodeObject(object), ""),
		Event:     firstString(object, "symbol", "summary", "task", "opcode"),
		Provider:  firstString(object, "providerName"),
		PID:       firstInt(object, "processId"),
		TID:       firstInt(object, "threadId"),
		Process:   firstString(object, "processName"),
		Category:  "defender",
		Operation: "scan",
		Attrs:     encodeObject(object),
	}
	if strings.Contains(strings.ToLower(event.Provider), "antimalware") ||
		strings.Contains(strings.ToLower(event.Provider), "defender") {
		event.Category = "defender"
	}
	if timestamp := jsonString(object["timestamp"]); timestamp != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, timestamp); err == nil {
			event.TS = parsed.UTC()
		}
	}
	for key, value := range payload {
		text, ok := value.(string)
		if !ok || text == "" {
			continue
		}
		lower := strings.ToLower(key)
		switch {
		case strings.Contains(lower, "image"):
			if event.Image == "" {
				event.Image = text
			}
		case strings.Contains(lower, "path") || strings.Contains(lower, "file"):
			if event.Path == "" {
				event.Path = text
			}
		}
	}
	if name := defenderThreatName(event.Event, payload); name != "" {
		event.Severity = "critical"
		event.Event = name
	}
	return event
}

func redEdrCategoryV2(provider, event, eventType string, object map[string]any) string {
	if strings.EqualFold(eventType, "process_query") || strings.EqualFold(eventType, "proces_query") {
		return "query"
	}
	switch {
	case strings.Contains(provider, "Audit-API"):
		return "audit"
	case strings.Contains(provider, "Antimalware"):
		return "defender"
	case strings.Contains(provider, "Kernel-File"):
		return "file"
	case strings.Contains(provider, "Kernel-Network"):
		return "network"
	case strings.Contains(provider, "Threat-Intelligence"):
		return "memory"
	case strings.Contains(provider, "Kernel-Process"):
		switch {
		case strings.HasPrefix(event, "ImageLoad"), strings.HasPrefix(event, "ImageUnload"):
			return "image"
		case strings.HasPrefix(event, "ProcessStart"):
			return "process"
		case strings.HasPrefix(event, "ThreadStart"):
			return "thread"
		}
	case looksLikeScanner(firstString(object, "etw_process", "process_name")):
		return "defender"
	}
	return "other"
}

func fileOperation(event string) string {
	lower := strings.ToLower(event)
	switch {
	case strings.Contains(lower, "create"), strings.Contains(lower, "newfile"):
		return "create"
	case strings.Contains(lower, "write"):
		return "write"
	case strings.Contains(lower, "delete"):
		return "delete"
	case strings.Contains(lower, "rename"):
		return "rename"
	case strings.Contains(lower, "read"):
		return "read"
	}
	return "file"
}

func etwtiOperation(event string) string {
	action := strings.TrimPrefix(strings.ToUpper(event), "KERNEL_THREATINT_TASK_")
	switch {
	case strings.Contains(action, "WRITEVM"):
		return "write"
	case strings.Contains(action, "READVM"):
		return "read"
	case strings.Contains(action, "PROTECTVM"):
		return "protect"
	case strings.Contains(action, "ALLOCVM"):
		return "allocate"
	case strings.Contains(action, "SUSPENDRESUME"):
		return "suspend"
	case strings.Contains(action, "MAPVIEW"):
		return "map"
	}
	return strings.ToLower(action)
}

func auditOperation(eventID int64) string {
	switch eventID {
	case 3:
		return "symlink"
	case 4:
		return "setcontext"
	case 5:
		return "openprocess"
	case 6:
		return "openthread"
	}
	return fmt.Sprintf("audit-%d", eventID)
}

func auditAPIName(eventID int64, fallback string) string {
	switch eventID {
	case 3:
		return "CreateSymbolicLink"
	case 4:
		return "SetContextThread"
	case 5:
		return "OpenProcess"
	case 6:
		return "OpenThread"
	}
	if fallback == "" {
		return "AuditAPI"
	}
	return fallback
}

func networkProto(event string) string {
	lower := strings.ToLower(event)
	switch {
	case strings.Contains(lower, "tcp"):
		return "tcp"
	case strings.Contains(lower, "udp"):
		return "udp"
	}
	return ""
}

func attrString(object map[string]any, key string) string {
	value, ok := object[key]
	if !ok {
		return ""
	}
	switch typed := value.(type) {
	case string:
		if strings.EqualFold(typed, "unsupported") {
			return ""
		}
		return typed
	case json.Number:
		return typed.String()
	case float64:
		return strconv.FormatFloat(typed, 'f', -1, 64)
	case int64:
		return strconv.FormatInt(typed, 10)
	}
	return ""
}

func portValue(object map[string]any, key string) int64 {
	value := attrString(object, key)
	if value == "" {
		return 0
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return 0
	}
	return parsed
}

func stackSummary(object map[string]any) string {
	frames, _ := object["stack_trace"].([]any)
	var parts []string
	for _, frame := range frames {
		if len(parts) >= 6 {
			break
		}
		switch typed := frame.(type) {
		case map[string]any:
			info := firstString(typed, "addr_info", "module", "name")
			if info != "" {
				parts = append(parts, info)
			}
		case string:
			if typed != "" {
				parts = append(parts, typed)
			}
		}
	}
	return clip(strings.Join(parts, " <- "), 500)
}

func telemetryObjectKey(attrs, suffix string) string {
	key := ""
	if attrs != "" {
		var object map[string]any
		dec := json.NewDecoder(strings.NewReader(attrs))
		dec.UseNumber()
		if dec.Decode(&object) == nil {
			traceID := intFrom(object, "trace_id")
			id := intFrom(object, "id")
			typ := jsonString(object["type"])
			event := firstString(object, "event", "func")
			// A trace-local id is unique with its trace id. DefenderObserver
			// and single-object imports have no trace id, so their timestamp
			// and content must distinguish repeated ids.
			if id != 0 && traceID != 0 {
				key = fmt.Sprintf("%d:%d:%s:%s", traceID, id, typ, event)
			}
		}
	}
	if key == "" {
		sum := sha256.Sum256([]byte(attrs))
		key = "sha256:" + hex.EncodeToString(sum[:12])
	}
	if suffix != "" {
		key += ":" + suffix
	}
	return key
}

func isSystemImage(path string) bool {
	normalized := normalizeWindowsPath(path)
	if normalized == "" {
		return true
	}
	// Module-load events carry the bare image name (KERNEL32.DLL), not a path.
	// A bare name is not inherently system: LoadLibrary("payload.dll") also
	// searches the application and current directories. Only known Windows
	// system modules are baseline; a new bare name is a signal.
	if !strings.Contains(normalized, `\`) {
		return isWindowsSystemModule(normalized)
	}
	if strings.Contains(normalized, `\windows\`) ||
		strings.Contains(normalized, `\program files\`) ||
		strings.Contains(normalized, `\programdata\microsoft\windows defender\`) ||
		strings.Contains(normalized, `\systemroot\`) {
		return true
	}
	linux := strings.ToLower(strings.ReplaceAll(path, `\`, "/"))
	for _, prefix := range []string{"/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/etc/"} {
		if strings.HasPrefix(linux, prefix) {
			return true
		}
	}
	return false
}

// isSystemExecutable reports whether an executed image is a normal system
// binary. The platform split keeps a Linux payload's /usr/bin exec baseline
// while a payload that drops and runs a file in /tmp or /home stays a signal.
func isSystemExecutable(path, platform string) bool {
	lower := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(path), `\`, "/"))
	if platform == platformLinux {
		if lower == "" {
			return false
		}
		for _, prefix := range []string{"/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/"} {
			if strings.HasPrefix(lower, prefix) {
				return true
			}
		}
		return false
	}
	return isWindowsImagePath(path)
}

func isWindowsSystemModule(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	if strings.HasPrefix(name, "api-ms-win-") || strings.HasPrefix(name, "ext-ms-") {
		return true
	}
	_, ok := windowsSystemModules[name]
	return ok
}

var windowsSystemModules = map[string]struct{}{
	"advapi32.dll": {}, "bcrypt.dll": {}, "cfgmgr32.dll": {}, "combase.dll": {},
	"comctl32.dll": {}, "comdlg32.dll": {}, "crypt32.dll": {}, "cryptbase.dll": {},
	"dbghelp.dll": {}, "dwmapi.dll": {}, "gdi32.dll": {}, "gdi32full.dll": {},
	"imm32.dll": {}, "iphlpapi.dll": {}, "kernel32.dll": {}, "kernelbase.dll": {},
	"msvcp_win.dll": {}, "msvcrt.dll": {}, "ntdll.dll": {}, "ntmarta.dll": {},
	"ole32.dll": {}, "oleacc.dll": {}, "oleaut32.dll": {}, "powrprof.dll": {},
	"profapi.dll": {}, "propsys.dll": {}, "psapi.dll": {}, "rpcrt4.dll": {},
	"sechost.dll": {}, "secur32.dll": {}, "setupapi.dll": {}, "shcore.dll": {},
	"shell32.dll": {}, "shlwapi.dll": {}, "sspicli.dll": {}, "ucrtbase.dll": {},
	"user32.dll": {}, "userenv.dll": {}, "usp10.dll": {}, "uxtheme.dll": {},
	"version.dll": {}, "win32u.dll": {}, "windows.storage.dll": {},
	"winmm.dll": {}, "wintrust.dll": {}, "ws2_32.dll": {}, "wtsapi32.dll": {},
}

func looksLikeScanner(name string) bool {
	lower := strings.ToLower(strings.ReplaceAll(name, "/", `\`))
	// The payload runs from the sandbox upload directory. Only the analyzer
	// install and its binaries are ambient; the whole LitterBox tree is not.
	return strings.Contains(lower, "msmpeng") || strings.Contains(lower, "mpengine") ||
		strings.Contains(lower, "mssense") || strings.Contains(lower, "windefend") ||
		strings.Contains(lower, "rededr") || strings.Contains(lower, `\litterbox\scanners\`) ||
		strings.Contains(lower, `\scanners\`) || strings.Contains(lower, `\litterbox\rededr\`) ||
		strings.Contains(lower, "pe-sieve") || strings.Contains(lower, "hollowshunter") ||
		strings.Contains(lower, "moneta")
}

// ambientRuntimeModules are compiler and compatibility runtimes that Windows
// loads into many processes. They are not loader-controlled, so a module-load
// event for one is evidence, not a finding.
var ambientRuntimeModules = map[string]struct{}{
	"msvcp140.dll": {}, "msvcp140_1.dll": {}, "msvcp140_2.dll": {},
	"msvcp140_atomic_wait.dll": {}, "msvcp140_codecvt_ids.dll": {},
	"vcruntime140.dll": {}, "vcruntime140_1.dll": {}, "concrt140.dll": {},
	"apphelp.dll": {}, "dbgcore.dll": {},
}

func isAmbientImage(image, role, stack string) bool {
	if strings.EqualFold(strings.TrimSpace(role), "ambient") {
		return true
	}
	if looksLikeScanner(image) {
		return true
	}
	lower := strings.ToLower(strings.ReplaceAll(image, "/", `\`))
	if strings.Contains(lower, `\rededr\`) || strings.Contains(lower, `\litterbox\scanners\`) ||
		strings.Contains(lower, `\scanners\`) {
		return true
	}
	base := lower
	if index := strings.LastIndexAny(base, `\/`); index >= 0 {
		base = base[index+1:]
	}
	if _, ok := ambientRuntimeModules[base]; ok {
		return true
	}
	stackLower := strings.ToLower(stack)
	return strings.Contains(stackLower, "rededr") || strings.Contains(stackLower, `\scanners\`)
}

// deriveTelemetryFromStored re-normalizes one stored attrs blob. It is used by
// the v1-to-v2 migration so existing traces gain attribution and the new
// event fields without a re-detonation.
func deriveTelemetryFromStored(source, attrs string) []telemetryEvent {
	if strings.TrimSpace(attrs) == "" {
		return nil
	}
	var object map[string]any
	dec := json.NewDecoder(strings.NewReader(attrs))
	dec.UseNumber()
	if dec.Decode(&object) != nil {
		return nil
	}
	normalized := normalizeTelemetryObject(source, object)
	for i := range normalized {
		normalized[i].Source = source
	}
	return normalized
}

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
		if valid := pathutil.NormalizeCommitSHA(commit); valid != "" {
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
				if valid := pathutil.NormalizeCommitSHA(commit); valid != "" {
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
			commit := pathutil.NormalizeCommitSHA(existing[trait])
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

package telemetry

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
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
	hosts := model.ActiveRuleSet().Filters.DLLHostImages
	if len(hosts) == 0 {
		hosts = []string{"rundll32.exe", "regsvr32.exe", "dll_runner.exe", "whiskers.exe"}
	}
	for _, h := range hosts {
		if strings.EqualFold(strings.TrimSpace(h), base) {
			return true
		}
	}
	return false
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
		} else if win, _ := attrs["execution_window"].(float64); win > 0 {
			if actual, _ := attrs["actual_execution_time"].(float64); actual > 0 && actual+2 < win {
				status = "exited early"
			}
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

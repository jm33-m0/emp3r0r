package telemetry

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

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

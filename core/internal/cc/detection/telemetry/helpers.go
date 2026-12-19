package telemetry

import (
	"regexp"
	"strings"
)

func isDefenderObserver(object map[string]any) bool {
	_, hasProvider := object["providerName"]
	_, hasTimestamp := object["timestamp"]
	_, hasPayload := object["payload"]
	return hasProvider && hasTimestamp && hasPayload
}

func defenderThreatName(event string, object map[string]any) string {
	lowerEvent := strings.ToLower(strings.TrimSpace(event))
	threatEvent := strings.Contains(lowerEvent, "threatfound") ||
		strings.Contains(lowerEvent, "threatdetect") ||
		strings.Contains(lowerEvent, "malwarefound") ||
		strings.Contains(lowerEvent, "detectionadded") ||
		strings.Contains(lowerEvent, "protectionalert") ||
		strings.Contains(lowerEvent, "bmdetection")
	for key, value := range object {
		lowerKey := strings.ToLower(key)
		threatKey := lowerKey == "threatname" || lowerKey == "threatid" ||
			lowerKey == "malwarename" || lowerKey == "verdict"
		if threatEvent && lowerKey == "name" {
			threatKey = true
		}
		if !threatKey {
			continue
		}
		text := strings.TrimSpace(jsonString(value))
		switch strings.ToLower(text) {
		case "", "0", "false", "n/a", "unsupported", "none":
			continue
		}
		return text
	}
	return ""
}

var windowsDevicePrefix = regexp.MustCompile(`^\\device\\harddiskvolume\d+`)

func normalizeWindowsPath(path string) string {
	lower := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(path), "/", `\`))
	lower = windowsDevicePrefix.ReplaceAllString(lower, "")
	if len(lower) >= 2 && lower[1] == ':' {
		lower = lower[2:]
	}
	return strings.TrimRight(lower, `\`)
}

func sameWindowsPath(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return normalizeWindowsPath(a) == normalizeWindowsPath(b)
}

func isWindowsImagePath(path string) bool {
	lower := strings.ToLower(strings.ReplaceAll(path, "/", `\`))
	return strings.Contains(lower, `\windows\`) || strings.Contains(lower, `\program files\`)
}

func nullableInt(value int64) any {
	if value == 0 {
		return nil
	}
	return value
}

func nullableBool(value *bool) any {
	if value == nil {
		return nil
	}
	if *value {
		return 1
	}
	return 0
}

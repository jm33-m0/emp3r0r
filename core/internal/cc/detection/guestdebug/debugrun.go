// Package guestdebug builds the bounded staging and execution helpers the
// detection debugger uses to run one artifact inside the guest's excluded
// staging directory.
package guestdebug

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

const (
	PlatformWindows = "windows"
	PlatformLinux   = "linux"

	guestRunWait = 5 * time.Second
)

var safeName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,96}$`)

// StagedName returns a collision-resistant filename for a local artifact. The
// extension is kept only when it is a short alphanumeric suffix.
func StagedName(localPath, sha, platform string) string {
	short := strings.ToLower(strings.TrimSpace(sha))
	if len(short) > 12 {
		short = short[:12]
	}
	if short == "" {
		short = "artifact"
	}
	ext := strings.ToLower(filepath.Ext(localPath))
	if !regexp.MustCompile(`^\.[a-z0-9]{1,8}$`).MatchString(ext) {
		ext = ""
	}
	if platform == PlatformWindows && ext == "" {
		ext = ".exe"
	}
	return "sample-" + short + ext
}

// hasTraversalSegment reports whether any path component is "..".
func hasTraversalSegment(value string) bool {
	value = strings.ReplaceAll(value, "/", `\`)
	for _, part := range strings.Split(value, `\`) {
		if part == ".." {
			return true
		}
	}
	return false
}

// RemotePath joins a staging root and a single safe filename, resolving both
// guest platforms without touching the host filesystem.
func RemotePath(stageDir, name, platform string) (string, error) {
	stageDir = strings.TrimSpace(stageDir)
	name = strings.TrimSpace(name)
	if stageDir == "" || !safeName.MatchString(name) || name == "." || name == ".." {
		return "", fmt.Errorf("guest staging path is invalid")
	}
	if strings.ContainsAny(stageDir, "\x00\r\n\"") || strings.Contains(name, "/") || strings.Contains(name, `\`) {
		return "", fmt.Errorf("guest staging path is invalid")
	}
	if hasTraversalSegment(stageDir) {
		return "", fmt.Errorf("guest staging directory must not contain path traversal")
	}
	if platform == PlatformLinux {
		if !strings.HasPrefix(stageDir, "/") || strings.Contains(stageDir, `\`) {
			return "", fmt.Errorf("guest staging directory must be an absolute Linux path")
		}
		trimmed := strings.TrimRight(stageDir, "/")
		if trimmed == "" {
			return "", fmt.Errorf("guest staging directory must not be root")
		}
		return trimmed + "/" + name, nil
	}
	if len(stageDir) < 3 || stageDir[1] != ':' || (stageDir[2] != '\\' && stageDir[2] != '/') {
		return "", fmt.Errorf("guest staging directory must be an absolute Windows path")
	}
	if strings.Contains(stageDir, "/") && strings.Contains(stageDir, `\`) {
		return "", fmt.Errorf("guest staging directory must not use mixed separators")
	}
	stageDir = strings.TrimRight(strings.ReplaceAll(stageDir, "/", `\`), `\`)
	if len(stageDir) < 3 {
		return "", fmt.Errorf("guest staging directory must not be a drive root")
	}
	return stageDir + `\` + name, nil
}

// UploadScript is the guest-side script that decodes base64 from stdin into
// remotePath. The host writes the base64 stream to the session's stdin.
func UploadScript(remotePath, platform string) (string, error) {
	if platform == PlatformLinux {
		q := ShellQuote(remotePath)
		return "base64 -d > " + q + " && chmod 0700 " + q, nil
	}
	return fmt.Sprintf(`$p='%s'; $b=[Console]::In.ReadToEnd(); if ([string]::IsNullOrEmpty($b)) { exit 2 }; [IO.File]::WriteAllBytes($p, [Convert]::FromBase64String($b))`, StringsQuote(remotePath)), nil
}

// PowershellEncoded encodes a PowerShell script as UTF-16LE base64 for
// -EncodedCommand so no intermediate quoting layer can alter it.
func PowershellEncoded(script string) string {
	encoded := utf16.Encode([]rune(script))
	if len(encoded) > int(^uint(0)>>1)/2 {
		return ""
	}
	data := make([]byte, len(encoded)*2)
	for i, value := range encoded {
		data[i*2] = byte(value)
		data[i*2+1] = byte(value >> 8)
	}
	return base64.StdEncoding.EncodeToString(data)
}

// WindowsCommand wraps a PowerShell script in an encoded command so no host
// quoting layer can change it.
func WindowsCommand(script string) string {
	return "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " +
		PowershellEncoded("$ProgressPreference='SilentlyContinue'; "+script)
}

// ShellQuote quotes one POSIX shell argument.
func ShellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

// StringsQuote escapes one PowerShell single-quoted string.
func StringsQuote(value string) string {
	return strings.ReplaceAll(value, "'", "''")
}

// RunState is the guest-side process observation after a bounded launch.
type RunState struct {
	Started  bool   `json:"started"`
	Exited   bool   `json:"exited"`
	ExitCode int    `json:"exit_code"`
	PID      int    `json:"pid,omitempty"`
	Error    string `json:"error,omitempty"`
	Output   string `json:"-"`
}

// WindowsRunScript starts remotePath in workingDir (using rundll32 with the
// Run export for a .dll), waits at most guestRunWait, and emits one JSON object.
func WindowsRunScript(remotePath, workingDir string) string {
	waitMS := int(guestRunWait / time.Millisecond)
	return fmt.Sprintf(`$p='%s'; $wd='%s'; $ErrorActionPreference='Stop';
try {
  if (-not (Test-Path -LiteralPath $p)) { [pscustomobject]@{started=$false;exited=$true;exit_code=-1;error='artifact missing'} | ConvertTo-Json -Compress; exit 0 }
  if ([IO.Path]::GetExtension($p) -ieq '.dll') {
    $proc = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\rundll32.exe') -ArgumentList ('"' + $p + '",Run') -WorkingDirectory $wd -PassThru
  } else {
    $proc = Start-Process -FilePath $p -WorkingDirectory $wd -PassThru
  }
  $exited = $proc.WaitForExit(%d)
  $code = 0
  if ($exited) { $code = $proc.ExitCode }
  [pscustomobject]@{started=$true;exited=$exited;exit_code=$code;pid=$proc.Id} | ConvertTo-Json -Compress
} catch {
  [pscustomobject]@{started=$false;exited=$true;exit_code=-1;error=$_.Exception.Message} | ConvertTo-Json -Compress
}`, StringsQuote(remotePath), StringsQuote(workingDir), waitMS)
}

// ParseWindowsRun parses the single JSON object emitted by WindowsRunScript.
func ParseWindowsRun(output string) (RunState, error) {
	var state RunState
	text := strings.TrimSpace(output)
	start := strings.Index(text, "{")
	end := strings.LastIndex(text, "}")
	if start < 0 || end <= start {
		return state, fmt.Errorf("guest run produced no result object")
	}
	if err := json.Unmarshal([]byte(text[start:end+1]), &state); err != nil {
		return state, fmt.Errorf("decode guest run result: %w", err)
	}
	return state, nil
}

// LinuxRunCommand executes remotePath from workingDir under a bounded timeout
// and prints a parseable EXIT line followed by capped command output.
func LinuxRunCommand(remotePath, workingDir string) string {
	seconds := int(guestRunWait / time.Second)
	if seconds < 1 {
		seconds = 1
	}
	rp := ShellQuote(remotePath)
	return fmt.Sprintf(`cd %s || { printf 'EXIT=126\nnot-started\n'; exit 0; }
if [ ! -f %s ]; then printf 'EXIT=126\nartifact missing\n'; exit 0; fi
out=$(mktemp) || { printf 'EXIT=126\nmktemp failed\n'; exit 0; }
trap 'rm -f -- "$out"' EXIT
if command -v timeout >/dev/null 2>&1; then
  timeout %ds %s >"$out" 2>&1
  code=$?
else
  %s >"$out" 2>&1 &
  pid=$!
  elapsed=0
  while [ "$elapsed" -lt %d ] && kill -0 "$pid" 2>/dev/null; do
    sleep 1
    elapsed=$((elapsed + 1))
  done
  if kill -0 "$pid" 2>/dev/null; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    code=124
  else
    wait "$pid"
    code=$?
  fi
fi
printf 'EXIT=%%d\n' "$code"
if [ -f "$out" ]; then tail -c 4096 "$out"; fi`,
		ShellQuote(workingDir), rp, seconds, rp, rp, seconds)
}

// ParseLinuxRun parses LinuxRunCommand output into the shared RunState.
func ParseLinuxRun(output string) (RunState, error) {
	var state RunState
	lines := strings.SplitN(strings.TrimSpace(output), "\n", 2)
	if len(lines) == 0 || !strings.HasPrefix(lines[0], "EXIT=") {
		return state, fmt.Errorf("guest run produced no exit line")
	}
	code, err := strconv.Atoi(strings.TrimPrefix(lines[0], "EXIT="))
	if err != nil {
		return state, fmt.Errorf("decode guest run exit code: %w", err)
	}
	if len(lines) > 1 {
		state.Output = lines[1]
	}
	switch code {
	case 126, 127:
		state.Started = false
		state.Exited = true
		state.ExitCode = code
	case 124:
		state.Started = true
		state.Exited = false
		state.ExitCode = 0
	default:
		state.Started = true
		state.Exited = true
		state.ExitCode = code
	}
	return state, nil
}

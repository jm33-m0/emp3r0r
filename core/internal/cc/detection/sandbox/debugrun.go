// Package guestdebug builds the bounded staging and execution helpers the
// detection debugger uses to run one artifact inside the guest's excluded
// staging directory.
package sandbox

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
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

	DebugRunModeRun   = "run"
	DebugRunModeTrace = "trace"

	guestRunWait            = 5 * time.Second
	defaultDebugTraceWait   = 30 * time.Second
	maxDebugTraceWait       = 120 * time.Second
	maxDebuggerCommandBytes = 2048

	DefaultWindowsTraceCommands = "sxe av; g; .echo ===EXR===; .exr -1; .echo ===REG===; r; .echo ===STACK===; kb 30; .echo ===LM===; lm; q"
	DefaultLinuxTraceCommands   = "run\nbt 30\ninfo registers\nquit"

	DefaultWindowsDumpCommands = ".ecxr; !analyze -v; .echo ===REG===; r; .echo ===STACK===; kb 30; .echo ===LM===; lm; q"
	DefaultLinuxDumpCommands   = "bt 30\ninfo registers\ninfo sharedlibrary\nquit"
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
	Output   string `json:"output,omitempty"`
	DumpPath string `json:"dump_path,omitempty"`
}

// WindowsRunScript starts remotePath in workingDir (using rundll32 with the
// configured DLL export, defaulting to Run, for a .dll), waits at most
// guestRunWait, and emits one JSON object.
func WindowsRunScript(remotePath, workingDir string) string {
	waitMS := int(guestRunWait / time.Millisecond)
	entry := strings.TrimSpace(os.Getenv("EMP3R0R_DETECTION_DLL_ENTRY"))
	if entry == "" {
		entry = "Run"
	}
	return fmt.Sprintf(`$p='%s'; $wd='%s'; $ErrorActionPreference='Stop';
try {
  if (-not (Test-Path -LiteralPath $p)) { [pscustomobject]@{started=$false;exited=$true;exit_code=-1;error='artifact missing'} | ConvertTo-Json -Compress; exit 0 }
  if ([IO.Path]::GetExtension($p) -ieq '.dll') {
    $proc = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\rundll32.exe') -ArgumentList ('"' + $p + '",%s') -WorkingDirectory $wd -PassThru
  } else {
    $proc = Start-Process -FilePath $p -WorkingDirectory $wd -PassThru
  }
  $exited = $proc.WaitForExit(%d)
  $code = 0
  if ($exited) { $code = $proc.ExitCode }
  [pscustomobject]@{started=$true;exited=$exited;exit_code=$code;pid=$proc.Id} | ConvertTo-Json -Compress
} catch {
  [pscustomobject]@{started=$false;exited=$true;exit_code=-1;error=$_.Exception.Message} | ConvertTo-Json -Compress
}`, StringsQuote(remotePath), StringsQuote(workingDir), StringsQuote(entry), waitMS)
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

// NormalizeDebugTraceTimeout clamps a trace timeout to [5s, 120s].
func NormalizeDebugTraceTimeout(timeout time.Duration) time.Duration {
	if timeout <= 0 {
		return defaultDebugTraceWait
	}
	if timeout < guestRunWait {
		return guestRunWait
	}
	if timeout > maxDebugTraceWait {
		return maxDebugTraceWait
	}
	return timeout
}

// NormalizeDebuggerCommands trims, bounds, and strips NUL bytes from optional
// debugger commands, returning the platform default when empty.
func NormalizeDebuggerCommands(platform, raw string) (string, error) {
	cleaned := strings.ReplaceAll(strings.TrimSpace(raw), "\x00", "")
	if len(cleaned) > maxDebuggerCommandBytes {
		return "", fmt.Errorf("debugger_commands exceeds %d bytes", maxDebuggerCommandBytes)
	}
	if cleaned == "" {
		if platform == PlatformLinux {
			return DefaultLinuxTraceCommands, nil
		}
		return DefaultWindowsTraceCommands, nil
	}
	return cleaned, nil
}

// WindowsTraceScript launches remotePath under cdb.exe in workingDir using a
// temporary command script file (avoiding shell quoting issues), waits up to
// timeout, terminates cdb on timeout, and returns one JSON RunState with
// Output populated from the debugger log.
func WindowsTraceScript(remotePath, workingDir, cdbCommands string, timeout time.Duration) string {
	timeout = NormalizeDebugTraceTimeout(timeout)
	waitMS := int(timeout / time.Millisecond)
	entry := strings.TrimSpace(os.Getenv("EMP3R0R_DETECTION_DLL_ENTRY"))
	if entry == "" {
		entry = "Run"
	}
	cmdB64 := base64.StdEncoding.EncodeToString([]byte(cdbCommands + "\r\n"))
	return fmt.Sprintf(`$p='%s'; $wd='%s'; $ErrorActionPreference='Stop';
try {
  if (-not (Test-Path -LiteralPath $p)) { [pscustomobject]@{started=$false;exited=$true;exit_code=-1;error='artifact missing'} | ConvertTo-Json -Compress; exit 0 }
  $cdbCandidates = @(
    'C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe',
    'C:\Program Files\Windows Kits\10\Debuggers\x64\cdb.exe'
  )
  $cdb = $cdbCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
  if (-not $cdb) {
    $cmdObj = Get-Command cdb.exe -ErrorAction SilentlyContinue
    if ($cmdObj) { $cdb = $cmdObj.Source }
  }
  if (-not $cdb) { [pscustomobject]@{started=$false;exited=$true;exit_code=-1;error='cdb.exe not found on guest'} | ConvertTo-Json -Compress; exit 0 }
  $tok = [Guid]::NewGuid().ToString('N').Substring(0,8)
  $cf = Join-Path $wd ('cdb-' + $tok + '.cf')
  $dmp = Join-Path $wd ('crash-' + $tok + '.dmp')
  $outFile = Join-Path $wd ('cdb-' + $tok + '.out')
  $errFile = Join-Path $wd ('cdb-' + $tok + '.err')
  $cmdsText = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%s'))
  if ($cmdsText -match '\.exr\s+-1' -and $cmdsText -notmatch '\.dump\b') {
    $cmdsText = $cmdsText -replace '(\.exr\s+-1)', ('.dump /ma "' + $dmp + '"; $1')
  }
  [IO.File]::WriteAllText($cf, $cmdsText, [Text.Encoding]::ASCII)
  try {
    if ([IO.Path]::GetExtension($p) -ieq '.dll') {
      $rundll = Join-Path $env:SystemRoot 'System32\rundll32.exe'
      $argList = @('-o', '-g', '-G', '-cf', $cf, $rundll, ('"' + $p + '",%s'))
    } else {
      $argList = @('-o', '-g', '-G', '-cf', $cf, $p)
    }
    $proc = Start-Process -FilePath $cdb -ArgumentList $argList -WorkingDirectory $wd -RedirectStandardOutput $outFile -RedirectStandardError $errFile -PassThru -NoNewWindow
    $exited = $proc.WaitForExit(%d)
    $code = 0
    if ($exited) {
      $code = $proc.ExitCode
    } else {
      try { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue } catch {}
      Get-Process | Where-Object { $_.ProcessName -like 'sample-*' } | Stop-Process -Force -ErrorAction SilentlyContinue
      try { $null = $proc.WaitForExit(2000) } catch {}
    }
    $readShared = { param($f)
      if (-not (Test-Path -LiteralPath $f)) { return '' }
      $fs = [IO.FileStream]::new($f, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
      try {
        $sr = [IO.StreamReader]::new($fs)
        try { return $sr.ReadToEnd() } finally { $sr.Dispose() }
      } finally { $fs.Dispose() }
    }
    $out = & $readShared $outFile
    $e = & $readShared $errFile
    if ($e) { $out += [Environment]::NewLine + $e }
    if ($out.Length -gt 32768) { $out = $out.Substring($out.Length - 32768) }
    $savedDump = ''
    if (Test-Path -LiteralPath $dmp) { $savedDump = $dmp }
    [pscustomobject]@{started=$true;exited=$exited;exit_code=$code;pid=$proc.Id;output=$out;dump_path=$savedDump} | ConvertTo-Json -Compress
  } finally {
    Remove-Item -LiteralPath $cf,$outFile,$errFile -Force -ErrorAction SilentlyContinue
  }
} catch {
  [pscustomobject]@{started=$false;exited=$true;exit_code=-1;error=$_.Exception.Message} | ConvertTo-Json -Compress
}`, StringsQuote(remotePath), StringsQuote(workingDir), cmdB64, StringsQuote(entry), waitMS)
}

// LinuxTraceCommand launches remotePath under gdb in batch mode with a
// temporary command file, bounded by timeout.
func LinuxTraceCommand(remotePath, workingDir, gdbCommands string, timeout time.Duration) string {
	timeout = NormalizeDebugTraceTimeout(timeout)
	seconds := int(timeout / time.Second)
	if seconds < 1 {
		seconds = 1
	}
	rp := ShellQuote(remotePath)
	cmdB64 := base64.StdEncoding.EncodeToString([]byte(gdbCommands + "\n"))
	return fmt.Sprintf(`cd %s || { printf 'EXIT=126\nnot-started\n'; exit 0; }
if [ ! -f %s ]; then printf 'EXIT=126\nartifact missing\n'; exit 0; fi
if ! command -v gdb >/dev/null 2>&1; then printf 'EXIT=127\ngdb not found on guest\n'; exit 0; fi
out=$(mktemp) || { printf 'EXIT=126\nmktemp failed\n'; exit 0; }
cf=$(mktemp) || { rm -f -- "$out"; printf 'EXIT=126\nmktemp failed\n'; exit 0; }
trap 'rm -f -- "$out" "$cf"' EXIT
printf '%%s' %s | base64 -d >"$cf"
if command -v timeout >/dev/null 2>&1; then
  timeout %ds gdb -batch -x "$cf" --args %s >"$out" 2>&1
  code=$?
else
  gdb -batch -x "$cf" --args %s >"$out" 2>&1 &
  pid=$!
  elapsed=0
  while [ "$elapsed" -lt %d ] && kill -0 "$pid" 2>/dev/null; do
    sleep 1
    elapsed=$((elapsed + 1))
  done
  if kill -0 "$pid" 2>/dev/null; then
    kill -9 "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    code=124
  else
    wait "$pid"
    code=$?
  fi
fi
printf 'EXIT=%%d\n' "$code"
if [ -f "$out" ]; then tail -c 32768 "$out"; fi`,
		ShellQuote(workingDir), rp, ShellQuote(cmdB64), seconds, rp, rp, seconds)
}

// WindowsCleanStageScript terminates tracked PIDs and any running sample-*
// processes on Windows, and optionally deletes stale staged binaries in
// stageDir so a later debugger session cannot launch an older round's sample.
func WindowsCleanStageScript(stageDir string, pids []int, removeArtifacts bool) string {
	var pidParts []string
	for _, pid := range pids {
		if pid > 0 {
			pidParts = append(pidParts, strconv.Itoa(pid))
		}
	}
	pidList := strings.Join(pidParts, ",")
	removeBlock := ""
	if removeArtifacts {
		removeBlock = fmt.Sprintf(`
if (Test-Path -LiteralPath '%s') {
  Get-ChildItem -LiteralPath '%s' -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match '^(sample-|cand).*\.(exe|dll|bin)$' } |
    Remove-Item -Force -ErrorAction SilentlyContinue
}`, StringsQuote(stageDir), StringsQuote(stageDir))
	}
	return fmt.Sprintf(`$ErrorActionPreference='SilentlyContinue';
$pids=@(%s);
foreach ($id in $pids) { if ($id -gt 0) { Stop-Process -Id $id -Force -ErrorAction SilentlyContinue } }
Get-Process | Where-Object { $_.ProcessName -like 'sample-*' } | Stop-Process -Force -ErrorAction SilentlyContinue;%s
'cleaned'`, pidList, removeBlock)
}

// LinuxCleanStageCommand terminates tracked PIDs and any running sample-*
// processes on Linux, and optionally removes stale staged binaries in stageDir.
func LinuxCleanStageCommand(stageDir string, pids []int, removeArtifacts bool) string {
	var parts []string
	for _, pid := range pids {
		if pid > 0 {
			parts = append(parts, fmt.Sprintf("kill -9 %d 2>/dev/null || true", pid))
		}
	}
	parts = append(parts, "pkill -9 -f 'sample-' 2>/dev/null || true")
	if removeArtifacts && strings.TrimSpace(stageDir) != "" {
		sd := ShellQuote(stageDir)
		parts = append(parts, fmt.Sprintf("find %s -maxdepth 1 -type f -name 'sample-*' -delete 2>/dev/null || true", sd))
	}
	parts = append(parts, "echo cleaned")
	return strings.Join(parts, "; ")
}

// NormalizeDumpCommands trims, bounds, and strips NUL bytes from offline dump
// analysis commands, returning the platform default when empty.
func NormalizeDumpCommands(platform, raw string) (string, error) {
	cleaned := strings.ReplaceAll(strings.TrimSpace(raw), "\x00", "")
	if len(cleaned) > maxDebuggerCommandBytes {
		return "", fmt.Errorf("commands exceeds %d bytes", maxDebuggerCommandBytes)
	}
	if cleaned == "" {
		if platform == PlatformLinux {
			return DefaultLinuxDumpCommands, nil
		}
		return DefaultWindowsDumpCommands, nil
	}
	return cleaned, nil
}

// WindowsDumpAnalyzeScript runs cdb.exe strictly in post-mortem dump mode
// (-z <dumpPath>) so it can never launch a live process.
func WindowsDumpAnalyzeScript(dumpPath, workingDir, cdbCommands string, timeout time.Duration) string {
	timeout = NormalizeDebugTraceTimeout(timeout)
	waitMS := int(timeout / time.Millisecond)
	cmdB64 := base64.StdEncoding.EncodeToString([]byte(cdbCommands + "\r\n"))
	return fmt.Sprintf(`$d='%s'; $wd='%s'; $ErrorActionPreference='Stop';
try {
  if (-not (Test-Path -LiteralPath $d)) { [pscustomobject]@{started=$false;exited=$true;exit_code=-1;error='dump file missing'} | ConvertTo-Json -Compress; exit 0 }
  $cdbCandidates = @(
    'C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe',
    'C:\Program Files\Windows Kits\10\Debuggers\x64\cdb.exe'
  )
  $cdb = $cdbCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
  if (-not $cdb) {
    $cmdObj = Get-Command cdb.exe -ErrorAction SilentlyContinue
    if ($cmdObj) { $cdb = $cmdObj.Source }
  }
  if (-not $cdb) { [pscustomobject]@{started=$false;exited=$true;exit_code=-1;error='cdb.exe not found on guest'} | ConvertTo-Json -Compress; exit 0 }
  $tok = [Guid]::NewGuid().ToString('N').Substring(0,8)
  $cf = Join-Path $wd ('dump-' + $tok + '.cf')
  $outFile = Join-Path $wd ('dump-' + $tok + '.out')
  $errFile = Join-Path $wd ('dump-' + $tok + '.err')
  [IO.File]::WriteAllBytes($cf, [Convert]::FromBase64String('%s'))
  try {
    $argList = @('-z', $d, '-cf', $cf)
    $proc = Start-Process -FilePath $cdb -ArgumentList $argList -WorkingDirectory $wd -RedirectStandardOutput $outFile -RedirectStandardError $errFile -PassThru -NoNewWindow
    $exited = $proc.WaitForExit(%d)
    $code = 0
    if ($exited) {
      $code = $proc.ExitCode
    } else {
      try { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue } catch {}
      Get-Process | Where-Object { $_.ProcessName -like 'sample-*' } | Stop-Process -Force -ErrorAction SilentlyContinue
      try { $null = $proc.WaitForExit(2000) } catch {}
    }
    $readShared = { param($f)
      if (-not (Test-Path -LiteralPath $f)) { return '' }
      $fs = [IO.FileStream]::new($f, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
      try {
        $sr = [IO.StreamReader]::new($fs)
        try { return $sr.ReadToEnd() } finally { $sr.Dispose() }
      } finally { $fs.Dispose() }
    }
    $out = & $readShared $outFile
    $e = & $readShared $errFile
    if ($e) { $out += [Environment]::NewLine + $e }
    if ($out.Length -gt 32768) { $out = $out.Substring($out.Length - 32768) }
    [pscustomobject]@{started=$true;exited=$exited;exit_code=$code;pid=$proc.Id;output=$out;dump_path=$d} | ConvertTo-Json -Compress
  } finally {
    Remove-Item -LiteralPath $cf,$outFile,$errFile -Force -ErrorAction SilentlyContinue
  }
} catch {
  [pscustomobject]@{started=$false;exited=$true;exit_code=-1;error=$_.Exception.Message} | ConvertTo-Json -Compress
}`, StringsQuote(dumpPath), StringsQuote(workingDir), cmdB64, waitMS)
}

// LinuxDumpAnalyzeCommand runs gdb strictly in post-mortem core mode (-c) so
// it can never launch a live process.
func LinuxDumpAnalyzeCommand(dumpPath, workingDir, gdbCommands string, timeout time.Duration) string {
	timeout = NormalizeDebugTraceTimeout(timeout)
	seconds := int(timeout / time.Second)
	if seconds < 1 {
		seconds = 1
	}
	dp := ShellQuote(dumpPath)
	cmdB64 := base64.StdEncoding.EncodeToString([]byte(gdbCommands + "\n"))
	return fmt.Sprintf(`cd %s || { printf 'EXIT=126\nnot-started\n'; exit 0; }
if [ ! -f %s ]; then printf 'EXIT=126\ndump file missing\n'; exit 0; fi
if ! command -v gdb >/dev/null 2>&1; then printf 'EXIT=127\ngdb not found on guest\n'; exit 0; fi
out=$(mktemp) || { printf 'EXIT=126\nmktemp failed\n'; exit 0; }
cf=$(mktemp) || { rm -f -- "$out"; printf 'EXIT=126\nmktemp failed\n'; exit 0; }
trap 'rm -f -- "$out" "$cf"' EXIT
printf '%%s' %s | base64 -d >"$cf"
timeout %ds gdb -batch -c %s -x "$cf" >"$out" 2>&1
code=$?
printf 'EXIT=%%d\n' "$code"
if [ -f "$out" ]; then tail -c 32768 "$out"; fi`,
		ShellQuote(workingDir), dp, ShellQuote(cmdB64), seconds, dp)
}

// WindowsConnectivityScript checks DNS resolution, TCP reachability, TLS
// handshake, and active sockets to host:port on Windows.
func WindowsConnectivityScript(host string, port int) string {
	return fmt.Sprintf(`$h='%s'; $port=%d; $ErrorActionPreference='Continue';
"== DNS ==";
try { Resolve-DnsName -Name $h -ErrorAction Stop | Where-Object { $_.IPAddress } | Select-Object Name,Type,IPAddress | Format-Table -AutoSize | Out-String -Width 200 } catch { "dns_error=" + $_.Exception.Message };
"== TCP ==";
try {
  $t = New-Object System.Net.Sockets.TcpClient;
  $ar = $t.BeginConnect($h, $port, $null, $null);
  $ok = $ar.AsyncWaitHandle.WaitOne(5000, $false);
  if ($ok -and $t.Connected) {
    $t.EndConnect($ar);
    "tcp_connected=True";
    try {
      $ssl = New-Object System.Net.Security.SslStream($t.GetStream(), $false, ({ $true }));
      $ssl.AuthenticateAsClient($h);
      "tls_protocol=" + $ssl.SslProtocol + " cert=" + $ssl.RemoteCertificate.Subject;
      $ssl.Close();
    } catch { "tls_error=" + $_.Exception.Message };
  } else { "tcp_connected=False" };
  $t.Close();
} catch { "tcp_error=" + $_.Exception.Message };
"== SOCKETS ==";
Get-NetTCPConnection -RemotePort $port -ErrorAction SilentlyContinue | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess | Format-Table -AutoSize | Out-String -Width 200`,
		StringsQuote(host), port)
}

// LinuxConnectivityCommand checks DNS, routing, TCP reachability, and sockets
// to host:port on Linux.
func LinuxConnectivityCommand(host string, port int) string {
	h := ShellQuote(host)
	return fmt.Sprintf(`echo "== DNS =="; getent hosts %s || echo "dns_error"
echo "== ROUTE =="; ip route 2>/dev/null | head -n 10 || true
echo "== TCP =="; if timeout 5 bash -c "exec 3<>/dev/tcp/%s/%d" 2>/dev/null; then echo "tcp_connected=true"; else echo "tcp_connected=false"; fi
echo "== SOCKETS =="; ss -tnp 2>/dev/null | grep ":%d" || true`,
		h, strings.ReplaceAll(host, "'", ""), port, port)
}

// WindowsProcessInspectScript inspects one tracked PID (or all sample-*
// processes when pid <= 0) including threads, memory, modules, and TCP sockets.
func WindowsProcessInspectScript(pid int, port int) string {
	return fmt.Sprintf(`$pidTarget=%d; $port=%d; $ErrorActionPreference='SilentlyContinue';
$procs = @();
if ($pidTarget -gt 0) {
  $p = Get-Process -Id $pidTarget -ErrorAction SilentlyContinue;
  if ($p) { $procs += $p } else { "pid=$pidTarget status=GONE" }
}
$samples = Get-Process | Where-Object { $_.ProcessName -like 'sample-*' };
foreach ($s in $samples) { if (-not ($procs | Where-Object { $_.Id -eq $s.Id })) { $procs += $s } }
if ($procs.Count -eq 0) { "no matching sample processes running" } else {
  foreach ($p in $procs) {
    "pid=$($p.Id) name=$($p.ProcessName) alive=True threads=$($p.Threads.Count) ws_mb=$([math]::Round($p.WorkingSet64/1MB,1)) start=$($p.StartTime)"
    $socks = Get-NetTCPConnection -OwningProcess $p.Id -ErrorAction SilentlyContinue
    if ($socks) { $socks | Select-Object LocalPort,RemoteAddress,RemotePort,State | Format-Table -AutoSize | Out-String -Width 200 }
  }
}
if ($port -gt 0) {
  "== PORT $port SOCKETS =="
  Get-NetTCPConnection -RemotePort $port -ErrorAction SilentlyContinue | Select-Object OwningProcess,LocalPort,RemoteAddress,RemotePort,State | Format-Table -AutoSize | Out-String -Width 200
}`, pid, port)
}

// LinuxProcessInspectCommand inspects one tracked PID (or sample-* processes)
// and sockets on Linux.
func LinuxProcessInspectCommand(pid int, port int) string {
	return fmt.Sprintf(`if [ %d -gt 0 ]; then
  if ps -p %d -o pid,ppid,nlwp,rss,etime,comm,args 2>/dev/null; then true; else echo "pid=%d status=GONE"; fi
fi
echo "== SAMPLE PROCS =="; pgrep -af 'sample-' 2>/dev/null || echo "none"
if [ %d -gt 0 ]; then echo "== PORT %d SOCKETS =="; ss -tnp 2>/dev/null | grep ":%d" || true; fi`,
		pid, pid, pid, port, port, port)
}

// WindowsEventsInspectScript reads recent WER crash events (1000/1001) and
// Defender threat detections.
func WindowsEventsInspectScript() string {
	return `$ErrorActionPreference='SilentlyContinue';
"== WER 1000/1001 ==";
Get-WinEvent -FilterHashtable @{LogName='Application';Id=@(1000,1001)} -MaxEvents 10 -ErrorAction SilentlyContinue |
  ForEach-Object { "$($_.TimeCreated.ToString('s')) | id=$($_.Id) | $($_.Message -replace '\r?\n',' ')" };
"== DEFENDER THREATS ==";
$threats = Get-MpThreatDetection -ErrorAction SilentlyContinue | Select-Object -First 10 InitialDetectionTime,ThreatID,ActionSuccess,Resources;
if ($threats) { $threats | Format-Table -AutoSize | Out-String -Width 220 } else { "none" }`
}

// LinuxEventsInspectCommand reads recent kernel/coredump/journal crash lines.
func LinuxEventsInspectCommand() string {
	return `echo "== DMESG =="; dmesg -T 2>/dev/null | grep -iE 'segfault|trap|killed|oom|sample-' | tail -n 20 || true
echo "== COREDUMPS =="; coredumpctl list --no-pager 2>/dev/null | tail -n 10 || true`
}

// WindowsDumpsInspectScript lists crash dump files in stageDir and
// %LOCALAPPDATA%\CrashDumps.
func WindowsDumpsInspectScript(stageDir string) string {
	return fmt.Sprintf(`$ErrorActionPreference='SilentlyContinue';
$dirs = @('%s', (Join-Path $env:LOCALAPPDATA 'CrashDumps'));
foreach ($dir in $dirs) {
  "== $dir ==";
  if (Test-Path -LiteralPath $dir) {
    Get-ChildItem -LiteralPath $dir -Filter '*.dmp' -File -ErrorAction SilentlyContinue |
      Sort-Object LastWriteTime -Descending | Select-Object -First 20 FullName,Length,LastWriteTime |
      Format-Table -AutoSize | Out-String -Width 240
  } else { "missing" }
}`, StringsQuote(stageDir))
}

// LinuxDumpsInspectCommand lists core dumps in stageDir and standard dirs.
func LinuxDumpsInspectCommand(stageDir string) string {
	return fmt.Sprintf(`for d in %s /var/lib/systemd/coredump /tmp; do
  echo "== $d =="
  find "$d" -maxdepth 1 -type f \( -name '*.dmp' -o -name 'core*' -o -name '*.core' \) -printf '%%p %%s %%TY-%%Tm-%%Td %%TH:%%TM\n' 2>/dev/null | sort -r | head -n 20
done`, ShellQuote(stageDir))
}

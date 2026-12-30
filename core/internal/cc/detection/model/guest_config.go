package model

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultStageDir        = `C:\LitterBox\emp-debug`
	DefaultLinuxStageDir   = "/tmp/emp3r0r-debug"
	DefaultGuestSSHTimeout = 60 * time.Second
	DefaultGuestMaxOutput  = 64 << 10
)

// GuestSSHConfig describes the sandbox guest's SSH endpoint.
type GuestSSHConfig struct {
	Platform       string
	Host           string
	Port           int
	User           string
	KeyPath        string
	KnownHostsPath string
	Fingerprint    string
	Insecure       bool
	ExcludePath    string
	Timeout        time.Duration
	MaxOutput      int
}

// ParseGuestSSHEndpoint parses a user@host:port endpoint. A missing port means 22.
func ParseGuestSSHEndpoint(value string) (user, host string, port int, err error) {
	value = strings.TrimSpace(value)
	if at := strings.LastIndex(value, "@"); at >= 0 {
		user = strings.TrimSpace(value[:at])
		value = strings.TrimSpace(value[at+1:])
	}
	if user == "" {
		return "", "", 0, fmt.Errorf("guest SSH endpoint must include a user")
	}
	if value == "" {
		return "", "", 0, fmt.Errorf("guest SSH endpoint has no host")
	}
	host, portText, splitErr := net.SplitHostPort(value)
	if splitErr != nil {
		host = value
		port = 22
	} else {
		port, err = strconv.Atoi(portText)
		if err != nil || port < 1 || port > 65535 {
			return "", "", 0, fmt.Errorf("guest SSH port %q is invalid", portText)
		}
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return "", "", 0, fmt.Errorf("guest SSH endpoint has no host")
	}
	return user, host, port, nil
}

func (c *GuestSSHConfig) Normalize(storeRoot string) error {
	c.Platform = strings.ToLower(strings.TrimSpace(c.Platform))
	if c.Platform == "" {
		c.Platform = PlatformWindows
	}
	if c.Platform != PlatformWindows && c.Platform != PlatformLinux {
		return fmt.Errorf("guest SSH platform must be windows or linux")
	}
	c.Host = strings.TrimSpace(c.Host)
	c.User = strings.TrimSpace(c.User)
	c.KeyPath = strings.TrimSpace(c.KeyPath)
	c.Fingerprint = strings.TrimSpace(c.Fingerprint)
	if c.Host == "" || c.User == "" {
		return fmt.Errorf("guest SSH requires a host and user")
	}
	if c.Port == 0 {
		c.Port = 22
	}
	if c.Port < 1 || c.Port > 65535 {
		return fmt.Errorf("guest SSH port %d is out of range", c.Port)
	}
	if c.KeyPath == "" {
		return fmt.Errorf("guest SSH requires a private key")
	}
	info, err := os.Stat(c.KeyPath)
	if err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("guest SSH key %q is not readable", c.KeyPath)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("guest SSH key %q must not be accessible by group or others; chmod 600", c.KeyPath)
	}
	if c.KnownHostsPath == "" {
		c.KnownHostsPath = filepath.Join(storeRoot, "guest_known_hosts")
	}
	if c.ExcludePath == "" {
		if c.Platform == PlatformLinux {
			c.ExcludePath = DefaultLinuxStageDir
		} else {
			c.ExcludePath = DefaultStageDir
		}
	}
	if err := ValidateExcludePath(c.ExcludePath, c.Platform); err != nil {
		return err
	}
	if c.Timeout <= 0 {
		c.Timeout = DefaultGuestSSHTimeout
	}
	if c.MaxOutput <= 0 {
		c.MaxOutput = DefaultGuestMaxOutput
	}
	return nil
}

func (c GuestSSHConfig) Addr() string {
	return net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
}

func (c GuestSSHConfig) StageDir() string {
	if strings.TrimSpace(c.ExcludePath) != "" {
		return c.ExcludePath
	}
	if c.Platform == PlatformLinux {
		return DefaultLinuxStageDir
	}
	return DefaultStageDir
}

func ValidateExcludePath(path, platform string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return fmt.Errorf("guest staging path is empty")
	}
	if strings.ContainsAny(path, "\x00\r\n") || HasTraversalPath(path) {
		return fmt.Errorf("guest staging path is invalid")
	}
	if platform == PlatformLinux {
		clean := filepath.Clean(path)
		if !strings.HasPrefix(clean, "/") || clean == "/" {
			return fmt.Errorf("guest staging path must be an absolute non-root Linux path")
		}
		return nil
	}
	lower := strings.ToLower(path)
	if len(lower) < 4 || lower[1:3] != `:\` {
		return fmt.Errorf("guest exclusion path must be absolute")
	}
	if strings.HasSuffix(lower, `:\`) {
		return fmt.Errorf("guest exclusion path must not be a drive root")
	}
	return nil
}

func HasTraversalPath(value string) bool {
	value = strings.ReplaceAll(value, "/", `\`)
	for _, part := range strings.Split(value, `\`) {
		if part == ".." {
			return true
		}
	}
	return false
}

// GuestExclusionStatus reports whether the staging exclusion was already present or added.
type GuestExclusionStatus struct {
	Path    string `json:"path"`
	Present bool   `json:"present"`
	Added   bool   `json:"added"`
}

// GuestExecResult is one bounded command result.
type GuestExecResult struct {
	ExitCode  int    `json:"exit_code"`
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
	Duration  int64  `json:"duration_ms"`
}

// GuestRunner is the sandbox guest command and file surface. The debugger
// worker is the only role that receives it.
type GuestRunner interface {
	Exec(ctx context.Context, command string, timeout time.Duration) (GuestExecResult, error)
	ReadFile(ctx context.Context, path string, offset, limit int64) ([]byte, error)
	EnsureExclusion(ctx context.Context) (GuestExclusionStatus, error)
	Close() error
}

// GuestFileTransfer reports one SFTP transfer between the host and the guest.
type GuestFileTransfer struct {
	LocalPath string `json:"local_path,omitempty"`
	GuestPath string `json:"guest_path"`
	Bytes     int64  `json:"bytes"`
}

// GuestFileTransferrer is the optional SFTP surface implemented by GuestSSH.
type GuestFileTransferrer interface {
	UploadFile(ctx context.Context, localPath, guestPath string) (GuestFileTransfer, error)
	DownloadFile(ctx context.Context, guestPath, localPath string) (GuestFileTransfer, error)
}

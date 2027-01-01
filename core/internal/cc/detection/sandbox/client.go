// Package detection plans and runs payload detonation tests against a
// LitterBox sandbox, then turns the sandbox output into module source feedback.
//
// The sandbox is an operator-side service. Nothing here runs on a target, and
// every active stage (dynamic analysis, EDR detonation) is opt-in because it
// executes the uploaded payload.
package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"

	"github.com/jm33-m0/emp3r0r/core/lib/sanitize"
)

var ErrSandboxUnreachable = errors.New("sandbox unreachable")

const MaxFetchedEDRProfiles = maxFetchedEDRProfiles

func IsSandboxInfrastructureError(err error) bool {
	return isSandboxInfrastructureError(err)
}

func BoolInt(value bool) int { return boolInt(value) }

const (
	// DefaultSandboxURL is the local LitterBox HTTP API.
	DefaultSandboxURL = "http://127.0.0.1:1337"
	// DefaultLinuxSandboxURL is the local PenguinBox SSH-tunnel endpoint.
	DefaultLinuxSandboxURL = "http://127.0.0.1:1338"

	// Linux tracee/falco results routinely carry tens of thousands of events
	// and exceed 64 MiB on a noisy container run.
	maxSandboxResponse = 256 << 20
	maxUploadBytes     = 100 << 20
	maxErrorExcerpt    = 512
)

// SandboxHTTPError preserves the HTTP status so the loop can distinguish a
// retryable sandbox outage or lock contention from a real analysis failure.
type SandboxHTTPError struct {
	Method string
	Path   string
	Status int
	Body   string
}

func (e *SandboxHTTPError) Error() string {
	return fmt.Sprintf("sandbox %s %s: HTTP %d: %s", e.Method, e.Path, e.Status, e.Body)
}

func (e *SandboxHTTPError) Retryable() bool {
	switch e.Status {
	case http.StatusRequestTimeout, http.StatusConflict, http.StatusLocked, http.StatusTooManyRequests:
		return true
	}
	return e.Status >= http.StatusInternalServerError
}

// isSandboxInfrastructureError reports a failure that says nothing about the
// candidate: unreachable transport, a busy sandbox lock, or a transient 5xx.
func isSandboxInfrastructureError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if errors.Is(err, ErrSandboxUnreachable) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var httpErr *SandboxHTTPError
	if errors.As(err, &httpErr) {
		return httpErr.Retryable()
	}
	var netErr net.Error
	return errors.As(err, &netErr)
}

// Scanner is one configured sandbox analyzer.
type Scanner struct {
	Group   string `json:"group"`
	Name    string `json:"name"`
	Status  string `json:"status"`
	Enabled bool   `json:"enabled"`
	Exists  bool   `json:"exists"`
}

// Health is the sandbox capability snapshot used to build a plan.
type Health struct {
	URL          string    `json:"url,omitempty"`
	Available    bool      `json:"available"`
	Status       string    `json:"status,omitempty"`
	Scanners     []Scanner `json:"scanners,omitempty"`
	EDRProfiles  []string  `json:"edr_profiles,omitempty"`
	EDRAgents    []string  `json:"edr_agents,omitempty"`
	Issues       []string  `json:"issues,omitempty"`
	Error        string    `json:"error,omitempty"`
	ProbedAtUnix int64     `json:"probed_at,omitempty"`
}

// Tools returns the available scanner names for one group.
func (h Health) Tools(group string) []string {
	var out []string
	for _, scanner := range h.Scanners {
		if scanner.Group != group || !scanner.Enabled || !scanner.Exists || scanner.Status != "ok" {
			continue
		}
		out = append(out, scanner.Name)
	}
	return out
}

// Client talks to the LitterBox HTTP API.
type Client struct {
	baseURL string
	http    *http.Client
}

// NewClient validates a sandbox URL. An empty value selects the local sandbox.
func NewClient(baseURL string) (*Client, error) {
	baseURL = strings.TrimSpace(baseURL)
	if baseURL == "" {
		baseURL = DefaultSandboxURL
	}
	parsed, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("sandbox URL: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("sandbox URL must be http or https")
	}
	if parsed.Host == "" {
		return nil, fmt.Errorf("sandbox URL has no host")
	}
	if parsed.User != nil {
		return nil, fmt.Errorf("sandbox URL must not carry credentials")
	}
	parsed.Path = strings.TrimRight(parsed.Path, "/")
	return &Client{
		baseURL: parsed.String(),
		// Rely on per-request context deadlines (with a fallback in doOnce) so
		// long --sandbox-exec-timeout windows are not cut at 15 minutes.
		http: &http.Client{Timeout: 0},
	}, nil
}

// DefaultSandboxURLForPlatform selects the local lab endpoint. An explicit
// EMP3R0R_DETECTION_SANDBOX always wins; the platform-specific defaults keep
// the common local setups working without flags.
func DefaultSandboxURLForPlatform(platform string) string {
	if value := strings.TrimSpace(os.Getenv("EMP3R0R_DETECTION_SANDBOX")); value != "" {
		return value
	}
	if strings.EqualFold(strings.TrimSpace(platform), "linux") {
		return DefaultLinuxSandboxURL
	}
	return DefaultSandboxURL
}

// URL returns the normalized sandbox base URL.
func (c *Client) URL() string { return c.baseURL }

// do sends one request and returns a bounded body. Idempotent GET requests with
// no body retry transient transport errors (such as loopback connection resets)
// so a single dropped socket does not discard a completed analyzer result.
func (c *Client) do(ctx context.Context, method, path, contentType string, body io.Reader) ([]byte, int, error) {
	maxAttempts := 1
	if method == http.MethodGet && body == nil {
		maxAttempts = 3
	}
	var lastErr error
	for attempt := range maxAttempts {
		if attempt > 0 {
			delay := time.Duration(attempt) * 250 * time.Millisecond
			select {
			case <-ctx.Done():
				return nil, 0, ctx.Err()
			case <-time.After(delay):
			}
		}
		data, status, err, retryable := c.doOnce(ctx, method, path, contentType, body)
		if err == nil || !retryable || ctx.Err() != nil {
			return data, status, err
		}
		lastErr = err
	}
	return nil, 0, lastErr
}

const defaultClientRequestTimeout = 15 * time.Minute

func (c *Client) doOnce(ctx context.Context, method, path, contentType string, body io.Reader) ([]byte, int, error, bool) {
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultClientRequestTimeout)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return nil, 0, fmt.Errorf("sandbox request: %w", err), false
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("sandbox %s %s: %w", method, path, err), true
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxSandboxResponse+1))
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("read sandbox response: %w", err), true
	}
	if len(data) > maxSandboxResponse {
		return nil, resp.StatusCode, fmt.Errorf("sandbox response exceeds %d bytes", maxSandboxResponse), false
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return data, resp.StatusCode, &SandboxHTTPError{
			Method: method, Path: path, Status: resp.StatusCode, Body: excerpt(data),
		}, false
	}
	return data, resp.StatusCode, nil, false
}

func excerpt(data []byte) string {
	text := sanitize.SanitizeOneLine(string(data))
	if len(text) > maxErrorExcerpt {
		text = text[:maxErrorExcerpt]
	}
	return text
}

// Probe reads the sandbox health and EDR profile inventory.
func (c *Client) Probe(ctx context.Context) Health {
	health := Health{URL: c.baseURL, ProbedAtUnix: time.Now().Unix()}
	data, status, err := c.do(ctx, http.MethodGet, "/health", "", nil)
	if err != nil && status != http.StatusServiceUnavailable {
		health.Error = err.Error()
		return health
	}
	var raw struct {
		Scanners struct {
			Rows []Scanner `json:"rows"`
		} `json:"scanners"`
		EDRAgents struct {
			Agents []struct {
				Profile string `json:"profile"`
				Name    string `json:"name"`
				URL     string `json:"url"`
				OK      bool   `json:"ok"`
			} `json:"agents"`
		} `json:"edr_agents"`
		Issues []string `json:"issues"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		health.Error = fmt.Sprintf("decode sandbox health: %v", err)
		return health
	}
	health.Available = true
	health.Scanners = raw.Scanners.Rows
	health.Issues = append(health.Issues, raw.Issues...)
	for _, agent := range raw.EDRAgents.Agents {
		name := agent.Profile
		if name == "" {
			name = agent.Name
		}
		if name != "" {
			health.EDRAgents = append(health.EDRAgents, name)
		}
	}

	profiles, _, err := c.do(ctx, http.MethodGet, "/api/edr/profiles", "", nil)
	if err != nil {
		health.Issues = append(health.Issues, "EDR profiles: "+err.Error())
	} else {
		var rawProfiles struct {
			Profiles []struct {
				Name        string `json:"name"`
				DisplayName string `json:"display_name"`
				Kind        string `json:"kind"`
			} `json:"profiles"`
		}
		if err := json.Unmarshal(profiles, &rawProfiles); err != nil {
			health.Issues = append(health.Issues, "decode EDR profiles: "+err.Error())
		} else {
			for _, profile := range rawProfiles.Profiles {
				if profile.Name != "" {
					health.EDRProfiles = append(health.EDRProfiles, profile.Name)
				}
			}
		}
	}
	if len(health.Tools("static")) == 0 && len(health.Tools("dynamic")) == 0 {
		health.Issues = append(health.Issues, "no sandbox scanners are available")
	}
	health.Status = "ok"
	return health
}

// Upload streams one artifact to the sandbox without an execution window override.
func (c *Client) Upload(ctx context.Context, path string) (model.Upload, error) {
	return c.UploadWithTimeout(ctx, path, 0)
}

// UploadWithTimeout streams one artifact to the sandbox and records a default
// execution window on the upload. A positive execTimeout is applied by
// LitterBox to later analyses unless a per-analysis timeout overrides it.
func (c *Client) UploadWithTimeout(ctx context.Context, path string, execTimeout time.Duration) (model.Upload, error) {
	file, err := os.Open(path)
	if err != nil {
		return model.Upload{}, fmt.Errorf("open artifact: %w", err)
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return model.Upload{}, fmt.Errorf("stat artifact: %w", err)
	}
	if !info.Mode().IsRegular() {
		return model.Upload{}, fmt.Errorf("artifact is not a regular file")
	}
	if info.Size() <= 0 {
		return model.Upload{}, fmt.Errorf("artifact is empty")
	}
	if info.Size() > maxUploadBytes {
		return model.Upload{}, fmt.Errorf("artifact exceeds the %d byte sandbox limit", maxUploadBytes)
	}
	name := filepath.Base(path)
	if filepath.Ext(name) == "" {
		name += ".bin"
	}
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	done := make(chan struct{})
	go func() {
		defer close(done)
		var partErr error
		if seconds := analysisExecTimeoutSeconds(execTimeout); seconds > 0 {
			partErr = mw.WriteField("exec_timeout", fmt.Sprintf("%d", seconds))
		}
		if partErr == nil {
			var part io.Writer
			part, partErr = mw.CreateFormFile("file", name)
			if partErr == nil {
				_, partErr = io.Copy(part, file)
			}
		}
		if closeErr := mw.Close(); partErr == nil {
			partErr = closeErr
		}
		pw.CloseWithError(partErr)
	}()
	data, _, err := c.do(ctx, http.MethodPost, "/upload", mw.FormDataContentType(), pr)
	if err != nil {
		pr.CloseWithError(err)
		<-done
		return model.Upload{}, err
	}
	<-done
	var response struct {
		FileInfo struct {
			MD5      string `json:"md5"`
			SHA256   string `json:"sha256"`
			Size     int64  `json:"size"`
			Name     string `json:"original_name"`
			Detected struct {
				Family string `json:"family"`
				Type   string `json:"type"`
			} `json:"detected_type"`
		} `json:"file_info"`
	}
	if err := json.Unmarshal(data, &response); err != nil {
		return model.Upload{}, fmt.Errorf("decode sandbox upload: %w", err)
	}
	if response.FileInfo.MD5 == "" {
		return model.Upload{}, errors.New("sandbox upload returned no MD5")
	}
	upload := model.Upload{
		MD5:    response.FileInfo.MD5,
		SHA256: response.FileInfo.SHA256,
		Name:   response.FileInfo.Name,
		Size:   response.FileInfo.Size,
	}
	if upload.Name == "" {
		upload.Name = name
	}
	if response.FileInfo.Detected.Family != "" {
		upload.DetectedType = response.FileInfo.Detected.Family
		if response.FileInfo.Detected.Type != "" {
			upload.DetectedType += "/" + response.FileInfo.Detected.Type
		}
	}
	return upload, nil
}

type analysisRequest struct {
	Args        []string `json:"args,omitempty"`
	ExecTimeout int      `json:"exec_timeout,omitempty"`
}

// analysisArgsBody encodes sandbox analysis arguments and an optional
// per-request execution window. DLL payloads need the exported entry point as
// the first argument so LitterBox and Whiskers can launch them through
// rundll32.
func analysisArgsBody(args []string, execTimeout time.Duration) (io.Reader, error) {
	request := analysisRequest{Args: args, ExecTimeout: analysisExecTimeoutSeconds(execTimeout)}
	if len(request.Args) == 0 && request.ExecTimeout == 0 {
		return nil, nil
	}
	data, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("encode sandbox analysis request: %w", err)
	}
	return bytes.NewReader(data), nil
}

// DefaultAnalysisExecTimeout is the per-request sample runtime window the
// detection loop sends to LitterBox. The sandbox allows 0..1800 seconds.
const (
	DefaultAnalysisExecTimeout = 2 * time.Minute
	MaxAnalysisExecTimeout     = 30 * time.Minute
)

func analysisExecTimeoutSeconds(execTimeout time.Duration) int {
	if execTimeout <= 0 {
		return 0
	}
	if execTimeout > MaxAnalysisExecTimeout {
		execTimeout = MaxAnalysisExecTimeout
	}
	seconds := int((execTimeout + time.Second - 1) / time.Second)
	if seconds < 1 {
		seconds = 1
	}
	if max := int(MaxAnalysisExecTimeout / time.Second); seconds > max {
		seconds = max
	}
	return seconds
}

// Analyze runs a passive (static) or active (dynamic) analysis and returns the
// saved result block.
func (c *Client) Analyze(ctx context.Context, md5 string, kind model.StageKind, wait bool, args []string) (json.RawMessage, error) {
	return c.AnalyzeWithTimeout(ctx, md5, kind, wait, args, 0)
}

// AnalyzeWithTimeout runs an analysis with an explicit sandbox runtime window.
// A positive execTimeout overrides LitterBox's profile/config execution window.
func (c *Client) AnalyzeWithTimeout(ctx context.Context, md5 string, kind model.StageKind, wait bool, args []string, execTimeout time.Duration) (json.RawMessage, error) {
	if kind != model.StageStatic && kind != model.StageDynamic {
		return nil, fmt.Errorf("unsupported analysis kind %q", kind)
	}
	path := fmt.Sprintf("/analyze/%s/%s?wait=%d", kind, url.PathEscape(md5), boolInt(wait))
	var body io.Reader
	if kind == model.StageDynamic {
		var err error
		body, err = analysisArgsBody(args, execTimeout)
		if err != nil {
			return nil, err
		}
	}
	data, _, err := c.do(ctx, http.MethodPost, path, "application/json", body)
	if err != nil {
		return nil, err
	}
	if kind == model.StageDynamic {
		// The dynamic endpoint also persists results; read the saved copy so
		// every stage returns the same shape.
		return c.Results(ctx, kind, md5)
	}
	var response struct {
		Status  string          `json:"status"`
		Results json.RawMessage `json:"results"`
		Error   string          `json:"error"`
	}
	if err := json.Unmarshal(data, &response); err != nil {
		return nil, fmt.Errorf("decode sandbox %s result: %w", kind, err)
	}
	if response.Status != "" && response.Status != "success" {
		if response.Error != "" {
			return nil, fmt.Errorf("sandbox %s: %s", kind, excerpt([]byte(response.Error)))
		}
		return nil, fmt.Errorf("sandbox %s: %s", kind, response.Status)
	}
	if len(response.Results) > 0 {
		return response.Results, nil
	}
	return c.Results(ctx, kind, md5)
}

// Results returns one saved result block.
func (c *Client) Results(ctx context.Context, kind model.StageKind, md5 string) (json.RawMessage, error) {
	path := fmt.Sprintf("/api/results/%s/%s", kind, url.PathEscape(md5))
	data, _, err := c.do(ctx, http.MethodGet, path, "", nil)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(data), nil
}

const maxFetchedEDRProfiles = 32

// SandboxResults is every saved result block for one upload: file info,
// static and dynamic analyzers, BYOVD output, and EDR profiles. The detection
// loop stores all of them with the run.
type SandboxResults struct {
	Info      json.RawMessage
	Static    json.RawMessage
	Dynamic   json.RawMessage
	HolyGrail json.RawMessage
	EDR       map[string]json.RawMessage
	Warnings  []string
}

// Empty reports whether the sandbox produced no saved result block.
func (r SandboxResults) Empty() bool {
	return len(r.Info) == 0 && len(r.Static) == 0 && len(r.Dynamic) == 0 &&
		len(r.HolyGrail) == 0 && len(r.EDR) == 0
}

// FetchResults fetches every saved result block for an upload. The caller may
// pass already-fetched static and dynamic blocks so a run does not request the
// same large result twice. Missing optional blocks are recorded as warnings; a
// single unavailable analyzer must not hide the blocks that did complete.
func (c *Client) FetchResults(ctx context.Context, md5 string, static, dynamic json.RawMessage) SandboxResults {
	out := SandboxResults{EDR: map[string]json.RawMessage{}}
	fetch := func(kind string) json.RawMessage {
		data, status, err := c.do(ctx, http.MethodGet,
			fmt.Sprintf("/api/results/%s/%s", kind, url.PathEscape(md5)), "", nil)
		if err != nil {
			if status != http.StatusNotFound {
				out.Warnings = append(out.Warnings, kind+" results: "+err.Error())
			}
			return nil
		}
		return data
	}
	out.Info = fetch("info")
	out.Static = static
	if len(out.Static) == 0 {
		out.Static = fetch("static")
	}
	out.Dynamic = dynamic
	if len(out.Dynamic) == 0 {
		out.Dynamic = fetch("dynamic")
	}
	out.HolyGrail = fetch("holygrail")

	data, status, err := c.do(ctx, http.MethodGet, "/api/results/edr/"+url.PathEscape(md5), "", nil)
	if err != nil {
		if status != http.StatusNotFound {
			out.Warnings = append(out.Warnings, "EDR index: "+err.Error())
		}
		return out
	}
	var index struct {
		Profiles []string `json:"profiles"`
	}
	if err := json.Unmarshal(data, &index); err != nil {
		out.Warnings = append(out.Warnings, "EDR index: "+err.Error())
		return out
	}
	if len(index.Profiles) > maxFetchedEDRProfiles {
		out.Warnings = append(out.Warnings, fmt.Sprintf("EDR profiles truncated from %d to %d", len(index.Profiles), maxFetchedEDRProfiles))
		index.Profiles = index.Profiles[:maxFetchedEDRProfiles]
	}
	for _, profile := range index.Profiles {
		profile = strings.TrimSpace(profile)
		if profile == "" {
			continue
		}
		edr, edrStatus, edrErr := c.do(ctx, http.MethodGet,
			fmt.Sprintf("/api/results/edr/%s/%s", url.PathEscape(profile), url.PathEscape(md5)), "", nil)
		if edrErr != nil {
			if edrStatus != http.StatusNotFound {
				out.Warnings = append(out.Warnings, "EDR "+profile+": "+edrErr.Error())
			}
			continue
		}
		out.EDR[profile] = edr
	}
	return out
}

// Risk returns the aggregate detection assessment.
func (c *Client) Risk(ctx context.Context, md5 string) (model.Risk, error) {
	data, _, err := c.do(ctx, http.MethodGet, "/api/results/risk/"+url.PathEscape(md5), "", nil)
	if err != nil {
		return model.Risk{}, err
	}
	var risk model.Risk
	if err := json.Unmarshal(data, &risk); err != nil {
		return model.Risk{}, fmt.Errorf("decode risk assessment: %w", err)
	}
	return risk, nil
}

// Info returns the uploaded file metadata, including PE structure when present.
func (c *Client) Info(ctx context.Context, md5 string) (json.RawMessage, error) {
	data, _, err := c.do(ctx, http.MethodGet, "/api/results/info/"+url.PathEscape(md5), "", nil)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(data), nil
}

// AnalyzeEDR dispatches the artifact to one EDR profile and waits for the saved
// correlation result. args carries the DLL entry point when the artifact is a
// DLL; LitterBox forwards it to the Whiskers executable_args field.
func (c *Client) AnalyzeEDR(ctx context.Context, profile, md5 string, timeout time.Duration, args []string) (json.RawMessage, error) {
	return c.AnalyzeEDRWithTimeout(ctx, profile, md5, timeout, args, 0)
}

// AnalyzeEDRWithTimeout dispatches the artifact to one EDR profile with an
// explicit sample runtime window and ensures the alert polling timeout outlasts
// execTimeout.
func (c *Client) AnalyzeEDRWithTimeout(ctx context.Context, profile, md5 string, timeout time.Duration, args []string, execTimeout time.Duration) (json.RawMessage, error) {
	if strings.TrimSpace(profile) == "" {
		return nil, errors.New("EDR profile is required")
	}
	if timeout <= 0 {
		timeout = 3 * time.Minute
	}
	if seconds := analysisExecTimeoutSeconds(execTimeout); seconds > 0 {
		minPoll := time.Duration(seconds)*time.Second + 3*time.Minute
		if timeout < minPoll {
			timeout = minPoll
		}
	}
	path := fmt.Sprintf("/analyze/edr/%s/%s", url.PathEscape(profile), url.PathEscape(md5))
	body, err := analysisArgsBody(args, execTimeout)
	if err != nil {
		return nil, err
	}
	data, _, err := c.do(ctx, http.MethodPost, path, "application/json", body)
	if err != nil {
		return nil, err
	}
	var phase1 struct {
		Status string `json:"status"`
		Error  string `json:"error"`
	}
	if err := json.Unmarshal(data, &phase1); err != nil {
		return nil, fmt.Errorf("decode EDR dispatch: %w", err)
	}
	if phase1.Status != "" && phase1.Status != "polling_alerts" && phase1.Status != "success" {
		if phase1.Error != "" {
			return nil, fmt.Errorf("EDR dispatch: %s", excerpt([]byte(phase1.Error)))
		}
		return nil, fmt.Errorf("EDR dispatch: %s", phase1.Status)
	}
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		result, err := c.edrResults(ctx, profile, md5)
		if err == nil {
			var status struct {
				Status string `json:"status"`
			}
			if json.Unmarshal(result, &status) == nil && status.Status != "polling_alerts" {
				return result, nil
			}
		} else {
			lastErr = err
		}
		if time.Now().After(deadline) {
			if lastErr == nil {
				lastErr = errors.New("still polling for correlated alerts")
			}
			return nil, fmt.Errorf("EDR results for %s: %w", profile, lastErr)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(3 * time.Second):
		}
	}
}

func (c *Client) edrResults(ctx context.Context, profile, md5 string) (json.RawMessage, error) {
	path := fmt.Sprintf("/api/results/edr/%s/%s", url.PathEscape(profile), url.PathEscape(md5))
	data, _, err := c.do(ctx, http.MethodGet, path, "", nil)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(data), nil
}

// BaseURL returns the configured sandbox base URL.
func (c *Client) BaseURL() string {
	if c == nil {
		return ""
	}
	return c.baseURL
}

// FetchRules retrieves the active YAML telemetry ruleset served by LitterBox at
// GET /api/rules so emp3r0r can stay synchronized with a sandbox's custom scoring.
func (c *Client) FetchRules(ctx context.Context) (*model.TelemetryRuleSet, error) {
	data, _, err := c.do(ctx, http.MethodGet, "/api/rules", "", nil)
	if err != nil {
		return nil, err
	}
	return model.ParseRuleSet(data, c.baseURL+"/api/rules")
}

// PushRules uploads a custom YAML telemetry ruleset to LitterBox via
// PUT /api/rules so both emp3r0r and LitterBox score with the exact same rules
// on the fly. When persist is true, LitterBox also writes the YAML to disk.
func (c *Client) PushRules(ctx context.Context, rawYAML []byte, persist bool) error {
	path := "/api/rules"
	if persist {
		path += "?persist=1"
	}
	_, _, err := c.do(ctx, http.MethodPut, path, "text/yaml; charset=utf-8", bytes.NewReader(rawYAML))
	return err
}

// ResetRules clears any live API rules override on LitterBox via DELETE /api/rules.
func (c *Client) ResetRules(ctx context.Context) error {
	_, _, err := c.do(ctx, http.MethodDelete, "/api/rules", "", nil)
	return err
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

package transport

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/def"
)

// TestApplyMalleableConfigAvoidsGoUserAgent guards the request header the C
// agent never sends: an absent profile must not fall back to Go's default UA.
func TestApplyMalleableConfigAvoidsGoUserAgent(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	applyMalleableConfig(req, nil, "session")
	ua := req.Header.Get("User-Agent")
	if ua == "" || strings.Contains(ua, "Go-http-client") {
		t.Fatalf("fallback User-Agent = %q", ua)
	}
	if !strings.Contains(ua, "Mozilla/5.0") {
		t.Fatalf("fallback User-Agent is not browser-like: %q", ua)
	}
	if again := defaultBrowserUserAgent(); again != ua {
		t.Fatalf("User-Agent changed between requests: %q then %q", ua, again)
	}

	custom := &def.MalleableHTTPConfig{
		CustomHeaders: map[string]string{"User-Agent": "custom-agent"},
	}
	customReq := httptest.NewRequest(http.MethodGet, "/", nil)
	applyMalleableConfig(customReq, custom, "session")
	if got := customReq.Header.Get("User-Agent"); got != "custom-agent" {
		t.Fatalf("configured User-Agent was replaced: %q", got)
	}
}

// TestTuneC2TransportMatchesCProducer pins the two settings that keep the Go
// agent's sockets and request headers aligned with the C agent's raw transport.
func TestTuneC2TransportMatchesCProducer(t *testing.T) {
	tr := tuneC2Transport(&http.Transport{})
	if tr == nil {
		t.Fatal("tuneC2Transport returned nil for a transport")
	}
	if !tr.DisableKeepAlives {
		t.Fatal("C2 transport still keeps idle sockets alive")
	}
	if !tr.DisableCompression {
		t.Fatal("C2 transport still advertises gzip")
	}
	if tuneC2Transport(nil) != nil {
		t.Fatal("tuneC2Transport(nil) did not return nil")
	}
}

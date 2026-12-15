//go:build with_utls

package transport

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	utls "github.com/refraction-networking/utls"
)

// TestUTLSRoundTripper_HTTP11AndHybridCurves verifies that uTLS negotiates
// HTTP/1.1 when the server does not advertise h2, keeps Connection: close and
// no gzip negotiation, and never triggers an unsupported X25519MLKEM768 HRR
// against a server with Go's default TLS 1.3 curve preferences.
func TestUTLSRoundTripper_HTTP11AndHybridCurves(t *testing.T) {
	caPEM, serverCert := generateCerts(t)
	rootCAs, err := ExtractCABundle(caPEM)
	if err != nil {
		t.Fatalf("ExtractCABundle: %v", err)
	}

	var protoMajor atomic.Int32
	var sawClose atomic.Bool
	var sawEncoding atomic.Value

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		protoMajor.Store(int32(r.ProtoMajor))
		sawClose.Store(r.Close)
		sawEncoding.Store(r.Header.Get("Accept-Encoding"))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("http1-ok"))
	}))
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		NextProtos:   []string{"http/1.1"},
		MinVersion:   tls.VersionTLS12,
	}
	server.StartTLS()
	defer server.Close()

	// Run multiple independent randomized ClientHellos so both the
	// X25519MLKEM768 key-share and no-key-share coin flips are exercised.
	for i := range 20 {
		rt, err := NewUTLSRoundTripper("hellorandomizedalpn", &utls.Config{
			ServerName: "127.0.0.1",
			RootCAs:    rootCAs,
		}, nil)
		if err != nil {
			t.Fatalf("iter %d: NewUTLSRoundTripper: %v", i, err)
		}
		client := &http.Client{Transport: rt}
		resp, err := client.Get(server.URL)
		if err != nil {
			t.Fatalf("iter %d: GET %s: %v", i, server.URL, err)
		}
		body, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if readErr != nil {
			t.Fatalf("iter %d: read body: %v", i, readErr)
		}
		if string(body) != "http1-ok" {
			t.Fatalf("iter %d: body = %q, want http1-ok", i, string(body))
		}
		if got := protoMajor.Load(); got != 1 {
			t.Fatalf("iter %d: ProtoMajor = %d, want 1", i, got)
		}
		if !sawClose.Load() {
			t.Fatalf("iter %d: expected Connection: close on HTTP/1.1 transport", i)
		}
		if enc, _ := sawEncoding.Load().(string); enc != "" {
			t.Fatalf("iter %d: unexpected Accept-Encoding %q", i, enc)
		}
	}
}

// TestUTLSRoundTripper_HTTP2NoCompression verifies that uTLS selects an HTTP/2
// transport when the server negotiates h2 and disables automatic gzip headers.
func TestUTLSRoundTripper_HTTP2NoCompression(t *testing.T) {
	caPEM, serverCert := generateCerts(t)
	rootCAs, err := ExtractCABundle(caPEM)
	if err != nil {
		t.Fatalf("ExtractCABundle: %v", err)
	}

	var protoMajor atomic.Int32
	var sawEncoding atomic.Value

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		protoMajor.Store(int32(r.ProtoMajor))
		sawEncoding.Store(r.Header.Get("Accept-Encoding"))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("h2-ok"))
	}))
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		NextProtos:   []string{"h2"},
		MinVersion:   tls.VersionTLS12,
	}
	server.StartTLS()
	defer server.Close()

	for i := range 10 {
		rt, err := NewUTLSRoundTripper("hellorandomizedalpn", &utls.Config{
			ServerName: "127.0.0.1",
			RootCAs:    rootCAs,
		}, nil)
		if err != nil {
			t.Fatalf("iter %d: NewUTLSRoundTripper: %v", i, err)
		}
		client := &http.Client{Transport: rt}
		resp, err := client.Get(server.URL)
		if err != nil {
			t.Fatalf("iter %d: GET %s: %v", i, server.URL, err)
		}
		body, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if readErr != nil {
			t.Fatalf("iter %d: read body: %v", i, readErr)
		}
		if string(body) != "h2-ok" {
			t.Fatalf("iter %d: body = %q, want h2-ok", i, string(body))
		}
		if got := protoMajor.Load(); got != 2 {
			t.Fatalf("iter %d: ProtoMajor = %d, want 2", i, got)
		}
		if enc, _ := sawEncoding.Load().(string); enc != "" {
			t.Fatalf("iter %d: unexpected Accept-Encoding %q", i, enc)
		}
	}
}

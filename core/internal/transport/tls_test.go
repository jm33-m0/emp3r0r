package transport

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Helper to generate a self-signed CA and a server cert signed by it
func generateCerts(t *testing.T) (caPEM []byte, serverCert tls.Certificate) {
	// 1. Generate CA
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate CA key: %v", err)
	}

	caTemplate := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization: []string{"Test CA"},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	caBytes, err := x509.CreateCertificate(rand.Reader, &caTemplate, &caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("Failed to create CA cert: %v", err)
	}

	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caBytes})

	// 2. Generate Server Cert
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate server key: %v", err)
	}

	serverTemplate := x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject: pkix.Name{
			Organization: []string{"Test Server"},
		},
		NotBefore:   time.Now(),
		NotAfter:    time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}

	serverBytes, err := x509.CreateCertificate(rand.Reader, &serverTemplate, &caTemplate, &serverKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("Failed to create server cert: %v", err)
	}

	serverPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverBytes})
	serverKeyBytes, err := x509.MarshalECPrivateKey(serverKey)
	if err != nil {
		t.Fatalf("Failed to marshal server key: %v", err)
	}
	serverKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: serverKeyBytes})

	serverCert, err = tls.X509KeyPair(serverPEM, serverKeyPEM)
	if err != nil {
		t.Fatalf("Failed to load server key pair: %v", err)
	}

	return caPEM, serverCert
}

func TestCreateEmp3r0rHTTPClient(t *testing.T) {
	// Generate certs
	caPEM, serverCert := generateCerts(t)

	// Set global CACrtPEM so CreateEmp3r0rHTTPClient picks it up
	originalCACrtPEM := GetCACrtPEM()
	SetCACrtPEM(caPEM)
	defer func() { SetCACrtPEM(originalCACrtPEM) }()

	// Start Mock HTTPS Server
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	}))
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		NextProtos:   []string{"h2"},
		CurvePreferences: []tls.CurveID{
			tls.CurveP256,
			tls.X25519,
		},
		MinVersion: tls.VersionTLS12,
	}
	server.StartTLS()
	defer server.Close()

	t.Run("Direct Connection", func(t *testing.T) {
		client := CreateEmp3r0rHTTPClient(server.URL, "")
		if client == nil {
			t.Fatal("CreateEmp3r0rHTTPClient returned nil")
		}

		resp, err := client.Get(server.URL)
		if err != nil {
			t.Fatalf("Failed to make request: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Errorf("Expected status 200, got %d", resp.StatusCode)
		}
	})

	t.Run("Proxy Connection", func(t *testing.T) {
		// Start Mock HTTP Proxy
		proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect {
				http.Error(w, "Only CONNECT supported", http.StatusMethodNotAllowed)
				return
			}
			destConn, err := net.DialTimeout("tcp", r.Host, 10*time.Second)
			if err != nil {
				http.Error(w, err.Error(), http.StatusServiceUnavailable)
				return
			}
			hijacker, ok := w.(http.Hijacker)
			if !ok {
				destConn.Close()
				http.Error(w, "Hijacking not supported", http.StatusInternalServerError)
				return
			}
			clientConn, bufrw, err := hijacker.Hijack()
			if err != nil {
				destConn.Close()
				http.Error(w, err.Error(), http.StatusServiceUnavailable)
				return
			}
			if _, err := bufrw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
				destConn.Close()
				clientConn.Close()
				return
			}
			if err := bufrw.Flush(); err != nil {
				destConn.Close()
				clientConn.Close()
				return
			}
			go func() {
				defer destConn.Close()
				defer clientConn.Close()
				_, _ = io.Copy(destConn, bufrw)
			}()
			go func() {
				defer clientConn.Close()
				defer destConn.Close()
				_, _ = io.Copy(clientConn, destConn)
			}()
		}))
		defer proxy.Close()

		client := CreateEmp3r0rHTTPClient(server.URL, proxy.URL)
		if client == nil {
			t.Fatal("CreateEmp3r0rHTTPClient returned nil")
		}

		resp, err := client.Get(server.URL)
		if err != nil {
			t.Fatalf("Failed to make request via proxy: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Errorf("Expected status 200, got %d", resp.StatusCode)
		}
	})
}

// TestCreateEmp3r0rHTTPClientCustomSNI verifies the operator can send an
// arbitrary cover SNI while the server certificate is still verified against
// the real C2 host. The C2 listener presents its cert regardless of SNI.
func TestCreateEmp3r0rHTTPClientCustomSNI(t *testing.T) {
	caPEM, serverCert := generateCerts(t)

	originalCACrtPEM := GetCACrtPEM()
	SetCACrtPEM(caPEM)
	defer func() { SetCACrtPEM(originalCACrtPEM) }()

	sniCh := make(chan string, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		NextProtos:   []string{"h2"},
		MinVersion:   tls.VersionTLS12,
		// Mirror the C2 listener: restrict curves so the client never hits
		// uTLS's HelloRetryRequest path for the X25519MLKEM768 hybrid.
		CurvePreferences: []tls.CurveID{tls.CurveP256, tls.X25519},
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			select {
			case sniCh <- chi.ServerName:
			default:
			}
			return nil, nil
		},
	}
	server.StartTLS()
	defer server.Close()

	SetC2ServerName("cover.example.net")
	defer SetC2ServerName("")

	client := CreateEmp3r0rHTTPClient(server.URL, "")
	if client == nil {
		t.Fatal("CreateEmp3r0rHTTPClient returned nil")
	}
	client.Timeout = 5 * time.Second

	resp, err := client.Get(server.URL)
	if err != nil {
		t.Fatalf("request with custom SNI failed (CA verification against the real host must still pass): %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	select {
	case sni := <-sniCh:
		if sni != "cover.example.net" {
			t.Fatalf("server saw SNI %q, want cover.example.net", sni)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server never observed a ClientHello")
	}
}

func TestCreatePreflightHTTPClient(t *testing.T) {
	// Generate certs
	caPEM, serverCert := generateCerts(t)

	// Set global CACrtPEM so CreatePreflightHTTPClient picks it up
	originalCACrtPEM := GetCACrtPEM()
	SetCACrtPEM(caPEM)
	defer func() { SetCACrtPEM(originalCACrtPEM) }()

	// Start Mock HTTPS Server
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("preflight ok"))
	}))
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		NextProtos:   []string{"h2"},
		CurvePreferences: []tls.CurveID{
			tls.CurveP256,
			tls.X25519,
		},
		MinVersion: tls.VersionTLS12,
	}
	server.StartTLS()
	defer server.Close()

	t.Run("Preflight Client", func(t *testing.T) {
		client := CreatePreflightHTTPClient(server.URL)
		if client == nil {
			t.Fatal("CreatePreflightHTTPClient returned nil")
		}

		// Verify timeout is set
		if client.Timeout != 30*time.Second {
			t.Errorf("Expected timeout to be 30s, got %v", client.Timeout)
		}

		resp, err := client.Get(server.URL)
		if err != nil {
			t.Fatalf("Failed to make request: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Errorf("Expected status 200, got %d", resp.StatusCode)
		}

		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("Failed to read response body: %v", err)
		}

		if string(body) != "preflight ok" {
			t.Errorf("Expected 'preflight ok', got '%s'", string(body))
		}
	})
}

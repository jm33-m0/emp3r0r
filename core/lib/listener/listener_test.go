package listener

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/jm33-m0/emp3r0r/core/lib/util"
)

func freeListenerPort(t *testing.T, network string) string {
	t.Helper()
	if network == "udp" {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("reserve udp port: %v", err)
		}
		defer pc.Close()
		return strconv.Itoa(pc.LocalAddr().(*net.UDPAddr).Port)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve tcp port: %v", err)
	}
	defer ln.Close()
	return strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
}

func waitTCPReady(t *testing.T, port string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", "127.0.0.1:"+port, 100*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("listener on port %s did not start", port)
}

func selfSignedTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}
}

// TestDeriveKeyAndRC4Parity verifies deriveKeyFromString matches the C stager's
// derive_key_from_string() word-XOR formula and RC4 round-trips cleanly.
func TestDeriveKeyAndRC4Parity(t *testing.T) {
	// 16-byte ASCII passphrase: j=0..3 XORs str[i+j*4] << ((j%4)*8).
	pass := "0123456789abcdef"
	got := deriveKeyFromString(pass)
	if len(got) != derivedKeyLen {
		t.Fatalf("len(deriveKeyFromString) = %d, want %d", len(got), derivedKeyLen)
	}
	want := make([]byte, derivedKeyLen)
	for i := 0; i < 4; i++ {
		var w uint32
		for j := 0; j < len(pass)/4; j++ {
			w ^= uint32(pass[i+j*4]) << (uint(j%4) * 8)
		}
		binary.LittleEndian.PutUint32(want[i*4:], w)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("deriveKeyFromString = %x, want %x", got, want)
	}

	// Short passphrases (<4 bytes) derive zero key without panicking.
	if z := deriveKeyFromString("abc"); !bytes.Equal(z, make([]byte, 16)) {
		t.Fatalf("short passphrase key = %x, want all zeros", z)
	}

	plain := bytes.Repeat([]byte("stager-payload-chunk-"), 512)
	buf := append([]byte(nil), plain...)
	if err := rc4Crypt(buf, got); err != nil {
		t.Fatalf("rc4 encrypt: %v", err)
	}
	if bytes.Equal(buf, plain) {
		t.Fatal("rc4Crypt left plaintext unchanged")
	}
	if err := rc4Crypt(buf, got); err != nil {
		t.Fatalf("rc4 decrypt: %v", err)
	}
	if !bytes.Equal(buf, plain) {
		t.Fatal("rc4Crypt round-trip mismatch")
	}
	if err := rc4Crypt(buf, nil); err != nil {
		t.Fatalf("rc4Crypt empty key: %v", err)
	}
}

func TestBuildServedBlobDiskAndMemfs(t *testing.T) {
	plain := []byte("staged-blob-contents-1234567890")
	keyStr := "test-stager-passphrase-16"

	diskPath := filepath.Join(t.TempDir(), "payload.bin")
	if err := os.WriteFile(diskPath, plain, 0o600); err != nil {
		t.Fatal(err)
	}
	diskBlob, err := buildServedBlob(diskPath, keyStr)
	if err != nil {
		t.Fatalf("buildServedBlob(disk): %v", err)
	}
	if err := rc4Crypt(diskBlob, deriveKeyFromString(keyStr)); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(diskBlob, plain) {
		t.Fatal("disk blob round-trip mismatch")
	}

	memPath := "memfs:///listener_test_blob.bin"
	if err := util.WriteFileAgent(memPath, plain, 0o600); err != nil {
		t.Fatalf("WriteFileAgent: %v", err)
	}
	t.Cleanup(func() { _ = util.RemoveFileAgent(memPath) })
	memBlob, err := buildServedBlob(memPath, keyStr)
	if err != nil {
		t.Fatalf("buildServedBlob(memfs): %v", err)
	}
	if err := rc4Crypt(memBlob, deriveKeyFromString(keyStr)); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(memBlob, plain) {
		t.Fatal("memfs blob round-trip mismatch")
	}

	if _, err := buildServedBlob(filepath.Join(t.TempDir(), "missing.bin"), keyStr); err == nil {
		t.Fatal("expected error for missing payload file")
	}
}

func TestHTTPAndHTTPSListenerEndToEnd(t *testing.T) {
	plain := bytes.Repeat([]byte("http-stager-payload-"), 200)
	keyStr := "http-listener-secret-key"
	payloadPath := filepath.Join(t.TempDir(), "stage.bin")
	if err := os.WriteFile(payloadPath, plain, 0o600); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var logs []string
	SetNotifyCallback(func(msg string) {
		mu.Lock()
		logs = append(logs, msg)
		mu.Unlock()
	})
	t.Cleanup(func() {
		StopHTTP()
		SetNotifyCallback(nil)
	})

	port := freeListenerPort(t, "tcp")
	errCh := make(chan error, 1)
	go func() { errCh <- HTTPListener(payloadPath, port, keyStr) }()
	waitTCPReady(t, port)

	gotPort, ok := HTTPListenerPort()
	if !ok || gotPort != port {
		t.Fatalf("HTTPListenerPort() = (%q, %v), want (%q, true)", gotPort, ok, port)
	}

	resp, err := http.Get("http://127.0.0.1:" + port + "/")
	if err != nil {
		t.Fatalf("HTTP GET: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read HTTP body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if err := rc4Crypt(body, deriveKeyFromString(keyStr)); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(body, plain) {
		t.Fatal("HTTP listener decrypted payload mismatch")
	}

	// Replace with HTTPS listener; newStagerServer must cleanly shut down the old one.
	tlsPort := freeListenerPort(t, "tcp")
	go func() { _ = HTTPListenerTLS(payloadPath, tlsPort, keyStr, selfSignedTLSConfig(t)) }()
	waitTCPReady(t, tlsPort)

	tlsClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, err = tlsClient.Get("https://127.0.0.1:" + tlsPort + "/")
	if err != nil {
		t.Fatalf("HTTPS GET: %v", err)
	}
	tlsBody, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if err := rc4Crypt(tlsBody, deriveKeyFromString(keyStr)); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(tlsBody, plain) {
		t.Fatal("HTTPS listener decrypted payload mismatch")
	}

	StopHTTP()
	if _, ok := HTTPListenerPort(); ok {
		t.Fatal("HTTPListenerPort still reported active after StopHTTP")
	}
	mu.Lock()
	logCount := len(logs)
	mu.Unlock()
	if logCount == 0 {
		t.Fatal("SetNotifyCallback received no listener events")
	}
}

func TestTCPListenerEndToEnd(t *testing.T) {
	plain := bytes.Repeat([]byte("tcp-stager-payload-"), 300)
	keyStr := "tcp-listener-secret-key"
	payloadPath := filepath.Join(t.TempDir(), "tcp_stage.bin")
	if err := os.WriteFile(payloadPath, plain, 0o600); err != nil {
		t.Fatal(err)
	}

	port := freeListenerPort(t, "tcp")
	done := make(chan error, 1)
	go func() { done <- TCPListener(payloadPath, port, keyStr) }()
	waitTCPReady(t, port)
	t.Cleanup(func() { _ = StopTCPListener(port) })

	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+port, 2*time.Second)
	if err != nil {
		t.Fatalf("dial TCP listener: %v", err)
	}
	got, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil {
		t.Fatalf("read TCP blob: %v", err)
	}
	if err := rc4Crypt(got, deriveKeyFromString(keyStr)); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatal("TCP listener decrypted payload mismatch")
	}

	if err := StopTCPListener(port); err != nil {
		t.Fatalf("StopTCPListener: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("TCPListener exited with error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("TCPListener did not exit after StopTCPListener")
	}
	if err := StopTCPListener("99999"); err == nil {
		t.Fatal("expected error stopping unknown TCP listener")
	}
}

func TestUDPListenerEndToEndAuthAndChunkedDelivery(t *testing.T) {
	// Larger than one 1024-byte chunk so multi-chunk + ACK protocol is exercised.
	plain := bytes.Repeat([]byte("udp-chunk-test-0123456789abcdef"), 100)
	keyStr := "udp-listener-secret-key"
	payloadPath := filepath.Join(t.TempDir(), "udp_stage.bin")
	if err := os.WriteFile(payloadPath, plain, 0o600); err != nil {
		t.Fatal(err)
	}

	port := freeListenerPort(t, "udp")
	done := make(chan error, 1)
	go func() { done <- UDPListener(payloadPath, port, keyStr) }()
	t.Cleanup(func() { _ = StopUDPListener(port) })

	// Wait briefly for UDP socket registration.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := udpListeners.Load(port); ok {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	conn, err := net.Dial("udp", "127.0.0.1:"+port)
	if err != nil {
		t.Fatalf("dial UDP: %v", err)
	}
	defer conn.Close()

	// 1. Wrong key hash must be ignored (no response).
	badHello := make([]byte, 5)
	badHello[0] = 0x02
	binary.LittleEndian.PutUint32(badHello[1:], 0xdeadbeef)
	if _, err := conn.Write(badHello); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	buf := make([]byte, 2048)
	if n, err := conn.Read(buf); err == nil {
		t.Fatalf("unauthenticated UDP hello unexpectedly received %d bytes", n)
	}

	// 2. Valid key hash must stream all chunks and accept ACKs.
	key := deriveKeyFromString(keyStr)
	var keyHash uint32
	for i := 0; i < len(key); i++ {
		keyHash ^= uint32(key[i]) << ((i % 4) * 8)
	}
	hello := make([]byte, 5)
	hello[0] = 0x02
	binary.LittleEndian.PutUint32(hello[1:], keyHash)
	if _, err := conn.Write(hello); err != nil {
		t.Fatal(err)
	}

	var assembled bytes.Buffer
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var wantSeq uint32
	for {
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("read UDP chunk (got %d/%d bytes): %v", assembled.Len(), len(plain), err)
		}
		if n < 5 {
			t.Fatalf("short UDP packet: %d bytes", n)
		}
		if buf[0] != 0x00 {
			t.Fatalf("unexpected UDP packet type: 0x%02x", buf[0])
		}
		seq := binary.LittleEndian.Uint32(buf[1:5])
		ack := make([]byte, 5)
		ack[0] = 0x01
		binary.LittleEndian.PutUint32(ack[1:], seq)
		if _, err := conn.Write(ack); err != nil {
			t.Fatal(err)
		}
		if seq == wantSeq {
			if n == 5 {
				// End-of-stream marker packet.
				break
			}
			assembled.Write(buf[5:n])
			wantSeq++
		}
	}

	got := assembled.Bytes()
	if err := rc4Crypt(got, key); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("UDP reassembled payload mismatch: got %d bytes, want %d", len(got), len(plain))
	}

	if err := StopUDPListener(port); err != nil {
		t.Fatalf("StopUDPListener: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("UDPListener exited with error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("UDPListener did not exit after StopUDPListener")
	}
	if err := StopUDPListener("99999"); err == nil {
		t.Fatal("expected error stopping unknown UDP listener")
	}
}

var _ = fmt.Sprintf

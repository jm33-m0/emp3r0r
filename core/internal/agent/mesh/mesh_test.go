//go:build with_mesh

package mesh

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/agent/base/common"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/lib/util"
)

func TestDistanceAndWaitForRouteWakeup(t *testing.T) {
	origDist := getDistance()
	origGW := GetGatewayPeer()
	t.Cleanup(func() {
		SetDistance(origDist)
		setGatewayPeer(origGW)
	})

	SetDistance(2)
	if got := getDistance(); got != 2 {
		t.Fatalf("getDistance() = %d, want 2", got)
	}

	setGatewayPeer(def.MeshNodeMeta{})
	routeOnce.Do(func() { close(routeReady) })
	gotCh := make(chan string, 1)
	go func() {
		gotCh <- WaitForRoute()
	}()
	time.Sleep(30 * time.Millisecond)
	setGatewayPeer(def.MeshNodeMeta{Addr: "10.99.0.1", P2PPort: 4444, P2PTransport: "mtls"})
	select {
	case gatewayReadyCh <- struct{}{}:
	default:
	}

	select {
	case ip := <-gotCh:
		if ip != "10.99.0.1" {
			t.Fatalf("WaitForRoute() = %q, want 10.99.0.1", ip)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("WaitForRoute did not wake up when gateway was set")
	}
}

func TestHandleRelayConnOpcodesAndFileTransfer(t *testing.T) {
	// 1. Ping opcode returns OpcodeOK.
	c1, s1 := net.Pipe()
	go handleRelayConn(context.Background(), s1)
	if _, err := c1.Write([]byte{OpcodePing}); err != nil {
		t.Fatal(err)
	}
	rep := make([]byte, 1)
	if _, err := io.ReadFull(c1, rep); err != nil || rep[0] != OpcodeOK {
		t.Fatalf("ping reply = (%x, %v), want OpcodeOK", rep, err)
	}
	_ = c1.Close()

	// 2. Unknown opcode returns structured OpcodeErr frame.
	c2, s2 := net.Pipe()
	go handleRelayConn(context.Background(), s2)
	if _, err := c2.Write([]byte{0x7f}); err != nil {
		t.Fatal(err)
	}
	if op, msg := readRelayErrFrame(t, c2); op != OpcodeErr || msg == "" {
		t.Fatalf("unknown opcode reply = (0x%x, %q), want OpcodeErr", op, msg)
	}
	_ = c2.Close()

	// 3. FileRequest for an existing memfs file streams the exact payload.
	payload := []byte("mesh-p2p-memfs-file-payload-12345")
	memPath := "memfs:///mesh_relay_test.bin"
	if err := util.WriteFileAgent(memPath, payload, 0o600); err != nil {
		t.Fatalf("WriteFileAgent: %v", err)
	}
	t.Cleanup(func() { _ = util.RemoveFileAgent(memPath) })

	c3, s3 := net.Pipe()
	go handleRelayConn(context.Background(), s3)
	writeFileReqFrame(t, c3, memPath)
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(c3, hdr); err != nil {
		t.Fatalf("read file response header: %v", err)
	}
	if hdr[0] != OpcodeOK {
		t.Fatalf("file response status = 0x%x, want OpcodeOK", hdr[0])
	}
	dataLen := binary.LittleEndian.Uint32(hdr[1:5])
	gotData := make([]byte, dataLen)
	if _, err := io.ReadFull(c3, gotData); err != nil {
		t.Fatalf("read file data: %v", err)
	}
	if !bytes.Equal(gotData, payload) {
		t.Fatalf("mesh file payload mismatch: got %q, want %q", gotData, payload)
	}
	_ = c3.Close()

	// 4. FileRequest with invalid length (0 or >4096) returns OpcodeErr.
	c4, s4 := net.Pipe()
	go handleRelayConn(context.Background(), s4)
	badLen := make([]byte, 5)
	badLen[0] = OpcodeFileRequest
	binary.LittleEndian.PutUint32(badLen[1:5], 5000)
	if _, err := c4.Write(badLen); err != nil {
		t.Fatal(err)
	}
	if op, msg := readRelayErrFrame(t, c4); op != OpcodeErr || msg == "" {
		t.Fatalf("oversized filename reply = (0x%x, %q), want OpcodeErr", op, msg)
	}
	_ = c4.Close()
}

// TestServeRelayAndDialGatewayPeerRealMTLS starts the real CamouflageMTLS relay
// listener on loopback and exercises DialGatewayPeer end-to-end.
func TestServeRelayAndDialGatewayPeerRealMTLS(t *testing.T) {
	origCfg := common.RuntimeConfig
	origPort := GetLocalP2PPort()
	t.Cleanup(func() {
		common.RuntimeConfig = origCfg
		SetLocalP2PPort(origPort)
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	common.RuntimeConfig = &def.Config{
		P2PTransport:      "mtls",
		Password:          "mesh-e2e-password",
		CamouflageCertOrg: "TestOrg",
		CamouflageCertCN:  "test.local",
		P2PRelayPort:      fmt.Sprintf("%d", port),
	}
	SetLocalP2PPort(port)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go ServeRelay(ctx)

	peer := def.MeshNodeMeta{Addr: "127.0.0.1", P2PPort: port, P2PTransport: "mtls"}
	var conn net.Conn
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err = DialGatewayPeer(ctx, peer, OpcodePing)
		if err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("DialGatewayPeer(mtls ping) failed: %v", err)
	}
	_ = conn.Close()
}

func writeFileReqFrame(t *testing.T, w io.Writer, name string) {
	t.Helper()
	buf := make([]byte, 1+4+len(name))
	buf[0] = OpcodeFileRequest
	binary.LittleEndian.PutUint32(buf[1:5], uint32(len(name)))
	copy(buf[5:], name)
	if _, err := w.Write(buf); err != nil {
		t.Fatalf("write file req: %v", err)
	}
}

func readRelayErrFrame(t *testing.T, r io.Reader) (byte, string) {
	t.Helper()
	hdr := make([]byte, 3)
	if _, err := io.ReadFull(r, hdr); err != nil {
		t.Fatalf("read err frame hdr: %v", err)
	}
	n := binary.LittleEndian.Uint16(hdr[1:3])
	msg := make([]byte, n)
	if _, err := io.ReadFull(r, msg); err != nil {
		t.Fatalf("read err frame msg: %v", err)
	}
	return hdr[0], string(msg)
}

//go:build windows && amd64

package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"debug/pe"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/api/client"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/base/agents"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/base/ftp"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/base/network"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/base/paths"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/base/wireguard"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/builder"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/config"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/jobs"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/modules"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/internal/live"
	"github.com/jm33-m0/emp3r0r/core/internal/transport"
	"github.com/jm33-m0/emp3r0r/core/lib/crypto"
	"github.com/jm33-m0/emp3r0r/core/lib/util"
)

func winCoreDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatalf("resolve core dir: %v", err)
	}
	return dir
}

func winSignUUID(uuidStr, caKeyFile string) (string, error) {
	keyData, err := os.ReadFile(caKeyFile)
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(keyData)
	if block == nil {
		return "", fmt.Errorf("decode CA key PEM")
	}
	privKey, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256([]byte(uuidStr))
	r, s, err := ecdsa.Sign(rand.Reader, privKey, hash[:])
	if err != nil {
		return "", err
	}
	sig, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
	if err != nil {
		return "", err
	}
	return base64.URLEncoding.EncodeToString(sig), nil
}

func winSetupWorkspace(t *testing.T, tmpDir string) (tlsPort, httpPort string) {
	t.Helper()
	tlsPort = strconv.Itoa(freeTCPPort(t))
	httpPort = strconv.Itoa(freeTCPPort(t))

	setupServerWorkspace(t, tmpDir)
	caCertData, err := os.ReadFile(transport.CaCrtFile)
	if err != nil {
		t.Fatalf("read CA cert: %v", err)
	}
	transport.SetCACrtPEM(caCertData)

	live.SetRuntimeConfig(&def.Config{
		CCAddress:     "127.0.0.1",
		CCH2Port:      tlsPort,
		CCHTTPPort:    httpPort,
		C2ChannelMode: def.C2ChannelModePlainHTTP,
		CAPEM:         string(caCertData),
		C2Routes: def.C2Routing{
			Checkin: "c2-checkin",
			Msg:     "c2-msg",
			FTP:     "c2-ftp",
			WWW:     "c2-www",
			Proxy:   "c2-proxy",
		},
		MalleableC2: def.MalleableHTTPConfig{
			C2Path:        "/api/v1/telemetry",
			SessionHeader: "Cookie",
			SessionValue:  "sessionID=%s",
			InitHeader:    "Cookie",
			InitValue:     "init=1",
			CloseHeader:   "Cookie",
			CloseValue:    "close=1",
		},
	})
	live.ClearAgents()
	return tlsPort, httpPort
}

func winBuildClient(t *testing.T, tmpDir, tlsPort, httpPort, transportName string) string {
	t.Helper()
	coreDir := winCoreDir(t)
	live.EmpDataDir = coreDir
	live.EmpWorkSpace = tmpDir

	ccAddr := "127.0.0.1"
	if transportName == "winhttp" || transportName == "mbedtls" {
		ccAddr = "https://127.0.0.1:" + tlsPort
	}
	interval, jitter := 5, 20
	res, err := builder.GenerateCAgentWorkflow(
		builder.AgentConfig{
			CCAddress:    &ccAddr,
			CCHTTPPort:   &httpPort,
			PollInterval: &interval,
			Jitter:       &jitter,
		},
		builder.CAgentProviders{
			Platform: "windows", Format: "exe", Arch: "amd64",
			Transport: transportName, Crypto: "mbedtls", Gzip: "miniz",
			Resolver: "system", Bof: "1", Rvvm: "0",
			Spoof: os.Getenv("EMP3R0R_CAGENT_SPOOF"),
		},
		func(u string) (string, error) { return winSignUUID(u, transport.CaKeyFile) },
	)
	if err != nil {
		t.Fatalf("GenerateCAgentWorkflow(windows/%s): %v", transportName, err)
	}
	f, err := pe.Open(res.OutputFile)
	if err != nil {
		t.Fatalf("open built PE: %v", err)
	}
	machine := f.Machine
	_ = f.Close()
	if machine != pe.IMAGE_FILE_MACHINE_AMD64 {
		t.Fatalf("PE machine = %#x, want amd64", machine)
	}
	exePath := filepath.Join(tmpDir, fmt.Sprintf("agent-%s-%d.exe", transportName, time.Now().UnixNano()))
	data, err := os.ReadFile(res.OutputFile)
	if err != nil {
		t.Fatalf("read built binary: %v", err)
	}
	if err := os.WriteFile(exePath, data, 0o700); err != nil {
		t.Fatalf("write exe: %v", err)
	}
	return exePath
}

type winFTPRelayConn struct {
	ch     chan []byte
	closed chan struct{}
	once   sync.Once
	buf    []byte
}

func (c *winFTPRelayConn) Read(p []byte) (int, error) {
	for len(c.buf) == 0 {
		select {
		case chunk := <-c.ch:
			c.buf = chunk
		case <-c.closed:
			select {
			case chunk := <-c.ch:
				c.buf = chunk
				continue
			default:
				return 0, io.EOF
			}
		}
	}
	n := copy(p, c.buf)
	c.buf = c.buf[n:]
	return n, nil
}

func (c *winFTPRelayConn) Write(_ []byte) (int, error) { return 0, fmt.Errorf("read-only") }
func (c *winFTPRelayConn) Close() error                { c.once.Do(func() { close(c.closed) }); return nil }
func (c *winFTPRelayConn) Push(b []byte) {
	cp := append([]byte(nil), b...)
	select {
	case <-c.closed:
	case c.ch <- cp:
	}
}

func winStartOperatorTunnel(t *testing.T, opPort int, ftpConns *sync.Map, ftpDone *sync.Map) {
	t.Helper()
	origClient, origURL, origSession := client.HTTPClient, client.RootURL, client.SessionID
	client.HTTPClient = &http.Client{Timeout: 30 * time.Second}
	client.RootURL = fmt.Sprintf("http://127.0.0.1:%d", opPort)
	client.SessionID = "win-e2e-operator"
	t.Cleanup(func() {
		client.HTTPClient = origClient
		client.RootURL = origURL
		client.SessionID = origSession
	})

	conn, _, cancel, err := client.ConnectMsgTun()
	if err != nil {
		t.Fatalf("ConnectMsgTun: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = conn.Close()
	})

	var writeMu sync.Mutex
	send := func(msg *def.OperatorMsg) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return cbor.NewEncoder(conn).Encode(msg)
	}
	if err := send(&def.OperatorMsg{Tag: "hello"}); err != nil {
		t.Fatalf("operator hello: %v", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := OPERATORS.Load(client.SessionID); ok {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, ok := OPERATORS.Load(client.SessionID); !ok {
		t.Fatalf("operator %q did not register", client.SessionID)
	}

	go func() {
		dec := cbor.NewDecoder(conn)
		for {
			var msg def.OperatorMsg
			if err := dec.Decode(&msg); err != nil {
				return
			}
			switch {
			case strings.HasPrefix(msg.Tag, def.TagWWWRelayRequestPrefix):
				streamID := strings.TrimPrefix(msg.Tag, def.TagWWWRelayRequestPrefix)
				go func(sid string) {
					base := filepath.Base(sid)
					if _, ok := network.WWWDownloads.Load(network.LocalWWWDownloadKey(base)); !ok {
						_ = send(&def.OperatorMsg{Tag: def.TagWWWRelayErrorPrefix + sid, Response: []byte("unregistered")})
						return
					}
					data, rerr := os.ReadFile(filepath.Join(paths.WWWRoot, base))
					if rerr != nil {
						_ = send(&def.OperatorMsg{Tag: def.TagWWWRelayErrorPrefix + sid, Response: []byte(rerr.Error())})
						return
					}
					const chunk = 64 * 1024
					for off := 0; off < len(data); off += chunk {
						end := min(off+chunk, len(data))
						if err := send(&def.OperatorMsg{Tag: def.TagWWWRelayDataPrefix + sid, Response: data[off:end]}); err != nil {
							return
						}
					}
					_ = send(&def.OperatorMsg{Tag: def.TagWWWRelayDonePrefix + sid})
				}(streamID)
			case strings.HasPrefix(msg.Tag, def.TagFTPRelayDataPrefix):
				tok := strings.TrimPrefix(msg.Tag, def.TagFTPRelayDataPrefix)
				if v, ok := ftpConns.Load(tok); ok {
					v.(*winFTPRelayConn).Push(msg.Response)
				}
			case strings.HasPrefix(msg.Tag, def.TagFTPRelayDonePrefix):
				tok := strings.TrimPrefix(msg.Tag, def.TagFTPRelayDonePrefix)
				if v, ok := ftpConns.Load(tok); ok {
					_ = v.(*winFTPRelayConn).Close()
				}
			case strings.HasPrefix(msg.Tag, def.TagFTPRelayErrorPrefix):
				tok := strings.TrimPrefix(msg.Tag, def.TagFTPRelayErrorPrefix)
				if v, ok := ftpConns.Load(tok); ok {
					_ = v.(*winFTPRelayConn).Close()
				}
				if d, ok := ftpDone.Load(tok); ok {
					select {
					case d.(chan error) <- fmt.Errorf("%s", string(msg.Response)):
					default:
					}
				}
			}
		}
	}()
}

func winWaitCheckin(t *testing.T, done <-chan error, out *bytes.Buffer, timeout time.Duration) *def.Emp3r0rAgent {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		var found *def.Emp3r0rAgent
		live.RangeAgents(func(rec *live.AgentRecord) bool {
			if rec.Agent.Tag != "" && rec.Control != nil && rec.Control.Conn != nil {
				found = rec.Agent
				return false
			}
			return true
		})
		if found != nil {
			return found
		}
		select {
		case err := <-done:
			t.Fatalf("Windows C agent exited before check-in: %v\nOutput:\n%s", err, out.String())
		default:
			time.Sleep(100 * time.Millisecond)
		}
	}
	t.Fatalf("Windows C agent did not check in within %v\nOutput:\n%s", timeout, out.String())
	return nil
}

func winRunCmd(t *testing.T, agent *def.Emp3r0rAgent, done <-chan error, out *bytes.Buffer, cmd string) string {
	t.Helper()
	job := jobs.CreateJob(cmd, "command", agent.Tag)
	live.CmdTime.Store(job.ID, time.Now())
	deadline := time.Now().Add(30 * time.Second)
	for {
		rec, ok := live.LookupAgent(agent.UUID)
		if ok && rec.Control != nil && rec.Control.Conn != nil {
			if err := agents.SendCmd(cmd, job.ID, agent); err == nil {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("send %q: no live tunnel", cmd)
		}
		select {
		case err := <-done:
			t.Fatalf("agent exited sending %q: %v\n%s", cmd, err, out.String())
		default:
			time.Sleep(100 * time.Millisecond)
		}
	}
	res, err := live.WaitCmdResult(job.ID, 60*time.Second)
	if err != nil {
		t.Fatalf("wait %q: %v\nAgent output:\n%s", cmd, err, out.String())
	}
	return res
}

func winHostBOF(t *testing.T, agent *def.Emp3r0rAgent) {
	t.Helper()
	coreDir := winCoreDir(t)
	ww := t.TempDir()
	paths.WWWRoot = ww
	obj := filepath.Join(t.TempDir(), "win_bof.o")
	cmd := exec.Command("zig", "cc", "-target", "x86_64-windows-gnu",
		"-c", "-O2", "-fno-stack-protector", "-fno-asynchronous-unwind-tables",
		"-fno-unwind-tables", "-I", filepath.Join(coreDir, "modules", "coffloader"),
		filepath.Join(coreDir, "c_agent", "tests", "windows", "win_bof.c"), "-o", obj)
	if bOut, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("compile win_bof.o: %v\n%s", err, bOut)
	}
	publish := func(src, hosted string) {
		raw, err := os.ReadFile(src)
		if err != nil {
			t.Fatalf("read %s: %v", src, err)
		}
		gz, err := util.Compress(raw)
		if err != nil {
			t.Fatalf("compress %s: %v", src, err)
		}
		if err := os.WriteFile(filepath.Join(ww, hosted), gz, 0o600); err != nil {
			t.Fatalf("write %s: %v", hosted, err)
		}
		dl := &network.WWWDownload{Name: hosted, AgentUUID: agent.UUID, OperatorSession: client.SessionID}
		network.WWWDownloads.Store(network.LocalWWWDownloadKey(hosted), dl)
		network.WWWDownloads.Store(network.WWWDownloadKey(agent.UUID, hosted), dl)
	}
	publish(filepath.Join(coreDir, "modules", "coffloader", "COFFLoader.x64.dll"), "coffloader.amd64.gz")
	publish(obj, "win_bof.amd64.gz")
}

func winStartEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func winSocks5Echo(t *testing.T, pivotPort int, target string) {
	t.Helper()
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		t.Fatalf("split target %q: %v", target, err)
	}
	pNum, _ := strconv.Atoi(portStr)
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", pivotPort), 10*time.Second)
	if err != nil {
		t.Fatalf("dial socks5: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(60 * time.Second))

	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("socks5 greet: %v", err)
	}
	greet := make([]byte, 2)
	if _, err := io.ReadFull(conn, greet); err != nil || greet[0] != 0x05 || greet[1] != 0x00 {
		t.Fatalf("socks5 greet reply = %x err=%v", greet, err)
	}
	ip := net.ParseIP(host).To4()
	req := make([]byte, 10)
	req[0], req[1], req[2], req[3] = 0x05, 0x01, 0x00, 0x01
	copy(req[4:8], ip)
	binary.BigEndian.PutUint16(req[8:10], uint16(pNum))
	if _, err := conn.Write(req); err != nil {
		t.Fatalf("socks5 connect: %v", err)
	}
	rep := make([]byte, 10)
	if _, err := io.ReadFull(conn, rep); err != nil || rep[1] != 0x00 {
		t.Fatalf("socks5 reply = %x err=%v", rep, err)
	}
	msg := make([]byte, 16<<10)
	_, _ = rand.Read(msg)
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("socks5 write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("socks5 read: %v", err)
	}
	if !bytes.Equal(msg, got) {
		t.Fatalf("socks5 echo mismatch")
	}
}

var (
	_ = context.Background
	_ = config.InitCertsAndConfig
	_ = crypto.SHA256SumFile
	_ = ftp.HandleFTPStream
	_ = modules.InitModules
	_ = wireguard.WgServerIP
)

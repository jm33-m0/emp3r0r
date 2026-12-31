package client_test

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/google/uuid"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/api/client"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/base/network"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/base/wireguard"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/config"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/server"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/internal/live"
	"github.com/jm33-m0/emp3r0r/core/internal/transport"
)

func startRealOperatorServer(t *testing.T) int {
	t.Helper()
	dir := t.TempDir()

	origWS := live.EmpWorkSpace
	origCfgFile := live.EmpConfigFile
	origIsServer := live.IsServer
	origRuntime := live.GetRuntimeConfig()
	origTWS := transport.EmpWorkSpace
	origCerts := [4]string{transport.CaCrtFile, transport.CaKeyFile, transport.ServerCrtFile, transport.ServerKeyFile}
	origWGServer, origWGOp := wireguard.WgServerIP, wireguard.WgOperatorIP
	origClient, origRoot, origSess := client.HTTPClient, client.RootURL, client.SessionID

	t.Cleanup(func() {
		if network.OperatorServer != nil && network.OperatorServerCtx != nil {
			_ = network.OperatorServer.Shutdown(network.OperatorServerCtx)
		}
		live.ClearAgents()
		live.EmpWorkSpace = origWS
		live.EmpConfigFile = origCfgFile
		live.IsServer = origIsServer
		live.SetRuntimeConfig(origRuntime)
		transport.EmpWorkSpace = origTWS
		transport.CaCrtFile, transport.CaKeyFile = origCerts[0], origCerts[1]
		transport.ServerCrtFile, transport.ServerKeyFile = origCerts[2], origCerts[3]
		wireguard.WgServerIP, wireguard.WgOperatorIP = origWGServer, origWGOp
		client.HTTPClient, client.RootURL, client.SessionID = origClient, origRoot, origSess
	})

	live.EmpWorkSpace = dir
	live.EmpConfigFile = filepath.Join(dir, "emp3r0r.json")
	live.IsServer = true
	transport.EmpWorkSpace = dir
	transport.CaCrtFile = filepath.Join(dir, "ca-cert.pem")
	transport.CaKeyFile = filepath.Join(dir, "ca-key.pem")
	transport.ServerCrtFile = filepath.Join(dir, "server-cert.pem")
	transport.ServerKeyFile = filepath.Join(dir, "server-key.pem")
	wireguard.WgServerIP = "127.0.0.1"
	wireguard.WgOperatorIP = "127.0.0.1"

	live.SetRuntimeConfig(&def.Config{
		CCAddress:     "127.0.0.1",
		C2ChannelMode: def.C2ChannelModeDefault,
		C2Routes: def.C2Routing{
			Checkin: "c2-checkin", Msg: "c2-msg", FTP: "c2-ftp", WWW: "c2-www", Proxy: "c2-proxy",
		},
	})
	if err := config.InitCertsAndConfig(); err != nil {
		t.Fatalf("InitCertsAndConfig: %v", err)
	}
	if err := config.GenC2Certs("127.0.0.1"); err != nil {
		t.Fatalf("GenC2Certs: %v", err)
	}
	if err := config.SaveConfigJSON(); err != nil {
		t.Fatalf("SaveConfigJSON: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	go server.StartOperatorServer(port)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 100*time.Millisecond)
		if err == nil {
			_ = c.Close()
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	client.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	client.RootURL = fmt.Sprintf("http://127.0.0.1:%d", port)
	client.SessionID = "op-client-test"
	return port
}

// TestClientAgainstRealOperatorServer exercises the real operator HTTP/CBOR API
// and WebSocket message tunnel end-to-end against server.StartOperatorServer.
func TestClientAgainstRealOperatorServer(t *testing.T) {
	_ = startRealOperatorServer(t)

	// Unidentified session must be rejected by server (401).
	client.SessionID = ""
	if _, err := client.GetAgentList(); err == nil {
		t.Fatal("expected error for anonymous GetAgentList")
	}

	// Register live session via the real WebSocket message tunnel.
	client.SessionID = "op-client-test"
	conn, _, cancel, err := client.ConnectMsgTun()
	if err != nil {
		t.Fatalf("ConnectMsgTun: %v", err)
	}
	auditPath := filepath.Join(live.EmpWorkSpace, "operator_audit.log")
	t.Cleanup(func() {
		cancel()
		_ = conn.Close()
		// Wait for handleOperatorConn's deferred disconnect audit write to
		// complete before startRealOperatorServer restores live.EmpWorkSpace.
		waitDeadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(waitDeadline) {
			if data, rerr := os.ReadFile(auditPath); rerr == nil && strings.Contains(string(data), `action="disconnect"`) {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
	})
	if err := cbor.NewEncoder(conn).Encode(&def.OperatorMsg{Tag: "hello"}); err != nil {
		t.Fatalf("send hello: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := server.OPERATORS.Load(client.SessionID); ok {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	// Publish an agent with hostile terminal escape sequences and control bytes.
	agentUUID := uuid.NewString()
	live.PublishAgent(&live.AgentRecord{
		Agent: &def.Emp3r0rAgent{
			UUID:     agentUUID,
			Tag:      "agent-1",
			Hostname: "\x1b]52;c;ZXZpbA==\x07host\x1b[31m\n\r",
			User:     "root\x1b[2J\t",
		},
		Control: &live.AgentControl{Index: 1},
	})

	// GetAgentList must return the agent AND sanitize hostile metadata.
	agents, err := client.GetAgentList()
	if err != nil {
		t.Fatalf("GetAgentList: %v", err)
	}
	if len(agents) != 1 || agents[0].UUID != agentUUID {
		t.Fatalf("GetAgentList = %+v, want 1 agent (%s)", agents, agentUUID)
	}
	if strings.ContainsAny(agents[0].Hostname, "\x1b\x07\n\r") {
		t.Fatalf("GetAgentList did not sanitize hostname: %q", agents[0].Hostname)
	}
	if strings.ContainsAny(agents[0].User, "\x1b\t") {
		t.Fatalf("GetAgentList did not sanitize user: %q", agents[0].User)
	}

	// SetActiveAgent claims the agent and sanitizes returned metadata.
	active, err := client.SetActiveAgent("agent-1")
	if err != nil {
		t.Fatalf("SetActiveAgent: %v", err)
	}
	if active == nil || active.UUID != agentUUID {
		t.Fatalf("SetActiveAgent = %+v, want %s", active, agentUUID)
	}

	// SignAgent must sign a valid UUID and reject arbitrary non-UUID strings.
	sig, err := client.SignAgent(agentUUID)
	if err != nil || sig == "" {
		t.Fatalf("SignAgent(valid UUID) = (%q, %v)", sig, err)
	}
	if _, err := client.SignAgent("not-a-uuid"); err == nil {
		t.Fatal("SignAgent accepted non-UUID content")
	}

	// EnsureCerts returns updated CA + server certs.
	certs, err := client.EnsureCerts([]string{"127.0.0.1", "c2.test.local"})
	if err != nil {
		t.Fatalf("EnsureCerts: %v", err)
	}
	if len(certs["ca_crt"]) == 0 || len(certs["server_crt"]) == 0 {
		t.Fatalf("EnsureCerts missing expected PEM entries: keys=%v", certs)
	}

	// WWW download & FTP stream registration + cleanup round-trip.
	if err := client.RegisterWWWDownload("payload.gz", agentUUID, 128, "abc123", true); err != nil {
		t.Fatalf("RegisterWWWDownload: %v", err)
	}
	if _, ok := network.WWWDownloads.Load(network.WWWDownloadKey(agentUUID, "payload.gz")); !ok {
		t.Fatal("WWW download was not stored on server")
	}
	if err := client.UnregisterWWWDownload("payload.gz", agentUUID); err != nil {
		t.Fatalf("UnregisterWWWDownload: %v", err)
	}

	if err := client.RegisterFTPStream("tok-1", "/tmp/tok-1", 64, "def456"); err != nil {
		t.Fatalf("RegisterFTPStream: %v", err)
	}
	if err := client.UnregisterFTPStream("tok-1", "/tmp/tok-1"); err != nil {
		t.Fatalf("UnregisterFTPStream: %v", err)
	}

	// UpdateOperatorIdleConfig succeeds in single-operator mode.
	if err := client.UpdateOperatorIdleConfig(120); err != nil {
		t.Fatalf("UpdateOperatorIdleConfig: %v", err)
	}
}

func TestClientUninitializedAndNilMsgErrors(t *testing.T) {
	origClient, origRoot := client.HTTPClient, client.RootURL
	t.Cleanup(func() {
		client.HTTPClient, client.RootURL = origClient, origRoot
	})

	client.HTTPClient = nil
	client.RootURL = ""
	if _, err := client.SendCBORRequest(transport.OperatorListConnectedAgents, nil); err == nil {
		t.Fatal("expected error when HTTPClient/RootURL are uninitialized")
	}
	if err := client.SendOperatorMsg(nil); err == nil {
		t.Fatal("expected error for nil OperatorMsg")
	}
}

var _ = os.ReadFile

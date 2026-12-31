//go:build windows && amd64

package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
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
	"github.com/jm33-m0/emp3r0r/core/internal/cc/controllers"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/modules"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/internal/live"
	"github.com/jm33-m0/emp3r0r/core/lib/crypto"
	"github.com/jm33-m0/emp3r0r/core/lib/util"
)

func TestCAgentWindowsEndToEnd(t *testing.T) {
	if os.Getenv("EMP3R0R_RACE_ON") == "1" {
		t.Skip("skipping native Windows C agent e2e under race detector")
	}
	if _, err := exec.LookPath("zig"); err != nil {
		t.Skipf("zig is required: %v", err)
	}
	if _, err := exec.LookPath("make"); err != nil {
		t.Skipf("make is required: %v", err)
	}
	for _, tr := range []string{"http_raw", "mbedtls", "winhttp"} {
		tr := tr
		t.Run(tr, func(t *testing.T) {
			runNativeWindowsCAgentE2E(t, tr)
		})
	}
}

func runNativeWindowsCAgentE2E(t *testing.T, transportName string) {
	tmpDir := t.TempDir()
	tlsPort, httpPort := winSetupWorkspace(t, tmpDir)
	exePath := winBuildClient(t, tmpDir, tlsPort, httpPort, transportName)

	// Start real TLS, HTTP, and Operator servers on loopback.
	OPERATORS.Store("dummy", nil)
	go StartC2AgentTLSServer()
	go StartC2HTTPServer()
	waitForTCP(t, mustAtoi(t, httpPort))
	t.Cleanup(func() { network.StopEmpServers() })
	// TempDir removal runs before cleanup functions registered above it, so
	// close the SQLite handle in a cleanup registered first; Windows refuses to
	// unlink an open database file.
	t.Cleanup(func() { _ = agents.CloseAgentDB() })

	var agentOut bytes.Buffer
	agentCmd := exec.Command(exePath)
	agentCmd.Stdout = &agentOut
	agentCmd.Stderr = &agentOut
	if err := agentCmd.Start(); err != nil {
		t.Fatalf("start %s: %v", exePath, err)
	}
	agentDone := make(chan error, 1)
	go func() { agentDone <- agentCmd.Wait() }()
	t.Cleanup(func() {
		if agentCmd.Process != nil {
			_ = agentCmd.Process.Kill()
		}
	})

	agent := winWaitCheckin(t, agentDone, &agentOut, 90*time.Second)
	if agent.GOOS != "windows" || agent.GOArch != "amd64" {
		t.Fatalf("agent platform = %s/%s, want windows/amd64", agent.GOOS, agent.GOArch)
	}
	for name, val := range map[string]string{
		"OS": agent.OS, "Hostname": agent.Hostname, "User": agent.User,
		"Version": agent.Version, "CWD": agent.CWD, "Transport": agent.Transport,
	} {
		if strings.TrimSpace(val) == "" {
			t.Fatalf("missing agent field %s: %+v", name, agent)
		}
	}
	if agent.Process == nil || agent.Process.PID <= 0 || len(agent.IPs) == 0 {
		t.Fatalf("incomplete agent facts: %+v", agent)
	}

	// Start real Operator Server and message tunnel.
	origWG := wireguard.WgServerIP
	wireguard.WgServerIP = "127.0.0.1"
	t.Cleanup(func() { wireguard.WgServerIP = origWG })
	opPort := freeTCPPort(t)
	go StartOperatorServer(opPort)
	waitForTCP(t, opPort)
	t.Cleanup(func() {
		if network.OperatorServer != nil && network.OperatorServerCtx != nil {
			_ = network.OperatorServer.Shutdown(network.OperatorServerCtx)
		}
	})
	OPERATORS.Delete("dummy")
	var ftpConns, ftpDone sync.Map
	winStartOperatorTunnel(t, opPort, &ftpConns, &ftpDone)

	// Verify real operator API lists our connected Windows agent.
	listed, err := client.GetAgentList()
	if err != nil || len(listed) == 0 {
		t.Fatalf("client.GetAgentList() = %v, err=%v", listed, err)
	}

	// Register repo modules and host BOF fixtures.
	live.ModuleDirs = []string{filepath.Join(winCoreDir(t), "modules")}
	modules.InitModules()
	modules.CmdSender = controllers.ExecuteCommand
	winHostBOF(t, agent)

	// Run full workflow on http_raw; verify check-in + control commands on TLS transports.
	if got := winRunCmd(t, agent, agentDone, &agentOut, fmt.Sprintf("%s --interval 6 --jitter 15", def.C2CmdSetSleep)); !strings.Contains(got, "interval=6s jitter=15%") {
		t.Fatalf("!set_sleep = %q", got)
	}
	if got := winRunCmd(t, agent, agentDone, &agentOut, "exec --cmd whoami"); !strings.Contains(got, "unsupported command") {
		t.Fatalf("exec must be disabled, got %q", got)
	}
	if transportName != "http_raw" {
		return
	}

	// Filesystem BOFs: mkdir, cd, ls, cat, cp, mv, rm, pwd.
	workDir := filepath.Join(tmpDir, "fs_e2e")
	runFs := func(cmd string, flags map[string]string) string {
		t.Helper()
		jid, derr := modules.DispatchFs(agent, cmd, flags)
		if derr != nil {
			t.Fatalf("DispatchFs(%s): %v", cmd, derr)
		}
		res, werr := live.WaitCmdResult(jid, 60*time.Second)
		if werr != nil {
			t.Fatalf("WaitCmdResult(%s): %v\n%s", cmd, werr, agentOut.String())
		}
		return res
	}
	if got := runFs("mkdir", map[string]string{"dst": workDir}); !strings.Contains(got, "Mkdir") {
		t.Fatalf("mkdir = %q", got)
	}
	probe := filepath.Join(workDir, "probe.txt")
	if err := os.WriteFile(probe, []byte("win-e2e-ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := runFs("cd", map[string]string{"dst": workDir}); !strings.Contains(got, "fs_e2e") {
		t.Fatalf("cd = %q", got)
	}
	if got := strings.TrimSpace(runFs("pwd", nil)); !strings.Contains(got, "fs_e2e") {
		t.Fatalf("pwd = %q", got)
	}
	if got := runFs("ls", map[string]string{"dst": "."}); !strings.Contains(got, "probe.txt") {
		t.Fatalf("ls = %q", got)
	}
	if got := strings.TrimSpace(runFs("cat", map[string]string{"dst": probe})); got != "win-e2e-ok" {
		t.Fatalf("cat = %q", got)
	}
	cpDst, mvDst := filepath.Join(workDir, "cp.txt"), filepath.Join(workDir, "mv.txt")
	if got := runFs("cp", map[string]string{"src": probe, "dst": cpDst}); !strings.Contains(got, "copied") {
		t.Fatalf("cp = %q", got)
	}
	if got := runFs("mv", map[string]string{"src": cpDst, "dst": mvDst}); !strings.Contains(got, "moved") {
		t.Fatalf("mv = %q", got)
	}

	// Real put (disk + memfs:///) and get (FTP streaming download).
	putData := []byte("win-put-payload-bytes")
	putHosted := "win-put-blob.bin"
	if err := os.WriteFile(filepath.Join(paths.WWWRoot, putHosted), putData, 0o600); err != nil {
		t.Fatal(err)
	}
	putSum := crypto.SHA256SumRaw(putData)
	if err := client.RegisterWWWDownload(putHosted, agent.UUID, int64(len(putData)), putSum, false); err != nil {
		t.Fatalf("RegisterWWWDownload: %v", err)
	}
	network.WWWDownloads.Store(network.LocalWWWDownloadKey(putHosted), &network.WWWDownload{Name: putHosted, AgentUUID: agent.UUID, OperatorSession: client.SessionID})
	putDisk := filepath.Join(workDir, "uploaded.bin")
	winRunCmd(t, agent, agentDone, &agentOut, fmt.Sprintf("put --file %s --path %s --checksum %s", putHosted, strconv.Quote(putDisk), putSum))
	if got, err := os.ReadFile(putDisk); err != nil || !bytes.Equal(got, putData) {
		t.Fatalf("put disk mismatch: got=%q err=%v", got, err)
	}
	winRunCmd(t, agent, agentDone, &agentOut, fmt.Sprintf("put --file %s --path memfs:///win_probe.bin --checksum %s", putHosted, putSum))
	if got := strings.TrimSpace(runFs("cat", map[string]string{"dst": "memfs:///win_probe.bin"})); got != string(putData) {
		t.Fatalf("put memfs cat = %q", got)
	}

	// HandleFTPStream reads the expected digest from the token's
	// <opaque>-<checksum> suffix.
	getTok := util.RandHexString() + "-" + putSum
	getOut := filepath.Join(tmpDir, "downloaded.bin")
	// The operator process keeps the stream handler under the destination
	// path and the token key: HandleFTPStream resolves the file from the path
	// key, while the C2 only stores the token key. Mirror that registration
	// before telling the server about the token.
	origFileGetDir := live.FileGetDir
	live.FileGetDir = tmpDir + string(os.PathSeparator)
	t.Cleanup(func() { live.FileGetDir = origFileGetDir })
	sh := &network.StreamHandler{
		Token:           getTok,
		OperatorSession: client.SessionID,
		ExpectedSize:    int64(len(putData)),
		Checksum:        putSum,
	}
	network.FTPStreams.Store("downloaded.bin", sh)
	network.FTPStreams.Store("token:"+getTok, sh)
	t.Cleanup(func() {
		network.FTPStreams.Delete("downloaded.bin")
		network.FTPStreams.Delete("token:" + getTok)
	})
	relay := &winFTPRelayConn{ch: make(chan []byte, 32), closed: make(chan struct{})}
	doneCh := make(chan error, 1)
	ftpConns.Store(getTok, relay)
	ftpDone.Store(getTok, doneCh)
	if err := client.RegisterFTPStream(getTok, getOut, int64(len(putData)), putSum); err != nil {
		t.Fatalf("RegisterFTPStream: %v", err)
	}
	ftpCtx, ftpCancel := context.WithCancel(context.Background())
	t.Cleanup(ftpCancel)
	go func() {
		ftp.HandleFTPStream(relay, getTok, "127.0.0.1", ftpCancel)
		doneCh <- nil
	}()
	winRunCmd(t, agent, agentDone, &agentOut, fmt.Sprintf("get --file_path %s --offset 0 --token %s", strconv.Quote(putDisk), getTok))
	select {
	case ferr := <-doneCh:
		if ferr != nil {
			t.Fatalf("get HandleFTPStream: %v", ferr)
		}
	case <-ftpCtx.Done():
	case <-time.After(30 * time.Second):
		t.Fatal("get stream timed out")
	}
	if got, err := os.ReadFile(getOut); err != nil || !bytes.Equal(got, putData) {
		t.Fatalf("get file mismatch: got=%q err=%v", got, err)
	}

	// Real COFF BOF execution via COFFLoader.x64.dll.
	inv := def.ResolvedInvocation{Coff: &def.ResolvedCoffInvocation{Export: "go"}}
	invBytes, _ := cbor.Marshal(inv)
	bofSum := crypto.SHA256SumFile(filepath.Join(paths.WWWRoot, "win_bof.amd64.gz"))
	bofCmd := fmt.Sprintf("!custom_module --mod_name win_bof --type coff --file_to_download win_bof.amd64.gz --checksum %s --invocation %s",
		bofSum, strconv.Quote(base64.StdEncoding.EncodeToString(invBytes)))
	if got := winRunCmd(t, agent, agentDone, &agentOut, bofCmd); !strings.Contains(got, "BOF_RUNTIME_OK") {
		t.Fatalf("win_bof output = %q", got)
	}

	// Real SOCKS5 pivot echo round-trip.
	if err := modules.HostSocks5Relay(agent); err != nil {
		t.Fatalf("HostSocks5Relay: %v", err)
	}
	echoAddr := winStartEchoServer(t)
	pivotPort := freeTCPPort(t)
	if err := StartSocks5Proxy(agent.Tag, pivotPort, "127.0.0.1"); err != nil {
		t.Fatalf("StartSocks5Proxy: %v", err)
	}
	t.Cleanup(func() { _ = StopSocks5Proxy(pivotPort, "") })
	winSocks5Echo(t, pivotPort, echoAddr)

	// Cleanup with rm BOF.
	if got := runFs("rm", map[string]string{"dst": mvDst}); !strings.Contains(got, "Deleted") {
		t.Fatalf("rm = %q", got)
	}
}

func mustAtoi(t *testing.T, s string) int {
	t.Helper()
	n, err := strconv.Atoi(s)
	if err != nil {
		t.Fatalf("atoi(%q): %v", s, err)
	}
	return n
}

var _ = util.Compress

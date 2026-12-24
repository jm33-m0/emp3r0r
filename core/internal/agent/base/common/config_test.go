package common

import (
	"fmt"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/internal/transport"
	"github.com/jm33-m0/emp3r0r/core/lib/crypto"
)

func TestKillDateExpiredAndTimer(t *testing.T) {
	old := RuntimeConfig
	t.Cleanup(func() { RuntimeConfig = old })

	now := time.Unix(1700000000, 0)
	RuntimeConfig = &def.Config{KillDate: 0}
	if KillDateExpired(now) {
		t.Fatal("zero kill date must never expire")
	}
	if timer := StartKillDateTimer(now, func() {}); timer != nil {
		timer.Stop()
		t.Fatal("zero kill date must not start a timer")
	}

	RuntimeConfig = &def.Config{KillDate: now.Unix()}
	if !KillDateExpired(now) {
		t.Fatal("kill date must expire at the configured second")
	}
	if timer := StartKillDateTimer(now, func() {}); timer != nil {
		timer.Stop()
		t.Fatal("past kill date must not start a timer")
	}

	RuntimeConfig = &def.Config{KillDate: now.Add(time.Minute).Unix()}
	if KillDateExpired(now) {
		t.Fatal("future kill date expired early")
	}
	timer := StartKillDateTimer(now, func() {})
	if timer == nil {
		t.Fatal("future kill date did not start a timer")
	}
	timer.Stop()
}

func TestInitConfig_Comprehensive(t *testing.T) {
	// Reset global state
	RuntimeConfig = &def.Config{}
	def.CCAddress = ""

	// 1. Prepare a config with ALL fields populated
	originalCfg := &def.Config{
		CCAddress:              "192.168.1.100",
		CCHost:                 "192.168.1.100",
		CCH2Port:               "8443",
		C2ChannelMode:          def.C2ChannelModeH2Conn,
		AgentSocksServerPort:   "50001",
		AgentSocksTimeout:      60,
		StagerHTTPListenerPort: "8080",
		Password:               "secret_password",
		Socks5LocalPort:        "1080",
		P2PRelayPort:           "4000",
		EnableNCSI:             true,
		MeshGossipPort:         "9000",
		CCTimeout:              5000,
		PreflightEnabled:       true,
		PreflightURL:           "http://example.com",
		PreflightMethod:        "GET",
		PreflightHeaders:       map[string]string{"X-Test": "True"},
		PreflightIntervalMin:   30,
		PreflightIntervalMax:   120,
	}

	// 2. Marshal to CBOR
	cborData, err := cbor.Marshal(originalCfg)
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}

	// 3. Encrypt
	encryptedData, err := crypto.AES_GCM_Encrypt([]byte(def.MagicString), cborData)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	// 4. Inject into def.AgentConfig
	setAgentConfig(t, encryptedData)

	// 5. Run InitConfig
	err = InitConfig()
	if err != nil {
		t.Fatalf("InitConfig failed: %v", err)
	}

	// 6. Verify ALL fields
	// Note: Some fields are modified by InitConfig (paths), so we check them specially.

	// Direct matches
	if RuntimeConfig.CCAddress != originalCfg.CCAddress {
		t.Errorf("CCAddress mismatch: got %s, want %s", RuntimeConfig.CCAddress, originalCfg.CCAddress)
	}
	if RuntimeConfig.CCHost != originalCfg.CCHost {
		t.Errorf("CCHost mismatch: got %s, want %s", RuntimeConfig.CCHost, originalCfg.CCHost)
	}
	if RuntimeConfig.CCH2Port != originalCfg.CCH2Port {
		t.Errorf("CCPort mismatch: got %s, want %s", RuntimeConfig.CCH2Port, originalCfg.CCH2Port)
	}
	if RuntimeConfig.AgentSocksServerPort != originalCfg.AgentSocksServerPort {
		t.Errorf("AgentSocksServerPort mismatch: got %s, want %s", RuntimeConfig.AgentSocksServerPort, originalCfg.AgentSocksServerPort)
	}
	if RuntimeConfig.AgentSocksTimeout != originalCfg.AgentSocksTimeout {
		t.Errorf("AgentSocksTimeout mismatch: got %d, want %d", RuntimeConfig.AgentSocksTimeout, originalCfg.AgentSocksTimeout)
	}
	if RuntimeConfig.StagerHTTPListenerPort != originalCfg.StagerHTTPListenerPort {
		t.Errorf("StagerHTTPListenerPort mismatch: got %s, want %s", RuntimeConfig.StagerHTTPListenerPort, originalCfg.StagerHTTPListenerPort)
	}
	if RuntimeConfig.Password != originalCfg.Password {
		t.Errorf("Password mismatch: got %s, want %s", RuntimeConfig.Password, originalCfg.Password)
	}
	if RuntimeConfig.Socks5LocalPort != originalCfg.Socks5LocalPort {
		t.Errorf("Socks5LocalPort mismatch: got %s, want %s", RuntimeConfig.Socks5LocalPort, originalCfg.Socks5LocalPort)
	}
	if RuntimeConfig.P2PRelayPort != originalCfg.P2PRelayPort {
		t.Errorf("KCPServerPort mismatch: got %s, want %s", RuntimeConfig.P2PRelayPort, originalCfg.P2PRelayPort)
	}
	if RuntimeConfig.EnableNCSI != originalCfg.EnableNCSI {
		t.Errorf("EnableNCSI mismatch: got %v, want %v", RuntimeConfig.EnableNCSI, originalCfg.EnableNCSI)
	}
	if RuntimeConfig.MeshGossipPort != originalCfg.MeshGossipPort {
		t.Errorf("MeshGossipPort mismatch: got %s, want %s", RuntimeConfig.MeshGossipPort, originalCfg.MeshGossipPort)
	}
	if RuntimeConfig.PreflightEnabled != originalCfg.PreflightEnabled {
		t.Errorf("PreflightEnabled mismatch: got %v, want %v", RuntimeConfig.PreflightEnabled, originalCfg.PreflightEnabled)
	}
	if RuntimeConfig.PreflightURL != originalCfg.PreflightURL {
		t.Errorf("PreflightURL mismatch: got %s, want %s", RuntimeConfig.PreflightURL, originalCfg.PreflightURL)
	}
	if RuntimeConfig.PreflightMethod != originalCfg.PreflightMethod {
		t.Errorf("PreflightMethod mismatch: got %s, want %s", RuntimeConfig.PreflightMethod, originalCfg.PreflightMethod)
	}
	if RuntimeConfig.PreflightMethod != originalCfg.PreflightMethod {
		t.Errorf("PreflightMethod mismatch: got %s, want %s", RuntimeConfig.PreflightMethod, originalCfg.PreflightMethod)
	}
	if RuntimeConfig.PreflightIntervalMin != originalCfg.PreflightIntervalMin {
		t.Errorf("PreflightIntervalMin mismatch: got %d, want %d", RuntimeConfig.PreflightIntervalMin, originalCfg.PreflightIntervalMin)
	}
	if RuntimeConfig.PreflightIntervalMax != originalCfg.PreflightIntervalMax {
		t.Errorf("PreflightIntervalMax mismatch: got %d, want %d", RuntimeConfig.PreflightIntervalMax, originalCfg.PreflightIntervalMax)
	}
	if RuntimeConfig.CAPEM != originalCfg.CAPEM {
		t.Errorf("CAPEM mismatch: got %s, want %s", RuntimeConfig.CAPEM, originalCfg.CAPEM)
	}
	if RuntimeConfig.C2TransportProxy != originalCfg.C2TransportProxy {
		t.Errorf("C2TransportProxy mismatch: got %s, want %s", RuntimeConfig.C2TransportProxy, originalCfg.C2TransportProxy)
	}
	if RuntimeConfig.DoHServer != originalCfg.DoHServer {
		t.Errorf("DoHServer mismatch: got %s, want %s", RuntimeConfig.DoHServer, originalCfg.DoHServer)
	}
	if RuntimeConfig.AgentUUID != originalCfg.AgentUUID {
		t.Errorf("AgentUUID mismatch: got %s, want %s", RuntimeConfig.AgentUUID, originalCfg.AgentUUID)
	}
	if string(RuntimeConfig.AgentUUIDSig) != string(originalCfg.AgentUUIDSig) {
		t.Errorf("AgentUUIDSig mismatch: got %x, want %x", RuntimeConfig.AgentUUIDSig, originalCfg.AgentUUIDSig)
	}
	if RuntimeConfig.AgentTag != originalCfg.AgentTag {
		t.Errorf("AgentTag mismatch: got %s, want %s", RuntimeConfig.AgentTag, originalCfg.AgentTag)
	}
	if RuntimeConfig.CCTimeout != originalCfg.CCTimeout {
		t.Errorf("CCTimeout mismatch: got %d, want %d", RuntimeConfig.CCTimeout, originalCfg.CCTimeout)
	}

	// Path verifications

	// Side Effect Verification

	// 1. def.CCAddress construction (Standard case)
	// Should be https://<CCAddress>:<CCPort>
	expectedCCAddr := fmt.Sprintf("https://%s:%s", originalCfg.CCAddress, originalCfg.CCH2Port)
	if def.CCAddress != expectedCCAddr {
		t.Errorf("def.CCAddress mismatch (Standard): got %s, want %s", def.CCAddress, expectedCCAddr)
	}

	// 2. transport.CACrtPEM
	if string(transport.GetCACrtPEM()) != originalCfg.CAPEM {
		t.Errorf("transport.CACrtPEM mismatch")
	}
}

func TestInitConfig_ExplicitTLSURL(t *testing.T) {
	// An explicit https URL is how http_poll goes through a TLS-terminating
	// front proxy or the C2 TLS frontend. It must not be rewritten to http.
	RuntimeConfig = &def.Config{}
	def.CCAddress = ""

	cfg := &def.Config{
		CCAddress:     "https://front.example.com:443",
		C2ChannelMode: def.C2ChannelModePlainHTTP,
	}

	cborData, _ := cbor.Marshal(cfg)
	encryptedData, _ := crypto.AES_GCM_Encrypt([]byte(def.MagicString), cborData)
	setAgentConfig(t, encryptedData)

	if err := InitConfig(); err != nil {
		t.Fatalf("InitConfig failed: %v", err)
	}
	if want := "https://front.example.com:443"; def.CCAddress != want {
		t.Errorf("explicit TLS def.CCAddress = %q, want %q", def.CCAddress, want)
	}
}

func TestSetPollTiming(t *testing.T) {
	old := RuntimeConfig
	defer func() { RuntimeConfig = old }()
	RuntimeConfig = &def.Config{PollInterval: 60, Jitter: 20}

	SetPollTiming(0, 101)
	if RuntimeConfig.PollInterval != 1 || RuntimeConfig.Jitter != 100 {
		t.Fatalf("clamped profile = %d/%d, want 1/100",
			RuntimeConfig.PollInterval, RuntimeConfig.Jitter)
	}
	interval, jitter, set := transport.PollTiming()
	if !set || interval != 1 || jitter != 100 {
		t.Fatalf("transport profile = %d/%d set=%v, want 1/100 set=true",
			interval, jitter, set)
	}
	SetPollTiming(120, 30)
	if RuntimeConfig.PollInterval != 120 || RuntimeConfig.Jitter != 30 {
		t.Fatalf("updated profile = %d/%d, want 120/30",
			RuntimeConfig.PollInterval, RuntimeConfig.Jitter)
	}
}

func TestOfflineGraceSeconds(t *testing.T) {
	old := RuntimeConfig
	defer func() { RuntimeConfig = old }()

	RuntimeConfig = &def.Config{PollInterval: 20, PollWindow: 3}
	if got, want := OfflineGraceSeconds(), 33; got != want {
		t.Fatalf("derived grace = %d, want %d", got, want)
	}
	RuntimeConfig.OfflineGrace = 120
	if got, want := OfflineGraceSeconds(), 120; got != want {
		t.Fatalf("explicit grace = %d, want %d", got, want)
	}
}

func TestInitConfig_CustomTransportKeepsAddress(t *testing.T) {
	oldConfig := RuntimeConfig
	oldAddress := def.CCAddress
	oldAgentConfig := def.AgentConfig
	defer func() {
		RuntimeConfig = oldConfig
		def.CCAddress = oldAddress
		def.AgentConfig = oldAgentConfig
	}()

	RuntimeConfig = &def.Config{}
	cfg := &def.Config{
		CCAddress:        "telemetry.example.com",
		C2ChannelMode:    "dns",
		TransportOptions: map[string]string{"zone": "telemetry.example.com"},
	}

	cborData, err := cbor.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	encryptedData, err := crypto.AES_GCM_Encrypt([]byte(def.MagicString), cborData)
	if err != nil {
		t.Fatalf("encrypt config: %v", err)
	}
	setAgentConfig(t, encryptedData)

	if err := InitConfig(); err != nil {
		t.Fatalf("InitConfig failed: %v", err)
	}
	if def.CCAddress != "telemetry.example.com" {
		t.Fatalf("custom transport address = %q, want opaque address", def.CCAddress)
	}
	if got := RuntimeConfig.TransportOptions["zone"]; got != "telemetry.example.com" {
		t.Fatalf("transport option zone = %q", got)
	}
}

func setAgentConfig(t *testing.T, ciphertext []byte) {
	t.Helper()
	slot, err := def.PackAgentConfig(ciphertext)
	if err != nil {
		t.Fatalf("PackAgentConfig failed: %v", err)
	}
	def.AgentConfig = slot
}

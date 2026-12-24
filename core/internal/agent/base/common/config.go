package common

import (
	"fmt"
	"strings"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/internal/transport"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
	"github.com/jm33-m0/emp3r0r/core/lib/util"
)

var RuntimeConfig = &def.Config{}

func InitConfig() (err error) {
	configData, err := util.ExtractData()
	if err != nil {
		return fmt.Errorf("read config: %v", err)
	}

	// parse CBOR
	err = def.ReadCBORConfig(configData, RuntimeConfig)
	if err != nil {
		short_view := configData
		if len(configData) > 100 {
			short_view = configData[:100]
		}
		return fmt.Errorf("parsing %d bytes of CBOR data (%s...): %v", len(configData), short_view, err)
	}

	// Safe defaults
	if RuntimeConfig.PollInterval == 0 {
		RuntimeConfig.PollInterval = 60
	}
	if RuntimeConfig.Jitter == 0 {
		RuntimeConfig.Jitter = 20
	}
	if RuntimeConfig.PollWindow == 0 {
		RuntimeConfig.PollWindow = 5
	}
	transport.SetPollTiming(RuntimeConfig.PollInterval, RuntimeConfig.Jitter)

	// Control-frame padding is a sender-side knob; 0 disables it.
	transport.SetC2Padding(RuntimeConfig.PaddingMin, RuntimeConfig.PaddingMax)

	// QUIC datagram obfuscation: on by default, opt out for stock QUIC.
	transport.SetQUICStandardKey(RuntimeConfig.QUICStandardKey)
	if RuntimeConfig.C2ChannelMode == def.C2ChannelModeQUIC && RuntimeConfig.C2TransportProxy != "" {
		logging.Warningf("QUIC C2 transport does not support proxies; ignoring C2TransportProxy=%s", RuntimeConfig.C2TransportProxy)
	}

	// C2 TLS SNI override and stable mesh mTLS identity.
	transport.SetC2ServerName(RuntimeConfig.SNI)
	transport.SetMeshCamouflageIdentity(RuntimeConfig.CamouflageCertOrg, RuntimeConfig.CamouflageCertCN)

	// ECH for the C2 TLS connection: fetch the ECHConfigList from the domain's
	// HTTPS RR over DoH. Disabled when ECHServerName is empty.
	transport.SetECHConfig(RuntimeConfig.ECHServerName, RuntimeConfig.DoHServer)

	// CC Address. For built-in HTTP-derived transports an explicit
	// http:// or https:// URL is authoritative: it lets http_poll use TLS
	// (directly or through a TLS-terminating front proxy) without changing the
	// channel wrapper. A custom transport owns its address format, so leave it
	// opaque and let the dialer interpret it.
	def.CCAddress = strings.TrimSuffix(RuntimeConfig.CCAddress, "/")
	if !def.IsBuiltinC2ChannelMode(RuntimeConfig.C2ChannelMode) {
		// Custom transport: no HTTP scheme or port rewriting.
	} else {
		explicitURL := strings.HasPrefix(def.CCAddress, "http://") ||
			strings.HasPrefix(def.CCAddress, "https://")
		if explicitURL {
			// Keep the configured scheme, host and port. This is how an operator
			// reaches http_poll through an HTTPS front proxy.
		} else if RuntimeConfig.C2ChannelMode == def.C2ChannelModePlainHTTP {
			def.CCAddress = fmt.Sprintf("http://%s:%s", def.CCAddress, RuntimeConfig.CCHTTPPort)
		} else {
			def.CCAddress = fmt.Sprintf("https://%s:%s", def.CCAddress, RuntimeConfig.CCH2Port)
		}
	}

	// CA
	transport.SetCACrtPEM([]byte(RuntimeConfig.CAPEM))

	return err
}

// SetPollTiming updates the live beacon profile used by the HTTP poll loop and
// the copy reported in check-in metadata.
func SetPollTiming(interval, jitter int) {
	if interval < 1 {
		interval = 1
	}
	if interval > 86400 {
		interval = 86400
	}
	if jitter < 0 {
		jitter = 0
	}
	if jitter > 100 {
		jitter = 100
	}
	RuntimeConfig.PollInterval = interval
	RuntimeConfig.Jitter = jitter
	transport.SetPollTiming(interval, jitter)
}

// KillDateExpired reports whether the configured self-destruct deadline has
// passed at the supplied time. A zero deadline never expires.
func KillDateExpired(now time.Time) bool {
	return RuntimeConfig != nil && RuntimeConfig.KillDate > 0 &&
		now.Unix() >= RuntimeConfig.KillDate
}

// StartKillDateTimer invokes onExpire at the kill date and returns the timer
// for cleanup. It returns nil when no kill date is configured or the deadline
// is already in the past (the caller performs that check before starting).
func StartKillDateTimer(now time.Time, onExpire func()) *time.Timer {
	if RuntimeConfig == nil || RuntimeConfig.KillDate <= 0 {
		return nil
	}
	remaining := time.Unix(RuntimeConfig.KillDate, 0).Sub(now)
	if remaining <= 0 {
		return nil
	}
	return time.AfterFunc(remaining, onExpire)
}

// OfflineGraceSeconds returns the removal deadline this agent reports to the
// C2. The agent owns the policy; the C2 only honours the value.
func OfflineGraceSeconds() int {
	if RuntimeConfig.OfflineGrace > 0 {
		return RuntimeConfig.OfflineGrace
	}
	interval := RuntimeConfig.PollInterval
	if interval <= 0 {
		interval = 60
	}
	window := RuntimeConfig.PollWindow
	if window <= 0 {
		window = 5
	}
	return interval + window + interval/2
}

package operator

import (
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/base/wireguard"
)

func TestSocks5PivotDisplayAddr(t *testing.T) {
	origServerIP := ServerIP
	origWG := wireguard.WgServerIP
	t.Cleanup(func() {
		ServerIP = origServerIP
		wireguard.WgServerIP = origWG
	})

	wireguard.WgServerIP = "172.20.88.37"

	/* Local mode: the default/WireGuard bind is reachable on loopback. */
	ServerIP = "127.0.0.1"
	if got := socks5PivotDisplayAddr(""); got != "127.0.0.1" {
		t.Fatalf("local default bind = %q, want 127.0.0.1", got)
	}
	if got := socks5PivotDisplayAddr(wireguard.WgServerIP); got != "127.0.0.1" {
		t.Fatalf("local WG bind = %q, want 127.0.0.1", got)
	}
	if got := socks5PivotDisplayAddr("127.0.0.1"); got != "127.0.0.1" {
		t.Fatalf("explicit loopback bind = %q", got)
	}

	if got := socks5PivotDisplayAddr("localhost"); got != "127.0.0.1" {
		t.Fatalf("local localhost bind = %q, want 127.0.0.1", got)
	}

	/* Remote mode: the WireGuard address is what the operator reaches, while
	 * an explicit localhost bind normalizes to 127.0.0.1 like the server. */
	ServerIP = "203.0.113.10"
	if got := socks5PivotDisplayAddr(""); got != wireguard.WgServerIP {
		t.Fatalf("remote default bind = %q, want %q", got, wireguard.WgServerIP)
	}
	if got := socks5PivotDisplayAddr(wireguard.WgServerIP); got != wireguard.WgServerIP {
		t.Fatalf("remote WG bind = %q, want %q", got, wireguard.WgServerIP)
	}
	if got := socks5PivotDisplayAddr("localhost"); got != "127.0.0.1" {
		t.Fatalf("remote localhost bind = %q, want 127.0.0.1", got)
	}
	if got := socks5PivotDisplayAddr("127.0.0.1"); got != "127.0.0.1" {
		t.Fatalf("remote loopback bind = %q, want 127.0.0.1", got)
	}
}

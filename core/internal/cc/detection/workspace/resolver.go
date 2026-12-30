package workspace

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/builder"
)

// ValidateAgentResolver normalizes and validates an explicit C agent DNS
// resolver choice. Empty is allowed and triggers automatic selection.
func ValidateAgentResolver(resolver, runtime string) (string, error) {
	normalized := strings.ToLower(strings.TrimSpace(resolver))
	if normalized == "" {
		return "", nil
	}
	if !strings.EqualFold(strings.TrimSpace(runtime), "c") {
		return "", fmt.Errorf("agent resolver applies to the C beacon only")
	}
	if !slices.Contains(builder.CAgentResolverProviders, normalized) {
		return "", fmt.Errorf("agent resolver must be one of %s", strings.Join(builder.CAgentResolverProviders, ", "))
	}
	return normalized, nil
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// EffectiveAgentResolver returns the resolver provider a build should use.
// A C beacon built for an internal/container C2 hostname cannot resolve through
// public DoH; when the caller did not specify a resolver, select the OS
// resolver automatically while still honoring explicit overrides.
func EffectiveAgentResolver(ccAddress, runtime, requested string) string {
	requested = strings.ToLower(strings.TrimSpace(requested))
	if !strings.EqualFold(strings.TrimSpace(runtime), "c") {
		return requested
	}
	if requested != "" {
		return requested
	}
	if IsInternalC2Host(ccAddress) {
		return "system"
	}
	return ""
}

// IsInternalC2Host reports whether the C2 address is an internal, container,
// loopback, link-local, private, CGNAT, or single-label hostname that public
// DoH cannot resolve.
func IsInternalC2Host(ccAddress string) bool {
	host := c2Hostname(ccAddress)
	if host == "" {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() || cgnatPrefix.Contains(addr)
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" {
		return false
	}
	if host == "localhost" || !strings.Contains(host, ".") {
		return true
	}
	for _, suffix := range []string{
		".localhost", ".internal", ".local", ".lan", ".home.arpa", ".intranet", ".corp", ".home",
	} {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return false
}

func c2Hostname(ccAddress string) string {
	ccAddress = strings.TrimSpace(ccAddress)
	if ccAddress == "" {
		return ""
	}
	if addr, err := netip.ParseAddr(ccAddress); err == nil {
		return addr.String()
	}
	if strings.Contains(ccAddress, "://") {
		u, err := url.Parse(ccAddress)
		if err != nil {
			return ""
		}
		return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	}
	// Strip any path/query suffix when given host[:port]/path without a scheme.
	authority := ccAddress
	if idx := strings.IndexAny(authority, "/?#"); idx >= 0 {
		authority = authority[:idx]
	}
	if host, _, err := net.SplitHostPort(authority); err == nil {
		host = strings.TrimSpace(host)
		if host == "" {
			return ""
		}
		if addr, err := netip.ParseAddr(host); err == nil {
			return addr.String()
		}
		return strings.TrimSuffix(strings.ToLower(host), ".")
	}
	// Reject bare ":port" or unbracketed "host:port" that failed SplitHostPort.
	if strings.HasPrefix(authority, ":") || strings.HasPrefix(authority, "[") {
		return ""
	}
	return strings.TrimSuffix(strings.ToLower(authority), ".")
}

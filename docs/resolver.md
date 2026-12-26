# C agent resolver

The C agent resolves host names through a pluggable resolver module. The default provider is DNS-over-HTTPS using the vendored SPCDNS codec and the vendored mbedTLS HTTPS client; no host crypto or DNS library is loaded.

## Selection

Build the C agent with `RESOLVER=<name>`:

- `doh` (default): send RFC 1035 DNS queries to the DoH endpoint with `POST` and `Content-Type: application/dns-message`. The endpoint comes from the build config `--doh`; when it is empty the agent uses `https://1.1.1.1/dns-query`. Verification trusts the CA embedded in the agent config plus the OS trust store.
- `system`: use the OS resolver (`getaddrinfo` on Linux and Windows).
- `resolver_<name>.c`: a custom provider under `core/c_agent/src/resolver/` implementing `c2_resolver_provider_name` and `c2_resolver_provider_lookup`.

From the operator console, `generate_c --resolver system` selects the OS provider; the default is `doh`.

## Behaviour

Numeric IPv4/IPv6 addresses and `localhost` bypass network resolution. Successful DoH A and AAAA answers are cached for 60 seconds per endpoint and name. DoH bootstrap and proxy endpoints use the OS resolver so the resolver cannot recurse into itself. The DoH endpoint defaults to the numeric address above, and custom endpoints can be signed by the agent's C2 CA or a public CA.

`!dns_query --token <t> --query <base64> [--server host[:port]]` exposes resolution to the C2 SOCKS5/DNS helper. With `--server` the raw query is forwarded over UDP first so internal records survive; if forwarding fails, or no server is given, the selected resolver answers A and AAAA queries and returns a standard DNS response packet. Non-address questions without `--server` receive an empty NOERROR response.

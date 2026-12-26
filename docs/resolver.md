# C agent resolver

The C agent resolves host names through a pluggable resolver provider. The default provider is DNS-over-HTTPS over HTTPS/TLS with no host crypto or DNS library required.

## Selection

Build the C agent with `RESOLVER=<name>` or pass `--resolver <name>` to `generate_c`:

- `doh` (default): send DNS queries to the HTTPS DoH endpoint configured by `--doh` (default `https://1.1.1.1/dns-query`). TLS verification trusts the CA embedded in the agent config plus the OS trust store; non-`https://` URLs are rejected.
- `system`: use the OS resolver on Linux and Windows.
- `<name>`: select a custom resolver provider placed under `core/c_agent/src/resolver/resolver_<name>.c`.

From the operator console, `generate_c --resolver system` selects the OS provider; the default is `doh`.

## Behaviour

Numeric IPv4/IPv6 addresses and `localhost` bypass network resolution. DoH A and AAAA answers (including empty NOERROR/NODATA responses) are cached for 60 seconds per endpoint and name, while NXDOMAIN and errors are not cached. DoH bootstrap and proxy endpoints use the OS resolver so resolution cannot recurse into itself.

`!dns_query --token <t> --query <base64> [--server host[:port]]` exposes resolution to the C2 SOCKS5/DNS helper. With `--server` a validated DNS query is forwarded over UDP first so internal records survive; if forwarding fails, or no server is given, the selected resolver answers A and AAAA queries and returns a standard DNS response packet. Non-address questions without `--server` receive an empty NOERROR response.

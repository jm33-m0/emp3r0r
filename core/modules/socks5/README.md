# `socks5`

Agent-side SOCKS5 pivot BOF for C agents. When the operator runs `socks_start <port>`, the C2 hosts `socks5.<arch>.gz` (RV32 guest on Linux, native COFF on Windows) and sends `!proxy_start --token <t> --target <host:port>` for each `CONNECT` (manual invocation is refused because stream tokens are internal).

The BOF validates `target`, resolves and dials it (20s per candidate), and passes the socket to the agent's `RelaySocket` primitive (up to 128 relays, 15m idle timeout). Active pivots temporarily retune polling via `!proxy_tune` (15s interval / 10s window) and suspend the sleep mask until relays finish and `socks_stop` restores the saved profile. See [core/c_agent/README.md](../../c_agent/README.md).

# Custom C2 Transports

A custom transport carries agent-to-C2 traffic over any reliable, ordered, full-duplex byte stream (Tor, DNS, SMB, cloud APIs, or custom protocols) without changing C2 authentication, encryption, modules, or file transfers.

| Part | Runs on | Purpose |
| :--- | :--- | :--- |
| Agent dialer | Agent | Opens the custom wire and returns a raw byte stream |
| Bridge | C2 host | Accepts that wire and relays each stream to the C2 Unix socket (`bridge.sock`) |

Because the bridge is an external process (written in any language) connecting to `<workspace>/bridge.sock`, adding or changing a transport never requires rebuilding or restarting the C2. Multiple bridges and per-agent transports can run simultaneously. Built-in `http_poll`, `h2conn`, and `quic` modes do not use a bridge.

## Tor quick start (reference transport)

1. **C2 bridge socket**: the C2 always listens on `~/.emp3r0r/bridge.sock` (override via `"bridge_socket"` in `emp3r0r.json`).
2. **Start the Tor bridge** (must run as the same UID as the C2):
   ```bash
   cd core && go run ./transports/tor/bridge --listen 127.0.0.1:8080 --c2-socket "$HOME/.emp3r0r/bridge.sock"
   ```
3. **Publish a Tor hidden service** pointing at `127.0.0.1:8080` (`HiddenServiceDir /var/lib/tor/c2/`, `HiddenServicePort 80 127.0.0.1:8080`) and read `/var/lib/tor/c2/hostname`.
4. **Generate the agent** (Go agents need `with_transport_tor`; C2 needs no extra tag):
   ```bash
   # Go agent (console)
   generate --type linux_executable --arch amd64 --agent-tags 'with_transport_tor' --cc abcdefghijklmnop.onion:80 --c2-channel-mode tor --allow-custom-transport --transport-option socks5=127.0.0.1:9050

   # C agent (console)
   generate_c --type linux_glibc --arch amd64 --cc abcdefghijklmnop.onion:80 --transport tor --transport-option socks5=127.0.0.1:9050
   ```

`--allow-custom-transport` is required for Go modes outside `http_poll`, `h2conn`, and `quic`. Custom modes pass `--cc` verbatim without HTTP scheme normalization, TLS certificate updates, or HTTP preflight.

## Writing a custom transport

### Go agent dialer (`core/pkg/agenttransport`)

Implement `Dialer` and register it in `init()`, then blank-import it behind a `//go:build with_<name>` file in `core/cmd/agent/`:

```go
package mytransport

import (
	"context"
	"io"

	"github.com/jm33-m0/emp3r0r/core/pkg/agenttransport"
)

type dialer struct{}

func (dialer) Name() string { return "mytransport" }
func (dialer) Dial(ctx context.Context, t agenttransport.Target) (io.ReadWriteCloser, error) {
	return openMyWire(ctx, t.Address, t.Options)
}
func init() { agenttransport.Register(dialer{}) }
```

The dialer receives `Target{Address, Proxy, Options}` and must return an ordered, full-duplex byte stream that respects context cancellation and propagates EOF/close without mutating bytes. Multiple dialers can be compiled into one Go agent by combining `--agent-tags`.

### C agent provider

Create `core/c_agent/src/transport/transport_<name>.c` (see `transport_tor.c`), implement `c2_transport_create()`, `c2_transport_name()`, and the `include/transport.h` stream operations reading `cfg->cc_address` and `c2_agent_config_option(cfg, "key")`, then build with `TRANSPORT=<name>` or `generate_c --transport <name> --transport-option key=value`. A C binary links one transport provider at build time.

### C2 bridge contract

For each logical agent stream, connect to `bridge.sock`, write a preface, and pump raw bytes bidirectionally until EOF:

```text
u32_be(header_length) || UTF-8 JSON header (<= 4096 bytes) || raw byte stream
```

```json
{"version": 1, "transport": "mytransport", "remote": "203.0.113.9:53000", "stream": "optional-id", "options": {}}
```

`version` (`1`) and lowercase `transport` are required; `remote`, `stream`, and `options` are optional. Do not add framing after the preface.

Go bridges can use `core/pkg/transportbridge` (`ServeTCP`, `Serve`, `Relay`):

```go
err := transportbridge.ServeTCP(ctx, "127.0.0.1:8080", transportbridge.Config{
	Transport: "mytransport",
	C2Socket:  "/home/me/.emp3r0r/bridge.sock",
})
```

Minimal Python bridge handler:

```python
import json, socket, struct, threading

def pump(src, dst):
    try:
        while data := src.recv(65536):
            dst.sendall(data)
        dst.shutdown(socket.SHUT_WR)
    finally:
        src.close(); dst.close()

def handle(agent, c2_socket, transport, remote):
    c2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    c2.connect(c2_socket)
    hdr = json.dumps({"version": 1, "transport": transport, "remote": remote}).encode()
    c2.sendall(struct.pack(">I", len(hdr)) + hdr)
    threading.Thread(target=pump, args=(agent, c2), daemon=True).start()
    pump(c2, agent)
```

## Constraints and troubleshooting

- Use one bridge Unix connection per logical stream, running as the same UID as the C2.
- Custom transports carry ciphertext only (TOFU, session re-keying, and operator isolation still run above the pipe). P2P mesh is not supported over a custom C2 transport, and KCP is mesh-only.

| Symptom | Check |
| :--- | :--- |
| `unknown transport "x"` | Agent was built without the matching `with_transport_*` tag or `TRANSPORT=` provider. |
| `invalid c2-channel-mode` | Pass `--allow-custom-transport`. |
| `bridge path ... is not a socket` | Remove stale file or fix `bridge_socket` in `emp3r0r.json`. |
| `bridge peer uid ...` | Run the bridge as the same user as the C2. |
| `invalid preface` | Verify 4-byte big-endian length, JSON syntax, `version: 1`, and lowercase `transport`. |
| Connects but never checks in | Confirm C2 started before bridge, wire reaches bridge, and dialer options match. |

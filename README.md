# emp3r0r

<img align="left" width="130" height="130" alt="emp3r0r" src="img/emp3r0r.svg" />

Linux-first multi-operator C2 built to stay quiet and keep working. Self-healing mesh with assisted discovery, in-memory execution with encrypted storage, scriptable agents, cross-platform BOFs, SOCKS5 pivoting, an OPSEC-screened MCP server, an autonomous evasion lab (`detect_loop`) that tests and hardens payloads against local EDR telemetry, and a modular C agent with sleep masking.<br clear="all" />

[![Discord](https://img.shields.io/badge/Discord-Join%20Server-7289da?style=for-the-badge&logo=discord&logoColor=white)](https://discord.gg/vU98aQtk9f)
[![GitHub Sponsors](https://img.shields.io/badge/GitHub-Sponsor-ff69b4?style=for-the-badge&logo=github&logoColor=white)](https://github.com/sponsors/jm33-m0)

![GitHub go.mod Go version](https://img.shields.io/github/go-mod/go-version/jm33-m0/emp3r0r?filename=core%2Fgo.mod)
[![Tests](https://github.com/jm33-m0/emp3r0r/actions/workflows/test.yml/badge.svg)](https://github.com/jm33-m0/emp3r0r/actions/workflows/test.yml)
![GitHub License](https://img.shields.io/github/license/jm33-m0/emp3r0r)
[![GitHub release](https://img.shields.io/github/release/jm33-m0/emp3r0r.svg)](https://github.com/jm33-m0/emp3r0r/releases)

<img width="2033" height="1206" alt="Screenshot From 2026-12-11 19-04-50" src="https://github.com/user-attachments/assets/a19fbb46-fe5d-4754-b1f7-4c3cdd9bd162" />

## What is emp3r0r?

emp3r0r started as a Linux post-exploitation framework with interactive remote shells and autonomous pivoting. It is now a multi-operator C2 with modular Go and C agents, a self-healing P2P mesh, in-memory execution across Linux and Windows, an autonomous AI evasion loop (`detect_loop`) backed by local EDR and sandbox telemetry, and an OPSEC-screened MCP server.

## Features

### AI and automation

> [!WARNING]
> AI-driven tooling is not a security boundary: prompt rules, the OPSEC screen, and edit checks reduce risk, but any model with source or build access can execute code on the operator host. Keep the MCP server for lab workflows, and isolate `detect_loop` in a disposable VM with only local sandboxes and a local C2, no host credentials, production keys, or live infrastructure. See [AI security](./docs/SECURITY.md#ai-security).

#### Autonomous evasion loop (`detect_loop`)

`detect_loop` iteratively hardens Windows (`loader_windows` with `crystal_pack` or `donut`) and Linux (`stager_linux` with `malasada` and the C agent) payloads against local [LitterBox](https://github.com/BlackSnufkin/LitterBox) or PenguinBox sandboxes. Planner, editor, and SSH guest-debugger workers commit isolated source patches in a shadow `go-git` repository, build and detonate candidates with fresh per-run agent UUIDs, verify live C2 check-ins, and merge only measured wins into the champion. All telemetry, findings mapped to source file/line, cross-loop memory, and offline reference docs live in local SQLite databases; see the [detection testing guide](./docs/detection.md).

#### MCP server and OPSEC screen

`emp3r0r mcp` serves the operator interface over stdin/stdout MCP so clients such as Claude Code and Codex can select targets, run modules, transfer files, read job output, build Go or C agents, and run `detection_*` workflows. Every mutating call passes through a deterministic OPSEC capability screen (`allow`, `warn`, or `block` via `mcp.json`) and writes pre- and post-execution audit records, while the C2 continues enforcing WireGuard identity, single-owner target locks, and job ownership. See [MCP server development](./docs/MCP.md).

### Extensibility

#### Scriptable agents

Every Go agent embeds a Starlark engine so modules can add post-exploitation logic without rebuilding the agent. Scripts run in memory with built-in file, HTTP, Win32, Linux syscall, and `mem_load_library` APIs, and can load `libbpf` or arbitrary DLL/SO libraries from encrypted memfs.

#### Compiled modules

BOF, ELF, RV32, and PICO modules run in the agent process:

- Windows COFF/BOF objects with typed argument packing.
- Linux ELF relocatable objects mapped in memory via the [in-memory loader](#in-memory-library-loader).
- Portable [RISC-V BOFs](./docs/rvvm.md): default on Linux C agents, compiled for `riscv32-linux-musl` and executed in the agent's built-in RV32IMA interpreter (`--riscv=false` opts into native BOF on `BOF=1` agents).
- Crystal-Kit PICO modules with SilentMoonwalk call-stack spoofing.

Built-in suites include Kerbeus-BOF, Remote-OPs, and Situational Awareness for Windows and Linux. On Windows, modules can run under a borrowed [access token](#windows-tokens-and-kerberos).

#### Linux modules and eBPF

Linux Starlark modules map `libbpf` on demand through `mem_load_library` to enumerate BPF objects, attach programs, manage maps/links, and run long-lived uprobes. [`ssh_harvest`](./core/modules/ssh_harvest/) is the worked example.

### In-memory operation

#### In-memory library loader

`memmod` maps PE DLLs on Windows and ELF `.so` files on Linux directly in memory without `LoadLibrary` or `dlopen`. `memdeps` verifies cached images in [encrypted memory storage](#encrypted-memory-storage) against the C2's SHA-256, maps them for one operation, and unmaps them on return.

#### Encrypted memory storage

Agent file operations use an in-memory AES-GCM encrypted filesystem (`memfs:///`). Oversized files spill to disk only as encrypted blobs without identifying headers, and mesh peers can share cached memfs files directly.

### C2 communication

#### Agent identity

First check-in pins the agent's public key and signed UUID (TOFU); mismatched keys or signatures are rejected. C2 and peer sessions use ephemeral ECDH keys for forward secrecy.

#### Listeners and transport

The C2 supports HTTP (`http_poll`), HTTP/2 (`with_h2conn`), and QUIC (`with_quic`) channels over CBOR. QUIC obfuscates datagrams with a per-build key by default (`--quic-standard-key` speaks stock QUIC). HTTP polling supports malleable profiles, uTLS fingerprint randomization (`with_utls`), and `--doh`/`--ech` for encrypted SNI behind an ECH-capable CDN.

#### Custom transports

Traffic can run over any reliable byte stream (Tor, DNS, SMB, cloud APIs) via a small agent dialer and an external bridge process connected to the C2 over a local Unix socket (`bridge.sock`) without restarting the C2. A reference Tor transport (`with_transport_tor` / `TRANSPORT=tor`) is included; see the [custom transport guide](./docs/CUSTOM_C2.md).

### Delivery

#### Stager and sleep masking

The [Linux stager](./core/modules/stager_linux/) uses direct syscalls with no target libc, pluggable download transports (HTTP, TCP, UDP, libcurl, libssl), and RC4/LZSS packers, or embeds the [C agent](#c-agent) PIC directly with `--agent-pic`. While sleeping, the sleep mask flips executable pages non-executable and encrypts the agent images, heap, and stack using a pluggable mask provider.

#### C agent

The [C agent](./core/c_agent/) is a thin C2 beacon with zero process creation (`exec` disabled by design), vendored mbedTLS transport and DoH resolver by default, and all post-exploitation delivered as [BOF modules](#compiled-modules) (built-in [RV32IMA interpreter](./docs/rvvm.md) on Linux; native BOF and Crystal Palace PICO on Windows).

```bash
generate_c --type linux_glibc --arch amd64 --cc your.domain.com
generate_c --type linux_glibc --arch amd64 --cc your.domain.com --interval 60 --jitter 50 --poll-window 5 --offline-grace 0
generate_c --type windows_gnu --arch amd64 --cc your.domain.com --format pico
```

### Network movement

#### P2P mesh

Agents discover peers and relay traffic through an encrypted gossip mesh over camouflage mTLS 1.3, Windows SMB named pipes, or KCP over UDP, with automatic rerouting and peer-to-peer memfs file caching.

#### Pivoting

Start a per-agent SOCKS5 listener on the C2 and optionally route whole subnets through `tun2socks`:

```text
socks_start 1080
tun2socks start --route 10.10.0.0/24
```

### Credentials

#### Windows tokens and Kerberos

Windows Go, Starlark, and BOF modules accept `--token` (stolen token), `--user` (disposable netonly session), and `--ticket` (per-invocation `.kirbi` import) so credentials stay scoped to the single invocation and are purged afterward.

### Build profiles

#### Modular agent builds

Optional Go agent features are selected with `with_*` build tags. The operator kit ships the pinned Go toolchain, garble, and editable `go_agent` source so `generate` compiles on demand with only the tags required by its options. Pass `--agent-tags` to set an exact feature set and `--list-agent-tags` to list available tags; C2 server binaries always include every built-in transport.

## Documentation

- [Operator guide](./docs/OPERATOR.md): installation, multi-operator setup, container notes, and agent generation.
- [tmux cheat sheet](./docs/TMUX.md): custom keybindings, copy mode, and OS clipboard.
- [Detection testing](./docs/detection.md): sandbox plans, `detect_loop`, MCP tools, and telemetry queries.
- [Detection lab protocol](./docs/detection_lab.md): LitterBox/PenguinBox HTTP API, `emp3r0r.telemetry/v1`, and score protocol.
- [Custom transport guide](./docs/CUSTOM_C2.md): Tor quick start, Go/C dialers, and the C2 bridge socket protocol.
- [RISC-V BOF modules](./docs/rvvm.md): portable RV32IMA BOFs on Linux C agents and `rvvmrun`.
- [Module development guide](./docs/module_development_guide.md): manifests, BOF wire types, Starlark API, and building modules.
- [MCP server development](./docs/MCP.md): tool registration, OPSEC screening, and audit path.
- [Testing guide](./docs/TESTING.md): running Go/C/CI test suites.
- [Security policy](./docs/SECURITY.md): threat model, AI security scope, and vulnerability reporting.
- [Changelog](./CHANGELOG.md)

## Support

If emp3r0r is useful in your security research or testing, you can support development through [GitHub Sponsors](https://github.com/sponsors/jm33-m0).

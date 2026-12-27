# emp3r0r

<img align="left" width="130" height="130" alt="emp3r0r" src="img/emp3r0r.svg" />

Linux-first multi-operator C2 built to stay quiet and keep working. Self-healing mesh with assisted discovery, in-memory execution with encrypted storage, scriptable agents, cross-platform BOFs, SOCKS5 pivoting, an AI-driven OPSEC-screened MCP server, an autonomous evasion lab that detonates and hardens payloads against local EDR telemetry, and a modular C agent delivered by a sleep-masking stager.<br clear="all" />

[![Discord](https://img.shields.io/badge/Discord-Join%20Server-7289da?style=for-the-badge&logo=discord&logoColor=white)](https://discord.gg/vU98aQtk9f)
[![GitHub Sponsors](https://img.shields.io/badge/GitHub-Sponsor-ff69b4?style=for-the-badge&logo=github&logoColor=white)](https://github.com/sponsors/jm33-m0)

![GitHub go.mod Go version](https://img.shields.io/github/go-mod/go-version/jm33-m0/emp3r0r?filename=core%2Fgo.mod)
[![Tests](https://github.com/jm33-m0/emp3r0r/actions/workflows/test.yml/badge.svg)](https://github.com/jm33-m0/emp3r0r/actions/workflows/test.yml)
![GitHub License](https://img.shields.io/github/license/jm33-m0/emp3r0r)
[![GitHub release](https://img.shields.io/github/release/jm33-m0/emp3r0r.svg)](https://github.com/jm33-m0/emp3r0r/releases)

<img width="2033" height="1206" alt="Screenshot From 2026-12-11 19-04-50" src="https://github.com/user-attachments/assets/a19fbb46-fe5d-4754-b1f7-4c3cdd9bd162" />

## What is emp3r0r?

emp3r0r started as a Linux post-exploitation framework with interactive remote shells and autonomous network pivoting. Over time it grew into a multi-operator C2 featuring modular Go and C agents, a self-healing P2P mesh, in-memory execution across Linux and Windows, an autonomous AI evasion lab (`detect_loop`) that iteratively hardens payloads against real EDR and sandbox telemetry, and an OPSEC-screened MCP server for interactive AI-assisted operations.

## Features

### AI and automation

> [!WARNING]
> AI-driven tooling is not a security boundary: prompt rules, the OPSEC screen, and edit checks reduce risk, but any model with source or build access can execute code on the operator host. Keep the MCP server for lab and development workflows, and isolate `detect_loop` in a disposable VM with only local sandboxes and a local C2, no host credentials, production keys, or live infrastructure. See [AI security](./docs/SECURITY.md#ai-security) for model-risk and reporting scope.

#### Autonomous evasion loop (`detect_loop`)

`detect_loop` hardens Windows (`loader_windows` with `crystal_pack` or `donut`) and Linux (`stager_linux` with `malasada` and the C agent) payloads against local [LitterBox](https://github.com/BlackSnufkin/LitterBox) or PenguinBox sandboxes using three host-coordinated Norma workers: a planner, an editor, and an SSH guest debugger. Each round commits one to four source patches as isolated traits in a pure-Go `go-git` shadow repository, then builds and detonates every single trait and pair under pinned build and producer options. Candidates are judged over replicates against a measured acceptance band (`2σ/√k`, `0.02` floor) rather than single-run noise, and `RoundDecision` merges only winning traits into the champion while restoring live source after every round.

Before planning, workers consult `LoopMemory` (which persists measured trait outcomes, detection rules, and winning edits across loops) alongside an offline reference cache (`KnowledgeSearch`/`KnowledgeRead`, synced with `knowledge-sync`), keeping the loop free of external network calls. Windows imports RedEdr, Moneta, pe-sieve, HollowsHunter, HSB, Patriot, Blender, YARA, CheckPlz, HolyGrail, and configured EDR profiles; Linux imports Tracee, Falco, ELF findings, and YARA into one SQLite store mapped to source file, line, and column. Every detonation rotates to a fresh agent UUID (TOFU-safe) and latches live C2 check-ins (`verified`, `blocked`, or `offline`), re-baselining automatically if build or producer options drift. Final Markdown reports pair finding counts with scanner coverage (flagging missing memory scanners), winning edits, and per-role token cost; see the [detection testing guide](./docs/detection.md) for usage and MCP equivalents.

#### MCP server and OPSEC screen

The server speaks the Model Context Protocol over stdin/stdout so external clients such as Claude Code and Codex can select targets, inspect and run modules, use typed filesystem and process tools, transfer files, read job output, reload modules, build Go or C agents, and drive `detection_*` workflows.

Every mutating tool call passes through a deterministic OPSEC screen before reaching the target. The screen classifies module metadata and command lines into telemetry capabilities (such as process creation, filesystem writes, CLR loading, and credential access), noise bands, and reversibility, then enforces the operator's `mcp.json` policy (`allow`, `warn`, or `block`) and writes pre- and post-execution records to the audit log. The C2 still enforces WireGuard peer identity, single-owner target locks, and job ownership. Read-only tools expose the module registry, target detail, job output, and operator log, and `review_command` previews the OPSEC verdict without executing anything. For server internals, see the [MCP development guide](./docs/MCP.md).

MCP trusts the operator harness and treats target output as hostile data; isolation and harness-side controls remain the operator's responsibility.

### Extensibility

#### Scriptable agents

Every agent has an embedded Starlark engine. A module can add post-exploitation logic without rebuilding the agent or uploading an interpreter. Scripts run inside the agent process and use built-in APIs for file I/O, HTTP, process execution, and other common work. They can also call Win32 functions and Linux syscalls through the agent's API proxy. When a script needs an API that is not already present, it can load a DLL or SO from encrypted memfs or the C2 with [`mem_load_library`](#in-memory-library-loader), call its exports, and unload it when done. [Linux eBPF modules](#linux-modules-and-ebpf) use the same path to load `libbpf`.

Modules are a Starlark file and a small JSON manifest loaded in memory by the agent. [Compiled modules](#compiled-modules) use the same in-memory delivery path to run native code.

#### Compiled modules

BOF, ELF, RV32, and PICO modules run in the agent process:

- Windows COFF/BOF objects with typed argument packing.
- Linux ELF relocatable objects loaded from memory by the [in-memory loader](#in-memory-library-loader).
- Portable [RISC-V BOFs](./docs/rvvm.md): the default execution engine on Linux C agents. The C2 compiles BOF sources for `riscv32-linux-musl`, links them with musl and any static `riscv_libraries` into a self-contained guest executable, and runs them inside the RV32IMA interpreter built into any Linux C agent (pass `--riscv=false` to opt into native BOF on `BOF=1` agents).
- Crystal-Kit PICO modules with SilentMoonwalk call stack spoofing.

The repository ships Kerbeus-BOF, Remote-OPs, and a Situational Awareness suite for Windows and Linux. On Windows, modules can run under a borrowed [access token](#windows-tokens-and-kerberos).

#### Linux modules and eBPF

Linux modules are Starlark scripts with access to the kernel through libbpf. The agent maps `libbpf` when a module needs it and exposes its API as Go-backed builtins. This uses the same on-demand loader that [`mem_load_library`](#in-memory-library-loader) exposes; libbpf is just another shared object the module asks for. A script can enumerate BPF objects, attach programs, manage maps and links, and start or stop uprobes.

[`ssh_harvest`](./core/modules/ssh_harvest/) is the worked example. It finds a pattern in `sshd`, attaches a long-lived uprobe, streams captured credentials, and keeps the probe running until `--disable`.

The loader can map any `.so` a module declares or supplies, including raw bytes provided by the script.

### In-memory operation

#### In-memory library loader

`memmod` maps shared libraries into the agent's address space and calls their exports in place. On Windows it loads PE DLLs. On Linux it loads ELF `.so` files and applies relocations, imports, and symbol lookups without `LoadLibrary` or `dlopen`.

The PE side follows WireGuard's `memmod`. The ELF side follows [Sliver](https://github.com/BishopFox/sliver) and [sliverarmory/reflektor](https://github.com/sliverarmory/reflektor). `memdeps` sits on top: a module declares a dependency, the agent verifies its cached copy in [encrypted memory storage](#encrypted-memory-storage) against the SHA-256 sent by the C2 (refreshing it from the C2 on a mismatch), maps it for one operation, then unmaps it.

[Starlark modules](#scriptable-agents) can use the same loader directly with `mem_load_library`. They are not limited to APIs that are already loaded in the agent or target process.

#### Encrypted memory storage

Agent file operations use an in-memory AES-GCM encrypted filesystem. Large files spill to disk only as encrypted blobs with no identifying headers. Agents that take part in the [P2P mesh](#p2p-mesh) cache files in this filesystem and share them with peers.

### C2 communication

#### Agent identity

The first successful check-in pins the agent's public key and signed UUID. Later check-ins must use the same identity. A different key or signature is rejected instead of quietly replacing the old agent. Removing an agent is an operator decision.

C2 and peer connections use ephemeral ECDH keys for each session. A compromised long-term key cannot decrypt traffic from earlier sessions.

#### Listeners and transport

The C2 supports HTTP, TCP, and UDP listeners. Agents can use beacon-style HTTP polling, streaming HTTP/2, or a QUIC UDP channel. HTTP/2 and QUIC are build-time options (`with_h2conn`, `with_quic`). QUIC obfuscates datagrams with a per-build key by default. The `--quic-standard-key` flag disables that and speaks stock QUIC.

HTTP polling uses a malleable request profile from the C2 config. TLS fingerprints can be randomized with uTLS. Behind an ECH-capable CDN, `--doh` and `--ech` hide the inner SNI from the ClientHello. Control messages use CBOR rather than JSON.

#### Custom transports

Agent-to-C2 traffic can run over any reliable byte stream, such as Tor, DNS, SMB, a cloud API, or a custom protocol, without changing authentication, encryption, modules, or file transfers.

A custom transport has two parts: a small dialer compiled into the Go or [C agent](#c-agent), and an external bridge process on the C2 host. The bridge can be written in any language and forwards streams to the running server over a local Unix socket (`bridge.sock`), so adding or switching transports does not require rebuilding or restarting the C2. Multiple bridges can run at the same time for different agents.

A reference Tor hidden-service transport (`with_transport_tor` for Go agents, `TRANSPORT=tor` for C agents) and bridge are included. See the [custom transport guide](./docs/CUSTOM_C2.md).

### Delivery

#### Stager and sleep masking

The [Linux stager](./core/modules/stager_linux/) talks to the kernel through direct syscalls, needs no libc on the target, and keeps transports and packers pluggable: HTTP, TCP, UDP, libcurl, or libssl for delivery, and RC4 or LZSS for packing. It can fetch the [C agent](#c-agent) at runtime or embed its PIC with `--agent-pic`, leaving the downloader and listener configuration out of the artifact.

The agent's sleep mask lives in the stager. While it sleeps, the stager flips the agent's executable pages to non-executable and encrypts the agent images, heap, and stack. No anonymous executable mapping is left behind, and executable mappings return only when the agent wakes and runs. Everything the mask covers is encrypted, and the [provider](./core/modules/stager_linux/mask.h) is pluggable, so a custom implementation can replace the default XOR scheme.

#### C agent

The [C agent](./core/c_agent/) is deliberately thin: a C2 beacon with no built-in features and zero process creation (`exec` is disabled by design). It implements only file I/O, network I/O, and `dynload` helpers that resolve code already present on the host. Everything else arrives as [BOF modules](#compiled-modules). On Linux the built-in [RV32IMA interpreter](./docs/rvvm.md) is the default (`RVVM=1`, `BOF=0`), requiring no runtime loader dependency; native BOF loading via `coffloader_linux` is opt-in (`BOF=1`). On Windows it defaults to native BOF loading (`BOF=1`, `RVVM=0`) and also builds as a modular [Crystal Palace PICO](./core/c_agent/pico/agent.spec) payload with editable provider specs.

Operators generate it with `generate_c`:

```bash
generate_c --type linux_glibc --arch amd64 --cc your.domain.com
generate_c --type linux_glibc --arch amd64 --cc your.domain.com --interval 60 --jitter 50 --poll-window 5 --offline-grace 0
generate_c --type windows_gnu --arch amd64 --format pico --cc your.domain.com
```

### Network movement

#### P2P mesh

Agents can discover each other and relay traffic through a gossip mesh. Peer links use camouflage mTLS 1.3, Windows SMB named pipes, or KCP over UDP, and every hop is encrypted. If a relay dies or the C2 becomes unreachable, traffic can move through another peer.

Files can also move directly between peers. The agent keeps fetched files in [encrypted memory storage](#encrypted-memory-storage) and serves them to peers on request. If no peer has a file, the agent fetches it from the C2.

#### Pivoting

The C2 can run a SOCKS5 listener that relays through an agent. The operator can use it from inside the WireGuard tunnel or start `tun2socks` with a route. For example:

```text
socks_start 1080
tun2socks start --route 10.10.0.0/24
```

Only the listed subnet goes through the agent. Everything else keeps using the operator's normal connection. Tools that do not support a proxy can still reach the agent-side network.

### Credentials

#### Windows tokens and Kerberos

On Windows, emp3r0r can use an access token from another process for Go modules, [Starlark](#scriptable-agents), and [BOFs](#compiled-modules). Modules accept `--token` for an existing token, `--user` for a disposable netonly session, and `--ticket` for a Kerberos ticket.

A netonly session keeps the agent's local identity and borrows the target user only for outbound authentication. A ticket can be imported into the same session, so the network identity becomes the ticket's identity while the local process stays unchanged. Because the session is disposable, the credential material can be purged when the operation is done.

### Build profiles

#### Modular agent builds

Agent features are selected at build time with `with_*` tags, including the [agent transport](#listeners-and-transport). The kit ships the Go toolchain, garble, and the editable `go_agent` source; `generate` builds an agent on demand with only the feature tags selected by its options. Pass `generate --agent-tags` to set an exact feature set and `generate --list-agent-tags` to print the reference. `--full`/`--targets` still control prebuilt release artifacts, and `--agent-tags` selects their exact feature set; `--list-agent-tags` prints the available tags.

C2 server binaries keep the full feature set, so one server can handle every agent variant.

## Documentation

- [Operator guide](./docs/OPERATOR.md): installation, quick start, operator setup, container notes, tmux keybindings, and agent generation.
- [MCP server development](./docs/MCP.md): tool registration, the OPSEC screen, audit path, and tests.
- [Detection testing](./docs/detection.md): sandbox plans, build-time feedback, source mapping, the autonomous loop, and the reference cache.
- [Custom transport guide](./docs/CUSTOM_C2.md): Tor hidden-service quick start, Go and C agent dialers, C2 bridge socket protocol, and running multiple custom transports.
- [RISC-V BOF modules](./docs/rvvm.md): running portable BOFs by default on Linux C agents, linking static libraries, and the RV32IMA interpreter.
- [Module development guide](./docs/module_development_guide.md)
- [Testing guide](./docs/TESTING.md)
- [Security policy](./docs/SECURITY.md)
- [Changelog](./CHANGELOG.md)

## Support

If emp3r0r is useful in your security research or testing, you can support development through [GitHub Sponsors](https://github.com/sponsors/jm33-m0).

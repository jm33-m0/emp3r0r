# emp3r0r C Agent

Native Linux and Windows C2 beacon speaking the same CBOR protocol as the Go agent (see [PROTOCOL.md](./PROTOCOL.md) and [`include/`](include/)). Built with the pinned `zig` toolchain, it defaults to zero external runtime dependencies (vendored mbedTLS crypto + HTTP/TLS transport, vendored SPCDNS DoH resolver, built-in RV32IMA BOF interpreter on Linux) and enforces zero process creation (`exec` is disabled by design).

## Architecture

```text
c2_agent_config  ->  c2_transport  ->  c2_secureconn  ->  c2_messages
(bootstrap)          (http_poll)       (framing+crypto)   (CBOR)
```

Shared protocol and command code lives in `src/core/`; OS backends live in `src/platform/<os>/` implementing [`include/platform.h`](include/platform.h):

| Contract | Linux backend | Windows backend |
| :--- | :--- | :--- |
| Dependency loader | `libload.c` + `elfload.c` (only linked for `CRYPTO=openssl`, `TRANSPORT=libcurl`/`libssl`, or `BOF=1`) | `dynload.c` + `ndll.c` + `image.c` (in-memory PE) |
| BOF / RV32 runner | `rvvm.c` (built-in RV32IMA, default `RVVM=1`); `bof.c` (`coffloader_linux`, opt-in `BOF=1`) | `bof.c` (COFFLoader DLL `LoadAndRun`, default `BOF=1`) |
| Socket relay | `relay.c` (runtime-resolved libc `pthread`) | `relay.c` (`CreateThread`, Winsock) |
| Host facts | `sysinfo.c` (direct syscalls, `/etc/passwd`, netlink) | `sysinfo.c` (Win32 hostname, user, cwd) |
| Stager handoff | `stager_iface.c`, `agent_identity.c` | explicit no-op |

## Providers

| Selector | Options |
| :--- | :--- |
| `LIBC` | Linux: `glibc` (default, ABI `2.17`, `DYNLOAD_MODE=auto`), `musl` (required for `riscv64`). |
| `CRYPTO` | `mbedtls` (vendored default; only Windows option), `openssl` (Linux runtime `libcrypto` via memmod). |
| `GZIP` | `miniz` (vendored default), `none`. |
| `TRANSPORT` | `mbedtls` (default TLS+HTTP; AFD sockets on Windows), `http_raw`, `winhttp` (Windows native), `libcurl`/`libssl`/`tor` (Linux), or `src/transport/transport_<name>.c`. |
| `RESOLVER` | `doh` (default; SPCDNS + mbedTLS HTTPS against `--doh`, 60s A/AAAA cache), `system` (OS resolver), or `src/resolver/resolver_<name>.c`. |
| `SPOOF` | Windows x64: `smw` (SilentMoonwalk default, needs `nasm`), `none`, or `spoof_<name>.c`. |
| `SLEEPMASK` | `sleepmask` (default: timer-queue `NtContinue` on Windows x64, in-process XOR or stager mask on Linux), `none`, or `sleepmask_<name>.c`. |

- **Resolver behavior**: numeric IPs and `localhost` bypass network lookups; DoH bootstrap/proxy endpoints use the OS resolver to avoid recursion. `!dns_query --token <t> --query <b64> [--server host[:port]]` forwards UDP queries when `--server` is given and falls back to the selected resolver for A/AAAA.
- **Hardening**: release builds omit debug strings, default route names, and `.buildid`/REPRO metadata; in-memory loaders wipe PE/ELF headers, import/export names, and released mappings; Linux uses inline syscalls (`include/platform/linux/syscall.h`) and Windows x64 resolves ntdll SSNs through indirect `syscall; ret` gadgets with Win32 fallback. On Windows, module workers honor `--token`, `--user`, and `--ticket`.

## Module runners, filesystem, transfers, and SOCKS5

- **RV32IMA & native BOFs**: Linux C agents execute COFF modules in the built-in RV32 interpreter by default ([docs/rvvm.md](../../docs/rvvm.md)); Windows uses native COFF via `coffloader`. Payloads are cached in `memfs:///modules/<sha256>.bin`.
- **Host bridge**: BOFs call `ReadFile`, `WriteFile`, `UploadFile`, `Sha256Hex`, `RelaySocket`, and `HostListDir` on Linux (prefixed `Host*` on Windows plus `HostFree`).
- **Filesystem (`fs`)**: `ls`, `cat`, `cd`, `pwd`, `rm`, `mkdir`, `cp`, `mv` dispatch to the `core/modules/fs/` BOF collection (`ls` and `cat` support `memfs:///`); internal `!ls_dir` and `!stat` are native in the agent so completion and sizing never load a BOF.
- **File transfer (`put` / `get`)**: `put` uses the agent's built-in `fetch.c` over operator-registered one-shot WWW tokens (streams disk paths via `.part` + SHA-256 verify; `memfs:///` buffers up to 64 MiB). `get` dispatches `core/modules/file_transfer_bof` (`get_file`), streaming gzipped chunks over FTP from the C2's resume offset. Both run synchronously on the main thread, so sleep masking is unaffected.
- **SOCKS5 pivot (`socks_start`)**: C2 sends `!proxy_start --token <t> --target <host:port>` and the agent runs `core/modules/socks5`, which dials the target and hands the socket to `RelaySocket` on tracked worker threads (up to 128 relays, 15m idle timeout). While a pivot is active, `!proxy_tune` temporarily retunes polling (15s interval / 10s window) and suspends the sleep mask until the last relay exits and `socks_stop` restores the saved profile.

## Output formats and build

- **Linux**: `agent` (executable), `so` (PIC `ET_DYN` exporting `main` with `PT_NOTE` for malasada), `shellcode` (malasada PIC).
- **Windows**: `agent` (console PE), `dll` (exports `Run` and `main`), `pico` (Crystal Palace PICO built from `pico/agent.spec` + `transport`/`spoof`/`sleepmask` fragments; requires Java).

```sh
make -C core/c_agent agent                                          # Linux amd64 executable
make -C core/c_agent so ARCH=amd64                                  # Linux PIC shared object
make -C core/c_agent agent ARCH=arm64 LIBC=musl
make -C core/c_agent agent PLATFORM=windows ARCH=amd64 TRANSPORT=winhttp
make -C core/c_agent pico PLATFORM=windows ARCH=amd64 PICO_SPEC=/path/to/custom.spec
make -C core/c_agent agent CONFIG_SRC=/path/to/config_embedded.c    # embed operator config
```

From the console, `generate_c` builds and embeds `CONFIG_SRC` automatically (see [docs/OPERATOR.md](../../docs/OPERATOR.md)).

## Tests and fuzzing

```sh
make -C core/c_agent test                                           # unit tests (ASan/UBSan)
make -C core/c_agent fuzz FUZZER=libfuzzer HOSTCC=clang FUZZ_TIME=60
make -C core/c_agent coverage                                       # GCC + gcov
make -C core/c_agent e2e-windows                                    # Windows PE/BOF smoke test via SSH guest
```

For full Windows C2 end-to-end testing against a guest VM:

```sh
cd core && EMP3R0R_WINDOWS_E2E=1 CGO_ENABLED=1 go test -run TestCAgentWindowsEndToEnd ./modules/stager_linux/test
```

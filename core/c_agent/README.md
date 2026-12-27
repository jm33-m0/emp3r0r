# emp3r0r C agent

The C agent is the native counterpart of emp3r0r's Go agent for Linux and Windows: one hosted binary or PIC shared object (Linux), or an executable, DLL, or Crystal Palace PICO (Windows), speaking the same CBOR C2 protocol and running the same command surface. It builds with the project's pinned `zig` toolchain and, by default, needs no runtime crypto, HTTP, or DNS library: vendored mbedTLS provides crypto and the `mbedtls` HTTP/TLS transport (AFD sockets on Windows), and the default `doh` resolver uses vendored SPCDNS over that HTTPS client. Optional host libraries such as `libcrypto`, `libcurl`, and `libssl` are read into memory and mapped by the platform memmod-equivalent loader, not through `dlopen`/`LoadLibraryA`, and each is unmapped by `c2_lib_close` when its user finishes.

## Design

### Layers

```
c2_agent_config  ->  c2_transport  ->  c2_secureconn  ->  c2_messages
(bootstrap)          (http_poll)      (framing+crypto)    (CBOR)
```

- **Bootstrap.** The binary carries an encrypted CBOR `c2_agent_config`. A
  per-build config key decrypts it; the build-time `MagicString` derives the
  per-build PSK.
- **Transport.** `http_poll` simulates a bidirectional stream with
  init/read/write/close markers from the malleable profile. A duplex transport
  returns a connected stream directly.
- **SecureConn.** Every stream is framed and encrypted. The first frame on a
  new stream is a `MsgAuth` CBOR envelope.
- **Messages.** CBOR envelopes carry check-in, tunnel, job, and file data.

The wire format is normative in [PROTOCOL.md](./PROTOCOL.md); the C headers in
[`include/`](include/) are its machine-readable form.

### Platform boundary

The protocol and the agent command layer are platform-neutral and live in
`src/core`. Every OS call goes through [`include/platform.h`](include/platform.h);
an OS backend in `src/platform/<name>` implements that contract:

| Contract                | Linux backend                                    | Windows backend                         |
| ----------------------- | ------------------------------------------------ | --------------------------------------- |
| Dependency resolver     | `libload.c` + `elfload.c` (only linked for `CRYPTO=openssl`, `TRANSPORT=libcurl`/`libssl`, or `BOF=1`) | `dynload.c` + `ndll.c` + `image.c` (PE, memmod) |
| BOF runner              | `bof.c` (`coffloader_linux` shared object; opt-in `BOF=1`) | `bof.c` (COFFLoader DLL, `LoadAndRun`; default `BOF=1`) |
| RV32 BOF runner         | `rvvm.c` (built-in core + syscall gate; default `RVVM=1`) | not built (syscall gate is Linux-only)  |
| Socket relay            | `relay.c` (libc `pthread` resolved at runtime)   | `relay.c` (`CreateThread`, Winsock)     |
| Host facts              | `sysinfo.c` (hostname, user, cwd)                | `sysinfo.c` (Win32 hostname, user, cwd) |
| Stager identity handoff | `stager_iface.c`, `agent_identity.c`             | capability absent, explicit no-op       |

The beacon does not create processes or files at startup, and enforces zero process creation by design (`exec` is disabled on C agents). It collects only hostname, user, cwd, version, and transport; process, interface, and group enumeration is deliberately absent. Only explicit file uploads write to disk; everything else stays in memfs.

Only the backend changes when a platform is added; `src/core` is shared byte for
byte. The dependency resolver is deliberately the thickest part of the boundary:
Linux maps an ELF image and resolves libc's `dl*` entry points from the mapped
libc segment, while Windows maps a PE image and resolves imports through the PEB
and ntdll's `LdrLoadDll`. Both expose the same `c2_lib` and `c2_module` contracts, so crypto and
transport providers, BOF dispatch, and module caching are identical.

### Providers

| Group     | Selector    | Providers                                                             |
| --------- | ----------- | --------------------------------------------------------------------- |
| Libc      | `LIBC`      | Linux: `glibc` (default), `musl`; ignored on Windows                  |
| Crypto    | `CRYPTO`    | `mbedtls` (vendored; default and the only Windows choice), `openssl` (Linux; runtime libcrypto via memmod) |
| Gzip      | `GZIP`      | `miniz` (vendored), `none`                                            |
| Transport | `TRANSPORT` | `mbedtls` (default TLS+HTTP; AFD sockets on Windows), `http_raw` (plain HTTP), `winhttp` (Windows native HTTP/TLS), `libcurl`, `libssl`/`tor` (Linux runtime libs via memmod), or `transport_<name>.c` |
| Resolver  | `RESOLVER`  | `doh` (default; vendored SPCDNS + mbedTLS HTTPS), `system` (OS resolver), or `resolver_<name>.c` |
| Stack spoof | `SPOOF` | `smw` (default on Windows amd64; requires `nasm`), `none`, or `spoof_<name>.c` |
| Sleep mask | `SLEEPMASK` | `sleepmask` (default; timer-queue on Windows amd64, in-process XOR on Linux), `none`, or `sleepmask_<name>.c` |

Crypto, gzip, transport, and resolver providers are one file each in the matching `src/` directory. A custom transport implements `c2_transport_create()` and `c2_transport_name()`, reads `cfg->cc_address` and `c2_agent_config_option(cfg, "key")`, and returns a raw `c2_stream`; the Tor SOCKS5 provider in `src/transport/transport_tor.c` is the reference. A custom resolver implements `c2_resolver_provider_name()` and `c2_resolver_provider_lookup()`; see [`docs/resolver.md`](../../docs/resolver.md).

Windows stack-spoofing providers are one file each in `src/platform/windows/spoof_<name>.c` and implement `c2_stackspoof_invoke()` from `include/stackspoof.h`. The syscall backend offers every indirect call to the provider first and falls back to the plain `syscall; ret` path when the provider declines it. SilentMoonwalk (`spoof_smw.c`) is the first provider; its desync frame supports up to eight arguments, so wider calls use the fallback. `SPOOF=none` disables stack spoofing; stack spoofing is x64-only.

Windows sleep-mask providers implement `c2_win_sleepmask_available()` and `c2_win_sleepmask_sleep()` from `src/platform/windows/sleepmask.h`. They are linked separately from the agent core, like stack spoofing: hosted executables and DLLs add the selected provider to the link, while PICO builds load it through `pico/sleepmask.spec` as `run %sleepmask`. The default amd64 provider (`sleepmask.c`) uses a timer-queue `NtContinue` chain to encrypt the agent image, mapped PE module allocations, tracked CRT heap and the calling thread's committed stack during idle sleep; it clears RX before encryption and restores every region's original protection after decryption. The timer chain runs `NtProtectVirtualMemory`, `NtWaitForSingleObject` and `NtSetEvent` through each export's own ntdll `syscall; ret` instruction and returns to the dispatcher through a `pop rsp; ret` gadget, falling back to the Win32 entry points when a clean stub or gadget is unavailable. `SLEEPMASK=none` links `sleepmask_none.c` and falls back to an unmasked idle sleep. Sleep masking is x64-only on Windows.

On Windows amd64, threads created by the agent start through a spoofed ntdll start address (`ntdll!TpReleaseCleanupGroupMembers`) while the suspended thread's initial context at `RtlUserThreadStart` enters the agent's entry routine, so the recorded start address is inside ntdll.

Linux sleep-mask providers implement `c2_linux_sleepmask_available()` and `c2_linux_sleepmask_sleep()` from `include/platform/linux/sleepmask.h`. The default provider (`src/platform/linux/sleepmask.c`) keeps its own executing pages in the page-aligned `c2_mask_keep` section, masks the agent and loaded ELF images, heap and live stack with a fresh key, sleeps through a raw syscall, then restores the original protections and bytes. A stager-published mask takes precedence when present; otherwise the hosted agent uses the in-process provider. `SLEEPMASK=none` links `sleepmask_none.c`.

On Linux the hosted agent links libc dynamically; static libc is not supported because the dependency resolver needs a dynamic loader and `/proc/self/maps`. The `mbedtls` transport and DoH resolver use the same vendored mbedTLS and verify the peer against the CA embedded in the agent config, so HTTPS needs no host library. On Windows the same transport uses AFD sockets and the vendored TLS client, and the DoH provider trusts the platform certificate store on both Linux and Windows for public resolvers. `libcurl`, `libssl`, and Tor remain optional runtime-library or Linux-only providers; WinHTTP remains available with `TRANSPORT=winhttp`.

### Lifecycle

1. Decrypt the config, derive the PSK, generate or load the P-256 identity.
2. Check in on the checkin route; wait for `checkin-ok`.
3. Open the `msg` route, send a hello, run ECDH/HKDF, switch to the session key.
4. Poll for jobs for the configured window, reply with the same `JobID`, then
   close the tunnel and enter masked sleep.
5. `www` download and gzip'd `ftp` upload use dedicated streams.

### Stager cooperation

A C agent delivered by `core/modules/stager_linux` can be masked while it
sleeps. The stager publishes a mask entry point in its shared state block; the
agent calls it from its sleep cycle. The stub encrypts the agent's images,
heap, and stack with a fresh key and restores them on wake. The agent closes
the message tunnel before masking, so no network traffic happens while masked.
A standalone hosted Linux agent uses the in-process `SLEEPMASK` provider with
the same lifecycle; on both platforms the agent joins tracked workers and waits
for the last one to leave the image before entering the mask.

### In-memory module runners

Two in-memory runners execute module payloads:

- **RV32IMA BOFs** (`RVVM=1` default on Linux, `0` on Windows): an RV32 static musl BOF executable is interpreted by the interpreter compiled into the agent (`src/rvvm/` core plus `src/platform/linux/rvvm.c` syscall gate). The interpreter starts musl, runs the BOF, and forwards Linux syscalls through one gate; nothing is mapped or given executable memory at run time. Dispatched through `!custom_module --type rv` (default for Linux COFF modules on C agents). See [`docs/rvvm.md`](../../docs/rvvm.md).
- **Native BOF** (`BOF=0` default on Linux, opt-in `BOF=1`; `BOF=1` default on Windows): a relocatable object is mapped and run by the platform loader dependency (`coffloader_linux` on Linux, the COFFLoader DLL on Windows), cached in memfs as `memfs:///<loader>.<so|dll>`. Dispatched through `!custom_module --type coff` (default on Windows; `--riscv=false` on `BOF=1` Linux C agents).

Both are reached by the C2's `!custom_module --type <coff|rv> ...` dispatch. The invocation decoder (`src/core/module.c`), argument packing (`src/core/bof_args.c`), module cache (`src/core/module_cache.c`), and host bridge (`src/core/bof_host.c`) are shared and omitted when both `BOF=0` and `RVVM=0`. On Linux, default builds (`BOF=0`, `RVVM=1`, `CRYPTO=mbedtls`, `TRANSPORT=mbedtls`) omit `bof.c`, `image.c`, `elfload.c`, and `libload.c` completely.

Module payloads are content-addressed in memfs by the C2 archive SHA-256
(`memfs:///modules/<sha256>.bin`). A repeat run skips the www download and
gunzip; the first run stores the decompressed object, and a cache write that
exceeds the memfs budget leaves the object usable for the current run.

A third entry point needs no dispatch: `!proxy_start --token <t> --target <host:port>` is the SOCKS5 pivot command the C2 sends to every agent. The agent fetches the `socks5` BOF by its stable hosted name (`socks5.<arch>.gz`, which the operator hosted when it ran `socks_start`), caches it in memfs, and runs its `go` entry with the token and target. See [`docs/socks5_bof.md`](../../docs/socks5_bof.md). While a pivot is bound, `!proxy_tune --mode on --interval <s> --window <s>` temporarily retunes the poll profile and `--mode off` restores it. The C2 DNS helper uses `!dns_query --token <t> --query <base64> [--server host[:port]]`, which forwards to the requested UDP server when present and otherwise resolves A/AAAA through the selected resolver module; both commands are implemented natively in `src/core/agent.c`.

On Linux the BOF host bridge exposes `ReadFile`, `WriteFile`, `UploadFile`, `Sha256Hex`, `RelaySocket`, and `HostListDir` (on both the RV32 guest shim and `coffloader_linux`). On Windows the COFF loader exposes `HostReadFile`, `HostWriteFile`, `HostUploadFile`, `HostSha256Hex`, `HostRelaySocket`, `HostListDir`, and `HostFree` because the unprefixed `ReadFile` and `WriteFile` names collide with Kernel32 imports. `UploadFile` streams the named file through the FTP route in chunks, so the `get_file` BOF never holds the file in memory; the same BOF runs as an RV32 guest, with the primitives forwarded through the built-in syscall gate. `RelaySocket` is the one host primitive that outlives the BOF call: it takes an already-connected socket and pumps it through a C2 stream until either side ends or the relay goes idle. Everything up to that socket — argument handling, name resolution, the dial and its deadline, error reporting — belongs to the BOF, and the agent adds no module-specific code. A relay must run on an agent thread because the loader unmaps the BOF object when its entry point returns and the RV32 guest is single threaded. Relay managers and job workers are tracked: the Linux backend keeps them joinable in a shared registry, while Windows keeps their handles. `agent_sleep` refuses to mask while any worker is live and joins finished workers so no thread is still returning through the image when a mask is applied. Linux resolves `pthread` from the loaded libc at run time, so neither the shared-object nor the raw PIC build gains a `libpthread` dependency; Windows uses `CreateThread`. See [`docs/socks5_bof.md`](../../docs/socks5_bof.md).

Operator uploads (`put`) need no BOF, and no code of their own: the agent
handles `put` with the same fetch every module payload and dependency image
takes (`src/core/fetch.c`), which streams the body to the destination, verifies the
digest the C2 supplied and only then commits the file. Every download is
operator-registered: the C2 refuses a name no operator registered for this
agent. See [`docs/file_transfer_bof.md`](../../docs/file_transfer_bof.md).

Operator downloads (`get`) are handled in the agent core too: a regular file is
streamed back over the FTP route from the requested offset, and a directory is
walked so its files are printed as newline-separated paths for the operator to
fetch one by one. The same code serves every platform backend.

### Output formats

`agent` is a hosted executable, `so` is a PIC `ET_DYN` shared object exporting
`main`, and `shellcode` is the shared object passed through malasada into raw
PIC. The shared object keeps a `PT_NOTE` for malasada's stage0 segment.

On Windows, `agent` is a console PE, `dll` is a PE DLL exporting `Run` and `main`, and `pico` is a Crystal Palace PICO built directly from relocatable COFF objects with entry `go`. `Run` is the in-memory and LoadLibrary entry; `main` is the c-shared convention used by producers such as crystal_pack that run `DllMain` and then call the exported entry. Both block for the life of the agent, so a loader must invoke one of them on its own thread; there is no loader-lock work in `DllMain`. `crystal_kit` runs `pico` in memory.

### Hardening

ELF images are mapped with `mmap` and relocated in memory. The loader guards constructors and IFUNC/IRELATIVE
resolvers with signal handlers, so a faulty image is rejected instead of taking
the agent down. Remote input is length-checked before use, and decoders never
panic on malformed CBOR or frames.

Release images carry no mbedTLS self-test vectors, no default route names, and no memfs or dependency-name literals: routes come from the config, and the remaining names are decoded from encoded bytes at use. The in-memory module loader zeroes the image header and import names, then the export names once every export has been resolved, and zeroes the whole mapping again before releasing it. Windows artifacts link through zig's lld without `/Brepro`, so they carry no `.buildid` section or REPRO debug entry, and only the DLL exposes `Run`.

Commands execute on tracked workers: the tunnel keeps reading while a module runs, a single dispatch lock keeps the shared memfs single-writer, and the tunnel is not closed until the last worker has sent its result and the sleep quiesce path has joined it. The `--token`, `--user`, and `--ticket` module options carried in `ResolvedInvocation` are retained: on Windows the worker impersonates the selected token, creates or reuses a netonly netlogon session for `--user`, and imports a base64 KRB-CRED with `--ticket` before running the payload; an unknown token is rejected. On other platforms the values are parsed but not acted on, matching the Go agent's stubs.

The Linux backend uses a direct inline syscall layer (`include/platform/linux/syscall.h`) for sleep, monotonic time, randomness, memory protection, socket create/connect/send/receive, file metadata and directory enumeration instead of libc wrappers. Host facts avoid NSS and getifaddrs: the user name comes from a bounded `/etc/passwd` parse, the primary address from a netlink route dump, and check-in reads local files through the syscall layer. Elevation is reported for a root effective UID or an effective capability set that grants administrative operations (`CAP_DAC_OVERRIDE`, `CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`, and related capabilities), not only UID 0.

On x64 Windows the backend reads each ntdll stub's service number and enters the kernel through a `syscall; ret` gadget for the native calls the agent needs: virtual memory allocation/protection/release, sleep, process query, file create/read/write/delete/attributes, file position/size, directory enumeration, rename, close, instruction-cache flush, waits, thread creation, path stat, and token elevation. A stub whose prelude no longer matches, a missing SSN, or a missing gadget falls back to the resolved Win32 entry point; `NtQuerySystemTime` is user-mode over `KUSER_SHARED_DATA` and always takes that fallback. APIs with no system-call equivalent, such as adapter enumeration, WinHTTP, Winsock, registry-backed computer names, environment reads, and current-directory handling, remain Win32/ntdll calls.

## Build

```sh
make -C core/c_agent lib             # hosted static library
make -C core/c_agent agent           # hosted reference executable
make -C core/c_agent so              # PIC shared object
make -C core/c_agent test            # unit tests (ASan/UBSan)
make -C core/c_agent fuzz            # fuzz targets (ASan/UBSan)
make -C core/c_agent coverage        # gcov coverage
```

`ARCH` selects `amd64`, `386`, `arm`, `arm64`, or `riscv64`; `riscv64`
requires `LIBC=musl`. `GLIBC_VERSION` and `DYNLOAD_MODE` tune the glibc build; the defaults are `2.17` and `auto`, which loads on both older and current glibc.

`PLATFORM=windows` selects the Windows backend. Windows defaults to `TRANSPORT=mbedtls` (vendored TLS+HTTP over AFD) with `RESOLVER=doh`, and also supports `TRANSPORT=http_raw` and `TRANSPORT=winhttp`; `libcurl`, `libssl` and `tor` are Linux-only. RVVM is not built for Windows (`RVVM=0`); the portable VM core stays platform-neutral and a Windows syscall gate can be added as `src/platform/windows/rvvm.c`. WinHTTP verifies an HTTPS peer against the CA embedded in the agent config, not the Windows certificate store, so a C2 with a self-signed CA works unchanged. The operator builds the executable with `generate_c --type windows_gnu --cc <host>`, the DLL with `generate_c --type windows_gnu --cc <host> --format dll`, or the direct PICO with `generate_c --type windows_gnu --cc <host> --format pico`. On amd64 Windows the default `SLEEPMASK=sleepmask` provider encrypts the agent image regions, mapped PE module allocations, tracked CRT heap and the calling thread's committed stack during idle sleep with a timer-queue NtContinue chain (SystemFunction032 RC4), clearing RX before encryption and restoring each region's original protection before it wakes; the provider is linked separately from the agent core, and `SLEEPMASK=none` disables it.

```sh
make -C core/c_agent agent ARCH=arm64 LIBC=musl
make -C core/c_agent agent CRYPTO=mbedtls GZIP=none TRANSPORT=http_raw
make -C core/c_agent agent TRANSPORT=mbedtls SLEEPMASK=sleepmask
make -C core/c_agent agent BOF=0 RVVM=0
make -C core/c_agent agent PLATFORM=windows ARCH=amd64 TRANSPORT=winhttp
make -C core/c_agent agent PLATFORM=windows ARCH=amd64 SPOOF=smw SLEEPMASK=sleepmask
make -C core/c_agent dll PLATFORM=windows ARCH=amd64 TRANSPORT=winhttp SPOOF=none SLEEPMASK=none
make -C core/c_agent pico-agent PLATFORM=windows ARCH=amd64 TRANSPORT=winhttp SPOOF=smw
make -C core/c_agent pico PLATFORM=windows ARCH=amd64 TRANSPORT=winhttp SPOOF=none SLEEPMASK=sleepmask
make -C core/c_agent pico PLATFORM=windows ARCH=amd64 TRANSPORT=winhttp PICO_SPEC=/path/to/custom.spec
make -C core/c_agent lib PLATFORM=windows BUILD=build-win
```

`pico-agent` builds the reusable relinkable agent COFF at `build/pico/agent.pico.o` from the agent core, platform, gzip, crypto, tinycbor, and vendored mbedTLS crypto objects while leaving `c2_embedded_config*`, `c2_config_key*`, `c2_magic_string*`, `c2_build_version`, `c2_transport_create`, `c2_stackspoof_invoke`, and `c2_win_sleepmask_*` undefined for link time. The transport package (`build/pico/transport.spec`, staged from `pico/transport.spec`), stack-spoofing package (`build/pico/spoof.spec`, staged from `pico/spoof.spec` or `pico/spoof_smw.spec`), and sleep-mask package (`build/pico/sleepmask.spec`, staged from `pico/sleepmask.spec`) are independent Crystal Palace fragments loaded with `run %transport`, `run %spoof`, and `run %sleepmask`; the encrypted config is a separate `build/pico/config.o` link input compiled from `CONFIG_SRC`. `pico` stages the editable default spec `pico/agent.spec` (or the `PICO_SPEC` file) as `build/pico/agent.spec` and links those pieces into `build/agent.pico.bin`. `generate_c ... --format pico --spec /path/to/custom.spec` stages the same custom spec and passes the package variables to Crystal Palace. Because Crystal Palace merges objects into one symbol namespace, `tools/coff_unique.c` prefixes each object's file-scope static symbols before linking; this also separates clang-generated static tables such as the SHA-256 and SHA-512 `K` arrays. It needs Java for Crystal Palace; `crystal_kit` runs the PICO in memory.

### Config embedding

The operator renders the encrypted CBOR config into a C translation unit and passes it as `CONFIG_SRC`:

```sh
make -C core/c_agent agent CONFIG_SRC=/path/to/config_embedded.c
```

Without `CONFIG_SRC` the agent links with empty defaults and exits at startup.
From the operator console, `generate_c` does this automatically:

```text
generate_c --type linux_glibc --arch amd64 --cc your.domain.com
generate_c --type linux_musl --arch arm64 --cc your.domain.com \
  --crypto mbedtls --gzip miniz --transport http_raw

# Custom Tor transport (bridge on the C2 host)
generate_c --cc abcdefghijklmnop.onion:80 --type linux_glibc \
  --transport tor --transport-option socks5=127.0.0.1:9050
```

### clangd

clangd reads `compile_flags.txt` for the agent's default flags and include
paths, so no generated compilation database or external tool is required.
`.clangd` disables unused-include cleanup, and `.clang-format` keeps the tree in
the project style. The stager and Linux modules have their own
`compile_flags.txt`.

## Test

`make test` runs the unit tests under ASan/UBSan. `test_platform` exercises the
real backend: it creates files and symlinks, maps a real ET_DYN fixture, resolves
`getpid` from the host libc and checks the shared mode/time/mkdir helpers.
`fuzz_image` drives `c2_module_map` with arbitrary images, and the existing
`fuzz_elfload` target covers the ELF parser.

`make fuzz` runs the mutational fallback; with clang installed, use libFuzzer:

```sh
make -C core/c_agent fuzz FUZZER=libfuzzer HOSTCC=clang FUZZ_TIME=60
```

Corpus entries persist under `build/corpus/<target>/`, and crashes are written
to `build/crash/`.

### Windows guest e2e

The Windows backend cannot run on the Linux build host. `e2e-windows` builds the
real PE loader, `LoadAndRun` runner and Windows platform calls with zig, uploads
them to the LitterBox guest over SSH, and runs them there:

```sh
make -C core/c_agent e2e-windows
```

The default guest is the `litterbox-vm` SSH alias (the same endpoint
`detect_loop`'s `GuestSSH` tool uses); override it with
`WINDOWS_GUEST=user@host:port`, `WINDOWS_STAGE=C:/path`, or the `WINDOWS_SSH` /
`WINDOWS_SCP` commands. The harness maps the shipped `COFFLoader.x64.dll`, runs a
real COFF object, rejects truncated and header-corrupted PE images, and
exercises Windows filesystem, CSPRNG and clock. A crash or a
missing `BOF_RUNTIME_OK` marker fails the target.

`TestCAgentWindowsEndToEnd` in `core/modules/stager_linux/test` is the full C2
e2e: it builds a Windows `http_raw` agent, forwards the C2 port to the guest,
uploads and starts the PE, waits for check-in, and drives commands, memfs and a
real COFF BOF through the COFFLoader DLL. It is skipped unless
`EMP3R0R_WINDOWS_E2E=1`:

```sh
cd core
EMP3R0R_WINDOWS_E2E=1 CGO_ENABLED=1 go test -run TestCAgentWindowsEndToEnd ./modules/stager_linux/test
```

The `e2e-windows` target above remains the lower-level PE/loader smoke test.

## Protocol

The normative wire format, constants, message schemas, check-in flow, PFS key
exchange, conformance vectors, and minimal-agent checklist are in
[PROTOCOL.md](./PROTOCOL.md).

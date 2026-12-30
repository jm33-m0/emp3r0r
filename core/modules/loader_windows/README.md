# `loader_windows`

Local C2 module that builds a self-unpacking Windows x64 loader from Donut sRDI shellcode or a Crystal Palace PICO container. Operator flags and examples are in `config.json` (`module_help loader_windows`).

## Source layout

- `selfload.c`: default `--inject self` in-process runner (`--format exe` or `dll`), using indirect syscalls (`ntsys`) and SilentMoonwalk (`smw=on`).
- `bootstrap.c` / `loader.c` / `reflect.c` / `stager.c` / `pack.c`: two-layer remote injection host (`--inject apc` / `ct`, `--format exe` / `dll` / `service`) with RC4-encrypted stage DLL embedded via `stage_data.S`.
- `overlay.c` / `overlay_read.c`: appends 76-column base64 RC4 ciphertext + `OVL2` trailer past `SizeOfImage` for `exe`/`service` builds (DLL keeps ciphertext in a data section so memory mapping still works).
- `dllhost.c`, `winapi.c`, `wl_hashes.h`, `loader_compat.c`: DJB2 PEB API resolver, CRT shims, and single `Run()` DLL export.
- `../Crystal-Kit/wrapper/pico_container.{c,h}`: shared x64 PICO validator/relocator.
- `build.sh` / `config.json`: build contract and manifest.

Shared sources are mirrored next to the module in the workspace (`core/c_agent/`, `core/modules/common/`, `core/modules/Crystal-Kit/wrapper/`).

## Build contract and invariants

- Keep `config.json` flags and `build.sh`'s `--flag` parser in sync (`format`, `inject`, `process`, `process-args`, `smw`, `verify-ms`, `key`, `debug`). `format=service` defaults `--inject` to `apc`.
- `smw=on` on x64 requires `nasm`; `smw=off` must keep building without `nasm`.
- Injected `apc`/`ct` PICO payloads must be self-contained (relocation/copy directives only). If a remote sacrificial process exits before `--verify-ms`, the loader exits with an error rather than falling back to in-process execution.
- Release images carry no `.buildid`/`.comment`/debug directory, have an empty import table, include a COFF build timestamp and `VERSIONINFO`/`asInvoker` manifest, wipe ciphertext/keys after decrypt, and export only `Run` on DLL builds.

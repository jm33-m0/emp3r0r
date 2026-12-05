# loader_windows internals

`loader_windows` is a local module that builds a self-unpacking Windows loader
from a Donut sRDI shellcode blob. Operator help is in the module manifest:
`run_module` with `module=loader_windows`, or `module_help` over MCP.

## Source layout

- `bootstrap.c` / `bootstrap.h` — host container entry, service control, and
  the early-bird injection sequence.
- `loader.c`, `reflect.c`, `reflect.h` — reflective DLL mapping and export
  resolution for the encrypted payload.
- `stager.c`, `pack.c` — payload decryption and stage handoff.
- `selfload.c` — minimal `--inject self --format exe` runner. It decrypts the
  blob, copies it into one private allocation, marks it executable, calls it,
  and sleeps forever. It is compiled without the stage DLL, `reflect.c`,
  `stager.c`, `bootstrap.c`, `ntsys`, or SilentMoonwalk.
- `dllhost.c` — DLL host that exports `Run()`.
- `config.h`, `config.json` — compile-time defaults and module metadata.
- `winapi.c`, `winapi.h`, `winapi_types.h`, `wl_hashes.h` — hash-resolved loader Win32 entry points.
- `wide.h`, `loader_compat.c` — wide-string and CRT shims for the import-free link.
- `stage_abi.h`, `stage_data.h` — ABI shared with the packed stage.
- `build.sh` — the build contract used by `run_module`.

Shared sources are mirrored into the operator workspace next to the module:
RC4, `api`, `ndll`, `pe_export`, `crt`, and the indirect-syscall backend from
`core/c_agent/`, plus `ntsys` and SilentMoonwalk from `core/modules/common/`.

## Build contract

`build.sh` accepts the flags declared in `config.json` and writes exactly one
artifact. The module runner passes every non-internal flag through unchanged, so
a new option must be added to both `config.json` and `build.sh`, with a matching
`--flag` case in the parser.

The detection loop treats these flags as build options. `BuildOptions` can change `format`, `inject`, `process`, `process-args`, `smw`, `verify-ms`, `key`, and `debug` between cycles without editing source; the host fills `shellcode`, `output`, and `arch`, and the cycle summary records the effective values so a rollback restores them. `inject` selects the loading path (`self` is in-process, `apc` is early-bird, `ct` is `CreateRemoteThread`), `format` selects the host container, `process` selects the sacrificial image, and `smw` selects call-stack spoofing. Change one option set per cycle and verify that the expected agent checks in.

`--inject apc` and `--inject ct` build the host in two layers: the loader DLL is
RC4-encrypted and embedded in the host with `.incbin` through `stage_data.S`.
`format` selects the host container (`service`, `exe`, or `dll`). Keep the
`.incbin` approach rather than RCDATA so the DLL form still works when mapped in
memory.

`--inject self` is a separate, minimal build and requires `--format exe`. It
compiles only `selfload.c`, `rc4.c`, and a payload-only `stage_data.S`; the
result is one executable. There is no stage DLL, reflective mapping, injection,
sacrificial process, verification loop, `ntsys` layer, or SilentMoonwalk.

`nasm` is required for the default SilentMoonwalk path on x64 `apc`/`ct`
builds. `smw=off` must remain a build without that dependency, and `self` never
requires it.

Release images carry no `.buildid` or `.comment` section, no debug-directory entry, and a zero COFF timestamp. Both DLL forms export only `Run`. Host executables and the stage DLL have an empty import table: kernel32 and advapi32 entry points are resolved by DJB2 hash from the PEB export tables, while memory, sleep, wait, thread, and injection operations use `core/c_agent`'s indirect-syscall backend. SilentMoonwalk resolves KernelBase, kernel32, and ntdll through the same resolver. After the embedded blob is decrypted, the host wipes the ciphertext and RC4 key; the reflectively mapped stage likewise drops its PE headers, import names, and export directory once `Run` has been resolved.

## Extending

- New container: add a format branch to `build.sh`, a `choices` entry in
  `config.json`, and the matching host entry point.
- New injection method: add the implementation under `bootstrap.c`, validate it
  in the `--inject` parser, and extend the choice list.
- New masking or packing step: keep it symmetric with the unpack path in
  `stager.c`; an asymmetric change produces a loader that injects but never
  starts.

## Verification

The build result is the deliverable. Do not execute it on the operator host.
Verify by inspecting the returned path and size, and by running the artifact on
a disposable Windows target. `--verify-ms` controls the loader's own post-
injection check.

`--inject self` selects the minimal in-process path. The executable allocates
the decrypted blob in its own process, calls the entry, and stays resident for
the life of the payload; it spawns no sacrificial process and frees no mapping
after the call. It is selected at build time and is only valid with
`--format exe`.

A `format=exe` build without `--inject self` uses remote injection. If the
sacrificial process exits before the injected blob survives the post-injection
check, the loader reports the failure and exits; it does not fall back to
in-process execution.

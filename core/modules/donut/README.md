# Donut Shellcode Producer (`donut`)

Local C2 module that compiles vendored Donut (`src/`, TheWover/donut v1.1, BSD-3-Clause) from source with `zig` on every invocation and converts a Windows PE (EXE/DLL) into x86/x64 PIC shellcode.

```text
donut --input /path/to/agent.exe
donut --input /path/to/postex.dll --arch 2 --entropy 3 --compression 2 --bypass 3
```

## Source layout and build

`build.sh` requires `zig` on `PATH` (or `ZIG=/path/to/zig`) and rebuilds the freestanding Windows loader stubs (`src/loader/` + `src/loader/mem_shim.c`), `exe2h`, and the Linux generator (`src/donut.c` + `src/lib/aplib64.a`) on every run so edits to `src/loader/*.c` or `src/donut.c` take effect immediately.

## Options

Options are declared in `config.json` and validated by both the C2 and `build.sh`:

| Option | Values | Default | Meaning |
| :--- | :--- | :--- | :--- |
| `--input` | path | required | Windows PE (EXE/DLL) to convert. |
| `--output` | path | `<input>.donut.bin` | Output shellcode path. |
| `--arch` | `1`, `2`, `3` | `2` | x86, amd64, or both. |
| `--entropy` | `1`, `2`, `3` | `3` | Names only, random names, or random names + encryption. |
| `--compression` | `1`, `2`, `3` | `2` | None, aPLib, or LZNT1. |
| `--bypass` | `1`, `2`, `3` | `3` | AMSI/WLDP: none, abort, or continue. |
| `--decoy` | path | unset | Regular PE in the operator payload directory for module overloading. |
| `--method` / `--params` | string | unset | DLL entrypoint method and payload command-line parameters. |
| `--run-thread` / `--exit` | `0`/`1`, `1`/`2`/`3` | `1`, `1` | Run in new thread; exit thread, exit process, or block. |

Used automatically as a Windows shellcode producer in `detect_loop` (`--producer donut` or `--producer donut=/path/to/core/modules/donut`).

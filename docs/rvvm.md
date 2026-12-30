# RISC-V BOF Modules

`rv` execution runs a COFF/BOF object inside the RV32IMA interpreter compiled into Linux C agents (`RVVM=1` by default). Because only the interpreter is host code, one compiled `.rv` image runs across every Linux C agent architecture (`amd64`, `386`, `arm`, `arm64`, `riscv64`) without `coffloader_linux` or runtime executable mappings. Go agents and Windows agents do not support `rv`.

## Prerequisites and usage

- **Agent**: Linux C agent built with `RVVM=1` (default; `RVVM=0` compiles the interpreter out).
- **Toolchain**: `zig` (shipped with emp3r0r) compiles BOF sources for `riscv32-linux-musl` and links them with musl and the guest entry shim into a static `ET_EXEC` image.

On Linux C agents, `coff` modules run in the RV32 interpreter automatically (`--riscv=true` default):

```text
sa_linux_pwd
sa_linux_whoami
```

Pass `--riscv=false` to use native BOF loading via `coffloader_linux` on Linux C agents built with `BOF=1`. On Linux Go agents, `--riscv` defaults to `false`.

## Building RV32 BOFs and static libraries

When building for RV32, the C2 sets `CC`/`CXX` shims to `riscv32-linux-musl` plus `ZIG_TARGET`, `RV_TARGET`, `EMP3R0R_BOF_ARCH=riscv32`, and `EMP3R0R_TARGET=riscv32`, runs `rv_build.sh` (or the normal `build`/`make_all.sh`), and links emitted `*.rv.o` objects automatically with `core/internal/cc/modules/rvguest/main.c` and `guest.ld`:

```sh
zig cc -target riscv32-linux-musl -mcpu=generic_rv32 -O2 -g0 -fno-pic -mno-relax -msmall-data-limit=0 -fno-asynchronous-unwind-tables -fno-unwind-tables -fno-builtin -fno-stack-protector -fno-sanitize=all -I includes -c -o pwd.rv.o pwd.c
```

To link static libraries (`zlib`, `libbpf`, `OpenSSL`, etc.) into the guest at C2 build time, build them for `riscv32-linux-musl` with the same CPU flags and declare `riscv_libraries` in `config.json`:

```json
{
  "name": "my_bof",
  "platform": "Linux",
  "riscv_libraries": ["libkit.a"],
  "agent_config": {"files": ["my_bof.o"], "type": "coff"},
  "invocation": {"coff_export": "go"}
}
```

## Syscall gate and constraints

Guest `ecall` instructions enter a single direct Linux syscall gate covering process/identity queries, filesystem/xattr I/O, guest arena memory (`brk`/`mmap`), networking, `poll`/`epoll`/`inotify`/timers, `bpf`/`perf_event_open`, and private C-agent host-bridge calls (`ReadFile`, `WriteFile`, `UploadFile`, `Sha256Hex`, `RelaySocket`, `HostListDir`). Unsupported syscalls return `-ENOSYS`.

- **ISA & concurrency**: RV32IMA only (no compressed/FP/MMU), single-threaded, serialized runs, zero process creation (no `fork`/`clone`/`execve`).
- **Memory & isolation**: 64 MiB guest arena (51 MiB mmap region), 8 MiB output cap, instruction runaway budget, private 256-slot close-on-exec FD table starting at FD 1024, non-executable FD-backed `mmap`, and strict guest-pointer bounds checks (`EFAULT`/`EINVAL`). Bad images or traps return an error without crashing the agent.

## Debugging locally (`rvvmrun`)

`core/c_agent/tools/rvvmrun` links the interpreter core and Linux syscall gate into a normal host binary for gdb debugging:

```sh
make -C core/c_agent rvvmrun
core/c_agent/build/rvvmrun build -o /tmp/pwd.rv core/modules/SA_linux/SA/src/pwd.rv.o
core/c_agent/build/rvvmrun -v -t /tmp/pwd.rv
gdb --args core/c_agent/build/rvvmrun /tmp/pwd.rv
```

Options: `-v` prints layout/exit status to stderr, `-t` traces every handled syscall to stderr, and `-E KEY=VALUE` sets a guest environment variable. BOF arguments use the C2 wire prefixes (`z:string` default, `i:int32`, `s:int16`, `b:hexbytes`, `Z:wide-string`). Traps or rejected images exit with status `125` and report symbol offsets when built via `rvvmrun build`.

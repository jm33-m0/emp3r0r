# RISC-V BOF modules

`rv` modules run a **BOF object** inside a tiny RV32IMA interpreter compiled
into the C agent. The payload is architecture-independent: the same RV32
executable runs on every supported Linux C agent architecture, because only the
interpreter is host code. Go agents do not support `rv` modules.

`rv` is BOF-only. A module build produces an RV32 static executable containing:

- musl,
- a guest entry shim that receives the packed arguments in a reserved section,
- the BOF entry point `int go(char *args, int len)`.

The interpreter loads the executable, builds the initial Linux stack, `auxv`
and environment, starts at musl's `_start`, and lets musl initialize TLS,
errno, stdio, the allocator, and libc. The environment mirrors the agent's
environment, like a native BOF sees through `getEnviron()`. `main` then calls
`go`. The only host boundary is the Linux syscall gate.

## Prerequisites

- A Linux C agent built with `RVVM=1` (the default). The interpreter is part of
  the agent image; no dependency module is built, hosted or mapped at run time.
  `RVVM=0` compiles the command support out.
- The `zig` toolchain shipped with emp3r0r. It compiles the BOF for
  `riscv32-linux-musl` and links the static guest executable.

## Running a BOF in the interpreter

Every `coff` module gets a `--riscv` option. With it, the C2 recompiles the
module's BOF sources for RV32, links each payload with musl, and dispatches the
result to the interpreter:

```text
sa_linux_pwd --riscv
whoami --riscv
```

The `--riscv` flag selects the RISC-V build for that invocation; without it the
same module still builds and runs as a native BOF. With the flag, the C2 puts
the module toolchain in RV32 mode before running the build:

- `CC`/`CXX` shims target `riscv32-linux-musl`
- `ZIG_TARGET=riscv32-linux-musl`
- `RV_TARGET=riscv32-linux-musl`
- `EMP3R0R_BOF_ARCH=riscv32`
- `EMP3R0R_TARGET=riscv32`

The C2 runs the module's `rv_build.sh` if present, otherwise its normal build
(`build`/`make_all.sh`). The build emits an RV32 object next to the native one:

```text
pwd.o             -> pwd.rv.o  -> pwd.rv
whoami.x64.o      -> whoami.rv.o -> whoami.rv
```

The C2 links `*.rv.o` with `core/internal/cc/modules/rvguest/main.c` and
`guest.ld` into a static `ET_EXEC` image. Modules do not need to invoke the
linker themselves.

A module that wants to compile RV32 objects directly can use:

```sh
zig cc -target riscv32-linux-musl -mcpu=generic_rv32 -O2 -g0 -fno-pic \
  -mno-relax -msmall-data-limit=0 -fno-asynchronous-unwind-tables \
  -fno-unwind-tables -fno-builtin -fno-stack-protector -fno-sanitize=all \
  -I includes -c -o pwd.rv.o pwd.c
```

### Libraries

A module can add RISC-V static libraries or object files to
`riscv_libraries`. They are linked into each guest executable at build time:

```json
{
  "name": "my_bof",
  "platform": "Linux",
  "riscv_libraries": ["libkit.a"],
  "agent_config": { "files": ["my_bof.o"], "type": "coff" },
  "invocation": { "coff_export": "go" }
}
```

Build the library for `riscv32-linux-musl` with `zig` and the same CPU flags.
This is how a BOF gains new capabilities without adding a host proxy: link
zlib, libbpf, OpenSSL, or another library into the guest executable.

`riscv_libraries` are linked on the C2; nothing is delivered to the agent at
run time.

## Syscall gate

Guest `ecall` instructions enter one Linux syscall gate. The gate implements
the RV32 Linux ABI for the calls used by musl and common BOFs:

- process and identity: `exit`, `exit_group`, `getpid`, `getppid`, `getuid`,
  `geteuid`, `getgid`, `getegid`, `getgroups`, `uname`, `sched_getaffinity`
- files and directories: `openat`, `close`, `read`, `readv`, `write`,
  `writev`, `lseek`, `getdents64`, `readlinkat`, `fchmodat`, `statx`,
  `mkdirat`, `unlinkat`, `chdir`, `fchdir`
- memory and runtime: `brk`, `mmap`, `munmap`, `mprotect`, `set_tid_address`,
  `set_robust_list`, `rseq`, `prlimit64`, `getrandom`, `clock_gettime64`
- network: `socket`, `bind`, `connect`, `getsockopt`, `sendto`, `recvfrom`,
  `setsockopt`, `recvmsg`
- waiting: `ppoll`, `ppoll_time64` (a signal mask is not supported),
  `clock_nanosleep_time64` (clamped to one second)
- startup: `getcwd`, `fcntl`

Unsupported calls return `-ENOSYS`. Adding a capability normally means adding
a library or a syscall case, not a BOF-specific proxy.

The C agent additionally installs private host-call syscalls for storage, C2
session primitives and relaying: `ReadFile`, `WriteFile`, `UploadFile`,
`Sha256Hex` and `RelaySocket` (`0x40000006`). `ReadFile`, `UploadFile` and
`Sha256Hex` are used by `get_file`; `RelaySocket` is used by `socks5`. When the
interpreter is run without the host bridge they return `-ENOSYS`. The portable
interpreter core lives in `core/c_agent/src/rvvm/`; the Linux syscall gate is
`core/c_agent/src/platform/linux/rvvm.c`.

## Constraints

- RV32IMA only; no compressed instructions, no floating point, no MMU.
- Single thread, no guest `fork` or `clone`.
- 64 MiB guest address space, laid out like a normal process (image, brk heap,
  51 MiB mmap arena, stack, argument block). The guest executable, its libc, TLS,
  heap, stack, and program headers all live in it.
- A run is bounded to a loose instruction budget and 8 MiB of output. The
  budget is a runaway-guest guard, not a latency bound: scanning BOFs such as
  `tasklist` legitimately run for hundreds of millions of guest instructions.
  An illegal instruction, a misaligned jump, an out-of-range load/store, a bad
  ELF image or a budget overrun reports an error; it never crashes the agent.
- The interpreter is compiled into the C agent and allocates no executable
  memory. `RVVM=0` compiles the support out.
- The gate checks every guest pointer before it reaches the host. Calls that
  hand the kernel a raw buffer (`recvmsg`, `sched_getaffinity`, `getrandom`)
  reject an untranslatable address with `EFAULT`; malformed other arguments use
  `EINVAL`. `sched_getaffinity` accepts only the guest process, because the
  guest has one thread.
- File and socket descriptors opened through the gate are close-on-exec, so a
  BOF that spawns a process cannot leak them.
- `AT_RANDOM` and `getrandom` are filled from the kernel RNG (with
  `/dev/urandom` as a seccomp fallback). A run fails rather than returning
  predictable bytes when neither source is available.
- Runs are serialized: the interpreter's ABI and its per-image state allow one
  call at a time.

## Debugging a guest locally

`core/c_agent/tools/rvvmrun` runs a guest in the agent's interpreter as an
ordinary host process. It links the interpreter core and Linux syscall gate
directly, so a debugger stops in the loader, the guest memory bus and the
syscall gate with full symbols:

```sh
make -C core/c_agent rvvmrun
gdb --args core/c_agent/build/rvvmrun /tmp/pwd.rv
(gdb) break rvvm_platform_syscall
```

The runner takes a guest image produced by the C2 (`<name>.rv`) unchanged, or
links one from the same objects the C2 links:

```sh
make -C core/modules/SA_linux
core/c_agent/build/rvvmrun build -o /tmp/pwd.rv \
  core/modules/SA_linux/SA/src/pwd.rv.o
core/c_agent/build/rvvmrun /tmp/pwd.rv
core/c_agent/build/rvvmrun /tmp/cat.rv /etc/hostname
```

`build` uses the guest entry shim and linker script the C2 embeds and keeps
the guest symbol table, so a trapped guest is reported by function name:

```console
$ rvvmrun trap.rv
rvvmrun: store access fault at 0x8008006c
rvvmrun: 0x8008006c is go+0x14
```

Options:

- `-v` prints the image layout, the packed argument block, the environment
  size and the guest exit status. Diagnostics go to stderr; guest output goes
  to stdout.
- `-t` traces every syscall the gate handles, with arguments and result, to
  stderr. Only this debug build compiles the trace in; the agent does not.
- `-E KEY=VALUE` sets or replaces one guest environment entry. The guest
  otherwise sees the runner's environment, like a native BOF sees the agent's.

BOF arguments use the C2 wire format: `z:string` (the default for a bare
argument), `i:int32`, `s:int16`, `b:hexbytes`, `Z:wide-string`.

The runner exits with the guest's exit status. A rejected image, a guest trap
or an output-limit overrun exits with status 125 and reports the error. As in
the agent, only the output captured before a successful exit is returned.

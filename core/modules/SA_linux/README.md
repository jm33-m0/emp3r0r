# Linux SA BOFs

Linux x86_64 SA BOFs from [TrustedSec ELFLoader](https://github.com/trustedsec/ELFLoader),
vendored under the upstream BSD license in `LICENSE.txt`.

The native BOFs are built against glibc 2.17 headers so their `struct stat` layout matches the loader's glibc runtime (used by Linux Go agents and opt-in `--riscv=false` runs on `BOF=1` Linux C agents). The RV32 variants are compiled from the same sources against musl and linked into self-contained RV32 executables, which are the default on Linux C agents.

## Portable RISC-V variants

`make` builds `SA/src/*.rv.o` from the same sources; the C2 links them with RV32 musl into `SA/src/*.rv` executables. Any `sa_linux_*` command runs in the C agent's built-in RV32 interpreter by default across all Linux architectures (`amd64`, `386`, `arm`, `arm64`, `riscv64`); pass `--riscv=false` on a `BOF=1` agent to use the native object instead.

See [`docs/rvvm.md`](../../../docs/rvvm.md) for the build flags and the
supported runtime surface.

#!/bin/bash
# Build the filesystem BOF collection. A RISC-V module build exports
# EMP3R0R_BOF_ARCH=riscv32; the C2 links the resulting .rv.o files with musl
# into the guest executables, so only those objects are needed in that pass.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

if [[ "${EMP3R0R_BOF_ARCH:-}" == "riscv32" ]]; then
	make clean
	exec make rv
fi

exec make all


# Linux test BOF, compiled with the shipped zig toolchain pinned to glibc 2.17
# (the manylinux2014 builder ABI) instead of the host compiler.
#
# -fno-sanitize=all is required: zig cc injects UBSan instrumentation by
# default, and a BOF is freestanding position-independent code with no
# sanitizer runtime, so __ubsan_handle_* symbols can never be resolved by the
# loader.
BOF_CC = zig cc
BOF_ZIG_TARGET ?= x86_64-linux-gnu.2.17
CFLAGS=-fPIC -c -I../bof_common -fno-stack-protector -fvisibility=hidden -g0 \
       -fno-sanitize=all
RV_CC = zig cc
RV_TARGET ?= riscv32-linux-musl
RV_CFLAGS = -target $(RV_TARGET) -mcpu=generic_rv32 -O2 -g0 -fno-pic \
            -mno-relax -msmall-data-limit=0 -fno-asynchronous-unwind-tables \
            -fno-unwind-tables -fno-builtin -fno-stack-protector \
            -fno-sanitize=all -fvisibility=hidden -I../bof_common
TARGET=hello_linux.o
RV_TARGET_OBJ=hello_linux.rv.o
SOURCE=hello_linux.c

.DELETE_ON_ERROR:

all: $(TARGET) $(RV_TARGET_OBJ)

$(TARGET): $(SOURCE)
	$(BOF_CC) -target $(BOF_ZIG_TARGET) $(CFLAGS) -o $@ $<
	objcopy --strip-debug $@

$(RV_TARGET_OBJ): $(SOURCE)
	$(RV_CC) $(RV_CFLAGS) -c -o $@ $<

clean:
	rm -f $(TARGET) $(RV_TARGET_OBJ)

# Filesystem BOF collection: one relocatable object per command and platform.
#
# The native Linux objects are freestanding position-independent code compiled
# against the pinned glibc ABI; the loader resolves their libc calls on the
# target. Windows objects are COFF objects run by the COFFLoader DLL. Every
# Linux object also has an RV32 counterpart that the C2 links with musl into a
# guest executable, so a C agent on any Linux architecture runs the same source.
#
# Compiler variables are module-local: the C2 exports CC and ZIG_TARGET for a
# RISC-V module build, and a shared name would otherwise compile the native
# objects for the wrong architecture.
BOF_CC = zig cc
LINUX_AMD64 ?= x86_64-linux-gnu.2.17
LINUX_386 ?= x86-linux-gnu.2.17
WINDOWS_AMD64 ?= x86_64-windows-gnu
WINDOWS_386 ?= x86-windows-gnu

LINUX_CFLAGS = -O2 -c -fno-stack-protector -fno-sanitize=all -fvisibility=hidden \
               -D_LARGEFILE64_SOURCE=1
WINDOWS_CFLAGS = -O2 -c -fno-stack-protector -fno-sanitize=all \
                 -mno-stack-arg-probe -fno-stack-check \
                 -fno-asynchronous-unwind-tables -fno-unwind-tables \
                 -fvisibility=hidden

RV_CC = zig cc
RV_TARGET ?= riscv32-linux-musl
RV_CFLAGS = -target $(RV_TARGET) -mcpu=generic_rv32 -O2 -g0 -fno-pic \
            -mno-relax -msmall-data-limit=0 -fno-asynchronous-unwind-tables \
            -fno-unwind-tables -fno-builtin -fno-stack-protector \
            -fno-sanitize=all -fvisibility=hidden

COMMANDS = ls cat cd pwd rm mkdir cp mv stat

# TinyCBOR's encoder is compiled into the CBOR-using objects as one translation
# unit. COFF cannot merge separately compiled objects with -r, so the encoder is
# force-included before the command source. The subset copied into this
# directory is what the encoder needs; the module directory is copied to the
# operator workspace on its own, so it cannot reach the C agent's vendor tree.
TINYCBOR = tinycbor/cborencoder.c
TINYCBOR_FILES = $(TINYCBOR) $(wildcard tinycbor/*.h)
TINYCBOR_FLAG = $(if $(filter ls stat,$*),-include $(TINYCBOR),)
LINUX_OBJS = $(foreach c,$(COMMANDS),fs_$(c)_linux_amd64.o fs_$(c)_linux_386.o)
RV_OBJS = $(foreach c,$(COMMANDS),fs_$(c)_linux_amd64.rv.o \
                               fs_$(c)_linux_386.rv.o)
WINDOWS_OBJS = $(foreach c,$(COMMANDS),fs_$(c)_windows_amd64.o \
                                     fs_$(c)_windows_386.o)

# A failed objcopy (for example a wrong architecture) must not leave a partial
# object behind for the next run to package.
.DELETE_ON_ERROR:

all: linux rv windows
linux: $(LINUX_OBJS)
rv: $(RV_OBJS)
windows: $(WINDOWS_OBJS)

fs_%_linux_amd64.o: %.c fs_bof.h $(TINYCBOR_FILES)
	$(BOF_CC) -target $(LINUX_AMD64) $(LINUX_CFLAGS) $(TINYCBOR_FLAG) -o $@ $<
	objcopy --strip-debug $@

fs_%_linux_386.o: %.c fs_bof.h $(TINYCBOR_FILES)
	$(BOF_CC) -target $(LINUX_386) $(LINUX_CFLAGS) $(TINYCBOR_FLAG) -o $@ $<
	objcopy --strip-debug $@

fs_%_linux_amd64.rv.o: %.c fs_bof.h $(TINYCBOR_FILES)
	$(RV_CC) $(RV_CFLAGS) $(TINYCBOR_FLAG) -c -o $@ $<

fs_%_linux_386.rv.o: %.c fs_bof.h $(TINYCBOR_FILES)
	$(RV_CC) $(RV_CFLAGS) $(TINYCBOR_FLAG) -c -o $@ $<

fs_%_windows_amd64.o: %.c fs_bof.h $(TINYCBOR_FILES)
	$(BOF_CC) -target $(WINDOWS_AMD64) $(WINDOWS_CFLAGS) $(TINYCBOR_FLAG) -o $@ $<
	objcopy --strip-debug $@

fs_%_windows_386.o: %.c fs_bof.h $(TINYCBOR_FILES)
	$(BOF_CC) -target $(WINDOWS_386) $(WINDOWS_CFLAGS) $(TINYCBOR_FLAG) -o $@ $<
	objcopy --strip-debug $@

clean:
	rm -f $(LINUX_OBJS) $(RV_OBJS) $(WINDOWS_OBJS)

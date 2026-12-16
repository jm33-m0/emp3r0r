# core/c_agent/Makefile
#
# Hosted C agent library, unit tests and fuzz targets.
#
# The agent is assembled from pluggable providers, one per external dependency,
# mirroring core/modules/stager_linux's TRANSPORT=<name> model. Select them on
# the command line, e.g.:
#
#   make agent CRYPTO=mbedtls GZIP=miniz TRANSPORT=libcurl
#
# Each group is implemented by src/<group>/<name>.c; drop a new file
# in and build with <GROUP>=<name> to add a backend. A transport owns
# its own wire implementation (HTTP/TCP/UDP, raw sockets or a dynamically
# loaded library), so there is no separate HTTP selector. The malleable HTTP
# profile itself comes from the C2-embedded config, not from a build provider.

# zig is the project's compiler (shipped with emp3r0r, pinned in core/build.py),
# so it builds the library and agent. `CC = zig cc` (not `?=`) forces it even
# when the environment exports CC; `make CC=gcc` still overrides.
#
# Tests and the fallback fuzz runner also use zig cc, with ASan/UBSan. Use
# HOSTCC=clang for libFuzzer, or override HOSTCC for a custom test toolchain.
CC = zig cc
ZIG ?= zig
HOSTCC ?= zig cc
AR ?= ar
WARN = -Wall -Wextra -Werror -std=c11

# ---- hosted ABI ------------------------------------------------------------
# PLATFORM selects the OS backend under src/platform/<platform>. The protocol
# layer in src/core is identical for every platform; only the backend and the
# link target change.
PLATFORM ?= linux
ARCH ?= amd64

ifeq ($(PLATFORM),linux)
# ARCH selects the target architecture the hosted agent and library are
# cross-built for. The names are the operator-facing Go-style names; zig uses
# its own target spelling, mapped below. Only architectures the hosted agent
# supports are listed.
ifeq ($(ARCH),amd64)
  ZIG_ARCH = x86_64
else ifeq ($(ARCH),386)
  ZIG_ARCH = x86
else ifeq ($(ARCH),arm)
  ZIG_ARCH = arm
else ifeq ($(ARCH),arm64)
  ZIG_ARCH = aarch64
else ifeq ($(ARCH),riscv64)
  ZIG_ARCH = riscv64
else
  $(error unsupported ARCH=$(ARCH); available: amd64, 386, arm, arm64, riscv64)
endif

# LIBC selects the C library the hosted agent and library link:
#   glibc (default) : glibc, dynamically linked and pinned to GLIBC_VERSION.
#   musl            : musl, dynamically linked against zig's bundled musl.
# Neither is ever linked statically: the agent loads libcrypto/libcurl at
# runtime through the dep resolver, which needs a dynamic loader and a
# /proc/self/maps libc segment. zig's musl default is a static binary (no
# loader, no dlopen), so the musl target adds -dynamic.
#
# GLIBC_VERSION pins the oldest glibc ABI to link against; zig then uses its
# bundled glibc headers/stubs for that version, so the build is host-independent
# and the binary runs on every glibc at or above it (newer host headers
# otherwise leak in: newer glibc makes strstr a macro and pulls <strings.h>
# from <string.h>). It is ignored when LIBC=musl: musl keeps a stable ABI, so
# the agent runs on any musl host that provides /lib/ld-musl-<arch>.so.1.
#
# DYNLOAD_MODE picks which libc symbols the resolver uses at runtime:
#   libc_dl : __libc_dlopen_mode/__libc_dlsym/__libc_dlclose (glibc < 2.34)
#   public  : dlopen/dlsym/dlclose (moved into libc.so.6 in glibc 2.34)
#   auto    : resolve libc_dl, then fall back to the public names
# musl only exports the public names, so LIBC=musl defaults DYNLOAD_MODE to
# public.
LIBC ?= glibc
ifeq ($(LIBC),musl)
  DYNLOAD_MODE ?= public
else
  DYNLOAD_MODE ?= auto
endif

ifeq ($(DYNLOAD_MODE),public)
  DYNLOAD_MODE_CFLAG = -DDYNLOAD_MODE=0
  GLIBC_VERSION ?= 2.34
else ifeq ($(DYNLOAD_MODE),auto)
  DYNLOAD_MODE_CFLAG = -DDYNLOAD_MODE=2
  GLIBC_VERSION ?= 2.17
else
  DYNLOAD_MODE_CFLAG = -DDYNLOAD_MODE=1
  GLIBC_VERSION ?= 2.17
endif

# The two glibc knobs are independent: a binary linked for an older ABI still
# runs on newer glibc, and any symbol set can be paired with any target version.
# The default glibc pair (2.17 + auto) covers old and current hosts with one
# binary: auto tries libc_dl and falls back to the public dlopen names.

# musl has no __libc_dlopen_mode/__libc_dlsym/__libc_dlclose: the public
# dlopen/dlsym/dlclose are exported by the loader/libc segment itself (see
# dynload_find_libc), so public is the only mode that can work.
ifeq ($(LIBC),musl)
  ifneq ($(DYNLOAD_MODE),public)
    $(error LIBC=musl only supports DYNLOAD_MODE=public, got '$(DYNLOAD_MODE)')
  endif
endif

ifeq ($(LIBC),musl)
  ifeq ($(ARCH),arm)
    HOSTED_TARGET ?= -target arm-linux-musleabihf -dynamic
  else
    HOSTED_TARGET ?= -target $(ZIG_ARCH)-linux-musl -dynamic
  endif
else ifeq ($(ARCH),arm)
  HOSTED_TARGET ?= -target arm-linux-gnueabihf.$(GLIBC_VERSION)
else
  HOSTED_TARGET ?= -target $(ZIG_ARCH)-linux-gnu.$(GLIBC_VERSION)
endif

# zig cannot provide riscv64 glibc at the project's oldest supported ABI.
ifeq ($(ARCH),riscv64)
  ifneq ($(LIBC),musl)
    $(error ARCH=riscv64 requires LIBC=musl: zig has no riscv64 glibc 2.17 target)
  endif
endif

HOSTED_CFLAGS = $(HOSTED_TARGET) $(DYNLOAD_MODE_CFLAG)
PLATFORM_LIBS =
PLATFORM_LDFLAGS =

else ifeq ($(PLATFORM),windows)
ifeq ($(ARCH),amd64)
  ZIG_ARCH = x86_64
  WINDOWS_MACHINE = X64
else ifeq ($(ARCH),386)
  ZIG_ARCH = x86
  WINDOWS_MACHINE = X86
else ifeq ($(ARCH),arm64)
  ZIG_ARCH = aarch64
  WINDOWS_MACHINE = ARM64
else
  $(error unsupported ARCH=$(ARCH) for PLATFORM=windows; available: amd64, 386, arm64)
endif
LIBC = none
GLIBC_VERSION =
DYNLOAD_MODE_CFLAG =
HOSTED_TARGET ?= -target $(ZIG_ARCH)-windows-gnu
HOSTED_CFLAGS = $(HOSTED_TARGET) -D_errno=crt_errno -fno-builtin \
                -Wno-inconsistent-dllimport
PLATFORM_LIBS =
PLATFORM_LDFLAGS =
# Link with the lld bundled in zig, not the cc driver: the driver always adds
# /Brepro, which emits a .buildid section and a REPRO debug entry that no
# release PE should carry. The link pins the timestamp to 0 for a reproducible
# intermediate; the pe_identity pass then writes the real build epoch, a
# VERSIONINFO/asInvoker-manifest resource tree, and the final header checksum.
WINDOWS_LDFLAGS = -lldmingw -NOLOGO -NODEFAULTLIB -MACHINE:$(WINDOWS_MACHINE) \
                  -STACK:1048576 -TIMESTAMP:0 -RELEASE -NOIMPLIB

# Pluggable call-stack spoofing. The provider is selected at build time and
# only wraps native calls narrow enough for its synthetic frame; the syscall
# backend falls back to the plain indirect path for everything else.
STACKSPOOF_SRC =
STACKSPOOF_ASM =
STACKSPOOF_CFLAGS =
ifeq ($(PLATFORM),windows)
ifeq ($(ARCH),amd64)
SPOOF ?= smw
ifeq ($(SPOOF),smw)
STACKSPOOF_SRC = src/platform/windows/spoof_smw.c \
                 ../modules/common/smw/SilentMoonwalk.c
STACKSPOOF_ASM = ../modules/common/smw/DesyncSpoofer.asm
STACKSPOOF_CFLAGS = -DC2_AGENT_STACKSPOOF=1 -DSMW_USE_NDLL \
                    -I../modules/common -I../modules/common/smw \
                    -Isrc/platform/windows
ifeq ($(shell command -v nasm 2>/dev/null),)
$(error SPOOF=smw requires nasm; install nasm or build with SPOOF=none)
endif
else ifeq ($(SPOOF),none)
STACKSPOOF_CFLAGS = -DC2_AGENT_STACKSPOOF=0
else ifneq ($(wildcard src/platform/windows/spoof_$(SPOOF).c),)
STACKSPOOF_SRC = src/platform/windows/spoof_$(SPOOF).c
STACKSPOOF_CFLAGS = -DC2_AGENT_STACKSPOOF=1
else
$(error unsupported SPOOF=$(SPOOF) for PLATFORM=windows ARCH=amd64; use smw, none, or a src/platform/windows/spoof_$(SPOOF).c provider)
endif
else
SPOOF ?= none
ifneq ($(SPOOF),none)
$(error SPOOF=$(SPOOF) is supported only for PLATFORM=windows ARCH=amd64)
endif
endif
endif

else
$(error unsupported PLATFORM=$(PLATFORM); available: linux, windows)
endif

# ---- provider selection ----------------------------------------------------
# CRYPTO:    mbedtls (default, vendored) | openssl (Linux, system libcrypto)
# GZIP:      miniz (default, vendored) | none
# TRANSPORT: http_raw (default, raw TCP) | libcurl (HTTP poll via dynload) |
#            libssl (raw TCP + TLS via dynload) | tor (SOCKS5 duplex stream) |
#            winhttp (native Windows HTTP/TLS) | transport_<name>.c
ifeq ($(PLATFORM),windows)
# Windows uses the vendored mbedTLS; host-specific OpenSSL DLLs are not part of
# the native Windows build.
CRYPTO ?= mbedtls
ifneq ($(CRYPTO),mbedtls)
  $(error PLATFORM=windows supports only CRYPTO=mbedtls)
endif
else
# The default agent needs no runtime libraries fetched from the host.
CRYPTO ?= mbedtls
endif
GZIP ?= miniz
TRANSPORT ?= http_raw

CRYPTO_SRC = src/crypto/$(CRYPTO).c
GZIP_SRC = src/gzip/$(GZIP).c
TRANSPORT_SRC = src/transport/transport_$(TRANSPORT).c
# Transports that only supply the HTTP engine reuse the shared http_poll state
# machine. A fully custom transport implements c2_transport_create() and
# c2_transport_name() itself and needs no entry here.
HTTP_POLL_TRANSPORTS := libcurl http_raw libssl winhttp
TRANSPORT_CFLAG =
TRANSPORT_SUPPORT_SRC =
ifneq ($(filter $(TRANSPORT),$(HTTP_POLL_TRANSPORTS)),)
  TRANSPORT_SUPPORT_SRC = src/transport/http_poll.c
endif
ifeq ($(TRANSPORT),libssl)
  TRANSPORT_SUPPORT_SRC += src/transport/transport_http_raw.c
  TRANSPORT_CFLAG = -DHP_HTTP_RAW_AS_HELPER=1
else ifeq ($(TRANSPORT),tor)
  # Reuse the raw TCP connector for the SOCKS5 proxy; the helper flag omits the
  # HTTP transport's exported entry points.
  TRANSPORT_SUPPORT_SRC += src/transport/transport_http_raw.c
  TRANSPORT_CFLAG = -DHP_HTTP_RAW_AS_HELPER=1
endif
HOSTED_CFLAGS += $(TRANSPORT_CFLAG)

# Vendored mbedTLS (self-contained), linked only when CRYPTO=mbedtls. See
# vendor/mbedtls/README.emp3r0r.md; the .a files are gitignored build artifacts.
MBEDTLS_DIR ?= vendor/mbedtls
MBEDTLS_INC = -I$(MBEDTLS_DIR)/include
MBEDTLS_CRYPTO_LIB = $(BUILD)/mbedtls/libmbedcrypto.a
MBEDTLS_X509_LIB = $(BUILD)/mbedtls/libmbedx509.a

# Vendored miniz amalgamation (MIT), compiled only when GZIP=miniz. See
# vendor/miniz/README.emp3r0r.md.
MINIZ_SRC = vendor/miniz/miniz.c
MINIZ_DEFS = -DMINIZ_NO_ARCHIVE_APIS -DMINIZ_NO_ARCHIVE_WRITING_APIS \
             -DMINIZ_NO_STDIO -DMINIZ_NO_ZLIB_APIS \
             -DMINIZ_NO_ZLIB_COMPATIBLE_NAMES

# In-memory module runners. BOF maps the platform loader dependency
# (coffloader_linux on Linux, the COFFLoader DLL on Windows); RVVM runs RV32IMA
# guests through the Linux rvvm_linux dependency. Either can be compiled out.
#
# BOF=0/RVVM=0 also drops the `bof`/`rv` console commands and the matching
# `!custom_module` type; unsupported requests fall through to the normal
# "unsupported command" reply. RVVM is always off on Windows: its syscall gate
# is Linux-only.
BOF ?= 1
RVVM ?= 1
ifeq ($(PLATFORM),windows)
  RVVM = 0
endif
PLATFORM_DIR = src/platform/$(PLATFORM)
BOF_SRC =
RVVM_SRC =
DOH_SRC =
ifeq ($(BOF),1)
  BOF_SRC = $(PLATFORM_DIR)/bof.c
endif
ifeq ($(RVVM),1)
  RVVM_SRC = $(PLATFORM_DIR)/rvvm.c
endif

# DoH is implemented by the raw-socket transports and by libssl (which reuses
# the raw HTTP helper). libcurl uses its native CURLOPT_DOH_URL support, so the
# standalone resolver is not linked in that build.
ifneq ($(TRANSPORT),libcurl)
  ifeq ($(PLATFORM),linux)
    DOH_SRC = $(PLATFORM_DIR)/doh.c
  endif
endif

# OS backends. Every platform provides the same files; Linux additionally
# carries the ELF/loader pair.
PLATFORM_SRC = $(PLATFORM_DIR)/os.c $(PLATFORM_DIR)/image.c \
               $(PLATFORM_DIR)/relay.c $(PLATFORM_DIR)/thread.c \
               $(PLATFORM_DIR)/sysinfo.c \
               $(PLATFORM_DIR)/stager_iface.c $(PLATFORM_DIR)/agent_identity.c \
               $(PLATFORM_DIR)/dynload.c
ifeq ($(PLATFORM),linux)
  PLATFORM_SRC += $(PLATFORM_DIR)/libload.c $(PLATFORM_DIR)/elfload.c \
                  $(PLATFORM_DIR)/dynload_hosted.c
endif
ifeq ($(PLATFORM),windows)
  PLATFORM_SRC += $(PLATFORM_DIR)/ndll.c $(PLATFORM_DIR)/pe_export.c \
                  $(PLATFORM_DIR)/api.c $(PLATFORM_DIR)/crt.c $(PLATFORM_DIR)/crt_format.c \
                  $(PLATFORM_DIR)/bcrypt_shim.c $(PLATFORM_DIR)/syscall.c \
                  $(PLATFORM_DIR)/token.c
endif
ifeq ($(PLATFORM),windows)
ifeq ($(ARCH),amd64)
  WINDOWS_ASM_SRC = $(PLATFORM_DIR)/syscall_amd64.S
endif
endif

# Windows provides raw WinSock HTTP and native WinHTTP (HTTP and TLS). libcurl,
# libssl and Tor are POSIX-only.
ifeq ($(PLATFORM),windows)
  ifneq ($(filter $(TRANSPORT),libcurl libssl tor),)
    $(error Windows C agent supports only TRANSPORT=http_raw or winhttp)
  endif
else
  ifeq ($(TRANSPORT),winhttp)
    $(error TRANSPORT=winhttp is Windows-only)
  endif
endif

EXTRA_SRC =
EXTRA_LIBS =
EXTRA_INCLUDES =
# The WinHTTP transport replaces the Windows certificate store with the CA
# embedded in the agent config, so it verifies the peer chain with the vendored
# X.509 parser. libmbedx509 precedes libmbedcrypto: the linker scans archives
# left to right and the X.509 objects reference crypto symbols.
ifeq ($(TRANSPORT),winhttp)
  EXTRA_LIBS += $(MBEDTLS_X509_LIB)
endif
ifeq ($(CRYPTO),mbedtls)
  EXTRA_LIBS += $(MBEDTLS_CRYPTO_LIB)
  EXTRA_INCLUDES += $(MBEDTLS_INC)
endif
ifeq ($(GZIP),miniz)
  EXTRA_SRC += $(MINIZ_SRC)
endif

# Project headers are found with `-iquote` (quote includes only) and are
# addressed as "<name>.h" or "util/<name>.h", so a bare <strings.h> from
# glibc can never be intercepted. Vendor headers keep -I so both "cbor.h" and
# <cbor.h> work.
INCLUDES = -iquote include -Ivendor/tinycbor -Ivendor/miniz $(MINIZ_DEFS) \
           $(EXTRA_INCLUDES)

# Vendored tinycbor (MIT). See vendor/tinycbor/README.md.
TINYCBOR_SRC = vendor/tinycbor/cborencoder.c \
               vendor/tinycbor/cborencoder_close_container_checked.c \
               vendor/tinycbor/cborparser.c \
               vendor/tinycbor/cborparser_dup_string.c \
               vendor/tinycbor/cborerrorstrings.c \
               vendor/tinycbor/cborvalidation.c

# Shared protocol/runtime. The OS backends and the platform loader are added by
# PLATFORM_SRC/BOF_SRC below, so this list is identical for every platform.
# Freestanding stager helpers under src/freestanding are never part of the
# hosted agent.
CORE_SRC = src/core/common.c src/core/fs.c src/core/fs_cmds.c src/core/module_cache.c src/core/crypto.c \
           src/core/messages.c src/core/agent_info.c src/core/config.c \
           src/core/secureconn.c src/core/session.c src/core/memfile.c \
           src/core/bof_host.c src/core/fetch.c src/core/bof_args.c \
           src/core/module.c src/core/agent_args.c src/core/sysinfo.c

PORTABLE_SRC = $(CORE_SRC) $(PLATFORM_SRC) $(BOF_SRC) $(RVVM_SRC) $(DOH_SRC) \
               $(GZIP_SRC) $(CRYPTO_SRC) $(TRANSPORT_SRC) $(TRANSPORT_SUPPORT_SRC) \
               $(EXTRA_SRC)

SAN ?= -fsanitize=address,undefined -fno-omit-frame-pointer
# Extra flags for the unit tests, e.g. `make test COV=--coverage SAN=` for
# gcov instrumentation (see the `coverage` target).
COV ?=
TEST_CFLAGS = $(WARN) -O1 -g $(INCLUDES) $(SAN) $(COV)

BUILD = build

# Shared PE identity writer: a real build epoch, a VERSIONINFO/asInvoker
# manifest resource tree, and a checksum over the final image. The loader
# module links the same source into its pack helper; this host tool applies it
# to the Windows agent artifacts.
PE_IDENTITY_DIR ?= src/pe_identity
PE_IDENTITY ?= $(BUILD)/pe_identity

$(PE_IDENTITY): $(PE_IDENTITY_DIR)/pe_identity.c $(PE_IDENTITY_DIR)/pe_identity.h | $(BUILD)
	$(HOSTCC) -O2 -Wall -I$(PE_IDENTITY_DIR) -DPE_IDENTITY_CLI -o $@ $(PE_IDENTITY_DIR)/pe_identity.c

.PHONY: all lib agent so dll pico pico-agent pico-transport pico-spoof pico-config FORCE test test-mbedtls vendor-mbedtls vendor-mbedtls-x509 fuzz coverage clean e2e-windows

all: lib

# ---- vendored mbedTLS ------------------------------------------------------
# The archive lives under $(BUILD), so a Linux and a Windows build never reuse
# each other's objects.
#
# include/mbedtls_agent_config.h disables self-tests for every platform and
# supplies the Windows-only CRT constraints. One function and datum per
# section lets --gc-sections drop anything the agent never reaches.
MBEDTLS_USER_CFLAGS = -DMBEDTLS_USER_CONFIG_FILE='\"mbedtls_agent_config.h\"' \
                      -I$(CURDIR)/include
MBEDTLS_CC = $(CC) $(HOSTED_TARGET) $(MBEDTLS_USER_CFLAGS) \
             -ffunction-sections -fdata-sections

$(MBEDTLS_CRYPTO_LIB): | $(BUILD)
	@mkdir -p $(dir $@)
	$(MAKE) -C $(MBEDTLS_DIR)/library clean
	$(MAKE) -C $(MBEDTLS_DIR)/library \
		CC="$(MBEDTLS_CC)" libmbedcrypto.a
	cp $(MBEDTLS_DIR)/library/libmbedcrypto.a $@

$(MBEDTLS_X509_LIB): $(MBEDTLS_CRYPTO_LIB)
	@mkdir -p $(dir $@)
	$(MAKE) -C $(MBEDTLS_DIR)/library \
		CC="$(MBEDTLS_CC)" libmbedx509.a
	cp $(MBEDTLS_DIR)/library/libmbedx509.a $@

vendor-mbedtls: $(MBEDTLS_CRYPTO_LIB)
vendor-mbedtls-x509: $(MBEDTLS_X509_LIB)

# ---- hosted static library -------------------------------------------------
lib: $(BUILD)/libagent.a

$(BUILD):
	mkdir -p "$(BUILD)"

$(BUILD)/libagent.a: $(PORTABLE_SRC) $(TINYCBOR_SRC) | $(BUILD)
	@rm -rf $(BUILD)/lib && mkdir -p $(BUILD)/lib
	@set -e; for s in $(PORTABLE_SRC) $(TINYCBOR_SRC); do \
		o=$(BUILD)/lib/$$(echo $$s | sed 's|/|_|g; s|\.c$$|.o|'); \
		$(CC) $(WARN) -O2 -g $(INCLUDES) $(HOSTED_CFLAGS) -c $$s -o $$o; \
	done
	$(AR) rcs $@ $(BUILD)/lib/*.o

# ---- reference agent executable -------------------------------------------
# The encrypted CBOR build config, its per-build key, and the build-wide magic
# string are compiled as a generated C translation unit. The Go C2 renders it
# (lib/cagent) and passes its path here, so building the agent needs no Python
# or Go toolchain:
#
#   make agent CONFIG_SRC=/path/to/config_embedded.c
#
# Without CONFIG_SRC the agent links with weak empty defaults and exits at
# startup (it has nothing to decrypt).
CONFIG_SRC ?=

# The agent links only what it reaches at runtime. Freestanding helpers, rc4,
# packer and the debug shim are stager/test-only; four of the six vendored
# tinycbor translation units are never called by the agent. Dropping them by
# name keeps the binary small even before --gc-sections.
AGENT_COMMON_SRC = $(CORE_SRC) $(PLATFORM_SRC) $(BOF_SRC) $(RVVM_SRC) $(DOH_SRC)
TINYCBOR_MIN_SRC = vendor/tinycbor/cborencoder.c vendor/tinycbor/cborparser.c

AGENT_CONFIG_SRC =
ifneq ($(strip $(CONFIG_SRC)),)
  AGENT_CONFIG_SRC = $(CONFIG_SRC)
endif
AGENT_SRC = $(AGENT_COMMON_SRC) \
            $(GZIP_SRC) $(CRYPTO_SRC) $(TRANSPORT_SRC) $(TRANSPORT_SUPPORT_SRC) \
            $(EXTRA_SRC) $(TINYCBOR_MIN_SRC) $(STACKSPOOF_SRC) src/core/agent.c \
            $(AGENT_CONFIG_SRC)

# Release flags: shrink for size, one section per function/data so
# --gc-sections can drop what the agent never calls, stripped symbols, no
# build-id. -DNDEBUG drops assert machinery (and its __FILE__ and message
# strings); the fuzzers keep asserts so an invariant violation is loud.
#
# Windows x64 unwinding is .pdata-based. Without it a stack walker cannot leave
# an agent frame and falls back to scanning raw stack slots, which reports heap
# pointers as return addresses: pe-sieve calls the region implanted shellcode
# and Hunt-Sleeping-Beacons reports private memory in the callstack. Linux has
# no .pdata; nothing in the agent unwinds through .eh_frame, so it stays off.
ifeq ($(PLATFORM),windows)
AGENT_UNWIND_CFLAGS =
else
AGENT_UNWIND_CFLAGS = -fno-asynchronous-unwind-tables -fno-unwind-tables
endif
AGENT_CFLAGS = -Os -DNDEBUG -DC2_AGENT_ENABLE_BOF=$(BOF) \
               -DC2_AGENT_ENABLE_RVVM=$(RVVM) \
               -ffunction-sections -fdata-sections -fno-ident \
               $(AGENT_UNWIND_CFLAGS) \
               -fno-stack-protector -fvisibility=hidden $(STACKSPOOF_CFLAGS)
ifdef DEBUG
AGENT_CFLAGS += -DC2_AGENT_TRACE
endif
ifeq ($(PLATFORM),linux)
AGENT_CFLAGS += -fPIE
AGENT_LDFLAGS = -pie -Wl,--gc-sections -Wl,--build-id=none -Wl,-z,noexecstack -s
endif
# The linker's .comment ident is not needed at runtime. Removing it needs
# binutils strip; it is best-effort so the build still works without it.
STRIP ?= strip

# ---- Windows PICO (Crystal Palace) -----------------------------------------
# A Windows PICO builds the agent as relocatable COFF objects and links them
# directly with Crystal Palace instead of building a PE and wrapping it. The
# result is a Crystal Palace PICO container whose entry is go() and which
# crystal_kit's LoadAndRun loader runs in memory.
CRYSTALPALACE_JAR ?= ../modules/Crystal-Kit/crystalpalace/crystalpalace.jar
JAVA ?=
PICO_DIR = $(BUILD)/pico
PICO_OBJECT_DIR = $(PICO_DIR)/objects
PICO_MBEDTLS_DIR = $(BUILD)/pico-mbedtls
PICO_MBEDTLS_STAMP = $(PICO_MBEDTLS_DIR)/.built
PICO_UNIQUE = $(BUILD)/coff_unique
PICO_SPEC ?= pico/agent.spec
# Mirror CrystalC2: the agent core is a reusable relinkable COFF, while
# transport, stack spoofing, and the encrypted config are link-time inputs.
# The selected transport and spoof packages are spec fragments loaded with
# `run %transport` and `run %spoof`; the top-level spec is editable.
PICO_AGENT_SRC = $(CORE_SRC) $(PLATFORM_SRC) $(BOF_SRC) $(RVVM_SRC) $(DOH_SRC) \
                 $(GZIP_SRC) $(CRYPTO_SRC) $(EXTRA_SRC) $(TINYCBOR_MIN_SRC) \
                 src/core/agent.c
PICO_TRANSPORT_SRC = $(TRANSPORT_SRC) $(TRANSPORT_SUPPORT_SRC)
ifeq ($(SPOOF),none)
PICO_SMW_SRC = src/platform/windows/spoof_none.c
else
PICO_SMW_SRC = $(if $(STACKSPOOF_ASM),src/platform/windows/pico_link.c) \
               $(STACKSPOOF_SRC)
endif
# Crystal Palace expects flat COFF sections and function symbols, so the PICO
# objects omit function/data sections; tools/coff_unique.c prefixes local
# symbols per object because Crystal Palace merges local symbols by name.
# -O1 keeps the instruction forms Crystal Palace's transform pipeline accepts.
# -mno-sse is required in addition to -mno-sse2 because clang on
# x86_64-windows still emits aligned SSE moves with -mno-sse2 alone; selected
# section concatenation does not preserve the 16-byte alignment those moves
# assume.
PICO_BASE_CFLAGS = -std=c11 -O1 -g0 -DNDEBUG \
                   -DC2_AGENT_PICO=1 -fno-builtin -fno-jump-tables \
                   -fno-sanitize=all -mno-sse -mno-sse2 -fno-stack-protector \
                   -fno-asynchronous-unwind-tables -fno-unwind-tables \
                   -fno-ident -fno-common -fvisibility=hidden \
                   -funique-internal-linkage-names -fno-addrsig \
                   -Wno-inconsistent-dllimport
# Keep agent-core flags independent of SPOOF so agent.pico.o can be reused
# across spoofing providers; c2_stackspoof_invoke is always linked from %spoof.
PICO_COMMON_CFLAGS = $(PICO_BASE_CFLAGS) \
                     -DC2_AGENT_ENABLE_BOF=$(BOF) -DC2_AGENT_ENABLE_RVVM=$(RVVM) \
                     -DC2_AGENT_STACKSPOOF=1
PICO_USER_CONFIG_CFLAGS = -DMBEDTLS_USER_CONFIG_FILE='"mbedtls_agent_config.h"' \
                          -Iinclude
PICO_CFLAGS = $(PICO_COMMON_CFLAGS) $(PICO_USER_CONFIG_CFLAGS)
PICO_SMW_CFLAGS = $(PICO_BASE_CFLAGS) $(PICO_USER_CONFIG_CFLAGS) \
                  $(STACKSPOOF_CFLAGS) \
                  -Dsilentmoonwalk_spoof_call=c2_frame_dispatch
PICO_MBEDTLS_CC = $(CC) $(HOSTED_TARGET) \
                  -DMBEDTLS_USER_CONFIG_FILE='\"mbedtls_agent_config.h\"'
# Key each package's object directory by only the flags that affect that
# package, so switching SPOOF or TRANSPORT reuses the compiled agent core.
PICO_AGENT_FLAGS_KEY := $(shell printf '%s' '$(PICO_CFLAGS)|$(filter-out $(TRANSPORT_CFLAG),$(HOSTED_CFLAGS))|$(GZIP)|$(CRYPTO)' | cksum | cut -d' ' -f1)
PICO_TRANSPORT_FLAGS_KEY := $(shell printf '%s' '$(PICO_CFLAGS)|$(HOSTED_CFLAGS)' | cksum | cut -d' ' -f1)
PICO_SPOOF_FLAGS_KEY := $(shell printf '%s' '$(PICO_SMW_CFLAGS)|$(HOSTED_CFLAGS)' | cksum | cut -d' ' -f1)
PICO_AGENT_REL = objects/agent-$(PICO_AGENT_FLAGS_KEY)
PICO_TRANSPORT_REL = objects/transport-$(TRANSPORT)-$(PICO_TRANSPORT_FLAGS_KEY)
PICO_SPOOF_REL = objects/spoof-$(SPOOF)-$(PICO_SPOOF_FLAGS_KEY)
PICO_AGENT_OBJ_DIR = $(PICO_DIR)/$(PICO_AGENT_REL)
PICO_TRANSPORT_OBJ_DIR = $(PICO_DIR)/$(PICO_TRANSPORT_REL)
PICO_SPOOF_OBJ_DIR = $(PICO_DIR)/$(PICO_SPOOF_REL)
PICO_AGENT_STAMP = $(PICO_AGENT_OBJ_DIR)/.built
PICO_TRANSPORT_STAMP = $(PICO_TRANSPORT_OBJ_DIR)/.built
PICO_SPOOF_STAMP = $(PICO_SPOOF_OBJ_DIR)/.built
PICO_AGENT_COFF = $(PICO_DIR)/agent.pico.o
PICO_AGENT_SPEC = $(PICO_DIR)/agent-core.spec
PICO_TRANSPORT_SPEC = $(PICO_DIR)/transport_$(TRANSPORT).spec
PICO_SPOOF_SPEC = $(PICO_DIR)/spoof_$(SPOOF).spec
PICO_CONFIG_OBJ = $(PICO_DIR)/config.o
PICO_STAGED_SPEC = $(PICO_DIR)/agent.spec

define PICO_FIND_JAVA
java_bin="$(JAVA)"; \
if [ -z "$$java_bin" ] && [ -n "$${JAVA_HOME:-}" ] && [ -x "$$JAVA_HOME/bin/java" ]; then \
  java_bin="$$JAVA_HOME/bin/java"; \
fi; \
if [ -z "$$java_bin" ] && command -v java >/dev/null 2>&1; then \
  java_bin="$$(command -v java)"; \
fi; \
if [ -z "$$java_bin" ]; then \
  for candidate in \
    "$${EMP3R0R_PREFIX:-$${PREFIX:-/usr/local}}/lib/emp3r0r/jre/bin/java" \
    "$$HOME/.emp3r0r/jre/bin/java" \
    /usr/lib/jvm/*/bin/java \
    /usr/lib64/jvm/*/bin/java; do \
    if [ -x "$$candidate" ]; then \
      java_bin="$$candidate"; \
      break; \
    fi; \
  done; \
fi; \
if [ -z "$$java_bin" ] || ! command -v "$$java_bin" >/dev/null 2>&1; then \
  echo "java not found; install a JRE, set JAVA=/path/to/java, or put one in $$HOME/.emp3r0r/jre" >&2; \
  exit 1; \
fi
endef

$(PICO_UNIQUE): tools/coff_unique.c tools/coff_unique.h | $(BUILD)
	$(HOSTCC) -O2 -Wall -Wextra -std=c11 -o "$@" "$<"

agent: $(BUILD)/agent

ifeq ($(PLATFORM),windows)
WINDOWS_AGENT_OBJ = $(BUILD)/windows-agent
$(BUILD)/agent: $(AGENT_SRC) $(EXTRA_LIBS) $(PE_IDENTITY) | $(BUILD)
	@rm -rf $(WINDOWS_AGENT_OBJ) && mkdir -p $(WINDOWS_AGENT_OBJ)
	@set -e; for s in $(AGENT_SRC); do \
	  o=$(WINDOWS_AGENT_OBJ)/o_$$(echo $$s | sed 's|/|_|g; s|\.c$$|.o|'); \
	  $(CC) $(WARN) $(AGENT_CFLAGS) $(INCLUDES) $(HOSTED_CFLAGS) -c $$s -o $$o; \
	done
	@if [ -n "$(WINDOWS_ASM_SRC)" ]; then \
	  $(CC) $(HOSTED_CFLAGS) -c $(WINDOWS_ASM_SRC) -o $(WINDOWS_AGENT_OBJ)/syscall_amd64.o; \
	fi
	@if [ -n "$(STACKSPOOF_ASM)" ]; then \
	  nasm -f win64 $(STACKSPOOF_ASM) -o $(WINDOWS_AGENT_OBJ)/stackspoof.o; \
	fi
	$(ZIG) lld-link $(WINDOWS_LDFLAGS) -SUBSYSTEM:CONSOLE -ENTRY:main \
	  -OUT:$@ $(WINDOWS_AGENT_OBJ)/*.o $(EXTRA_LIBS) $(PLATFORM_LIBS)
	$(PE_IDENTITY) $@
else
$(BUILD)/agent: $(AGENT_SRC) $(EXTRA_LIBS) | $(BUILD)
	$(CC) $(WARN) $(AGENT_CFLAGS) $(INCLUDES) $(HOSTED_CFLAGS) $(AGENT_LDFLAGS) \
	  $(AGENT_SRC) $(EXTRA_LIBS) $(PLATFORM_LIBS) -o $@
	@command -v $(STRIP) >/dev/null 2>&1 && \
	  $(STRIP) --remove-section=.comment $@ || true
endif

# ---- shared object ---------------------------------------------------------
# The same agent as a PIC ET_DYN, for in-process loading (dlopen/injection) and
# as the input to malasada (raw PIC). main stays exported in .dynsym (see
# agent.c); -Wl,-u,main keeps it even with --gc-sections, and a normal
# -s strip keeps .dynsym while dropping the rest. Unlike the executable, the
# shared object keeps a PT_NOTE (build-id): malasada repurposes a PT_NOTE or
# PT_GNU_EH_FRAME into the executable segment for its stage0 stub, and the
# release flags (-fno-unwind-tables / --build-id=none) otherwise remove both.
AGENT_SO_CFLAGS = $(filter-out -fPIE,$(AGENT_CFLAGS)) -fPIC
AGENT_SO_LDFLAGS = -shared -Wl,--gc-sections -Wl,--build-id \
                   -Wl,-z,noexecstack -Wl,-u,main -s

ifeq ($(PLATFORM),windows)
so:
	$(error `so` is a Linux shared-object target; use PLATFORM=linux)

# A Windows DLL exporting Run and main. Both entry points block for the life
# of the agent, so the loader must call one on its own thread.
dll: $(BUILD)/agent.dll

$(BUILD)/agent.dll: $(AGENT_SRC) $(EXTRA_LIBS) $(PE_IDENTITY) | $(BUILD)
	@rm -rf $(WINDOWS_AGENT_OBJ) && mkdir -p $(WINDOWS_AGENT_OBJ)
	@set -e; for s in $(AGENT_SRC); do \
	  o=$(WINDOWS_AGENT_OBJ)/o_$$(echo $$s | sed 's|/|_|g; s|\.c$$|.o|'); \
	  $(CC) $(WARN) $(AGENT_CFLAGS) -DC2_AGENT_DLL_EXPORTS=1 $(INCLUDES) \
	    $(HOSTED_CFLAGS) -c $$s -o $$o; \
	done
	@if [ -n "$(WINDOWS_ASM_SRC)" ]; then \
	  $(CC) $(HOSTED_CFLAGS) -c $(WINDOWS_ASM_SRC) -o $(WINDOWS_AGENT_OBJ)/syscall_amd64.o; \
	fi
	@if [ -n "$(STACKSPOOF_ASM)" ]; then \
	  nasm -f win64 $(STACKSPOOF_ASM) -o $(WINDOWS_AGENT_OBJ)/stackspoof.o; \
	fi
	$(ZIG) lld-link $(WINDOWS_LDFLAGS) -DLL -SUBSYSTEM:WINDOWS \
	  -ENTRY:DllMainCRTStartup -OUT:$@ $(WINDOWS_AGENT_OBJ)/*.o \
	  $(EXTRA_LIBS) $(PLATFORM_LIBS)
	$(PE_IDENTITY) $@

ifeq ($(ARCH),amd64)
# Build the vendored mbedTLS objects with the PICO flags in a private copy
# under $(PICO_MBEDTLS_DIR) so parallel builds never race on $(MBEDTLS_DIR).
$(PICO_MBEDTLS_STAMP): include/mbedtls_agent_config.h $(wildcard $(MBEDTLS_DIR)/library/*.c) $(PICO_UNIQUE) Makefile | $(BUILD)
	@rm -rf "$(PICO_MBEDTLS_DIR)" && mkdir -p "$(PICO_MBEDTLS_DIR)/crypto" "$(PICO_MBEDTLS_DIR)/x509"
	@cp -R "$(MBEDTLS_DIR)" "$(PICO_MBEDTLS_DIR)/src"
	@cp include/mbedtls_agent_config.h "$(PICO_MBEDTLS_DIR)/src/include/mbedtls_agent_config.h"
	@rm -f "$(PICO_MBEDTLS_DIR)/src/library/"*.o "$(PICO_MBEDTLS_DIR)/src/library/"*.a
	$(MAKE) -C "$(PICO_MBEDTLS_DIR)/src/library" CC="$(PICO_MBEDTLS_CC)" CFLAGS="$(PICO_BASE_CFLAGS)" \
		libmbedcrypto.a libmbedx509.a
	@set -e; \
	(cd "$(PICO_MBEDTLS_DIR)/crypto" && $(AR) x ../src/library/libmbedcrypto.a); \
	(cd "$(PICO_MBEDTLS_DIR)/x509" && $(AR) x ../src/library/libmbedx509.a); \
	rm -rf "$(PICO_MBEDTLS_DIR)/src"
	@set -e; \
	for o in "$(PICO_MBEDTLS_DIR)"/crypto/*.o; do \
	  h=$$(printf '%s' "$$o" | cksum | cut -d' ' -f1); \
	  "$(PICO_UNIQUE)" "$$o" "$$o.u" "s$$h"; mv "$$o.u" "$$o"; \
	done; \
	for o in "$(PICO_MBEDTLS_DIR)"/x509/*.o; do \
	  h=$$(printf '%s' "$$o" | cksum | cut -d' ' -f1); \
	  "$(PICO_UNIQUE)" "$$o" "$$o.u" "s$$h"; mv "$$o.u" "$$o"; \
	done
	@touch "$@"

pico-agent: $(PICO_AGENT_COFF)
pico-transport: $(PICO_TRANSPORT_SPEC)
pico-spoof: $(PICO_SPOOF_SPEC)
pico-config: $(PICO_CONFIG_OBJ)
pico: $(BUILD)/agent.pico.bin

$(PICO_DIR):
	mkdir -p "$(PICO_DIR)"

FORCE:

# Reusable relinkable agent COFF: core, platform, gzip, crypto and tinycbor.
# Config, transport, and stack spoofing stay out so payloads can relink the
# same agent object with different specs and link-time inputs.
$(PICO_AGENT_STAMP): $(PICO_AGENT_SRC) $(if $(WINDOWS_ASM_SRC),$(WINDOWS_ASM_SRC)) $(PICO_UNIQUE) Makefile include/mbedtls_agent_config.h | $(PICO_DIR)
	@rm -rf "$(PICO_AGENT_OBJ_DIR)" && mkdir -p "$(PICO_AGENT_OBJ_DIR)"
	@set -e; for s in $(PICO_AGENT_SRC); do \
	  o="$(PICO_AGENT_OBJ_DIR)/$$(echo "$$s" | sed 's|^\.\./|modules/|; s|/|_|g; s|\.c$$||').o"; \
	  $(CC) $(WARN) $(PICO_CFLAGS) $(INCLUDES) $(HOSTED_CFLAGS) -c "$$s" -o "$$o"; \
	  h=$$(printf '%s' "$$s" | cksum | cut -d' ' -f1); \
	  "$(PICO_UNIQUE)" "$$o" "$$o.u" "s$$h"; mv "$$o.u" "$$o"; \
	done
	@if [ -n "$(WINDOWS_ASM_SRC)" ]; then \
	  $(CC) $(HOSTED_CFLAGS) -c "$(WINDOWS_ASM_SRC)" -o "$(PICO_AGENT_OBJ_DIR)/syscall_amd64.o"; \
	  "$(PICO_UNIQUE)" "$(PICO_AGENT_OBJ_DIR)/syscall_amd64.o" "$(PICO_AGENT_OBJ_DIR)/syscall_amd64.o.u" sasm; \
	  mv "$(PICO_AGENT_OBJ_DIR)/syscall_amd64.o.u" "$(PICO_AGENT_OBJ_DIR)/syscall_amd64.o"; \
	fi
	@touch "$@"

$(PICO_AGENT_SPEC): $(PICO_AGENT_STAMP) $(PICO_MBEDTLS_STAMP) Makefile FORCE | $(PICO_DIR)
	@set -e; { \
	  printf 'x64:\n'; \
	  printf '    load "%s/src_core_agent.o"\n        make coff\n' "$(PICO_AGENT_REL)"; \
	  for o in $$(LC_ALL=C; cd "$(PICO_AGENT_OBJ_DIR)" && for f in *.o; do [ -f "$$f" ] || continue; [ "$$f" = "src_core_agent.o" ] || printf '%s\n' "$$f"; done); do \
	    printf '    load "%s/%s"\n        merge\n' "$(PICO_AGENT_REL)" "$$o"; \
	  done; \
	  for o in $$(LC_ALL=C; cd "$(PICO_MBEDTLS_DIR)/crypto" && for f in *.o; do [ -f "$$f" ] || continue; printf '%s\n' "$$f"; done); do \
	    printf '    load "../pico-mbedtls/crypto/%s"\n        merge\n' "$$o"; \
	  done; \
	  printf '    export\n'; \
	} > "$@.tmp"
	@cmp -s "$@.tmp" "$@" && rm -f "$@.tmp" || mv "$@.tmp" "$@"

$(PICO_AGENT_COFF): $(PICO_AGENT_SPEC) $(PICO_AGENT_STAMP) $(PICO_MBEDTLS_STAMP) $(PICO_UNIQUE) | $(BUILD)
	@test -f "$(CRYSTALPALACE_JAR)" || { echo "Crystal Palace jar not found: $(CRYSTALPALACE_JAR)" >&2; exit 1; }
	@$(PICO_FIND_JAVA); \
	rm -f "$@"; \
	"$$java_bin" -jar "$(CRYSTALPALACE_JAR)" build "$(PICO_AGENT_SPEC)" x64 "$@"; status=$$?; \
	if [ $$status -ne 0 ] || [ ! -f "$@" ]; then echo "Crystal Palace build failed for $@" >&2; exit 1; fi

$(PICO_TRANSPORT_STAMP): $(PICO_TRANSPORT_SRC) $(PICO_UNIQUE) Makefile | $(PICO_DIR)
	@rm -rf "$(PICO_TRANSPORT_OBJ_DIR)" && mkdir -p "$(PICO_TRANSPORT_OBJ_DIR)"
	@set -e; for s in $(PICO_TRANSPORT_SRC); do \
	  o="$(PICO_TRANSPORT_OBJ_DIR)/$$(echo "$$s" | sed 's|^\.\./|modules/|; s|/|_|g; s|\.c$$||').o"; \
	  $(CC) $(WARN) $(PICO_CFLAGS) $(INCLUDES) $(HOSTED_CFLAGS) -c "$$s" -o "$$o"; \
	  h=$$(printf '%s' "$$s" | cksum | cut -d' ' -f1); \
	  "$(PICO_UNIQUE)" "$$o" "$$o.u" "s$$h"; mv "$$o.u" "$$o"; \
	done
	@touch "$@"

$(PICO_TRANSPORT_SPEC): $(PICO_TRANSPORT_STAMP) $(PICO_MBEDTLS_STAMP) Makefile FORCE | $(PICO_DIR)
	@set -e; { \
	  printf 'x64:\n'; \
	  for o in $$(LC_ALL=C; cd "$(PICO_TRANSPORT_OBJ_DIR)" && for f in *.o; do [ -f "$$f" ] || continue; printf '%s\n' "$$f"; done); do \
	    printf '    load "%s/%s"\n        merge\n' "$(PICO_TRANSPORT_REL)" "$$o"; \
	  done; \
	  if [ "$(TRANSPORT)" = "winhttp" ]; then \
	    for o in $$(LC_ALL=C; cd "$(PICO_MBEDTLS_DIR)/x509" && for f in *.o; do [ -f "$$f" ] || continue; printf '%s\n' "$$f"; done); do \
	      printf '    load "../pico-mbedtls/x509/%s"\n        merge\n' "$$o"; \
	    done; \
	  fi; \
	} > "$@.tmp"
	@cmp -s "$@.tmp" "$@" && rm -f "$@.tmp" || mv "$@.tmp" "$@"

$(PICO_SPOOF_STAMP): $(PICO_SMW_SRC) $(if $(STACKSPOOF_ASM),$(STACKSPOOF_ASM)) $(PICO_UNIQUE) Makefile | $(PICO_DIR)
	@rm -rf "$(PICO_SPOOF_OBJ_DIR)" && mkdir -p "$(PICO_SPOOF_OBJ_DIR)"
	@set -e; for s in $(PICO_SMW_SRC); do \
	  o="$(PICO_SPOOF_OBJ_DIR)/$$(echo "$$s" | sed 's|^\.\./|modules/|; s|/|_|g; s|\.c$$||').o"; \
	  $(CC) $(WARN) $(PICO_SMW_CFLAGS) $(INCLUDES) $(HOSTED_CFLAGS) -c "$$s" -o "$$o"; \
	  h=$$(printf '%s' "$$s" | cksum | cut -d' ' -f1); \
	  "$(PICO_UNIQUE)" "$$o" "$$o.u" "s$$h"; mv "$$o.u" "$$o"; \
	done
	@if [ -n "$(STACKSPOOF_ASM)" ]; then \
	  nasm -f bin "$(STACKSPOOF_ASM)" -o "$(PICO_SPOOF_OBJ_DIR)/DesyncSpoofer.x64.bin"; \
	fi
	@touch "$@"

$(PICO_SPOOF_SPEC): $(PICO_SPOOF_STAMP) Makefile FORCE | $(PICO_DIR)
	@set -e; { \
	  printf 'x64:\n'; \
	  if [ -n "$(strip $(PICO_SMW_SRC))" ]; then \
	    for s in $(PICO_SMW_SRC); do \
	      o=$$(echo "$$s" | sed 's|^\.\./|modules/|; s|/|_|g; s|\.c$$||').o; \
	      printf '    load "%s/%s"\n        merge\n' "$(PICO_SPOOF_REL)" "$$o"; \
	    done; \
	  fi; \
	  if [ -n "$(strip $(STACKSPOOF_ASM))" ]; then \
	    printf '    load "%s/DesyncSpoofer.x64.bin"\n        linkfunc "call_frame_entry"\n' "$(PICO_SPOOF_REL)"; \
	  fi; \
	} > "$@.tmp"
	@cmp -s "$@.tmp" "$@" && rm -f "$@.tmp" || mv "$@.tmp" "$@"

$(PICO_CONFIG_OBJ): FORCE $(PICO_UNIQUE) | $(PICO_DIR)
	@set -e; cfg="$(strip $(CONFIG_SRC))"; \
	if [ -z "$$cfg" ]; then \
	  cfg="$(PICO_DIR)/empty_config.c"; \
	  { \
	    echo '#include <stddef.h>'; \
	    echo '#include <stdint.h>'; \
	    echo 'const uint8_t c2_embedded_config[] = {0};'; \
	    echo 'const size_t c2_embedded_config_len = 0;'; \
	    echo 'const uint8_t c2_magic_string[] = {0};'; \
	    echo 'const size_t c2_magic_string_len = 0;'; \
	    echo 'const uint8_t c2_config_key[] = {0};'; \
	    echo 'const size_t c2_config_key_len = 0;'; \
	    echo 'const char c2_build_version[] = "N/A";'; \
	  } > "$$cfg"; \
	fi; \
	$(CC) $(WARN) $(PICO_CFLAGS) $(INCLUDES) $(HOSTED_CFLAGS) -c "$$cfg" -o "$@"
	@"$(PICO_UNIQUE)" "$@" "$@.u" scfg; mv "$@.u" "$@"

$(PICO_STAGED_SPEC): $(PICO_SPEC) FORCE | $(PICO_DIR)
	@test -f "$(PICO_SPEC)" || { echo "PICO spec not found: $(PICO_SPEC)" >&2; exit 1; }
	@cmp -s "$(PICO_SPEC)" "$@" || cp "$(PICO_SPEC)" "$@"

$(BUILD)/agent.pico.bin: $(PICO_STAGED_SPEC) $(PICO_AGENT_COFF) $(PICO_CONFIG_OBJ) $(PICO_TRANSPORT_SPEC) $(PICO_SPOOF_SPEC) $(PICO_UNIQUE) | $(BUILD)
	@test -f "$(CRYSTALPALACE_JAR)" || { echo "Crystal Palace jar not found: $(CRYSTALPALACE_JAR)" >&2; exit 1; }
	@$(PICO_FIND_JAVA); \
	rm -f "$@"; \
	"$$java_bin" -jar "$(CRYSTALPALACE_JAR)" build "$(PICO_STAGED_SPEC)" x64 "$@" \
	  %transport="transport_$(TRANSPORT).spec" %spoof="spoof_$(SPOOF).spec"; status=$$?; \
	if [ $$status -ne 0 ] || [ ! -f "$@" ]; then echo "Crystal Palace build failed for $@" >&2; exit 1; fi
else
pico pico-agent pico-transport pico-spoof pico-config:
	$(error `pico` targets support only ARCH=amd64, got ARCH=$(ARCH))
endif
else
so: $(BUILD)/agent.so

$(BUILD)/agent.so: $(AGENT_SRC) $(EXTRA_LIBS) | $(BUILD)
	$(CC) $(WARN) $(AGENT_SO_CFLAGS) $(INCLUDES) $(HOSTED_CFLAGS) \
	  $(AGENT_SO_LDFLAGS) $(AGENT_SRC) $(EXTRA_LIBS) -o $@

dll:
	$(error `dll` is a Windows target; use PLATFORM=windows)

pico pico-agent pico-transport pico-spoof pico-config:
	$(error `pico` targets are Windows-only; use PLATFORM=windows)
endif

ifeq ($(PLATFORM),linux)
# ---- unit tests ------------------------------------------------------------
# test_dynload needs the real dynamic loader and libc, so it is not linked with
# strings.c (which would override libc's strstr/strcmp). The gzip round-trip
# test only makes sense when a real gzip provider is selected.
ifeq ($(GZIP),miniz)
  GZIP_TEST = $(BUILD)/test_gzip $(BUILD)/test_memfile
  GZIP_FUZZ = $(BUILD)/fuzz_gzip $(BUILD)/fuzz_memfile
endif

# BOF execution test: build the real coffloader_linux loader and the real
# hello_linux BOF from the module tree, then run the BOF through the agent's
# runner. Skipped when the module sources are absent (standalone checkout).
BOF_MODULE_DIR = ../modules/coffloader_linux
BOF_HELLO_DIR = ../modules/hello_linux
XFER_BOF_DIR = ../modules/file_transfer_bof
SOCKS5_BOF_DIR = ../modules/socks5
EXEC_BOF_DIR = ../modules/exec
CIFS_BOF_DIR = ../modules/cifs
ifneq ($(wildcard $(BOF_MODULE_DIR)/loader_linux.c),)
  BOF_TEST = $(BUILD)/test_bof $(BUILD)/test_elfload
  BOF_FUZZ = $(BUILD)/fuzz_bof
endif
ifneq ($(wildcard $(XFER_BOF_DIR)/file_transfer_bof.c),)
  XFER_BOF_TEST = $(BUILD)/test_file_transfer_bof
endif
ifneq ($(wildcard $(SOCKS5_BOF_DIR)/socks5.c),)
  SOCKS5_BOF_TEST = $(BUILD)/test_socks5_bof
endif
ifneq ($(wildcard $(EXEC_BOF_DIR)/exec.c),)
  EXEC_BOF_TEST = $(BUILD)/test_exec_bof
endif
ifneq ($(wildcard $(CIFS_BOF_DIR)/cifs_url.h),)
  CIFS_URL_TEST = $(BUILD)/test_cifs_url
endif
PICO_WRAPPER_DIR = ../modules/Crystal-Kit/wrapper
ifneq ($(wildcard $(PICO_WRAPPER_DIR)/pico_container.c),)
  PICO_CONTAINER_TEST = $(BUILD)/test_pico_container
endif

# RV32 interpreter test: build the real rvvm_linux module and the guest
# fixtures with the shipped zig, then run the guests through the module ABI.
# Skipped when the module sources are absent (standalone checkout).
RVVM_MODULE_DIR = ../modules/rvvm
ZIG ?= zig
# Guest fixtures: RV32 objects compiled from the same sources and linked with
# the guest entry shim into static musl executables.
RVVM_BOF_CFLAGS = -target riscv32-linux-musl -mcpu=generic_rv32 -O2 -g0 \
                  -fno-pic -mno-relax -msmall-data-limit=0 \
                  -fno-asynchronous-unwind-tables -fno-unwind-tables \
                  -fno-builtin -fno-stack-protector -fno-sanitize=all \
                  -fvisibility=hidden
RVVM_BOF_GUESTS = $(BUILD)/rv_bof_exec $(BUILD)/rv_bof_spam_exec \
                  $(BUILD)/rv_bof_time_exec $(BUILD)/rv_bof_net_exec \
                  $(BUILD)/rv_bof_lock_exec $(BUILD)/rv_bof_iov_exec \
                  $(BUILD)/rv_bof_bounds_exec $(BUILD)/rv_bof_random_exec \
                  $(BUILD)/rv_bof_fs_exec
RVVM_GUEST_DIR = ../internal/cc/modules/rvguest
ifneq ($(wildcard $(RVVM_MODULE_DIR)/rvvm.c),)
  RVVM_TEST = $(BUILD)/test_rvvm
  RVVM_FUZZ = $(BUILD)/fuzz_rvvm
endif

test: $(BUILD)/test_strings $(BUILD)/test_obf $(BUILD)/test_beacon_timing \
      $(BUILD)/test_rc4 $(BUILD)/test_packer \
      $(BUILD)/test_net_parse $(BUILD)/test_dynload $(BUILD)/test_maps \
      $(BUILD)/test_auth $(BUILD)/test_messages \
      $(BUILD)/test_agent_info $(BUILD)/test_config $(BUILD)/test_doh \
      $(BUILD)/test_sysinfo $(BUILD)/test_module $(BUILD)/test_platform \
      $(BUILD)/test_fs_cmds $(BUILD)/test_module_cache \
      $(BUILD)/test_secureconn $(BUILD)/test_identity \
      $(BUILD)/test_stager_iface $(BUILD)/test_crt_format $(BUILD)/test_pe_export \
      $(BUILD)/test_win_bof $(BUILD)/test_coff_unique $(PICO_CONTAINER_TEST) \
      $(CIFS_URL_TEST) \
      $(GZIP_TEST) $(BOF_TEST) $(XFER_BOF_TEST) $(SOCKS5_BOF_TEST) \
      $(EXEC_BOF_TEST) $(RVVM_TEST) $(BUILD)/test_crypto_openssl
	@set -e; for t in $^; do echo "--- $$t"; ./$$t; done

# The self-contained backend is only built when mbedTLS is vendored.
test-mbedtls: vendor-mbedtls $(BUILD)/test_crypto_mbedtls
	@echo "--- $(BUILD)/test_crypto_mbedtls"; ./$(BUILD)/test_crypto_mbedtls

$(BUILD)/test_crt_format: tests/test_crt_format.c tests/test.h \
                            src/platform/windows/crt_format.c | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) -Isrc/platform/windows $< \
		src/platform/windows/crt_format.c -o $@

$(BUILD)/test_pe_export: tests/test_pe_export.c tests/test.h \
                         src/platform/windows/pe_export.c | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) -Isrc/platform/windows $< \
		src/platform/windows/pe_export.c -o $@

$(BUILD)/test_win_bof: tests/test_win_bof.c tests/test.h \
                       src/platform/windows/bof.c | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) $< src/platform/windows/bof.c -o $@

$(BUILD)/test_cifs_url: tests/test_cifs_url.c tests/test.h \
                        $(CIFS_BOF_DIR)/cifs_url.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) $< -o $@

$(BUILD)/test_coff_unique: tests/test_coff_unique.c tests/test.h \
                           tools/coff_unique.c tools/coff_unique.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) -DCOFF_UNIQUE_NO_MAIN -Itools $< \
		tools/coff_unique.c -o $@

$(BUILD)/test_pico_container: tests/test_pico_container.c tests/test.h \
                              $(PICO_WRAPPER_DIR)/pico_container.c \
                              $(PICO_WRAPPER_DIR)/pico_container.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) -I$(PICO_WRAPPER_DIR) $< \
		$(PICO_WRAPPER_DIR)/pico_container.c -o $@

$(BUILD)/test_strings: tests/test_strings.c src/freestanding/strings.c tests/test.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) -fno-builtin $< src/freestanding/strings.c -o $@

$(BUILD)/test_obf: tests/test_obf.c tests/test.h include/obf.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) $< -o $@

$(BUILD)/test_beacon_timing: tests/test_beacon_timing.c tests/test.h \
                            include/beacon_timing.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) $< -o $@

$(BUILD)/test_rc4: tests/test_rc4.c src/freestanding/rc4.c tests/test.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) $< src/freestanding/rc4.c -o $@

$(BUILD)/test_packer: tests/test_packer.c src/freestanding/packer.c src/freestanding/strings.c tests/test.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) -fno-builtin $< src/freestanding/packer.c src/freestanding/strings.c -o $@

$(BUILD)/test_net_parse: tests/test_net_parse.c src/freestanding/net_utils.c tests/test.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) $< src/freestanding/net_utils.c -o $@

$(BUILD)/test_dynload: tests/test_dynload.c src/platform/linux/dynload.c src/platform/linux/dynload_hosted.c tests/test.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) $< src/platform/linux/dynload.c src/platform/linux/dynload_hosted.c -o $@

$(BUILD)/test_maps: tests/test_maps.c tests/test.h src/freestanding/maps.c | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) $< src/freestanding/maps.c -o $@

C2_TEST_SRC = src/core/messages.c src/core/agent_info.c src/core/config.c \
              src/core/crypto.c src/core/common.c $(TINYCBOR_SRC)
STUB_SRC = tests/stub_crypto.c

CRYPTO_COMMON_SRC = src/core/crypto.c src/core/common.c

$(BUILD)/test_crypto_openssl: tests/test_crypto.c tests/test.h \
                                  $(CRYPTO_COMMON_SRC) \
                                  src/crypto/openssl.c \
                                  src/platform/linux/os.c src/platform/linux/libload.c \
                                  src/platform/linux/elfload.c \
                                  src/platform/linux/dynload.c src/platform/linux/dynload_hosted.c | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) tests/test_crypto.c $(CRYPTO_COMMON_SRC) \
		src/crypto/openssl.c src/platform/linux/os.c src/platform/linux/libload.c \
		src/platform/linux/elfload.c src/platform/linux/dynload.c src/platform/linux/dynload_hosted.c -o $@

$(BUILD)/test_crypto_mbedtls: tests/test_crypto.c tests/test.h \
                                 $(CRYPTO_COMMON_SRC) \
                                 src/crypto/mbedtls.c \
                                 $(MBEDTLS_CRYPTO_LIB) | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) $(MBEDTLS_INC) tests/test_crypto.c \
		$(CRYPTO_COMMON_SRC) src/crypto/mbedtls.c \
		$(MBEDTLS_CRYPTO_LIB) -o $@

$(BUILD)/test_auth: tests/test_auth.c $(C2_TEST_SRC) tests/test.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) $< $(C2_TEST_SRC) -o $@

$(BUILD)/test_messages: tests/test_messages.c $(C2_TEST_SRC) tests/test.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) $< $(C2_TEST_SRC) -o $@

$(BUILD)/test_doh: tests/test_doh.c src/platform/linux/doh.c src/platform/linux/os.c src/core/common.c \
                   src/platform/linux/libload.c src/platform/linux/elfload.c \
                   src/platform/linux/dynload.c src/platform/linux/dynload_hosted.c \
                   tests/test.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) tests/test_doh.c src/platform/linux/doh.c src/platform/linux/os.c src/core/common.c \
		src/platform/linux/libload.c src/platform/linux/elfload.c \
		src/platform/linux/dynload.c src/platform/linux/dynload_hosted.c -o $@

$(BUILD)/test_agent_info: tests/test_agent_info.c tests/test.h \
                             src/core/agent_info.c src/core/common.c \
                             $(TINYCBOR_SRC) | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) tests/test_agent_info.c src/core/agent_info.c \
		src/core/common.c $(TINYCBOR_SRC) -o $@

$(BUILD)/test_config: tests/test_config.c tests/test.h \
                         src/core/config.c src/core/crypto.c src/core/common.c \
                         src/crypto/openssl.c \
                         src/platform/linux/os.c src/platform/linux/libload.c \
                         src/platform/linux/elfload.c \
                         src/platform/linux/dynload.c src/platform/linux/dynload_hosted.c \
                         $(TINYCBOR_SRC) | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) tests/test_config.c src/core/config.c \
		src/core/crypto.c src/core/common.c src/crypto/openssl.c \
		src/platform/linux/os.c src/platform/linux/libload.c \
		src/platform/linux/elfload.c \
		src/platform/linux/dynload.c src/platform/linux/dynload_hosted.c $(TINYCBOR_SRC) -o $@

$(BUILD)/test_sysinfo: tests/test_sysinfo.c tests/test.h src/core/sysinfo.c \
                         src/platform/linux/sysinfo.c src/platform/linux/os.c \
                         src/platform/linux/libload.c src/platform/linux/elfload.c \
                         src/platform/linux/dynload.c src/platform/linux/dynload_hosted.c \
                         $(C2_TEST_SRC) | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) tests/test_sysinfo.c src/core/sysinfo.c \
		src/platform/linux/sysinfo.c src/platform/linux/os.c \
		src/platform/linux/libload.c src/platform/linux/elfload.c \
		src/platform/linux/dynload.c src/platform/linux/dynload_hosted.c \
		$(C2_TEST_SRC) -o $@

$(BUILD)/test_secureconn: tests/test_secureconn.c src/core/secureconn.c src/core/common.c $(STUB_SRC) tests/test.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) $< src/core/secureconn.c src/core/common.c $(STUB_SRC) -o $@

$(BUILD)/test_identity: tests/test_identity.c src/platform/linux/agent_identity.c \
                          $(STUB_SRC) tests/test.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) -Itests $< src/platform/linux/agent_identity.c \
		$(STUB_SRC) -o $@

$(BUILD)/test_stager_iface: tests/test_stager_iface.c src/platform/linux/stager_iface.c \
                              tests/test.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) $< src/platform/linux/stager_iface.c -o $@

$(BUILD)/platform_fixture.so: tests/platform_fixture.c | $(BUILD)
	$(HOSTCC) -shared -fPIC -O2 -nostdlib -o $@ $<

$(BUILD)/test_fs_cmds: tests/test_fs_cmds.c tests/test.h src/core/fs_cmds.c \
                        src/platform/linux/os.c src/platform/linux/libload.c \
                        src/platform/linux/elfload.c src/platform/linux/dynload.c \
                        src/platform/linux/dynload_hosted.c src/core/common.c \
                        $(TINYCBOR_SRC) | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) tests/test_fs_cmds.c src/core/fs_cmds.c \
		src/platform/linux/os.c src/platform/linux/libload.c \
		src/platform/linux/elfload.c src/platform/linux/dynload.c \
		src/platform/linux/dynload_hosted.c src/core/common.c \
		$(TINYCBOR_SRC) -o $@

$(BUILD)/test_module: tests/test_module.c tests/test.h src/core/module.c \
                       src/core/common.c $(TINYCBOR_SRC) | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) tests/test_module.c src/core/module.c \
		src/core/common.c $(TINYCBOR_SRC) -o $@

$(BUILD)/test_module_cache: tests/test_module_cache.c tests/test.h \
                              src/core/module_cache.c src/core/memfile.c \
                              src/core/common.c src/core/crypto.c \
                              $(GZIP_SRC) $(EXTRA_SRC) | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) tests/test_module_cache.c src/core/module_cache.c \
		src/core/memfile.c src/core/common.c src/core/crypto.c \
		$(GZIP_SRC) $(EXTRA_SRC) -o $@

$(BUILD)/test_platform: tests/test_platform.c tests/test.h src/core/fs.c \
                          src/platform/linux/os.c src/platform/linux/libload.c src/platform/linux/image.c \
                          src/platform/linux/thread.c src/platform/linux/elfload.c src/platform/linux/dynload.c \
                          src/platform/linux/dynload_hosted.c \
                          $(BUILD)/platform_fixture.so | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) -DPLATFORM_FIXTURE_PATH='"$(BUILD)/platform_fixture.so"' \
	  tests/test_platform.c src/core/fs.c src/platform/linux/os.c src/platform/linux/libload.c \
	  src/platform/linux/thread.c src/platform/linux/image.c src/platform/linux/elfload.c \
	  src/platform/linux/dynload.c src/platform/linux/dynload_hosted.c -o $@

$(BUILD)/test_gzip: tests/test_gzip.c $(GZIP_SRC) $(EXTRA_SRC) \
                       src/core/common.c tests/test.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) $< $(GZIP_SRC) $(EXTRA_SRC) src/core/common.c -o $@

$(BUILD)/test_memfile: tests/test_memfile.c src/core/memfile.c $(GZIP_SRC) \
                         $(EXTRA_SRC) src/core/crypto.c src/core/common.c \
                         src/crypto/openssl.c src/platform/linux/os.c \
                         src/platform/linux/libload.c src/platform/linux/elfload.c \
                         src/platform/linux/dynload.c \
                         src/platform/linux/dynload_hosted.c tests/test.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) $< src/core/memfile.c $(GZIP_SRC) $(EXTRA_SRC) \
		src/core/crypto.c src/core/common.c src/crypto/openssl.c \
		src/platform/linux/os.c src/platform/linux/libload.c \
		src/platform/linux/elfload.c src/platform/linux/dynload.c \
		src/platform/linux/dynload_hosted.c -o $@

$(BUILD)/coffloader_linux.so: $(BOF_MODULE_DIR)/loader_linux.c \
                                   $(BOF_MODULE_DIR)/beacon_compat.c \
                                   $(BOF_MODULE_DIR)/Makefile | $(BUILD)
	$(MAKE) -C $(BOF_MODULE_DIR) >/dev/null
	cp $(BOF_MODULE_DIR)/coffloader_linux.so $@
	$(MAKE) -C $(BOF_MODULE_DIR) clean >/dev/null

$(BUILD)/rvvm_linux.so: $(RVVM_MODULE_DIR)/rvvm.c $(RVVM_MODULE_DIR)/Makefile | $(BUILD)
	$(MAKE) -C $(RVVM_MODULE_DIR) >/dev/null
	cp $(RVVM_MODULE_DIR)/rvvm_linux.so $@
	$(MAKE) -C $(RVVM_MODULE_DIR) clean >/dev/null

# Guest fixtures: RV32 objects compiled from the same sources and linked with
# the guest entry shim into static musl executables.
$(BUILD)/rv_%.o: $(RVVM_MODULE_DIR)/tests/guests/%.c | $(BUILD)
	$(ZIG) cc $(RVVM_BOF_CFLAGS) -c -o $@ $<

$(BUILD)/rv_%_exec: $(BUILD)/rv_%.o $(RVVM_GUEST_DIR)/main.c \
                    $(RVVM_GUEST_DIR)/guest.ld | $(BUILD)
	$(ZIG) build-exe -target riscv32-linux-musl -mcpu=generic_rv32+a \
	  -static -O ReleaseSmall -fno-entry -fstrip -lc \
	  -T $(RVVM_GUEST_DIR)/guest.ld $(RVVM_GUEST_DIR)/main.c \
	  $< -femit-bin=$@

$(BUILD)/test_rvvm: tests/test_rvvm.c $(BUILD)/rvvm_linux.so \
                      $(RVVM_BOF_GUESTS) tests/test.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) \
	  -DRVVM_MODULE_PATH='"$(BUILD)/rvvm_linux.so"' \
	  -DRVVM_BOF_EXEC_PATH='"$(BUILD)/rv_bof_exec"' \
	  -DRVVM_BOF_SPAM_EXEC_PATH='"$(BUILD)/rv_bof_spam_exec"' \
	  -DRVVM_BOF_TIME_EXEC_PATH='"$(BUILD)/rv_bof_time_exec"' \
	  -DRVVM_BOF_NET_EXEC_PATH='"$(BUILD)/rv_bof_net_exec"' \
	  -DRVVM_BOF_LOCK_EXEC_PATH='"$(BUILD)/rv_bof_lock_exec"' \
	  -DRVVM_BOF_IOV_EXEC_PATH='"$(BUILD)/rv_bof_iov_exec"' \
	  -DRVVM_BOF_BOUNDS_EXEC_PATH='"$(BUILD)/rv_bof_bounds_exec"' \
	  -DRVVM_BOF_RANDOM_EXEC_PATH='"$(BUILD)/rv_bof_random_exec"' \
	  -DRVVM_BOF_FS_EXEC_PATH='"$(BUILD)/rv_bof_fs_exec"' \
	  tests/test_rvvm.c src/platform/linux/elfload.c \
	  src/platform/linux/dynload.c src/platform/linux/dynload_hosted.c -o $@

# A freestanding BOF fixture whose libc calls must reach the real symbols; see
# tests/ifunc_bof.c. Built with the module BOF flags so it matches what the C2
# ships.
$(BUILD)/ifunc_bof.o: tests/ifunc_bof.c | $(BUILD)
	$(HOSTCC) -target x86_64-linux-gnu.2.17 -O2 -fPIC -c -fno-stack-protector \
	  -fno-sanitize=all -fvisibility=hidden -o $@ $<

$(BUILD)/hello_linux.o: $(BOF_HELLO_DIR)/hello_linux.c | $(BUILD)
	$(MAKE) -C $(BOF_HELLO_DIR) >/dev/null
	cp $(BOF_HELLO_DIR)/hello_linux.o $@
	$(MAKE) -C $(BOF_HELLO_DIR) clean >/dev/null

$(BUILD)/test_bof: tests/test_bof.c src/platform/linux/bof.c src/core/bof_args.c src/platform/linux/image.c src/platform/linux/dynload.c \
                      src/platform/linux/elfload.c $(BUILD)/coffloader_linux.so \
                      $(BUILD)/hello_linux.o $(BUILD)/ifunc_bof.o tests/test.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) \
	  -DBOF_LOADER_PATH='"$(BUILD)/coffloader_linux.so"' \
	  -DBOF_OBJ_PATH='"$(BUILD)/hello_linux.o"' \
	  -DBOF_IFUNC_PATH='"$(BUILD)/ifunc_bof.o"' \
	  tests/test_bof.c src/platform/linux/bof.c src/core/bof_args.c src/platform/linux/image.c src/platform/linux/dynload.c \
	  src/platform/linux/elfload.c -o $@

$(BUILD)/faulty_ctor.so: tests/faulty_ctor.c | $(BUILD)
	$(HOSTCC) -shared -fPIC -O2 -nostdlib -o $@ $<

$(BUILD)/test_elfload: tests/test_elfload.c src/platform/linux/elfload.c \
                         src/platform/linux/dynload.c \
                         src/platform/linux/dynload_hosted.c \
                         $(BUILD)/coffloader_linux.so $(BUILD)/faulty_ctor.so \
                         tests/test.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) \
	  -DBOF_LOADER_PATH='"$(BUILD)/coffloader_linux.so"' \
	  -DFAULTY_CTOR_PATH='"$(BUILD)/faulty_ctor.so"' \
	  tests/test_elfload.c src/platform/linux/elfload.c \
	  src/platform/linux/dynload.c src/platform/linux/dynload_hosted.c -o $@

$(BUILD)/get_file.o: $(XFER_BOF_DIR)/file_transfer_bof.c | $(BUILD)
	$(MAKE) -C $(XFER_BOF_DIR) get_file.o >/dev/null
	cp $(XFER_BOF_DIR)/get_file.o $@
	$(MAKE) -C $(XFER_BOF_DIR) clean >/dev/null

$(BUILD)/get_file.rv.o: $(XFER_BOF_DIR)/file_transfer_bof.c | $(BUILD)
	$(MAKE) -C $(XFER_BOF_DIR) get_file.rv.o >/dev/null
	cp $(XFER_BOF_DIR)/get_file.rv.o $@
	$(MAKE) -C $(XFER_BOF_DIR) clean >/dev/null

$(BUILD)/get_file.rv: $(BUILD)/get_file.rv.o $(RVVM_GUEST_DIR)/main.c \
                     $(RVVM_GUEST_DIR)/guest.ld | $(BUILD)
	$(ZIG) build-exe -target riscv32-linux-musl -mcpu=generic_rv32+a \
	  -static -O ReleaseSmall -fno-entry -fstrip -lc \
	  -T $(RVVM_GUEST_DIR)/guest.ld $(RVVM_GUEST_DIR)/main.c \
	  $< -femit-bin=$@

$(BUILD)/test_file_transfer_bof: tests/test_file_transfer_bof.c src/platform/linux/bof.c \
                                 src/core/bof_args.c src/platform/linux/rvvm.c src/platform/linux/image.c src/platform/linux/dynload.c \
                                 src/platform/linux/elfload.c $(BUILD)/coffloader_linux.so \
                                 $(BUILD)/rvvm_linux.so $(BUILD)/get_file.o \
                                 $(BUILD)/get_file.rv tests/test.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) \
	  -DBOF_LOADER_PATH='"$(BUILD)/coffloader_linux.so"' \
	  -DBOF_GET_PATH='"$(BUILD)/get_file.o"' \
	  -DRVVM_LOADER_PATH='"$(BUILD)/rvvm_linux.so"' \
	  -DRV_GET_PATH='"$(BUILD)/get_file.rv"' \
	  tests/test_file_transfer_bof.c src/platform/linux/bof.c src/core/bof_args.c src/platform/linux/image.c src/platform/linux/rvvm.c \
	  src/platform/linux/dynload.c src/platform/linux/elfload.c -o $@

$(BUILD)/exec.o: $(EXEC_BOF_DIR)/exec.c | $(BUILD)
	$(MAKE) -C $(EXEC_BOF_DIR) exec.o >/dev/null
	cp $(EXEC_BOF_DIR)/exec.o $@
	$(MAKE) -C $(EXEC_BOF_DIR) clean >/dev/null

$(BUILD)/test_exec_bof: tests/test_exec_bof.c src/platform/linux/bof.c \
                         src/core/bof_args.c src/platform/linux/image.c \
                         src/platform/linux/dynload.c src/platform/linux/elfload.c \
                         $(BUILD)/coffloader_linux.so $(BUILD)/exec.o tests/test.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) \
	  -DBOF_LOADER_PATH='"$(BUILD)/coffloader_linux.so"' \
	  -DEXEC_BOF_PATH='"$(BUILD)/exec.o"' \
	  tests/test_exec_bof.c src/platform/linux/bof.c src/core/bof_args.c src/platform/linux/image.c src/platform/linux/dynload.c src/platform/linux/elfload.c -o $@

$(BUILD)/socks5.o: $(SOCKS5_BOF_DIR)/socks5.c | $(BUILD)
	$(MAKE) -C $(SOCKS5_BOF_DIR) socks5.o >/dev/null
	cp $(SOCKS5_BOF_DIR)/socks5.o $@
	$(MAKE) -C $(SOCKS5_BOF_DIR) clean >/dev/null

$(BUILD)/socks5.rv.o: $(SOCKS5_BOF_DIR)/socks5.c | $(BUILD)
	$(MAKE) -C $(SOCKS5_BOF_DIR) socks5.rv.o >/dev/null
	cp $(SOCKS5_BOF_DIR)/socks5.rv.o $@
	$(MAKE) -C $(SOCKS5_BOF_DIR) clean >/dev/null

$(BUILD)/socks5.rv: $(BUILD)/socks5.rv.o $(RVVM_GUEST_DIR)/main.c \
                    $(RVVM_GUEST_DIR)/guest.ld | $(BUILD)
	$(ZIG) build-exe -target riscv32-linux-musl -mcpu=generic_rv32+a \
	  -static -O ReleaseSmall -fno-entry -fstrip -lc \
	  -T $(RVVM_GUEST_DIR)/guest.ld $(RVVM_GUEST_DIR)/main.c \
	  $< -femit-bin=$@

$(BUILD)/test_socks5_bof: tests/test_socks5_bof.c src/platform/linux/bof.c src/core/bof_args.c \
                          src/platform/linux/image.c src/platform/linux/rvvm.c \
                          src/platform/linux/dynload.c src/platform/linux/elfload.c \
                          $(BUILD)/coffloader_linux.so $(BUILD)/rvvm_linux.so \
                          $(BUILD)/socks5.o $(BUILD)/socks5.rv tests/test.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) \
	  -DBOF_LOADER_PATH='"$(BUILD)/coffloader_linux.so"' \
	  -DBOF_SOCKS5_PATH='"$(BUILD)/socks5.o"' \
	  -DRVVM_LOADER_PATH='"$(BUILD)/rvvm_linux.so"' \
	  -DRV_SOCKS5_PATH='"$(BUILD)/socks5.rv"' \
	  tests/test_socks5_bof.c src/platform/linux/bof.c src/core/bof_args.c src/platform/linux/image.c src/platform/linux/rvvm.c \
	  src/platform/linux/dynload.c src/platform/linux/elfload.c -o $@



# ---- fuzzing ---------------------------------------------------------------
# Coverage-guided fuzzing with libFuzzer is the primary mode:
#
#   make fuzz FUZZER=libfuzzer HOSTCC=clang CC=clang
#
# It runs every target for FUZZ_TIME seconds (default 60) and persists newly
# discovered inputs under $(FUZZ_OUT)/<target>, so a later run resumes instead
# of starting over. Crashes land in $(BUILD)/crash/. Set FUZZ_ARGS to add
# libFuzzer flags (e.g. FUZZ_ARGS='-jobs=4 -workers=4 -runs=1000000').
#
# Without clang the dependency-free mutational runner exercises the same
# targets under ASan/UBSan for FUZZ_ITERS iterations.
FUZZER ?= runner
ifeq ($(FUZZER),libfuzzer)
  FUZZ_LINK = -fsanitize=fuzzer,address,undefined
  FUZZ_DRIVER =
  FUZZ_TIME ?= 60
  FUZZ_ARGS ?= -max_total_time=$(FUZZ_TIME) -max_len=65536 \
               -dict=$(abspath fuzz/cagent.dict) -print_final_stats=1 \
               -artifact_prefix=$(abspath $(BUILD)/crash)/
  # libFuzzer takes corpus directories; the output corpus comes first so new
  # units are persisted there and the checked-in seed dir is never modified.
  FUZZ_INPUTS = $$out $$(test -d $(FUZZ_CORPUS)/$$name && echo $(FUZZ_CORPUS)/$$name)
else
  FUZZ_LINK = -fsanitize=address,undefined -fno-omit-frame-pointer
  FUZZ_DRIVER = fuzz/fuzz_runner.c
  FUZZ_ARGS ?=
  # The fallback runner takes individual seed files and ignores directories.
  FUZZ_INPUTS = $$out $$(ls $(FUZZ_CORPUS)/$$name/* 2>/dev/null || true)
endif

FUZZ_CFLAGS = $(WARN) -O1 -g $(INCLUDES) $(FUZZ_LINK)
FUZZ_ITERS ?= 50000
FUZZ_CORPUS ?= fuzz/corpus
FUZZ_OUT ?= $(BUILD)/corpus

fuzz: $(BUILD)/fuzz_rc4 $(BUILD)/fuzz_packer $(BUILD)/fuzz_inet_aton \
      $(BUILD)/fuzz_obf $(BUILD)/fuzz_messages $(BUILD)/fuzz_agent_info $(BUILD)/fuzz_config \
      $(BUILD)/fuzz_config_decrypt $(BUILD)/fuzz_session \
      $(BUILD)/fuzz_command_args $(BUILD)/fuzz_http_poll \
      $(BUILD)/fuzz_secureconn $(BUILD)/fuzz_text $(BUILD)/fuzz_encdec \
      $(GZIP_FUZZ) $(BOF_FUZZ) $(RVVM_FUZZ) $(BUILD)/fuzz_dynload $(BUILD)/fuzz_maps \
      $(BUILD)/fuzz_mask_maps $(BUILD)/fuzz_mask_ranges \
      $(BUILD)/fuzz_module $(BUILD)/fuzz_strings $(BUILD)/fuzz_elfload \
      $(BUILD)/fuzz_doh $(BUILD)/fuzz_http_raw $(BUILD)/fuzz_image $(BUILD)/fuzz_lzss \
      $(BUILD)/fuzz_crt_format $(BUILD)/fuzz_crt_parse $(BUILD)/fuzz_crt_strftime \
      $(BUILD)/fuzz_pe_export $(BUILD)/fuzz_fs_cmds \
      $(BUILD)/fuzz_host_bridge $(BUILD)/fuzz_fs_bof $(BUILD)/fuzz_pico \
      $(BUILD)/fuzz_coff_unique
	@set -e; mkdir -p $(BUILD)/crash; \
	for t in $^; do \
	  name=$$(basename $$t); name=$${name#fuzz_}; \
	  out=$(FUZZ_OUT)/$$name; mkdir -p $$out; \
	  echo "--- $$t"; \
	  FUZZ_ITERS=$(FUZZ_ITERS) FUZZ_CORPUS_OUT=$$out \
	    FUZZ_CRASH=$(BUILD)/crash/$$name.bin ./$$t $(FUZZ_ARGS) $(FUZZ_INPUTS); \
	done

$(BUILD)/fuzz_rc4: fuzz/fuzz_rc4.c $(FUZZ_DRIVER) src/freestanding/rc4.c fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) $< $(FUZZ_DRIVER) src/freestanding/rc4.c -o $@

$(BUILD)/fuzz_obf: fuzz/fuzz_obf.c $(FUZZ_DRIVER) fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) $< $(FUZZ_DRIVER) -o $@

$(BUILD)/fuzz_packer: fuzz/fuzz_packer.c $(FUZZ_DRIVER) src/freestanding/packer.c src/freestanding/strings.c fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) -fno-builtin $< $(FUZZ_DRIVER) src/freestanding/packer.c src/freestanding/strings.c -o $@

$(BUILD)/fuzz_inet_aton: fuzz/fuzz_inet_aton.c $(FUZZ_DRIVER) src/freestanding/net_utils.c fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) $< $(FUZZ_DRIVER) src/freestanding/net_utils.c -o $@

$(BUILD)/fuzz_messages: fuzz/fuzz_messages.c $(FUZZ_DRIVER) $(C2_TEST_SRC) fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) $< $(FUZZ_DRIVER) $(C2_TEST_SRC) -o $@

$(BUILD)/fuzz_agent_info: fuzz/fuzz_agent_info.c $(FUZZ_DRIVER) $(C2_TEST_SRC) fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) $< $(FUZZ_DRIVER) $(C2_TEST_SRC) -o $@

$(BUILD)/fuzz_config: fuzz/fuzz_config.c $(FUZZ_DRIVER) $(C2_TEST_SRC) fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) $< $(FUZZ_DRIVER) $(C2_TEST_SRC) -o $@

$(BUILD)/fuzz_config_decrypt: fuzz/fuzz_config_decrypt.c $(FUZZ_DRIVER) \
                               src/core/config.c src/core/crypto.c src/core/common.c \
                               $(STUB_SRC) $(TINYCBOR_SRC) fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) -Itests $< $(FUZZ_DRIVER) src/core/config.c \
		src/core/crypto.c src/core/common.c $(STUB_SRC) $(TINYCBOR_SRC) -o $@

$(BUILD)/fuzz_session: fuzz/fuzz_session.c $(FUZZ_DRIVER) $(C2_TEST_SRC) \
                       src/core/session.c src/core/secureconn.c $(GZIP_SRC) $(EXTRA_SRC) \
                       $(STUB_SRC) fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) -Itests $< $(FUZZ_DRIVER) $(C2_TEST_SRC) \
		src/core/session.c src/core/secureconn.c $(GZIP_SRC) $(EXTRA_SRC) \
		$(STUB_SRC) -o $@

$(BUILD)/fuzz_command_args: fuzz/fuzz_command_args.c $(FUZZ_DRIVER) \
                            src/core/agent_args.c fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) $< $(FUZZ_DRIVER) src/core/agent_args.c -o $@

$(BUILD)/fuzz_http_poll: fuzz/fuzz_http_poll.c $(FUZZ_DRIVER) \
                         src/transport/http_poll.c src/core/common.c \
                         fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) -Isrc/transport $< $(FUZZ_DRIVER) \
		src/transport/http_poll.c src/core/common.c -o $@

$(BUILD)/fuzz_secureconn: fuzz/fuzz_secureconn.c $(FUZZ_DRIVER) $(STUB_SRC) \
                         src/core/secureconn.c src/core/common.c fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) -Itests $< $(FUZZ_DRIVER) $(STUB_SRC) \
		src/core/secureconn.c src/core/common.c -o $@

$(BUILD)/fuzz_text: fuzz/fuzz_text.c $(FUZZ_DRIVER) $(C2_TEST_SRC) fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) $< $(FUZZ_DRIVER) $(C2_TEST_SRC) -o $@

$(BUILD)/fuzz_encdec: fuzz/fuzz_encdec.c $(FUZZ_DRIVER) $(C2_TEST_SRC) fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) $< $(FUZZ_DRIVER) $(C2_TEST_SRC) -o $@

$(BUILD)/fuzz_gzip: fuzz/fuzz_gzip.c $(FUZZ_DRIVER) $(GZIP_SRC) $(EXTRA_SRC) \
                    src/core/common.c fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) $< $(FUZZ_DRIVER) $(GZIP_SRC) $(EXTRA_SRC) \
		src/core/common.c -o $@

$(BUILD)/fuzz_memfile: fuzz/fuzz_memfile.c $(FUZZ_DRIVER) src/core/memfile.c \
                       $(GZIP_SRC) $(EXTRA_SRC) src/core/crypto.c \
                       src/core/common.c $(STUB_SRC) fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) -Itests $< $(FUZZ_DRIVER) src/core/memfile.c \
		$(GZIP_SRC) $(EXTRA_SRC) src/core/crypto.c src/core/common.c $(STUB_SRC) -o $@

$(BUILD)/fuzz_bof: fuzz/fuzz_bof.c $(FUZZ_DRIVER) src/platform/linux/bof.c \
                   src/platform/linux/image.c src/platform/linux/dynload.c src/platform/linux/elfload.c \
                   $(BUILD)/coffloader_linux.so fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) -DELFLOAD_NO_EXEC \
		-DFUZZ_BOF_LOADER='"$(BUILD)/coffloader_linux.so"' \
		$< $(FUZZ_DRIVER) src/platform/linux/bof.c src/platform/linux/image.c src/platform/linux/dynload.c src/platform/linux/elfload.c -o $@

$(BUILD)/fuzz_host_bridge: fuzz/fuzz_host_bridge.c $(FUZZ_DRIVER) \
                          src/core/bof_host.c src/core/memfile.c \
                          $(GZIP_SRC) $(EXTRA_SRC) src/core/crypto.c \
                          src/core/common.c $(STUB_SRC) fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) -Itests $< $(FUZZ_DRIVER) src/core/bof_host.c \
		src/core/memfile.c $(GZIP_SRC) $(EXTRA_SRC) src/core/crypto.c \
		src/core/common.c $(STUB_SRC) -o $@

$(BUILD)/fuzz_fs_bof: fuzz/fuzz_fs_bof.c $(FUZZ_DRIVER) fuzz/fuzz_common.h \
                      | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) $< $(FUZZ_DRIVER) -o $@

$(BUILD)/fuzz_pico: fuzz/fuzz_pico.c $(FUZZ_DRIVER) \
                    ../modules/Crystal-Kit/wrapper/pico_container.c \
                    ../modules/Crystal-Kit/wrapper/pico_container.h \
                    fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) -I../modules/Crystal-Kit/wrapper $< \
		$(FUZZ_DRIVER) ../modules/Crystal-Kit/wrapper/pico_container.c -o $@

$(BUILD)/fuzz_coff_unique: fuzz/fuzz_coff_unique.c $(FUZZ_DRIVER) \
                           tools/coff_unique.c tools/coff_unique.h \
                           fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) -DCOFF_UNIQUE_NO_MAIN -Itools $< \
		$(FUZZ_DRIVER) tools/coff_unique.c -o $@

$(BUILD)/fuzz_rvvm: fuzz/fuzz_rvvm.c $(FUZZ_DRIVER) $(RVVM_MODULE_DIR)/rvvm.c \
                    $(BUILD)/rv_bof_exec fuzz/fuzz_common.h include/rvvm_abi.h \
                    | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) \
	  -DRV_MAX_INSNS=100000 \
	  -DRVVM_SEED='"$(BUILD)/rv_bof_exec"' \
	  $< $(FUZZ_DRIVER) $(RVVM_MODULE_DIR)/rvvm.c -o $@

$(BUILD)/fuzz_dynload: fuzz/fuzz_dynload.c $(FUZZ_DRIVER) src/platform/linux/dynload.c fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) $< $(FUZZ_DRIVER) src/platform/linux/dynload.c -o $@

$(BUILD)/fuzz_maps: fuzz/fuzz_maps.c $(FUZZ_DRIVER) src/platform/linux/dynload.c fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) $< $(FUZZ_DRIVER) src/platform/linux/dynload.c -o $@

$(BUILD)/fuzz_mask_maps: fuzz/fuzz_mask_maps.c $(FUZZ_DRIVER) src/freestanding/maps.c fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) $< $(FUZZ_DRIVER) src/freestanding/maps.c -o $@

$(BUILD)/fuzz_mask_ranges: fuzz/fuzz_mask_ranges.c $(FUZZ_DRIVER) \
                           ../modules/stager_linux/mask_ranges.h fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) -I../modules/stager_linux $< $(FUZZ_DRIVER) -o $@

$(BUILD)/fuzz_module: fuzz/fuzz_module.c $(FUZZ_DRIVER) src/core/module.c \
                      src/core/common.c $(TINYCBOR_SRC) fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) $< $(FUZZ_DRIVER) src/core/module.c \
		src/core/common.c $(TINYCBOR_SRC) -o $@

$(BUILD)/fuzz_strings: fuzz/fuzz_strings.c $(FUZZ_DRIVER) src/freestanding/strings.c fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) -fno-builtin $< $(FUZZ_DRIVER) src/freestanding/strings.c -o $@

$(BUILD)/fuzz_doh: fuzz/fuzz_doh.c $(FUZZ_DRIVER) src/platform/linux/doh.c \
                  src/platform/linux/libload.c src/platform/linux/elfload.c \
                  src/platform/linux/dynload.c src/platform/linux/dynload_hosted.c \
                  fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) -DDOH_FUZZ $< $(FUZZ_DRIVER) \
		src/platform/linux/doh.c src/platform/linux/libload.c src/platform/linux/elfload.c \
		src/platform/linux/dynload.c src/platform/linux/dynload_hosted.c -o $@

$(BUILD)/fuzz_http_raw: fuzz/fuzz_http_raw.c $(FUZZ_DRIVER) \
                        src/transport/transport_http_raw.c src/platform/linux/doh.c \
                        src/platform/linux/libload.c src/platform/linux/elfload.c \
                        src/platform/linux/dynload.c src/platform/linux/dynload_hosted.c \
                        fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) -DHTTP_RAW_FUZZ -Isrc/transport $< $(FUZZ_DRIVER) \
		src/transport/transport_http_raw.c src/platform/linux/doh.c \
		src/platform/linux/libload.c src/platform/linux/elfload.c \
		src/platform/linux/dynload.c src/platform/linux/dynload_hosted.c -o $@

$(BUILD)/fuzz_lzss: fuzz/fuzz_lzss.c $(FUZZ_DRIVER) \
                    ../modules/stager_linux/lzss.h fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) -I../modules/stager_linux $< $(FUZZ_DRIVER) -o $@

$(BUILD)/fuzz_crt_format: fuzz/fuzz_crt_format.c $(FUZZ_DRIVER) \
                          src/platform/windows/crt_format.c fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) -Isrc/platform/windows $< $(FUZZ_DRIVER) \
		src/platform/windows/crt_format.c -o $@

$(BUILD)/fuzz_crt_parse: fuzz/fuzz_crt_parse.c $(FUZZ_DRIVER) \
                         src/platform/windows/crt_format.c fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) -Isrc/platform/windows $< $(FUZZ_DRIVER) \
		src/platform/windows/crt_format.c -o $@

$(BUILD)/fuzz_crt_strftime: fuzz/fuzz_crt_strftime.c $(FUZZ_DRIVER) \
                            src/platform/windows/crt_format.c fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) -Isrc/platform/windows $< $(FUZZ_DRIVER) \
		src/platform/windows/crt_format.c -o $@

$(BUILD)/fuzz_pe_export: fuzz/fuzz_pe_export.c $(FUZZ_DRIVER) \
                         src/platform/windows/pe_export.c fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) -Isrc/platform/windows $< $(FUZZ_DRIVER) \
		src/platform/windows/pe_export.c -o $@

# The image is untrusted, so the fuzz build records (rather than runs)
# image-supplied constructors and IFUNC/IRELATIVE resolvers.
# The fs encoders see arbitrary stat results in fuzz builds, so the target
# replaces c2_fs_stat_path/c2_fs_list_dir with input-driven versions.
$(BUILD)/fuzz_fs_cmds: fuzz/fuzz_fs_cmds.c $(FUZZ_DRIVER) src/core/fs_cmds.c \
                       src/core/common.c $(TINYCBOR_SRC) fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) $< $(FUZZ_DRIVER) src/core/fs_cmds.c \
		src/core/common.c $(TINYCBOR_SRC) -o $@

$(BUILD)/fuzz_elfload: fuzz/fuzz_elfload.c $(FUZZ_DRIVER) src/platform/linux/elfload.c \
                       src/platform/linux/dynload.c fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) -DELFLOAD_NO_EXEC $< $(FUZZ_DRIVER) \
		src/platform/linux/elfload.c src/platform/linux/dynload.c -o $@


$(BUILD)/fuzz_image: fuzz/fuzz_image.c $(FUZZ_DRIVER) src/platform/linux/image.c \
                     src/platform/linux/elfload.c src/platform/linux/dynload.c \
                     src/core/common.c fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) -DELFLOAD_NO_EXEC -Iinclude $< $(FUZZ_DRIVER) \
		src/platform/linux/image.c src/platform/linux/elfload.c \
		src/platform/linux/dynload.c src/core/common.c -o $@

# ---- Windows guest e2e -----------------------------------------------------
# Build the real PE loader and COFFLoader runner for x86_64-windows and run
# them in the LitterBox guest over SSH. The full C2 e2e lives in the Go test
# TestCAgentWindowsEndToEnd and drives this guest through a C2 check-in.
WINDOWS_GUEST ?= litterbox-vm
WINDOWS_STAGE ?= C:/LitterBox/emp-debug
WINDOWS_SSH ?= ssh -F $(HOME)/.ssh/config -o BatchMode=yes
WINDOWS_SCP ?= scp -F $(HOME)/.ssh/config -o BatchMode=yes
WIN_BUILD = $(BUILD)/windows

# The guest harness exercises the same indirect-syscall path as the agent, so
# it builds with the default stack-spoofing provider. Override E2E_SPOOF=none
# to compare the plain syscall path.
E2E_SPOOF ?= smw
E2E_SPOOF_SRC =
E2E_SPOOF_OBJ =
E2E_STACKSPOOF_CFLAGS =
ifeq ($(E2E_SPOOF),smw)
E2E_SPOOF_SRC = src/platform/windows/spoof_smw.c \
                ../modules/common/smw/SilentMoonwalk.c
E2E_SPOOF_OBJ = $(WIN_BUILD)/stackspoof.o
E2E_STACKSPOOF_CFLAGS = -DC2_AGENT_STACKSPOOF=1 -DSMW_USE_NDLL \
                        -I../modules/common -I../modules/common/smw \
                        -Isrc/platform/windows
$(WIN_BUILD)/stackspoof.o: ../modules/common/smw/DesyncSpoofer.asm | $(BUILD)
	@mkdir -p $(WIN_BUILD)
	nasm -f win64 $< -o $@
endif

$(WIN_BUILD)/win_bof.o: tests/windows/win_bof.c | $(BUILD)
	@mkdir -p $(WIN_BUILD)
	$(CC) -target x86_64-windows-gnu -c -O2 -fno-stack-protector \
	  -fno-asynchronous-unwind-tables -fno-unwind-tables \
	  -I../modules/coffloader $< -o $@

$(WIN_BUILD)/win_bof_e2e.exe: tests/windows/win_bof_e2e.c \
                                src/platform/windows/image.c \
                                src/platform/windows/dynload.c \
                                src/platform/windows/bof.c \
                                src/platform/windows/os.c \
                                src/platform/windows/relay.c \
                                src/platform/windows/ndll.c \
                                src/platform/windows/pe_export.c \
                                src/platform/windows/api.c \
                                src/platform/windows/crt.c \
                                src/platform/windows/crt_format.c \
                                src/platform/windows/bcrypt_shim.c \
                                src/platform/windows/syscall.c \
                                src/platform/windows/token.c \
                                src/platform/windows/syscall_amd64.S \
                                src/core/bof_args.c src/core/common.c src/core/secureconn.c src/core/fs.c \
                                $(E2E_SPOOF_SRC) $(E2E_SPOOF_OBJ) | $(BUILD)
	@mkdir -p $(WIN_BUILD)
	$(CC) -target x86_64-windows-gnu -std=c11 -O1 -iquote include \
	  tests/windows/win_bof_e2e.c src/platform/windows/image.c \
	  src/platform/windows/dynload.c src/platform/windows/bof.c \
	  src/platform/windows/os.c src/platform/windows/relay.c \
	  src/platform/windows/ndll.c src/platform/windows/pe_export.c \
	  src/platform/windows/api.c src/platform/windows/crt.c src/platform/windows/crt_format.c \
	  src/platform/windows/bcrypt_shim.c \
	  src/platform/windows/syscall.c src/platform/windows/token.c \
	  src/platform/windows/syscall_amd64.S \
	  src/core/bof_args.c src/core/common.c src/core/secureconn.c src/core/fs.c \
	  $(E2E_SPOOF_SRC) $(E2E_SPOOF_OBJ) $(E2E_STACKSPOOF_CFLAGS) \
	  -o $@

e2e-windows: $(WIN_BUILD)/win_bof_e2e.exe $(WIN_BUILD)/win_bof.o
	@test -f ../modules/coffloader/COFFLoader.x64.dll || \
	  (echo "missing ../modules/coffloader/COFFLoader.x64.dll" && exit 1)
	$(WINDOWS_SSH) $(WINDOWS_GUEST) 'New-Item -ItemType Directory -Force -Path "$(WINDOWS_STAGE)" | Out-Null'
	$(WINDOWS_SCP) $(WIN_BUILD)/win_bof_e2e.exe $(WIN_BUILD)/win_bof.o \
	  ../modules/coffloader/COFFLoader.x64.dll \
	  $(WINDOWS_GUEST):$(WINDOWS_STAGE)/
	$(WINDOWS_SSH) $(WINDOWS_GUEST) '& "$(WINDOWS_STAGE)/win_bof_e2e.exe" "$(WINDOWS_STAGE)/COFFLoader.x64.dll" "$(WINDOWS_STAGE)/win_bof.o"; exit $$LASTEXITCODE'

endif # PLATFORM=linux test/fuzz/coverage

ifeq ($(PLATFORM),windows)
test fuzz:
	$(error PLATFORM=windows has no host test target; cross-build with `make agent PLATFORM=windows`)
endif

# ---- coverage --------------------------------------------------------------
# `make coverage` rebuilds the unit tests with gcov (sanitizers off) and prints
# a per-source line-coverage summary; the annotated <source>.gcov files are left
# for inspection.
coverage:
	./scripts/coverage.sh

clean:
	rm -rf $(BUILD)
	$(MAKE) -C $(MBEDTLS_DIR)/library clean

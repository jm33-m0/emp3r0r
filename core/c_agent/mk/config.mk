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
# Pluggable in-process sleep mask for Linux. The provider keeps its executing
# pages in the c2_mask_keep section and masks the rest of the process.
SLEEPMASK ?= sleepmask
ifeq ($(SLEEPMASK),sleepmask)
SLEEPMASK_SRC = src/platform/linux/sleepmask.c
else ifeq ($(SLEEPMASK),none)
SLEEPMASK_SRC = src/platform/linux/sleepmask_none.c
else ifneq ($(wildcard src/platform/linux/sleepmask_$(SLEEPMASK).c),)
SLEEPMASK_SRC = src/platform/linux/sleepmask_$(SLEEPMASK).c
else
$(error unsupported SLEEPMASK=$(SLEEPMASK) for PLATFORM=linux; use sleepmask, none, or a src/platform/linux/sleepmask_$(SLEEPMASK).c provider)
endif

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

# Pluggable in-process sleep mask for Windows (amd64 only).
ifeq ($(ARCH),amd64)
SLEEPMASK ?= sleepmask
ifeq ($(SLEEPMASK),sleepmask)
SLEEPMASK_SRC = src/platform/windows/sleepmask.c \
                src/platform/windows/sleepmask_layout.c
else ifeq ($(SLEEPMASK),none)
SLEEPMASK_SRC = src/platform/windows/sleepmask_none.c
else ifneq ($(wildcard src/platform/windows/sleepmask_$(SLEEPMASK).c),)
SLEEPMASK_SRC = src/platform/windows/sleepmask_$(SLEEPMASK).c
else
$(error unsupported SLEEPMASK=$(SLEEPMASK) for PLATFORM=windows ARCH=amd64; use sleepmask, none, or a src/platform/windows/sleepmask_$(SLEEPMASK).c provider)
endif
else
SLEEPMASK ?= none
ifeq ($(SLEEPMASK),none)
SLEEPMASK_SRC = src/platform/windows/sleepmask_none.c
else
$(error SLEEPMASK=$(SLEEPMASK) is supported only for PLATFORM=windows ARCH=amd64)
endif
endif

else
$(error unsupported PLATFORM=$(PLATFORM); available: linux, windows)
endif

# ---- provider selection ----------------------------------------------------
# CRYPTO:    mbedtls (default, vendored) | openssl (Linux, system libcrypto)
# GZIP:      miniz (default, vendored) | none
# TRANSPORT: mbedtls (default, TLS+HTTP; AFD on Windows) |
#            http_raw (plain HTTP) | libcurl (HTTP poll via dynload) |
#            libssl (raw TCP + TLS via dynload) |
#            tor (SOCKS5 duplex stream) | winhttp (native Windows HTTP/TLS) |
#            transport_<name>.c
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
# TLS+HTTP by default: the mbedtls provider handles plain HTTP and HTTPS
# (Windows sockets use AFD), with the shared raw HTTP exchange behind it.
TRANSPORT ?= mbedtls
# RESOLVER: doh (default, vendored SPCDNS + mbedTLS HTTPS) | system (OS
# resolver) | resolver_<name>.c. The selected provider owns name resolution
# for transports and for `!dns_query`.
RESOLVER ?= doh
RESOLVER_SRC =
RESOLVER_NEEDS_TLS =
ifeq ($(RESOLVER),doh)
  RESOLVER_SRC = src/resolver/resolver.c src/resolver/resolver_doh.c
  RESOLVER_NEEDS_TLS = 1
else ifeq ($(RESOLVER),system)
  RESOLVER_SRC = src/resolver/resolver.c src/resolver/resolver_system.c
else ifneq ($(wildcard src/resolver/resolver_$(RESOLVER).c),)
  RESOLVER_SRC = src/resolver/resolver.c src/resolver/resolver_$(RESOLVER).c
else
  $(error unsupported RESOLVER=$(RESOLVER); use doh, system, or a src/resolver/resolver_$(RESOLVER).c provider)
endif
SPCDNS_SRC = vendor/spcdns/codec.c

CRYPTO_SRC = src/crypto/$(CRYPTO).c
GZIP_SRC = src/gzip/$(GZIP).c
TRANSPORT_SRC = src/transport/transport_$(TRANSPORT).c
# Transports that only supply the HTTP engine reuse the shared http_poll state
# machine. A fully custom transport implements c2_transport_create() and
# c2_transport_name() itself and needs no entry here.
HTTP_POLL_TRANSPORTS := libcurl http_raw libssl mbedtls winhttp
TRANSPORT_CFLAG =
TRANSPORT_SUPPORT_SRC =
ifneq ($(filter $(TRANSPORT),$(HTTP_POLL_TRANSPORTS)),)
  TRANSPORT_SUPPORT_SRC = src/transport/http_poll.c
endif
ifeq ($(TRANSPORT),libssl)
  TRANSPORT_SUPPORT_SRC += src/transport/transport_http_raw.c
  TRANSPORT_CFLAG = -DHP_HTTP_RAW_AS_HELPER=1
else ifeq ($(TRANSPORT),mbedtls)
  # The mbedTLS provider reuses the shared raw HTTP exchange for plain URLs.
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
MBEDTLS_LIBDIR = $(BUILD)/mbedtls/$(PLATFORM)-$(ARCH)-$(LIBC)$(if $(GLIBC_VERSION),-$(GLIBC_VERSION))
MBEDTLS_STAMP = $(MBEDTLS_LIBDIR)/.built
MBEDTLS_CRYPTO_LIB = $(MBEDTLS_LIBDIR)/libmbedcrypto.a
MBEDTLS_X509_LIB = $(MBEDTLS_LIBDIR)/libmbedx509.a
MBEDTLS_SSL_LIB = $(MBEDTLS_LIBDIR)/libmbedtls.a

# Vendored miniz amalgamation (MIT), compiled only when GZIP=miniz. See
# vendor/miniz/README.emp3r0r.md.
MINIZ_SRC = vendor/miniz/miniz.c
MINIZ_DEFS = -DMINIZ_NO_ARCHIVE_APIS -DMINIZ_NO_ARCHIVE_WRITING_APIS \
             -DMINIZ_NO_STDIO -DMINIZ_NO_ZLIB_APIS \
             -DMINIZ_NO_ZLIB_COMPATIBLE_NAMES

# In-memory module runners. RVVM embeds the RV32IMA interpreter in Linux C
# agents (src/rvvm core plus the Linux syscall gate) and is enabled by default
# on Linux. BOF maps a native relocatable-object loader dependency
# (coffloader_linux on Linux, the COFFLoader DLL on Windows); it is disabled by
# default on Linux (opt-in with BOF=1) and enabled by default on Windows.
#
# BOF=0/RVVM=0 drops the corresponding `!custom_module` type; unsupported
# requests fall through to the normal "unsupported command" reply. RVVM is
# always off on Windows: its syscall gate is Linux-only.
ifeq ($(PLATFORM),linux)
  BOF ?= 0
  RVVM ?= 1
else
  BOF ?= 1
  RVVM ?= 0
endif
ifeq ($(PLATFORM),windows)
  ifneq ($(RVVM),0)
    $(error RVVM is Linux-only; set RVVM=0 for PLATFORM=windows)
  endif
endif
PLATFORM_DIR = src/platform/$(PLATFORM)
BOF_SRC =
RVVM_CORE_SRC = src/rvvm/rvvm.c $(PLATFORM_DIR)/rvvm.c \
                $(if $(filter linux,$(PLATFORM)),$(PLATFORM_DIR)/rvvm_io.c \
                  $(PLATFORM_DIR)/rvvm_net.c $(PLATFORM_DIR)/rvvm_sys.c \
                  $(PLATFORM_DIR)/rvvm_bpf.c)
RVVM_API_SRC = src/rvvm/rvvm_api.c
RVVM_HDRS = include/rvvm.h include/rvvm_abi.h src/rvvm/rvvm_internal.h \
            src/platform/linux/rvvm_linux.h \
            vendor/mini-rv32ima/mini-rv32ima.h
RVVM_SRC =
MODULE_SRC =
ifeq ($(BOF),1)
  BOF_SRC = $(PLATFORM_DIR)/bof.c
  ifeq ($(PLATFORM),linux)
    BOF_SRC += $(PLATFORM_DIR)/image.c
  endif
endif
ifeq ($(RVVM),1)
  RVVM_SRC = $(RVVM_CORE_SRC) $(RVVM_API_SRC)
endif
ifneq ($(filter 1,$(BOF) $(RVVM)),)
  MODULE_SRC = src/core/module_cache.c src/core/bof_host.c \
               src/core/bof_args.c src/core/module.c
endif

# DoH and TRANSPORT=mbedtls share one vendored-mbedTLS HTTPS implementation.
# When another transport is selected, it is compiled as a helper with the
# exported transport entry points suppressed.
TLS_HTTP_SRC =
TLS_HTTP_CFLAG =
ifeq ($(RESOLVER_NEEDS_TLS),1)
  ifneq ($(TRANSPORT),mbedtls)
    TLS_HTTP_SRC = src/transport/transport_mbedtls.c
    TLS_HTTP_CFLAG = -DC2_TLS_HTTP_HELPER=1
  endif
endif
ifneq ($(TLS_HTTP_SRC),)
  TRANSPORT_SUPPORT_SRC += $(TLS_HTTP_SRC)
  HOSTED_CFLAGS += $(TLS_HTTP_CFLAG)
  # transport_mbedtls.c calls hp_http_* from transport_http_raw.c; ensure a
  # custom transport still links it as a helper when DoH is enabled.
  ifeq ($(filter src/transport/transport_http_raw.c,$(TRANSPORT_SRC) $(TRANSPORT_SUPPORT_SRC)),)
    TRANSPORT_SUPPORT_SRC += src/transport/transport_http_raw.c
    TRANSPORT_CFLAG = -DHP_HTTP_RAW_AS_HELPER=1
    HOSTED_CFLAGS += $(TRANSPORT_CFLAG)
  endif
endif

# OS backends. On Linux, libload.c and elfload.c are only linked when a runtime
# shared-library provider (openssl/libcurl/libssl/custom) or native BOF=1 needs
# them; default Linux builds (mbedtls + BOF=0 + RVVM=1) omit both.
PLATFORM_SRC = $(PLATFORM_DIR)/os.c \
               $(PLATFORM_DIR)/relay.c $(PLATFORM_DIR)/thread.c \
               $(PLATFORM_DIR)/sysinfo.c \
               $(PLATFORM_DIR)/stager_iface.c $(PLATFORM_DIR)/agent_identity.c \
               $(PLATFORM_DIR)/dynload.c
ifeq ($(PLATFORM),linux)
  LINUX_NEEDS_LIBLOAD =
  ifeq ($(CRYPTO),openssl)
    LINUX_NEEDS_LIBLOAD = 1
  endif
  ifeq ($(filter mbedtls http_raw tor,$(TRANSPORT)),)
    LINUX_NEEDS_LIBLOAD = 1
  endif
  LINUX_NEEDS_ELFLOAD = $(if $(filter 1,$(BOF) $(LINUX_NEEDS_LIBLOAD)),1)
  ifeq ($(LINUX_NEEDS_LIBLOAD),1)
    PLATFORM_SRC += $(PLATFORM_DIR)/libload.c
  endif
  ifeq ($(LINUX_NEEDS_ELFLOAD),1)
    PLATFORM_SRC += $(PLATFORM_DIR)/elfload.c
  endif
  PLATFORM_SRC += $(PLATFORM_DIR)/dynload_hosted.c $(PLATFORM_DIR)/parsers.c \
                  src/freestanding/maps.c
endif
ifeq ($(PLATFORM),windows)
  PLATFORM_SRC += $(PLATFORM_DIR)/image.c \
                  $(PLATFORM_DIR)/ndll.c $(PLATFORM_DIR)/pe_export.c \
                  $(PLATFORM_DIR)/api.c $(PLATFORM_DIR)/crt.c $(PLATFORM_DIR)/crt_format.c \
                  $(PLATFORM_DIR)/bcrypt_shim.c $(PLATFORM_DIR)/syscall.c \
                  $(PLATFORM_DIR)/token.c $(PLATFORM_DIR)/afd.c
endif
ifeq ($(PLATFORM),windows)
ifeq ($(ARCH),amd64)
  WINDOWS_ASM_SRC = $(PLATFORM_DIR)/syscall_amd64.S
endif
endif

# Windows provides raw AFD HTTP and native WinHTTP (HTTP and TLS). libcurl,
# libssl and Tor are POSIX-only.
ifeq ($(PLATFORM),windows)
  ifneq ($(filter $(TRANSPORT),libcurl libssl tor),)
    $(error Windows C agent supports only TRANSPORT=http_raw, mbedtls, or winhttp)
  endif
else
  ifeq ($(TRANSPORT),winhttp)
    $(error TRANSPORT=winhttp is Windows-only)
  endif
endif

EXTRA_SRC =
EXTRA_LIBS =
EXTRA_INCLUDES =
# Vendored mbedTLS is linked when crypto uses it and when HTTP/TLS needs the
# X.509 parser (WinHTTP, the mbedTLS transport) or the TLS client (DoH/mbedtls).
# Archives are ordered TLS -> X.509 -> crypto because the linker scans left to
# right and each layer references the next.
NEEDS_MBEDTLS_TLS =
NEEDS_MBEDTLS_X509 =
ifeq ($(TRANSPORT),mbedtls)
  NEEDS_MBEDTLS_TLS = 1
endif
ifeq ($(TRANSPORT),winhttp)
  NEEDS_MBEDTLS_X509 = 1
endif
ifeq ($(RESOLVER_NEEDS_TLS),1)
  NEEDS_MBEDTLS_TLS = 1
endif
ifeq ($(NEEDS_MBEDTLS_TLS),1)
  NEEDS_MBEDTLS_X509 = 1
endif
NEEDS_MBEDTLS_CRYPTO =
ifeq ($(CRYPTO),mbedtls)
  NEEDS_MBEDTLS_CRYPTO = 1
endif
ifneq ($(filter $(NEEDS_MBEDTLS_TLS) $(NEEDS_MBEDTLS_X509),1),)
  NEEDS_MBEDTLS_CRYPTO = 1
endif
ifeq ($(NEEDS_MBEDTLS_TLS),1)
  EXTRA_LIBS += $(MBEDTLS_SSL_LIB)
endif
ifeq ($(NEEDS_MBEDTLS_X509),1)
  EXTRA_LIBS += $(MBEDTLS_X509_LIB)
endif
ifeq ($(NEEDS_MBEDTLS_CRYPTO),1)
  EXTRA_LIBS += $(MBEDTLS_CRYPTO_LIB)
endif
ifneq ($(filter $(NEEDS_MBEDTLS_TLS) $(NEEDS_MBEDTLS_X509) $(NEEDS_MBEDTLS_CRYPTO),1),)
  EXTRA_INCLUDES += $(MBEDTLS_INC)
endif
ifeq ($(GZIP),miniz)
  EXTRA_SRC += $(MINIZ_SRC)
endif

# Project headers are found with `-iquote` (quote includes only) and are
# addressed as "<name>.h" or "util/<name>.h", so a bare <strings.h> from
# glibc can never be intercepted. Vendor headers keep -I so both "cbor.h" and
# <cbor.h> work.
INCLUDES = -iquote include -iquote src/rvvm -iquote src/transport \
           -iquote src/resolver -iquote vendor/spcdns \
           -Ivendor/tinycbor -Ivendor/miniz -Ivendor/mini-rv32ima \
           $(MINIZ_DEFS) $(EXTRA_INCLUDES)

# Vendored tinycbor (MIT). See vendor/tinycbor/README.md.
TINYCBOR_SRC = vendor/tinycbor/cborencoder.c \
               vendor/tinycbor/cborencoder_close_container_checked.c \
               vendor/tinycbor/cborparser.c \
               vendor/tinycbor/cborparser_dup_string.c \
               vendor/tinycbor/cborerrorstrings.c \
               vendor/tinycbor/cborvalidation.c
# The agent reaches only the core encoder and parser units; omitting the other
# four keeps the binary smaller even before --gc-sections.
TINYCBOR_MIN_SRC = vendor/tinycbor/cborencoder.c vendor/tinycbor/cborparser.c

# Shared protocol/runtime. The OS backends and the platform loader are added by
# PLATFORM_SRC/BOF_SRC below, so this list is identical for every platform.
# Freestanding stager helpers under src/freestanding are never part of the
# hosted agent.
CORE_SRC = src/core/common.c src/core/fs.c src/core/fs_cmds.c src/core/crypto.c \
           src/core/messages.c src/core/agent_info.c src/core/config.c \
           src/core/secureconn.c src/core/session.c src/core/memfile.c \
           src/core/fetch.c src/core/agent_args.c src/core/sysinfo.c \
           $(MODULE_SRC)

PORTABLE_SRC = $(CORE_SRC) $(PLATFORM_SRC) $(BOF_SRC) $(RVVM_SRC) \
               $(RESOLVER_SRC) $(SPCDNS_SRC) \
               $(GZIP_SRC) $(CRYPTO_SRC) $(TRANSPORT_SRC) $(TRANSPORT_SUPPORT_SRC) \
               $(SLEEPMASK_SRC) $(EXTRA_SRC)

BUILD = build

# Shared PE identity writer: a real build epoch, a VERSIONINFO/asInvoker
# manifest resource tree, and a checksum over the final image. The loader
# module links the same source into its pack helper; this host tool applies it
# to the Windows agent artifacts.
PE_IDENTITY_DIR ?= src/pe_identity
ifeq ($(OS),Windows_NT)
PE_IDENTITY ?= $(BUILD)/pe_identity.exe
else
PE_IDENTITY ?= $(BUILD)/pe_identity
endif

.PHONY: all lib agent so dll pico pico-agent pico-transport pico-spoof pico-sleepmask pico-config FORCE test test-mbedtls vendor-mbedtls vendor-mbedtls-x509 vendor-mbedtls-tls fuzz coverage clean win-bof-e2e rvvmrun

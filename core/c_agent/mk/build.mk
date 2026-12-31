all: lib

$(PE_IDENTITY): $(PE_IDENTITY_DIR)/pe_identity.c $(PE_IDENTITY_DIR)/pe_identity.h | $(BUILD)
	$(HOSTCC) -O2 -Wall -I$(PE_IDENTITY_DIR) -DPE_IDENTITY_CLI -o $@ $(PE_IDENTITY_DIR)/pe_identity.c

# ---- vendored mbedTLS ------------------------------------------------------
# The archive lives under $(BUILD), so a Linux and a Windows build never reuse
# each other's objects.
#
# include/mbedtls_agent_config.h disables self-tests for every platform and
# supplies the Windows-only CRT constraints. One function and datum per
# section lets --gc-sections drop anything the agent never reaches.
MBEDTLS_INCLUDE_DIR := $(shell cygpath -m "$(CURDIR)/include" 2>/dev/null || echo "$(CURDIR)/include")
MBEDTLS_USER_CFLAGS = -DMBEDTLS_USER_CONFIG_FILE='\"mbedtls_agent_config.h\"' \
                      -I$(MBEDTLS_INCLUDE_DIR)
MBEDTLS_CC = $(CC) $(HOSTED_TARGET) $(MBEDTLS_USER_CFLAGS) \
             $(if $(filter linux,$(PLATFORM)),-fPIC) \
             -ffunction-sections -fdata-sections

$(MBEDTLS_STAMP): include/mbedtls_agent_config.h $(wildcard $(MBEDTLS_DIR)/library/*.c) | $(BUILD)
	@rm -rf "$(MBEDTLS_LIBDIR)/src" && mkdir -p "$(MBEDTLS_LIBDIR)"
	@cp -R "$(MBEDTLS_DIR)" "$(MBEDTLS_LIBDIR)/src"
	@find "$(MBEDTLS_LIBDIR)/src" -type f \( -name '*.o' -o -name '*.a' \) -delete
	$(MAKE) -C "$(MBEDTLS_LIBDIR)/src/library" CC="$(MBEDTLS_CC)" \
		libmbedcrypto.a libmbedx509.a libmbedtls.a
	cp "$(MBEDTLS_LIBDIR)/src/library/libmbedcrypto.a" "$(MBEDTLS_CRYPTO_LIB)"
	cp "$(MBEDTLS_LIBDIR)/src/library/libmbedx509.a" "$(MBEDTLS_X509_LIB)"
	cp "$(MBEDTLS_LIBDIR)/src/library/libmbedtls.a" "$(MBEDTLS_SSL_LIB)"
	@rm -rf "$(MBEDTLS_LIBDIR)/src"
	@touch "$@"

$(MBEDTLS_CRYPTO_LIB) $(MBEDTLS_X509_LIB) $(MBEDTLS_SSL_LIB): $(MBEDTLS_STAMP)
	@test -f "$@"

vendor-mbedtls: $(MBEDTLS_CRYPTO_LIB)
vendor-mbedtls-x509: $(MBEDTLS_X509_LIB)
vendor-mbedtls-tls: $(MBEDTLS_SSL_LIB)

# ---- hosted static library -------------------------------------------------
lib: $(BUILD)/libagent.a

$(BUILD):
	mkdir -p "$(BUILD)"

$(BUILD)/libagent.a: $(PORTABLE_SRC) $(TINYCBOR_SRC) | $(BUILD)
	@rm -rf $(BUILD)/lib && mkdir -p $(BUILD)/lib
	@set -e; for s in $(PORTABLE_SRC) $(TINYCBOR_SRC); do \
		o=$(BUILD)/lib/$$(echo $$s | sed 's|[:/\\]|_|g; s|\.c$$|.o|'); \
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
AGENT_COMMON_SRC = $(CORE_SRC) $(PLATFORM_SRC) $(BOF_SRC) $(RVVM_SRC) \
                   $(RESOLVER_SRC) $(SPCDNS_SRC)

AGENT_CONFIG_SRC =
ifneq ($(strip $(CONFIG_SRC)),)
  AGENT_CONFIG_SRC = $(CONFIG_SRC)
endif
AGENT_SRC = $(AGENT_COMMON_SRC) \
            $(GZIP_SRC) $(CRYPTO_SRC) $(TRANSPORT_SRC) $(TRANSPORT_SUPPORT_SRC) \
            $(EXTRA_SRC) $(TINYCBOR_MIN_SRC) $(STACKSPOOF_SRC) $(SLEEPMASK_SRC) \
            src/core/agent.c src/core/agent_cmds.c src/core/agent_jobs.c \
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

agent: $(BUILD)/agent

ifeq ($(PLATFORM),windows)
WINDOWS_AGENT_OBJ = $(BUILD)/windows-agent
$(BUILD)/agent: $(AGENT_SRC) $(EXTRA_LIBS) $(PE_IDENTITY) | $(BUILD)
	@rm -rf $(WINDOWS_AGENT_OBJ) && mkdir -p $(WINDOWS_AGENT_OBJ)
	@set -e; for s in $(AGENT_SRC); do \
	  o=$(WINDOWS_AGENT_OBJ)/o_$$(echo $$s | sed 's|[:/\\]|_|g; s|\.c$$|.o|'); \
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
	  o=$(WINDOWS_AGENT_OBJ)/o_$$(echo $$s | sed 's|[:/\\]|_|g; s|\.c$$|.o|'); \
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

else
so: $(BUILD)/agent.so

$(BUILD)/agent.so: $(AGENT_SRC) $(EXTRA_LIBS) | $(BUILD)
	$(CC) $(WARN) $(AGENT_SO_CFLAGS) $(INCLUDES) $(HOSTED_CFLAGS) \
	  $(AGENT_SO_LDFLAGS) $(AGENT_SRC) $(EXTRA_LIBS) -o $@

dll:
	$(error `dll` is a Windows target; use PLATFORM=windows)
endif

clean:
	rm -rf $(BUILD)
	$(MAKE) -C $(MBEDTLS_DIR)/library clean

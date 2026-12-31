# ---- Windows PICO (Crystal Palace) -----------------------------------------
# A Windows PICO builds the agent as relocatable COFF objects and links them
# directly with Crystal Palace instead of building a PE and wrapping it. The
# result is a Crystal Palace PICO container whose entry is go() and which
# crystal_kit's LoadAndRun loader runs in memory.
CRYSTALPALACE_JAR ?= ../modules/Crystal-Kit/crystalpalace/crystalpalace.jar
JAVA ?=
PICO_DIR = $(BUILD)/pico
PICO_MBEDTLS_DIR = $(BUILD)/pico-mbedtls
PICO_MBEDTLS_STAMP = $(PICO_MBEDTLS_DIR)/.built
PICO_UNIQUE = $(BUILD)/coff_unique
PICO_SPEC ?= pico/agent.spec
# Mirror CrystalC2: the agent core is a reusable relinkable COFF, while
# transport, stack spoofing, sleep masking, and the encrypted config are
# link-time inputs. The selected packages are spec fragments loaded with
# `run %transport`, `run %spoof`, and `run %sleepmask`; the top-level spec is
# editable.
PICO_AGENT_SRC = $(CORE_SRC) $(PLATFORM_SRC) $(BOF_SRC) $(RVVM_SRC) \
                 $(RESOLVER_SRC) $(SPCDNS_SRC) \
                 $(GZIP_SRC) $(CRYPTO_SRC) $(EXTRA_SRC) $(TINYCBOR_MIN_SRC) \
                 src/core/agent.c src/core/agent_cmds.c src/core/agent_jobs.c
PICO_TRANSPORT_SRC = $(TRANSPORT_SRC) $(TRANSPORT_SUPPORT_SRC)
PICO_SLEEPMASK_SRC = $(SLEEPMASK_SRC)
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
# Keep agent-core flags independent of SPOOF and SLEEPMASK so agent.pico.o can
# be reused across providers; c2_stackspoof_invoke, c2_win_sleepmask_* and the
# other provider entry points are linked from their package fragments.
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
PICO_AGENT_FLAGS_KEY := $(shell printf '%s' '$(PICO_CFLAGS)|$(filter-out $(TRANSPORT_CFLAG) $(TLS_HTTP_CFLAG),$(HOSTED_CFLAGS))|$(GZIP)|$(CRYPTO)|$(RESOLVER)' | cksum | cut -d' ' -f1)
PICO_TRANSPORT_FLAGS_KEY := $(shell printf '%s' '$(PICO_CFLAGS)|$(HOSTED_CFLAGS)' | cksum | cut -d' ' -f1)
PICO_SPOOF_FLAGS_KEY := $(shell printf '%s' '$(PICO_SMW_CFLAGS)|$(HOSTED_CFLAGS)' | cksum | cut -d' ' -f1)
PICO_SLEEPMASK_FLAGS_KEY := $(shell printf '%s' '$(PICO_CFLAGS)|$(HOSTED_CFLAGS)' | cksum | cut -d' ' -f1)
PICO_AGENT_REL = objects/agent-$(PICO_AGENT_FLAGS_KEY)
PICO_TRANSPORT_REL = objects/transport-$(TRANSPORT)-$(PICO_TRANSPORT_FLAGS_KEY)
PICO_SPOOF_REL = objects/spoof-$(SPOOF)-$(PICO_SPOOF_FLAGS_KEY)
PICO_SLEEPMASK_REL = objects/sleepmask-$(SLEEPMASK)-$(PICO_SLEEPMASK_FLAGS_KEY)
PICO_AGENT_OBJ_DIR = $(PICO_DIR)/$(PICO_AGENT_REL)
PICO_TRANSPORT_OBJ_DIR = $(PICO_DIR)/$(PICO_TRANSPORT_REL)
PICO_SPOOF_OBJ_DIR = $(PICO_DIR)/$(PICO_SPOOF_REL)
PICO_SLEEPMASK_OBJ_DIR = $(PICO_DIR)/$(PICO_SLEEPMASK_REL)
PICO_AGENT_STAMP = $(PICO_AGENT_OBJ_DIR)/.built
PICO_TRANSPORT_STAMP = $(PICO_TRANSPORT_OBJ_DIR)/.built
PICO_SPOOF_STAMP = $(PICO_SPOOF_OBJ_DIR)/.built
PICO_SLEEPMASK_STAMP = $(PICO_SLEEPMASK_OBJ_DIR)/.built
PICO_AGENT_KEYED_COFF = $(PICO_DIR)/agent-$(PICO_AGENT_FLAGS_KEY).pico.o
PICO_AGENT_COFF = $(PICO_DIR)/agent.pico.o
PICO_AGENT_SPEC = $(PICO_DIR)/agent-core.spec
PICO_TRANSPORT_SPEC = $(PICO_DIR)/transport.spec
PICO_SPOOF_SPEC = $(PICO_DIR)/spoof.spec
PICO_SPOOF_SPEC_SRC = $(if $(filter smw,$(SPOOF)),pico/spoof_smw.spec,pico/spoof.spec)
PICO_SLEEPMASK_SPEC = $(PICO_DIR)/sleepmask.spec
PICO_SLEEPMASK_SPEC_SRC = pico/sleepmask.spec
PICO_CONFIG_OBJ = $(PICO_DIR)/config.o
PICO_STAGED_SPEC = $(PICO_DIR)/agent.spec
PICO_MAKEFILES := Makefile mk/config.mk mk/pico.mk

# Crystal Palace resolves `load` paths relative to the spec's directory, so the
# specs are staged in $(PICO_DIR) and receive object paths as %variables.
# Agent, transport, and spoof object names derive deterministically from their
# source lists; only vendored mbedTLS archive members are enumerated after
# unpacking.
pico_empty :=
pico_space := $(pico_empty) $(pico_empty)
pico_comma := ,
pico_list = $(subst $(pico_space),$(pico_comma),$(strip $(1)))
pico_obj_name = $(patsubst %.c,%.o,$(subst /,_,$(patsubst ../%,modules/%,$(1))))
PICO_MBEDTLS_CRYPTO_OBJECTS = $(sort $(patsubst $(BUILD)/%,../%,$(wildcard $(PICO_MBEDTLS_DIR)/crypto/*.o)))
PICO_MBEDTLS_X509_OBJECTS = $(sort $(patsubst $(BUILD)/%,../%,$(wildcard $(PICO_MBEDTLS_DIR)/x509/*.o)))
# The agent's TLS transport supplies its own AFD BIO; mbedtls_net_poll's
# ws2_32 dependency is unused and would become an import in the merged PICO.
PICO_MBEDTLS_TLS_OBJECTS = $(filter-out %/net_sockets.o,$(sort $(patsubst $(BUILD)/%,../%,$(wildcard $(PICO_MBEDTLS_DIR)/tls/*.o))))
PICO_AGENT_OBJECTS = $(sort $(addprefix $(PICO_AGENT_REL)/,$(call pico_obj_name,$(PICO_AGENT_SRC))) \
                            $(if $(WINDOWS_ASM_SRC),$(PICO_AGENT_REL)/syscall_amd64.o))
PICO_AGENT_MERGE_OBJECTS = $(filter-out $(PICO_AGENT_REL)/src_core_agent.o,$(PICO_AGENT_OBJECTS))
PICO_TRANSPORT_NEEDS_TLS =
ifeq ($(TRANSPORT),mbedtls)
PICO_TRANSPORT_NEEDS_TLS = 1
endif
ifeq ($(RESOLVER_NEEDS_TLS),1)
PICO_TRANSPORT_NEEDS_TLS = 1
endif
PICO_TRANSPORT_OBJECTS = $(sort $(addprefix $(PICO_TRANSPORT_REL)/,$(call pico_obj_name,$(PICO_TRANSPORT_SRC))))
PICO_TRANSPORT_MBEDTLS_OBJECTS =
ifeq ($(TRANSPORT),winhttp)
PICO_TRANSPORT_MBEDTLS_OBJECTS += $(PICO_MBEDTLS_X509_OBJECTS)
endif
ifeq ($(PICO_TRANSPORT_NEEDS_TLS),1)
PICO_TRANSPORT_MBEDTLS_OBJECTS += $(PICO_MBEDTLS_TLS_OBJECTS) $(PICO_MBEDTLS_X509_OBJECTS)
endif
PICO_TRANSPORT_OBJECTS += $(sort $(PICO_TRANSPORT_MBEDTLS_OBJECTS))
PICO_SPOOF_OBJECTS = $(sort $(addprefix $(PICO_SPOOF_REL)/,$(call pico_obj_name,$(PICO_SMW_SRC))))
PICO_SLEEPMASK_OBJECTS = $(sort $(addprefix $(PICO_SLEEPMASK_REL)/,$(call pico_obj_name,$(PICO_SLEEPMASK_SRC))))
PICO_TRANSPORT_ARGS = %transport_objects="$(call pico_list,$(PICO_TRANSPORT_OBJECTS))"
PICO_SLEEPMASK_ARGS = %sleepmask_objects="$(call pico_list,$(PICO_SLEEPMASK_OBJECTS))"
ifeq ($(SPOOF),smw)
ifneq ($(words $(PICO_SPOOF_OBJECTS)),3)
$(error SPOOF=smw expects 3 objects for pico/spoof_smw.spec, got $(words $(PICO_SPOOF_OBJECTS)): $(PICO_SPOOF_OBJECTS))
endif
PICO_SPOOF_ARGS = %spoof_obj1="$(word 1,$(PICO_SPOOF_OBJECTS))" \
                  %spoof_obj2="$(word 2,$(PICO_SPOOF_OBJECTS))" \
                  %spoof_obj3="$(word 3,$(PICO_SPOOF_OBJECTS))" \
                  %spoof_bin="$(PICO_SPOOF_REL)/DesyncSpoofer.x64.bin"
else
PICO_SPOOF_ARGS = %spoof_objects="$(call pico_list,$(PICO_SPOOF_OBJECTS))"
endif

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

define PICO_COMPILE_OBJECTS
	@rm -rf "$(1)" && mkdir -p "$(1)"
	@set -e; for s in $(2); do \
	  o="$(1)/$$(echo "$$s" | sed 's|^\.\./|modules/|; s|/|_|g; s|\.c$$||').o"; \
	  $(CC) $(WARN) $(3) $(INCLUDES) $(HOSTED_CFLAGS) -c "$$s" -o "$$o"; \
	  h=$$(printf '%s' "$$s" | cksum | cut -d' ' -f1); \
	  "$(PICO_UNIQUE)" "$$o" "$$o.u" "s$$h"; mv "$$o.u" "$$o"; \
	done
endef

$(PICO_UNIQUE): tools/coff_unique.c tools/coff_unique.h | $(BUILD)
	$(HOSTCC) -O2 -Wall -Wextra -std=c11 -o "$@" "$<"
ifeq ($(PLATFORM),windows)
ifeq ($(ARCH),amd64)
# Build the vendored mbedTLS objects with the PICO flags in a private copy
# under $(PICO_MBEDTLS_DIR) so parallel builds never race on $(MBEDTLS_DIR).
$(PICO_MBEDTLS_STAMP): include/mbedtls_agent_config.h $(wildcard $(MBEDTLS_DIR)/library/*.c) $(PICO_UNIQUE) $(PICO_MAKEFILES) | $(BUILD)
	@rm -rf "$(PICO_MBEDTLS_DIR)" && mkdir -p "$(PICO_MBEDTLS_DIR)/crypto" "$(PICO_MBEDTLS_DIR)/x509" "$(PICO_MBEDTLS_DIR)/tls"
	@cp -R "$(MBEDTLS_DIR)" "$(PICO_MBEDTLS_DIR)/src"
	@cp include/mbedtls_agent_config.h "$(PICO_MBEDTLS_DIR)/src/include/mbedtls_agent_config.h"
	@find "$(PICO_MBEDTLS_DIR)/src" -type f \( -name '*.o' -o -name '*.a' \) -delete
	$(MAKE) -C "$(PICO_MBEDTLS_DIR)/src/library" CC="$(PICO_MBEDTLS_CC)" CFLAGS="$(PICO_BASE_CFLAGS)" \
		libmbedcrypto.a libmbedx509.a libmbedtls.a
	@set -e; \
	(cd "$(PICO_MBEDTLS_DIR)/crypto" && $(AR) x ../src/library/libmbedcrypto.a); \
	(cd "$(PICO_MBEDTLS_DIR)/x509" && $(AR) x ../src/library/libmbedx509.a); \
	(cd "$(PICO_MBEDTLS_DIR)/tls" && $(AR) x ../src/library/libmbedtls.a); \
	rm -rf "$(PICO_MBEDTLS_DIR)/src"
	@set -e; \
	for d in crypto x509 tls; do \
	  for o in "$(PICO_MBEDTLS_DIR)/$$d"/*.o; do \
	    h=$$(printf '%s' "$$o" | cksum | cut -d' ' -f1); \
	    "$(PICO_UNIQUE)" "$$o" "$$o.u" "s$$h"; mv "$$o.u" "$$o"; \
	  done; \
	done
	@touch "$@"

pico-agent: $(PICO_AGENT_COFF)
pico-transport: $(PICO_TRANSPORT_SPEC) $(PICO_TRANSPORT_STAMP) $(PICO_MBEDTLS_STAMP)
pico-spoof: $(PICO_SPOOF_SPEC) $(PICO_SPOOF_STAMP)
pico-sleepmask: $(PICO_SLEEPMASK_SPEC) $(PICO_SLEEPMASK_STAMP)
pico-config: $(PICO_CONFIG_OBJ)
pico: $(BUILD)/agent.pico.bin

$(PICO_DIR):
	mkdir -p "$(PICO_DIR)"

FORCE:

# Reusable relinkable agent COFF: core, platform, gzip, crypto and tinycbor.
# Config, transport, and stack spoofing stay out so payloads can relink the
# same agent object with different specs and link-time inputs.
$(PICO_AGENT_STAMP): $(PICO_AGENT_SRC) $(if $(WINDOWS_ASM_SRC),$(WINDOWS_ASM_SRC)) $(PICO_UNIQUE) $(PICO_MAKEFILES) include/mbedtls_agent_config.h | $(PICO_DIR)
	$(call PICO_COMPILE_OBJECTS,$(PICO_AGENT_OBJ_DIR),$(PICO_AGENT_SRC),$(PICO_CFLAGS))
	@if [ -n "$(WINDOWS_ASM_SRC)" ]; then \
	  $(CC) $(HOSTED_CFLAGS) -c "$(WINDOWS_ASM_SRC)" -o "$(PICO_AGENT_OBJ_DIR)/syscall_amd64.o"; \
	  "$(PICO_UNIQUE)" "$(PICO_AGENT_OBJ_DIR)/syscall_amd64.o" "$(PICO_AGENT_OBJ_DIR)/syscall_amd64.o.u" sasm; \
	  mv "$(PICO_AGENT_OBJ_DIR)/syscall_amd64.o.u" "$(PICO_AGENT_OBJ_DIR)/syscall_amd64.o"; \
	fi
	@touch "$@"

$(PICO_AGENT_SPEC): pico/agent-core.spec | $(PICO_DIR)
	@cmp -s "$<" "$@" || cp "$<" "$@"

$(PICO_AGENT_KEYED_COFF): $(PICO_AGENT_SPEC) $(PICO_AGENT_STAMP) $(PICO_MBEDTLS_STAMP) $(PICO_UNIQUE) $(PICO_MAKEFILES) | $(PICO_DIR)
	@test -f "$(CRYSTALPALACE_JAR)" || { echo "Crystal Palace jar not found: $(CRYSTALPALACE_JAR)" >&2; exit 1; }
	@test -n "$(call pico_list,$(PICO_AGENT_MERGE_OBJECTS))" || { echo "no PICO agent objects to link" >&2; exit 1; }
	@test -n "$(call pico_list,$(PICO_MBEDTLS_CRYPTO_OBJECTS))" || { echo "no PICO mbedTLS crypto objects found in $(PICO_MBEDTLS_DIR)/crypto" >&2; exit 1; }
	@$(PICO_FIND_JAVA); \
	rm -f "$@"; \
	"$$java_bin" -jar "$(CRYSTALPALACE_JAR)" build "$(PICO_AGENT_SPEC)" x64 "$@" \
	  %agent_main="$(PICO_AGENT_REL)/src_core_agent.o" \
	  %agent_objects="$(call pico_list,$(PICO_AGENT_MERGE_OBJECTS))" \
	  %mbedtls_objects="$(call pico_list,$(PICO_MBEDTLS_CRYPTO_OBJECTS))"; status=$$?; \
	if [ $$status -ne 0 ] || [ ! -f "$@" ]; then echo "Crystal Palace build failed for $@" >&2; exit 1; fi

# Stage the active flags-keyed COFF at agent.pico.o so toggling flags (e.g.
# BOF, GZIP) in the same BUILD directory cannot reuse a stale unkeyed COFF.
$(PICO_AGENT_COFF): $(PICO_AGENT_KEYED_COFF) FORCE | $(PICO_DIR)
	@cmp -s "$<" "$@" || { cp "$<" "$@.tmp" && mv "$@.tmp" "$@"; }

$(PICO_TRANSPORT_STAMP): $(PICO_TRANSPORT_SRC) $(PICO_UNIQUE) $(PICO_MAKEFILES) | $(PICO_DIR)
	$(call PICO_COMPILE_OBJECTS,$(PICO_TRANSPORT_OBJ_DIR),$(PICO_TRANSPORT_SRC),$(PICO_CFLAGS))
	@touch "$@"

$(PICO_TRANSPORT_SPEC): pico/transport.spec | $(PICO_DIR)
	@cmp -s "$<" "$@" || cp "$<" "$@"

$(PICO_SPOOF_STAMP): $(PICO_SMW_SRC) $(if $(STACKSPOOF_ASM),$(STACKSPOOF_ASM)) $(PICO_UNIQUE) $(PICO_MAKEFILES) | $(PICO_DIR)
	$(call PICO_COMPILE_OBJECTS,$(PICO_SPOOF_OBJ_DIR),$(PICO_SMW_SRC),$(PICO_SMW_CFLAGS))
	@if [ -n "$(STACKSPOOF_ASM)" ]; then \
	  nasm -f bin "$(STACKSPOOF_ASM)" -o "$(PICO_SPOOF_OBJ_DIR)/DesyncSpoofer.x64.bin"; \
	fi
	@touch "$@"

$(PICO_SPOOF_SPEC): $(PICO_SPOOF_SPEC_SRC) FORCE | $(PICO_DIR)
	@cmp -s "$(PICO_SPOOF_SPEC_SRC)" "$@" || cp "$(PICO_SPOOF_SPEC_SRC)" "$@"

$(PICO_SLEEPMASK_STAMP): $(PICO_SLEEPMASK_SRC) $(PICO_UNIQUE) $(PICO_MAKEFILES) | $(PICO_DIR)
	$(call PICO_COMPILE_OBJECTS,$(PICO_SLEEPMASK_OBJ_DIR),$(PICO_SLEEPMASK_SRC),$(PICO_CFLAGS))
	@touch "$@"

$(PICO_SLEEPMASK_SPEC): $(PICO_SLEEPMASK_SPEC_SRC) FORCE | $(PICO_DIR)
	@cmp -s "$(PICO_SLEEPMASK_SPEC_SRC)" "$@" || cp "$(PICO_SLEEPMASK_SPEC_SRC)" "$@"

$(PICO_CONFIG_OBJ): FORCE $(PICO_UNIQUE) | $(PICO_DIR)
	@cfg="$(strip $(CONFIG_SRC))"; \
	[ -n "$$cfg" ] || cfg="pico/empty_config.c"; \
	$(CC) $(WARN) $(PICO_CFLAGS) $(INCLUDES) $(HOSTED_CFLAGS) -c "$$cfg" -o "$@"
	@"$(PICO_UNIQUE)" "$@" "$@.u" scfg; mv "$@.u" "$@"

$(PICO_STAGED_SPEC): $(PICO_SPEC) FORCE | $(PICO_DIR)
	@test -f "$(PICO_SPEC)" || { echo "PICO spec not found: $(PICO_SPEC)" >&2; exit 1; }
	@cmp -s "$(PICO_SPEC)" "$@" || cp "$(PICO_SPEC)" "$@"

$(BUILD)/agent.pico.bin: $(PICO_STAGED_SPEC) $(PICO_AGENT_COFF) $(PICO_CONFIG_OBJ) $(PICO_TRANSPORT_SPEC) $(PICO_SPOOF_SPEC) $(PICO_SLEEPMASK_SPEC) $(PICO_TRANSPORT_STAMP) $(PICO_SPOOF_STAMP) $(PICO_SLEEPMASK_STAMP) $(PICO_MBEDTLS_STAMP) $(PICO_UNIQUE) | $(BUILD)
	@test -f "$(CRYSTALPALACE_JAR)" || { echo "Crystal Palace jar not found: $(CRYSTALPALACE_JAR)" >&2; exit 1; }
	@test -n "$(call pico_list,$(PICO_TRANSPORT_OBJECTS))" || { echo "no PICO transport objects to link" >&2; exit 1; }
	@if [ "$(TRANSPORT)" = "winhttp" ] || [ "$(PICO_TRANSPORT_NEEDS_TLS)" = "1" ]; then \
	  test -n "$(call pico_list,$(PICO_MBEDTLS_X509_OBJECTS))" || { echo "no PICO mbedTLS x509 objects found in $(PICO_MBEDTLS_DIR)/x509" >&2; exit 1; }; \
	fi
	@if [ "$(PICO_TRANSPORT_NEEDS_TLS)" = "1" ]; then \
	  test -n "$(call pico_list,$(PICO_MBEDTLS_TLS_OBJECTS))" || { echo "no PICO mbedTLS tls objects found in $(PICO_MBEDTLS_DIR)/tls" >&2; exit 1; }; \
	fi
	@test -n "$(call pico_list,$(PICO_SPOOF_OBJECTS))" || { echo "no PICO spoof objects to link" >&2; exit 1; }
	@test -n "$(call pico_list,$(PICO_SLEEPMASK_OBJECTS))" || { echo "no PICO sleep-mask objects to link" >&2; exit 1; }
	@if [ "$(SPOOF)" = "smw" ] && [ ! -f "$(PICO_SPOOF_OBJ_DIR)/DesyncSpoofer.x64.bin" ]; then \
	  echo "missing SilentMoonwalk blob: $(PICO_SPOOF_OBJ_DIR)/DesyncSpoofer.x64.bin" >&2; exit 1; \
	fi
	@$(PICO_FIND_JAVA); \
	rm -f "$@"; \
	"$$java_bin" -jar "$(CRYSTALPALACE_JAR)" build "$(PICO_STAGED_SPEC)" x64 "$@" \
	  %transport="transport.spec" %spoof="spoof.spec" %sleepmask="sleepmask.spec" \
	  $(PICO_TRANSPORT_ARGS) $(PICO_SPOOF_ARGS) $(PICO_SLEEPMASK_ARGS); status=$$?; \
	if [ $$status -ne 0 ] || [ ! -f "$@" ]; then echo "Crystal Palace build failed for $@" >&2; exit 1; fi
else
pico pico-agent pico-transport pico-spoof pico-sleepmask pico-config:
	$(error `pico` targets support only ARCH=amd64, got ARCH=$(ARCH))
endif
else
pico pico-agent pico-transport pico-spoof pico-sleepmask pico-config:
	$(error `pico` targets are Windows-only; use PLATFORM=windows)
endif

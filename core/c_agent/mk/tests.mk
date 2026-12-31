SAN ?= -fsanitize=address,undefined -fno-omit-frame-pointer
# Extra flags for the unit tests, e.g. `make test COV=--coverage SAN=` for
# gcov instrumentation (see the `coverage` target).
COV ?=
TEST_CFLAGS = $(WARN) -O1 -g $(INCLUDES) $(SAN) $(COV) $(DYNLOAD_MODE_CFLAG)

# ---- unit tests ------------------------------------------------------------
# test_dynload needs the real dynamic loader and libc, so it is not linked with
# strings.c (which would override libc's strstr/strcmp). The gzip round-trip
# test only makes sense when a real gzip provider is selected.
ifeq ($(GZIP),miniz)
  GZIP_TEST = $(BUILD)/test_gzip $(BUILD)/test_memfile
  GZIP_FUZZ = $(BUILD)/fuzz_gzip $(BUILD)/fuzz_memfile
endif
ifneq ($(GZIP),none)
  GZIP_TEST += $(BUILD)/test_fetch_empty
endif

# BOF execution test: build the real coffloader_linux loader and the real
# hello_linux BOF from the module tree, then run the BOF through the agent's
# runner. Skipped when the module sources are absent (standalone checkout).
BOF_MODULE_DIR = ../modules/coffloader_linux
BOF_HELLO_DIR = ../modules/hello_linux
XFER_BOF_DIR = ../modules/file_transfer_bof
SOCKS5_BOF_DIR = ../modules/socks5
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
ifneq ($(wildcard $(CIFS_BOF_DIR)/cifs_url.h),)
  CIFS_URL_TEST = $(BUILD)/test_cifs_url
endif
PICO_WRAPPER_DIR = ../modules/Crystal-Kit/wrapper
ifneq ($(wildcard $(PICO_WRAPPER_DIR)/pico_container.c),)
  PICO_CONTAINER_TEST = $(BUILD)/test_pico_container
endif

# RV32 interpreter test: build guest fixtures with the shipped zig, then run
# them through the built-in interpreter core and Linux syscall gate.
# Guest fixtures: RV32 objects compiled from the same sources and linked with
# the guest entry shim into static musl executables.
RVVM_GUEST_SRC = tests/rvvm_guests
RVVM_BOF_CFLAGS = -target riscv32-linux-musl -mcpu=generic_rv32 -O2 -g0 \
                  -fno-pic -mno-relax -msmall-data-limit=0 \
                  -fno-asynchronous-unwind-tables -fno-unwind-tables \
                  -fno-builtin -fno-stack-protector -fno-sanitize=all \
                  -fvisibility=hidden
RVVM_BOF_GUESTS = $(BUILD)/rv_bof_exec $(BUILD)/rv_bof_spam_exec \
                  $(BUILD)/rv_bof_time_exec $(BUILD)/rv_bof_net_exec \
                  $(BUILD)/rv_bof_lock_exec $(BUILD)/rv_bof_iov_exec \
                  $(BUILD)/rv_bof_bounds_exec $(BUILD)/rv_bof_random_exec \
                  $(BUILD)/rv_bof_fs_exec $(BUILD)/rv_bof_list_exec
RVVM_GUEST_DIR = ../internal/cc/modules/rvguest
ifneq ($(wildcard $(RVVM_GUEST_DIR)/main.c),)
  RVVM_TEST = $(BUILD)/test_rvvm
  RVVM_FUZZ = $(BUILD)/fuzz_rvvm
endif
RVVMRUN_CFLAGS = -O0 -g3 -std=c11 -Wall -Wextra -Wno-sign-compare -DRV_TRACE \
                 $(INCLUDES) \
                 -DRV_GUEST_SHIM='"$(abspath $(RVVM_GUEST_DIR))/main.c"' \
                 -DRV_GUEST_LD='"$(abspath $(RVVM_GUEST_DIR))/guest.ld"'

test: $(BUILD)/test_strings $(BUILD)/test_obf $(BUILD)/test_beacon_timing \
      $(BUILD)/test_linux_parsers $(BUILD)/test_linux_threads \
      $(BUILD)/test_linux_sleepmask \
      $(BUILD)/test_rc4 $(BUILD)/test_packer \
      $(BUILD)/test_http_wire \
      $(BUILD)/test_net_parse $(BUILD)/test_dynload $(BUILD)/test_maps \
      $(BUILD)/test_auth $(BUILD)/test_messages \
      $(BUILD)/test_agent_info $(BUILD)/test_config $(BUILD)/test_doh \
      $(BUILD)/test_resolver_cache $(BUILD)/test_doh_live \
      $(BUILD)/test_sysinfo $(BUILD)/test_module $(BUILD)/test_platform \
      $(BUILD)/test_fs_cmds $(BUILD)/test_fs_bof $(BUILD)/test_fs_cat \
      $(BUILD)/test_module_cache \
      $(BUILD)/test_secureconn $(BUILD)/test_identity \
      $(BUILD)/test_stager_iface $(BUILD)/test_crt_format $(BUILD)/test_pe_export \
      $(BUILD)/test_sleepmask_layout \
      $(BUILD)/test_win_bof $(BUILD)/test_coff_unique $(PICO_CONTAINER_TEST) \
      $(CIFS_URL_TEST) \
      $(GZIP_TEST) $(BOF_TEST) $(XFER_BOF_TEST) $(SOCKS5_BOF_TEST) \
      $(RVVM_TEST) $(BUILD)/test_crypto_openssl $(BUILD)/test_crypto_mbedtls \
      $(BUILD)/test_pe_identity $(BUILD)/test_overlay_read
	@set -e; for t in $^; do echo "--- $$t"; ./$$t; done

# Host-built mbedTLS archives for native host unit tests (test_doh_live and
# test_crypto_mbedtls), isolated from cross-target $(MBEDTLS_LIBDIR) so
# `make test` works on any host arch or cross-build setting.
HOST_MBEDTLS_LIBDIR = $(BUILD)/mbedtls/host
HOST_MBEDTLS_STAMP = $(HOST_MBEDTLS_LIBDIR)/.built
HOST_MBEDTLS_CRYPTO_LIB = $(HOST_MBEDTLS_LIBDIR)/libmbedcrypto.a
HOST_MBEDTLS_X509_LIB = $(HOST_MBEDTLS_LIBDIR)/libmbedx509.a
HOST_MBEDTLS_SSL_LIB = $(HOST_MBEDTLS_LIBDIR)/libmbedtls.a
HOST_MBEDTLS_CC = $(HOSTCC) $(MBEDTLS_USER_CFLAGS) -fPIC \
                  -ffunction-sections -fdata-sections

$(HOST_MBEDTLS_STAMP): include/mbedtls_agent_config.h $(wildcard $(MBEDTLS_DIR)/library/*.c) | $(BUILD)
	@rm -rf "$(HOST_MBEDTLS_LIBDIR)/src" && mkdir -p "$(HOST_MBEDTLS_LIBDIR)"
	@cp -R "$(MBEDTLS_DIR)" "$(HOST_MBEDTLS_LIBDIR)/src"
	@find "$(HOST_MBEDTLS_LIBDIR)/src" -type f \( -name '*.o' -o -name '*.a' \) -delete
	$(MAKE) -C "$(HOST_MBEDTLS_LIBDIR)/src/library" CC="$(HOST_MBEDTLS_CC)" \
		libmbedcrypto.a libmbedx509.a libmbedtls.a
	cp "$(HOST_MBEDTLS_LIBDIR)/src/library/libmbedcrypto.a" "$(HOST_MBEDTLS_CRYPTO_LIB)"
	cp "$(HOST_MBEDTLS_LIBDIR)/src/library/libmbedx509.a" "$(HOST_MBEDTLS_X509_LIB)"
	cp "$(HOST_MBEDTLS_LIBDIR)/src/library/libmbedtls.a" "$(HOST_MBEDTLS_SSL_LIB)"
	@rm -rf "$(HOST_MBEDTLS_LIBDIR)/src"
	@touch "$@"

$(HOST_MBEDTLS_CRYPTO_LIB) $(HOST_MBEDTLS_X509_LIB) $(HOST_MBEDTLS_SSL_LIB): $(HOST_MBEDTLS_STAMP)
	@test -f "$@"

# The self-contained backend is only built when mbedTLS is vendored.
test-mbedtls: $(BUILD)/test_crypto_mbedtls $(BUILD)/test_doh_live
	@echo "--- $(BUILD)/test_crypto_mbedtls"; ./$(BUILD)/test_crypto_mbedtls
	@echo "--- $(BUILD)/test_doh_live"; ./$(BUILD)/test_doh_live

$(BUILD)/test_crt_format: tests/test_crt_format.c tests/test.h \
                            src/platform/windows/crt_format.c | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) -Isrc/platform/windows $< \
		src/platform/windows/crt_format.c -o $@

$(BUILD)/test_pe_export: tests/test_pe_export.c tests/test.h \
                         src/platform/windows/pe_export.c | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) -Isrc/platform/windows $< \
		src/platform/windows/pe_export.c -o $@

$(BUILD)/test_pe_identity: tests/test_pe_identity.c tests/test.h \
                           src/pe_identity/pe_identity.c \
                           src/pe_identity/pe_identity.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) -Isrc/pe_identity $< \
		src/pe_identity/pe_identity.c -o $@

$(BUILD)/test_overlay_read: tests/test_overlay_read.c tests/test.h \
                            ../modules/loader_windows/overlay_parse.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) -I../modules/loader_windows $< -o $@
$(BUILD)/test_sleepmask_layout: tests/test_sleepmask_layout.c tests/test.h \
                                src/platform/windows/sleepmask_layout.c \
                                src/platform/windows/sleepmask_layout.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) -Isrc/platform/windows $< \
		src/platform/windows/sleepmask_layout.c -o $@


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

$(BUILD)/test_linux_parsers: tests/test_linux_parsers.c tests/test.h \
                              src/platform/linux/parsers.c | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) $< src/platform/linux/parsers.c -o $@

$(BUILD)/test_linux_threads: tests/test_linux_threads.c tests/test.h \
                              src/platform/linux/thread.c src/platform/linux/os.c \
                              src/platform/linux/parsers.c src/platform/linux/dynload.c \
                              src/platform/linux/dynload_hosted.c | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) $< src/platform/linux/thread.c \
		src/platform/linux/os.c src/platform/linux/parsers.c \
		src/platform/linux/dynload.c src/platform/linux/dynload_hosted.c -o $@

# The provider intentionally encrypts and reprotects the test's own image,
# which a sanitizer runtime's instrumentation/shadow mappings do not allow.
$(BUILD)/test_linux_sleepmask: tests/test_linux_sleepmask.c tests/test.h \
                                src/platform/linux/sleepmask.c \
                                src/platform/linux/thread.c \
                                src/platform/linux/os.c src/platform/linux/parsers.c \
                                src/platform/linux/dynload.c \
                                src/platform/linux/dynload_hosted.c \
                                src/freestanding/maps.c | $(BUILD)
	$(HOSTCC) $(WARN) -O1 -g $(INCLUDES) $(COV) $(DYNLOAD_MODE_CFLAG) \
		$< src/platform/linux/sleepmask.c src/platform/linux/thread.c \
		src/platform/linux/os.c src/platform/linux/parsers.c \
		src/platform/linux/dynload.c src/platform/linux/dynload_hosted.c \
		src/freestanding/maps.c -o $@

$(BUILD)/test_rc4: tests/test_rc4.c src/freestanding/rc4.c tests/test.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) $< src/freestanding/rc4.c -o $@

$(BUILD)/test_http_wire: tests/test_http_wire.c tests/test.h \
                         src/transport/http_wire.h src/transport/http_poll.h \
                         src/transport/transport_http_raw.c | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) -ffunction-sections -fdata-sections $< \
		src/transport/transport_http_raw.c -Wl,--gc-sections -o $@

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
                                  src/platform/linux/os.c src/platform/linux/parsers.c src/platform/linux/libload.c \
                                  src/platform/linux/elfload.c \
                                  src/platform/linux/dynload.c src/platform/linux/dynload_hosted.c | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) tests/test_crypto.c $(CRYPTO_COMMON_SRC) \
		src/crypto/openssl.c src/platform/linux/os.c src/platform/linux/parsers.c src/platform/linux/libload.c \
		src/platform/linux/elfload.c src/platform/linux/dynload.c src/platform/linux/dynload_hosted.c -o $@

$(BUILD)/test_crypto_mbedtls: tests/test_crypto.c tests/test.h \
                                 $(CRYPTO_COMMON_SRC) \
                                 src/crypto/mbedtls.c \
                                 $(HOST_MBEDTLS_CRYPTO_LIB) | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) $(MBEDTLS_INC) tests/test_crypto.c \
		$(CRYPTO_COMMON_SRC) src/crypto/mbedtls.c \
		$(HOST_MBEDTLS_CRYPTO_LIB) -o $@

$(BUILD)/test_auth: tests/test_auth.c $(C2_TEST_SRC) tests/test.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) $< $(C2_TEST_SRC) -o $@

$(BUILD)/test_messages: tests/test_messages.c $(C2_TEST_SRC) tests/test.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) $< $(C2_TEST_SRC) -o $@

$(BUILD)/test_doh: tests/test_doh.c src/resolver/resolver.c \
                   vendor/spcdns/codec.c src/platform/linux/os.c \
                   src/platform/linux/parsers.c src/core/common.c \
                   src/platform/linux/libload.c src/platform/linux/elfload.c \
                   src/platform/linux/dynload.c src/platform/linux/dynload_hosted.c \
                   tests/test.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) tests/test_doh.c src/resolver/resolver.c \
		vendor/spcdns/codec.c src/platform/linux/os.c \
		src/platform/linux/parsers.c src/core/common.c \
		src/platform/linux/libload.c src/platform/linux/elfload.c \
		src/platform/linux/dynload.c src/platform/linux/dynload_hosted.c -o $@

$(BUILD)/test_resolver_cache: tests/test_resolver_cache.c tests/test.h \
                              src/resolver/resolver.c \
                              src/resolver/resolver_doh.c \
                              vendor/spcdns/codec.c | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) tests/test_resolver_cache.c \
		src/resolver/resolver.c src/resolver/resolver_doh.c \
		vendor/spcdns/codec.c -o $@

$(BUILD)/test_doh_live: tests/test_doh_live.c tests/test.h \
                         src/resolver/resolver.c src/resolver/resolver_doh.c \
                         vendor/spcdns/codec.c \
                         src/transport/transport_mbedtls.c \
                         src/transport/transport_http_raw.c \
                         src/platform/linux/os.c src/platform/linux/parsers.c \
                         src/platform/linux/libload.c src/platform/linux/elfload.c \
                         src/platform/linux/dynload.c \
                         src/platform/linux/dynload_hosted.c src/core/common.c \
                         $(HOST_MBEDTLS_SSL_LIB) $(HOST_MBEDTLS_X509_LIB) \
                         $(HOST_MBEDTLS_CRYPTO_LIB) | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) $(MBEDTLS_INC) -DC2_TLS_HTTP_HELPER \
		-DHP_HTTP_RAW_AS_HELPER=1 tests/test_doh_live.c \
		src/resolver/resolver.c src/resolver/resolver_doh.c \
		vendor/spcdns/codec.c src/transport/transport_mbedtls.c \
		src/transport/transport_http_raw.c src/platform/linux/os.c \
		src/platform/linux/parsers.c src/platform/linux/libload.c \
		src/platform/linux/elfload.c src/platform/linux/dynload.c \
		src/platform/linux/dynload_hosted.c src/core/common.c \
		$(HOST_MBEDTLS_SSL_LIB) $(HOST_MBEDTLS_X509_LIB) $(HOST_MBEDTLS_CRYPTO_LIB) -o $@

$(BUILD)/test_agent_info: tests/test_agent_info.c tests/test.h \
                             src/core/agent_info.c src/core/common.c \
                             $(TINYCBOR_SRC) | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) tests/test_agent_info.c src/core/agent_info.c \
		src/core/common.c $(TINYCBOR_SRC) -o $@

$(BUILD)/test_config: tests/test_config.c tests/test.h \
                         src/core/config.c src/core/crypto.c src/core/common.c \
                         src/crypto/openssl.c \
                         src/platform/linux/os.c src/platform/linux/parsers.c src/platform/linux/libload.c \
                         src/platform/linux/elfload.c \
                         src/platform/linux/dynload.c src/platform/linux/dynload_hosted.c \
                         $(TINYCBOR_SRC) | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) tests/test_config.c src/core/config.c \
		src/core/crypto.c src/core/common.c src/crypto/openssl.c \
		src/platform/linux/os.c src/platform/linux/parsers.c src/platform/linux/libload.c \
		src/platform/linux/elfload.c \
		src/platform/linux/dynload.c src/platform/linux/dynload_hosted.c $(TINYCBOR_SRC) -o $@

$(BUILD)/test_sysinfo: tests/test_sysinfo.c tests/test.h src/core/sysinfo.c \
                         src/platform/linux/sysinfo.c src/platform/linux/os.c src/platform/linux/parsers.c \
                         src/platform/linux/libload.c src/platform/linux/elfload.c \
                         src/platform/linux/dynload.c src/platform/linux/dynload_hosted.c \
                         $(C2_TEST_SRC) | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) tests/test_sysinfo.c src/core/sysinfo.c \
		src/platform/linux/sysinfo.c src/platform/linux/os.c src/platform/linux/parsers.c \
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
                              src/platform/linux/sleepmask_none.c tests/test.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) $< src/platform/linux/stager_iface.c \
		src/platform/linux/sleepmask_none.c -o $@

$(BUILD)/platform_fixture.so: tests/platform_fixture.c | $(BUILD)
	$(HOSTCC) -shared -fPIC -O2 -nostdlib -o $@ $<

$(BUILD)/test_fs_cmds: tests/test_fs_cmds.c tests/test.h src/core/fs_cmds.c \
                        src/platform/linux/os.c src/platform/linux/parsers.c src/platform/linux/libload.c \
                        src/platform/linux/elfload.c src/platform/linux/dynload.c \
                        src/platform/linux/dynload_hosted.c src/core/common.c \
                        $(TINYCBOR_SRC) | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) tests/test_fs_cmds.c src/core/fs_cmds.c \
		src/platform/linux/os.c src/platform/linux/parsers.c src/platform/linux/libload.c \
		src/platform/linux/elfload.c src/platform/linux/dynload.c \
		src/platform/linux/dynload_hosted.c src/core/common.c \
		$(TINYCBOR_SRC) -o $@

$(BUILD)/test_fs_bof: tests/test_fs_bof.c tests/test.h ../modules/fs/fs_bof.h \
                      ../modules/fs/mv.c | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) $< -o $@

$(BUILD)/test_fs_cat: tests/test_fs_cat.c tests/test.h ../modules/fs/fs_bof.h \
                      ../modules/fs/cat.c | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) $< -o $@

$(BUILD)/test_fetch_empty: tests/test_fetch_empty.c $(C2_TEST_SRC) \
                           src/core/fetch.c src/core/session.c \
                           src/core/secureconn.c src/core/memfile.c \
                           src/core/fs.c src/platform/linux/os.c \
                           src/platform/linux/parsers.c \
                           $(GZIP_SRC) $(EXTRA_SRC) $(STUB_SRC) tests/test.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) tests/test_fetch_empty.c $(C2_TEST_SRC) \
		src/core/fetch.c src/core/session.c src/core/secureconn.c \
		src/core/memfile.c src/core/fs.c src/platform/linux/os.c \
		src/platform/linux/parsers.c \
		$(GZIP_SRC) $(EXTRA_SRC) $(STUB_SRC) -o $@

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
                          src/platform/linux/os.c src/platform/linux/parsers.c src/platform/linux/libload.c src/platform/linux/image.c \
                          src/platform/linux/thread.c src/platform/linux/elfload.c src/platform/linux/dynload.c \
                          src/platform/linux/dynload_hosted.c \
                          $(BUILD)/platform_fixture.so | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) -DPLATFORM_FIXTURE_PATH='"$(BUILD)/platform_fixture.so"' \
	  tests/test_platform.c src/core/fs.c src/platform/linux/os.c src/platform/linux/parsers.c src/platform/linux/libload.c \
	  src/platform/linux/thread.c src/platform/linux/image.c src/platform/linux/elfload.c \
	  src/platform/linux/dynload.c src/platform/linux/dynload_hosted.c -o $@

$(BUILD)/test_gzip: tests/test_gzip.c $(GZIP_SRC) $(EXTRA_SRC) \
                       src/core/common.c tests/test.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) $< $(GZIP_SRC) $(EXTRA_SRC) src/core/common.c -o $@

$(BUILD)/test_memfile: tests/test_memfile.c src/core/memfile.c $(GZIP_SRC) \
                         $(EXTRA_SRC) src/core/crypto.c src/core/common.c \
                         src/crypto/openssl.c src/platform/linux/os.c src/platform/linux/parsers.c \
                         src/platform/linux/libload.c src/platform/linux/elfload.c \
                         src/platform/linux/dynload.c \
                         src/platform/linux/dynload_hosted.c tests/test.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) $< src/core/memfile.c $(GZIP_SRC) $(EXTRA_SRC) \
		src/core/crypto.c src/core/common.c src/crypto/openssl.c \
		src/platform/linux/os.c src/platform/linux/parsers.c src/platform/linux/libload.c \
		src/platform/linux/elfload.c src/platform/linux/dynload.c \
		src/platform/linux/dynload_hosted.c -o $@

$(BUILD)/coffloader_linux.so: $(BOF_MODULE_DIR)/loader_linux.c \
                                   $(BOF_MODULE_DIR)/beacon_compat.c \
                                   $(BOF_MODULE_DIR)/Makefile | $(BUILD)
	$(MAKE) -C $(BOF_MODULE_DIR) >/dev/null
	cp $(BOF_MODULE_DIR)/coffloader_linux.so $@
	$(MAKE) -C $(BOF_MODULE_DIR) clean >/dev/null

# Guest fixtures: RV32 objects compiled from the same sources and linked with
# the guest entry shim into static musl executables.
$(BUILD)/rv_%.o: $(RVVM_GUEST_SRC)/%.c | $(BUILD)
	$(ZIG) cc $(RVVM_BOF_CFLAGS) -c -o $@ $<

$(BUILD)/rv_%_exec: $(BUILD)/rv_%.o $(RVVM_GUEST_DIR)/main.c \
                    $(RVVM_GUEST_DIR)/guest.ld | $(BUILD)
	$(ZIG) build-exe -target riscv32-linux-musl -mcpu=generic_rv32+a \
	  -static -O ReleaseSmall -fno-entry -fstrip -lc \
	  -T $(RVVM_GUEST_DIR)/guest.ld $(RVVM_GUEST_DIR)/main.c \
	  $< -femit-bin=$@

$(BUILD)/test_rvvm: tests/test_rvvm.c $(RVVM_CORE_SRC) $(RVVM_HDRS) \
                      $(RVVM_BOF_GUESTS) tests/test.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) \
	  -DRVVM_BOF_EXEC_PATH='"$(BUILD)/rv_bof_exec"' \
	  -DRVVM_BOF_SPAM_EXEC_PATH='"$(BUILD)/rv_bof_spam_exec"' \
	  -DRVVM_BOF_TIME_EXEC_PATH='"$(BUILD)/rv_bof_time_exec"' \
	  -DRVVM_BOF_NET_EXEC_PATH='"$(BUILD)/rv_bof_net_exec"' \
	  -DRVVM_BOF_LOCK_EXEC_PATH='"$(BUILD)/rv_bof_lock_exec"' \
	  -DRVVM_BOF_IOV_EXEC_PATH='"$(BUILD)/rv_bof_iov_exec"' \
	  -DRVVM_BOF_BOUNDS_EXEC_PATH='"$(BUILD)/rv_bof_bounds_exec"' \
	  -DRVVM_BOF_RANDOM_EXEC_PATH='"$(BUILD)/rv_bof_random_exec"' \
	  -DRVVM_BOF_FS_EXEC_PATH='"$(BUILD)/rv_bof_fs_exec"' \
	  -DRVVM_BOF_LIST_EXEC_PATH='"$(BUILD)/rv_bof_list_exec"' \
	  tests/test_rvvm.c $(RVVM_CORE_SRC) -o $@

$(BUILD)/rvvmrun: tools/rvvmrun.c $(RVVM_CORE_SRC) $(RVVM_HDRS) | $(BUILD)
	$(HOSTCC) $(RVVMRUN_CFLAGS) tools/rvvmrun.c $(RVVM_CORE_SRC) -o $@

rvvmrun: $(BUILD)/rvvmrun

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
                                 src/core/bof_args.c $(RVVM_CORE_SRC) $(RVVM_API_SRC) $(RVVM_HDRS) \
                                 src/platform/linux/image.c src/platform/linux/dynload.c \
                                 src/platform/linux/elfload.c $(BUILD)/coffloader_linux.so \
                                 $(BUILD)/get_file.o $(BUILD)/get_file.rv tests/test.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) \
	  -DBOF_LOADER_PATH='"$(BUILD)/coffloader_linux.so"' \
	  -DBOF_GET_PATH='"$(BUILD)/get_file.o"' \
	  -DRV_GET_PATH='"$(BUILD)/get_file.rv"' \
	  tests/test_file_transfer_bof.c src/platform/linux/bof.c src/core/bof_args.c src/platform/linux/image.c \
	  $(RVVM_CORE_SRC) $(RVVM_API_SRC) \
	  src/platform/linux/dynload.c src/platform/linux/elfload.c -o $@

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
                          src/platform/linux/image.c $(RVVM_CORE_SRC) $(RVVM_API_SRC) $(RVVM_HDRS) \
                          src/platform/linux/dynload.c src/platform/linux/elfload.c \
                          $(BUILD)/coffloader_linux.so \
                          $(BUILD)/socks5.o $(BUILD)/socks5.rv tests/test.h | $(BUILD)
	$(HOSTCC) $(TEST_CFLAGS) \
	  -DBOF_LOADER_PATH='"$(BUILD)/coffloader_linux.so"' \
	  -DBOF_SOCKS5_PATH='"$(BUILD)/socks5.o"' \
	  -DRV_SOCKS5_PATH='"$(BUILD)/socks5.rv"' \
	  tests/test_socks5_bof.c src/platform/linux/bof.c src/core/bof_args.c src/platform/linux/image.c \
	  $(RVVM_CORE_SRC) $(RVVM_API_SRC) \
	  src/platform/linux/dynload.c src/platform/linux/elfload.c -o $@



# ---- coverage --------------------------------------------------------------
# `make coverage` rebuilds the unit tests with gcov (sanitizers off) and prints
# a per-source line-coverage summary; the annotated <source>.gcov files are left
# for inspection.
coverage:
	./scripts/coverage.sh

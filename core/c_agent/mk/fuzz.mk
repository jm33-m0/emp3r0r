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
      $(BUILD)/fuzz_linux_parsers \
      $(BUILD)/fuzz_module $(BUILD)/fuzz_strings $(BUILD)/fuzz_elfload \
      $(BUILD)/fuzz_doh $(BUILD)/fuzz_http_raw $(BUILD)/fuzz_image $(BUILD)/fuzz_lzss \
      $(BUILD)/fuzz_crt_format $(BUILD)/fuzz_crt_parse $(BUILD)/fuzz_crt_strftime \
      $(BUILD)/fuzz_sleepmask_layout \
      $(BUILD)/fuzz_pe_export $(BUILD)/fuzz_fs_cmds \
      $(BUILD)/fuzz_host_bridge $(BUILD)/fuzz_fs_bof $(BUILD)/fuzz_pico \
      $(BUILD)/fuzz_coff_unique $(BUILD)/fuzz_pe_identity $(BUILD)/fuzz_overlay_read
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

$(BUILD)/fuzz_rvvm: fuzz/fuzz_rvvm.c $(FUZZ_DRIVER) $(RVVM_CORE_SRC) $(RVVM_HDRS) \
                    $(BUILD)/rv_bof_exec fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) \
	  -DRV_MAX_INSNS=100000 \
	  -DRVVM_SEED='"$(BUILD)/rv_bof_exec"' \
	  $< $(FUZZ_DRIVER) $(RVVM_CORE_SRC) -o $@

$(BUILD)/fuzz_dynload: fuzz/fuzz_dynload.c $(FUZZ_DRIVER) src/platform/linux/dynload.c fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) $< $(FUZZ_DRIVER) src/platform/linux/dynload.c -o $@

$(BUILD)/fuzz_maps: fuzz/fuzz_maps.c $(FUZZ_DRIVER) src/platform/linux/dynload.c fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) $< $(FUZZ_DRIVER) src/platform/linux/dynload.c -o $@

$(BUILD)/fuzz_mask_maps: fuzz/fuzz_mask_maps.c $(FUZZ_DRIVER) src/freestanding/maps.c fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) $< $(FUZZ_DRIVER) src/freestanding/maps.c -o $@

$(BUILD)/fuzz_mask_ranges: fuzz/fuzz_mask_ranges.c $(FUZZ_DRIVER) \
                           include/util/mask_ranges.h fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) $< $(FUZZ_DRIVER) -o $@

$(BUILD)/fuzz_linux_parsers: fuzz/fuzz_linux_parsers.c $(FUZZ_DRIVER) \
                              src/platform/linux/parsers.c \
                              fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) $< $(FUZZ_DRIVER) \
		src/platform/linux/parsers.c -o $@

$(BUILD)/fuzz_module: fuzz/fuzz_module.c $(FUZZ_DRIVER) src/core/module.c \
                      src/core/common.c $(TINYCBOR_SRC) fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) $< $(FUZZ_DRIVER) src/core/module.c \
		src/core/common.c $(TINYCBOR_SRC) -o $@

$(BUILD)/fuzz_strings: fuzz/fuzz_strings.c $(FUZZ_DRIVER) src/freestanding/strings.c fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) -fno-builtin $< $(FUZZ_DRIVER) src/freestanding/strings.c -o $@

$(BUILD)/fuzz_doh: fuzz/fuzz_doh.c $(FUZZ_DRIVER) src/resolver/resolver.c \
                  vendor/spcdns/codec.c fuzz/fuzz_resolver_stubs.c \
                  fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) -DC2_RESOLVER_FUZZ $< $(FUZZ_DRIVER) \
		src/resolver/resolver.c vendor/spcdns/codec.c \
		fuzz/fuzz_resolver_stubs.c -o $@

$(BUILD)/fuzz_http_raw: fuzz/fuzz_http_raw.c $(FUZZ_DRIVER) \
                        src/transport/transport_http_raw.c \
                        src/resolver/resolver.c vendor/spcdns/codec.c \
                        fuzz/fuzz_resolver_stubs.c \
                        fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) -DHTTP_RAW_FUZZ -Isrc/transport $< $(FUZZ_DRIVER) \
		src/transport/transport_http_raw.c src/resolver/resolver.c \
		vendor/spcdns/codec.c fuzz/fuzz_resolver_stubs.c -o $@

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

$(BUILD)/fuzz_pe_identity: fuzz/fuzz_pe_identity.c $(FUZZ_DRIVER) \
                           src/pe_identity/pe_identity.c \
                           src/pe_identity/pe_identity.h fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) -Isrc/pe_identity $< $(FUZZ_DRIVER) \
		src/pe_identity/pe_identity.c -o $@

$(BUILD)/fuzz_overlay_read: fuzz/fuzz_overlay_read.c $(FUZZ_DRIVER) \
                            ../modules/loader_windows/overlay_parse.h \
                            fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) -I../modules/loader_windows $< $(FUZZ_DRIVER) -o $@
$(BUILD)/fuzz_sleepmask_layout: fuzz/fuzz_sleepmask_layout.c $(FUZZ_DRIVER) \
                                src/platform/windows/sleepmask_layout.c \
                                src/platform/windows/sleepmask_layout.h \
                                fuzz/fuzz_common.h | $(BUILD)
	$(HOSTCC) $(FUZZ_CFLAGS) -Isrc/platform/windows $< $(FUZZ_DRIVER) \
		src/platform/windows/sleepmask_layout.c -o $@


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

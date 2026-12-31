# ---- Native Windows BOF & PE loader smoke e2e ------------------------------
# Builds win_bof_e2e.exe and win_bof.o for x86_64-windows-gnu and executes
# win_bof_e2e.exe locally on Windows (no SSH guest required). Override
# E2E_SPOOF=none to test without SilentMoonwalk.
WIN_BUILD = $(BUILD)/windows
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

WIN_BOF_E2E_SRC = tests/windows/win_bof_e2e.c \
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
                  src/platform/windows/afd.c \
                  src/platform/windows/sleepmask.c \
                  src/platform/windows/sleepmask_layout.c \
                  src/platform/windows/stager_iface.c \
                  src/platform/windows/thread.c \
                  src/platform/windows/syscall_amd64.S \
                  src/core/bof_args.c src/core/common.c src/core/secureconn.c src/core/fs.c

$(WIN_BUILD)/win_bof_e2e.exe: $(WIN_BOF_E2E_SRC) $(E2E_SPOOF_SRC) \
                                $(E2E_SPOOF_OBJ) | $(BUILD)
	@mkdir -p $(WIN_BUILD)
	$(CC) -target x86_64-windows-gnu -std=c11 -O1 -iquote include -Ivendor/tinycbor -fno-builtin \
	  $(WIN_BOF_E2E_SRC) $(E2E_SPOOF_SRC) $(E2E_SPOOF_OBJ) \
	  $(E2E_STACKSPOOF_CFLAGS) -lws2_32 -o $@

win-bof-e2e: $(WIN_BUILD)/win_bof_e2e.exe $(WIN_BUILD)/win_bof.o
	@test -f ../modules/coffloader/COFFLoader.x64.dll || \
	  (echo "missing ../modules/coffloader/COFFLoader.x64.dll" && exit 1)
	./$(WIN_BUILD)/win_bof_e2e.exe ../modules/coffloader/COFFLoader.x64.dll $(WIN_BUILD)/win_bof.o

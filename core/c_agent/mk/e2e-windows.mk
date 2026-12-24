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
                                src/platform/windows/afd.c \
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
	  src/platform/windows/afd.c src/platform/windows/syscall_amd64.S \
	  src/core/bof_args.c src/core/common.c src/core/secureconn.c src/core/fs.c \
	  $(E2E_SPOOF_SRC) $(E2E_SPOOF_OBJ) $(E2E_STACKSPOOF_CFLAGS) \
	  -lws2_32 -o $@

e2e-windows: $(WIN_BUILD)/win_bof_e2e.exe $(WIN_BUILD)/win_bof.o
	@test -f ../modules/coffloader/COFFLoader.x64.dll || \
	  (echo "missing ../modules/coffloader/COFFLoader.x64.dll" && exit 1)
	$(WINDOWS_SSH) $(WINDOWS_GUEST) 'New-Item -ItemType Directory -Force -Path "$(WINDOWS_STAGE)" | Out-Null'
	$(WINDOWS_SCP) $(WIN_BUILD)/win_bof_e2e.exe $(WIN_BUILD)/win_bof.o \
	  ../modules/coffloader/COFFLoader.x64.dll \
	  $(WINDOWS_GUEST):$(WINDOWS_STAGE)/
	$(WINDOWS_SSH) $(WINDOWS_GUEST) '& "$(WINDOWS_STAGE)/win_bof_e2e.exe" "$(WINDOWS_STAGE)/COFFLoader.x64.dll" "$(WINDOWS_STAGE)/win_bof.o"; exit $$LASTEXITCODE'

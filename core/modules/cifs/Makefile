# cifs BOF collection: upload, download and delete over the SMB redirector.
#
# The Windows objects run in the COFFLoader. The C agent installs the host
# bridge that backs HostReadFile/HostWriteFile for encrypted memfs; a build
# without that bridge still handles disk paths and HTTP sources, and reports a
# clear error for memfs.
BOF_CC = zig cc
WINDOWS_AMD64 ?= x86_64-windows-gnu
WINDOWS_386 ?= x86-windows-gnu
CFLAGS = -O2 -c -fno-stack-protector -fno-sanitize=all \
         -mno-stack-arg-probe -fno-stack-check \
         -fno-asynchronous-unwind-tables -fno-unwind-tables \
         -fvisibility=hidden

COMMANDS = upload download rm
WINDOWS_OBJS = $(foreach c,$(COMMANDS),cifs_$(c)_windows_amd64.o \
                                     cifs_$(c)_windows_386.o)

.DELETE_ON_ERROR:

all: $(WINDOWS_OBJS)

cifs_%_windows_amd64.o: %.c cifs_bof.h cifs_url.h
	$(BOF_CC) -target $(WINDOWS_AMD64) $(CFLAGS) -o $@ $<
	objcopy --strip-debug $@

cifs_%_windows_386.o: %.c cifs_bof.h cifs_url.h
	$(BOF_CC) -target $(WINDOWS_386) $(CFLAGS) -o $@ $<
	objcopy --strip-debug $@

clean:
	rm -f $(WINDOWS_OBJS)

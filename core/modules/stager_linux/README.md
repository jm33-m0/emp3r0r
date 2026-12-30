# `stager_linux`

Local C2 module that builds a freestanding Linux stager for a C agent PIC. Operator flags and examples are in `config.json` (`module_help stager_linux`).

## Source layout

- `stub.c`, `stager_pic.ld`: freestanding PIC entry and linker script.
- `downloader.c`, `transport_{http,tcp,udp,libcurl,libssl}.c`: payload download providers.
- `mask.c`, `mask_xor.c`, `mask*.h`: sleep mask provider.
- `unpack_stub_{rc4,lzss}.c`, `pack_{common,rc4,lzss}.py`, `embed_payload.py`: symmetric packers/unpackers and embed helper.
- `stager_state.c`, `state.h`, `supervise.h`: supervisor state handoff.
- `build.sh`, `Makefile`, `config.json`: build contract and manifest.

## Build contract and tests

- Keep `config.json`, `build.sh`, and `Makefile` defaults in sync (`format`: `raw`, `packed`, `executable`, `so`; `unpacker`: `rc4`/`lzss`; `dynload-mode`: `auto`/`libc_dl`/`public`; `hash-style`; `supervise`).
- Setting `agent-pic` activates embed mode and ignores `payload-*` download options; download mode requires listener options matching `emp3r0r-listener`. `supervise` requires a stager-built agent so identity survives restarts.
- Hosted artifacts strip symbols, comments, notes, and build IDs, keep debug strings and transport names out of release builds, and export only `main` on `.so` builds.
- Run unit and end-to-end tests with `make -C core/modules/stager_linux test`.

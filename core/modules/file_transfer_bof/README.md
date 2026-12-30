# `file_transfer_bof` (`get_file`)

BOF implementation of `get` (agent -> operator) for Linux C agents. Runs in the built-in RV32 interpreter across all Linux architectures by default (pass `--riscv=false` on `BOF=1` agents for native BOF execution; Go and Windows agents use their native `get`).

`get` / `get_file` walks directories (matching `--filter` / `--regex`) and calls the agent's `UploadFile` host bridge to stream gzipped chunks over the registered FTP route starting from any partial resume offset. Operator uploads (`put`) use the agent's native `fetch.c` over one-shot WWW download tokens. See [core/c_agent/README.md](../../c_agent/README.md).

# `file_transfer_bof`

`get_file`, the agent -> operator half of file transfer, as a Linux BOF. The operator `get` command dispatches this module across all Linux C agent architectures (`amd64`, `386`, `arm`, `arm64`, `riscv64`) using the built-in RV32 interpreter; it is also available directly as `get_file`. The agent's host bridge exposes `UploadFile`, which streams a local file (disk or memfs) to the FTP route starting at the resume offset the C2 registered; this object owns the directory walk and passes the offset through.

Operator uploads are not a BOF: `put` is a plain agent command that uses the same www-route download primitive a module payload uses, gated by an operator-issued download token.

Runs in the RV32 interpreter by default on Linux C agents (pass `--riscv=false` on `BOF=1` agents for native BOF execution). See [`docs/file_transfer_bof.md`](../../../docs/file_transfer_bof.md).

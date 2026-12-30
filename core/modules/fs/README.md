# Filesystem BOF Collection (`fs`)

Relocatable BOF collection used by C agents for `ls`, `cat`, `cd`, `pwd`, `rm`, `mkdir`, `cp`, and `mv` (Go agents implement these natively; internal `!ls_dir` and `!stat` remain native on C agents). `ls` embeds TinyCBOR (`tinycbor/`) to emit `[]util.Dentry`; `ls` and `cat` route `memfs:///` paths through `HostListDir`/`ReadFile`.

Linux C agents run all architectures as RV32 guests by default ([docs/rvvm.md](../../../docs/rvvm.md)); Windows C agents run native `amd64`/`386` COFF objects. See [core/c_agent/README.md](../../c_agent/README.md) for host-bridge details.

```sh
make -C core/modules/fs      # Linux, RV32, and Windows objects
make -C core/modules/fs rv   # RV32 objects only
```

The C2 runs `make_all.sh` automatically on first use if objects are missing. To add a command, add its source, list it in `Makefile` `COMMANDS`, add `fs_<cmd>_<platform>` entries to `config.json`, and register it in `fsCommandModules` in `core/internal/cc/modules/fs.go`.

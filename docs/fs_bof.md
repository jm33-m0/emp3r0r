# Filesystem BOFs

The Go agent implements `ls`, `cat`, `cd`, `pwd`, `rm`, `mkdir`, `cp`, `mv` and the internal `!stat` API natively. The C agent runs the same commands through the `fs` BOF collection in `core/modules/fs/`. The C2 chooses the path from the agent's `AgentImpl`; operators use the same console and MCP commands on both.

## Commands

| Command | Module parameter | Output |
| --- | --- | --- |
| `ls` | `--dst` | CBOR `[]util.Dentry`, identical to `util.LsPath` |
| `!ls_dir` | `--dst` | Same CBOR as `ls`, consumed by path completion |
| `cat` | `--dst` | Text, or a hex dump for binary data, capped like `util.DumpFile` |
| `cd` | `--dst` | New absolute working directory |
| `pwd` | none | `current working directory: <path>` |
| `rm` | `--dst` | `Deleted <path>`; directories are removed recursively |
| `mkdir` | `--dst` | `Mkdir <path>`; missing parents are created |
| `cp` | `--src`, `--dst` | `<src> has been copied to <dst>`; directories are copied recursively |
| `mv` | `--src`, `--dst` | `<src> has been moved to <dst>`; copy followed by a recursive delete |
| `!stat` | `--path` | CBOR `util.FileStat` used by the file-transfer path |

`!ls_dir` and `!stat` are internal APIs. The console, MCP tools and path completion reach them through the same BOFs, so no agent-specific branch exists in the UI.

`ls` and `stat` compile the vendored TinyCBOR encoder into their object, so the CBOR is produced inside the BOF and the object stays self-contained. The other commands emit plain text and do not include it.

## Platforms and architectures

Each command builds for Linux `amd64`/`386` (glibc 2.17 ABI) and Windows `amd64`/`386` (COFF). Every Linux object also has an RV32 counterpart; a C agent on any other Linux architecture runs the same source through the `rvvm_linux` interpreter, exactly like the `exec` BOF.

The C2 selects the native object by the agent's `GOARCH`, so a 386 agent never receives an amd64 object. `make_all.sh` builds the whole collection when the C2 first needs it.

## Host primitives and memfs

The BOFs are self-contained and use libc on Linux or Kernel32 on Windows. `cat` also reads through the agent's `ReadFile` host primitive on Linux, so `memfs:///` keys work. Other filesystem operations address the host filesystem; memfs is a flat in-memory cache, not a directory tree.

`stat` reports the `N/A` checksum placeholder. The file-transfer path already accepts an agent that cannot hash a file and verifies the transfer by size.

## Adding a command

Add the source, list it in `COMMANDS` in `Makefile`, and add one Linux and one Windows entry to `config.json`. The module name is `fs_<command>_<platform>`, with `agent_config.files` listing the amd64 and 386 objects. Add the command to `fsCommandModules` in `core/internal/cc/modules/fs.go` so the C2 routes it to the BOF on a C agent.

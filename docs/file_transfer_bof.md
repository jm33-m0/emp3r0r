# File transfer

File transfer has two directions and two entry points:

- `put` (operator -> agent) is a plain agent command, handled by the same fetch
  as a module payload and with no transfer code of its own. The C2 hosts the
  file, registers it for the target agent, and sends
  `put --file <hosted name> --path <dest> --checksum <sha256>`; the agent
  fetches it, streams the body to the destination and verifies the digest before
  committing, writing a `.part` file and renaming it only on success.
- `get` (agent -> operator) is the operator command; it dispatches the `get_file` Linux BOF (`core/modules/file_transfer_bof`). The C2 registers an FTP stream, hands the BOF its token and the resume offset, and the agent streams the file to the operator over the FTP route. `get_file` remains available directly as a module command and runs in the built-in RV32 interpreter by default on Linux C agents.

## Downloads are operator-initiated

An agent can only fetch a file the operator registered for it. The C2 keeps the
registry (`network.WWWDownloads`) keyed by agent, the operator stores the same
entry locally and serves the file, and a registration is bound to one agent:

- a name that was never registered is refused, even if the file exists in the
  operator's www root;
- a registration made for another agent is refused for this one;
- a one-shot registration (a `put` copy) is consumed by the first transfer and
  refused on the next request;
- a module or loader archive stays registered after a transfer, so a retry is
  served without re-registering it.

The agent presents only the registered name (a random token, not the operator's
path) on the www route; the C2 resolves it and routes the request to the operator
that registered it.

## `put`

```text
put --src /tmp/tool.bin --dst /tmp/tool.bin
put --src /tmp/agent.gz --dst memfs:///agent.gz
```

| Option | Meaning                                              |
| ------ | ---------------------------------------------------- |
| `src`  | Local file on the C2 to send.                        |
| `dst`  | `memfs:///key` (encrypted RAM) or a disk path.       |

A disk destination is streamed, so file size is not bounded by agent memory; a
memfs destination is buffered because memfs is memory (64 MiB cap). A disk
destination also writes to the agent's filesystem, which host tooling and
file-integrity monitoring can observe (the console prints an OPSEC warning);
`memfs:///` keeps the file in encrypted RAM instead.

## `get` / `get_file`

`get` is the operator command and `get_file` the module it dispatches. The module
takes:

| Option   | Required | Meaning                                          |
| -------- | -------- | ------------------------------------------------ |
| `path`   | yes      | File or directory on the target.                 |
| `filter` | no       | Regex matched against file names in a directory. |

The operator command spells the filter `--regex` and adds `--recursive`: it lists
the directory through the module, then runs one transfer per listed file.

`get` uses the module on all Linux C agent architectures (`amd64`, `386`, `arm`, `arm64`, `riscv64`) through the built-in RV32 interpreter. Go agents and Windows agents keep using the agent's built-in `get` command, so they are unaffected.

The C2 stats `path`, registers the FTP stream, and passes the token plus the resume offset of any partial download to the guest. The agent streams the file as consecutive gzip members, so neither the guest nor the agent holds it in memory. For a directory the guest prints the matching file paths instead of sending data.

```text
get --path /etc/hosts
get --recursive --regex '\.log$' --path /var/log
get_file --path /etc/hosts
get_file --riscv=false --path /etc/hosts
```

## Prerequisites

- `get` and `get_file` need a Linux C agent built with `RVVM=1` (the default on Linux); no `coffloader_linux` dependency is required. Passing `--riscv=false` opts into native BOF execution on Linux C agents built with `BOF=1`.

## Sleep mask

Both transfer primitives are synchronous on the agent's main thread: `get_file`'s
upload and `put`'s download return before the agent finishes the command, so
neither can overlap the idle sleep. A broken C2 stream aborts the transfer before
the agent reaches its sleep cycle, and there is no background transfer thread for
the sleep path to wait on. See [`socks5_bof.md`](socks5_bof.md) for the one agent
feature that does keep worker threads alive across a sleep.

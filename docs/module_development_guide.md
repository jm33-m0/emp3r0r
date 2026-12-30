# Writing emp3r0r Modules

A module is a directory containing a `config.json` manifest and its sources. At startup the C2 parses every manifest and registers each module as a console command.

- **Agent modules** run in memory on the target. `agent_config.type` is `coff` (Windows COFF/BOF or Linux relocatable object; runs in the RV32 interpreter by default on Linux C agents, see [rvvm.md](rvvm.md)), `starlark` (embedded Starlark script), `dll` (Windows DLL), or `so` (Linux shared-library dependency).
- **Local C2 modules** (`"is_local": true`) run their `build` command on the operator host with no target selected (`loader_windows`, `stager_linux`, `crystal_pack`, `donut`, `malasada`).

## 1. Minimal manifests

### Starlark module

```json
{
  "name": "procinfo",
  "comment": "Display detailed information of a Linux process",
  "help": "Read /proc/<pid>/status on the target.",
  "examples": ["procinfo --pid 1234"],
  "platform": "Linux",
  "parameters": [{"name": "pid", "description": "PID of target process", "default": "", "type": "int"}],
  "agent_config": {"files": ["run.star"], "type": "starlark"}
}
```

```python
def main(*args):
    pid = args[0] if args and args[0] else "self"
    print(read_file("/proc/%s/status" % pid))
    return "OK"
```

### BOF module

```json
{
  "name": "hello_linux",
  "build": "make",
  "comment": "Linux BOF Hello World",
  "help": "Minimal Linux BOF example.",
  "examples": ["hello_linux --who friend"],
  "platform": "Linux",
  "parameters": [{"name": "who", "description": "Who to greet", "default": "World", "type": "cstr"}],
  "agent_config": {"files": ["hello_linux.o"], "type": "coff"},
  "invocation": {"coff_export": "go"}
}
```

`invocation.coff_export` is required for `coff` modules. `agent_config.files` may list per-arch variants (`foo.x64.o`, `foo.x86.o`); the C2 picks the matching architecture automatically.

## 2. Directory layout and discovery

Modules live under `core/modules/` (standalone directory or suite array in one `config.json`). At startup the C2 scans `<EMP_DATA_DIR>/modules` then `<EmpWorkSpace>/modules`; the workspace copy takes precedence and is never overwritten by the read-only installed tree (delete the workspace copy to pick up a new installed version). A file watcher reloads edited manifests live.

Shared headers/sources live in `core/modules/bof_common/` and `core/modules/common/` and are copied into the workspace if absent.

## 3. `config.json` reference

| Field | Required | Meaning |
| :--- | :--- | :--- |
| `name` | yes | Unique console command name. |
| `comment` | recommended | One-line summary for `search` and help. |
| `help` | yes | Full operator-facing description returned verbatim by `module_help` (purpose, prerequisites, side effects, constraints). |
| `examples` | yes | Ready-to-run command examples returned by `module_help`. |
| `opsec` | agent modules | Footprint metadata (`noise`, disk/network/credential flags, privilege, artifacts, reversibility) used by the MCP OPSEC screen. |
| `is_local` | no (`false`) | `true` runs `build` on the C2 without a target. |
| `platform` | agent modules | `Linux`, `Windows`, or `Generic` (enforced for agent modules; informational for local modules). |
| `build` | local modules | Shell command run in the module dir on every invocation with sorted `--name 'value'` flags appended. |
| `dependencies` | no | DLL/SO modules pre-hosted before dispatch. Windows `coff` gets `coffloader` automatically; Linux `coff` uses built-in RV32 on C agents and resolves `coffloader_linux` on demand for Go agents or `--riscv=false`. |
| `riscv_libraries` | no | RV32 static libraries/objects linked into `.rv` guests at C2 build time. |
| `module_files_memfs` | no | `starlark` only: uploads companion `files[1:]` to memfs and exposes paths in `module_files`. |
| `parameters` | no | Flag definitions (every parameter requires `description`; avoid naming a flag `help`). |
| `agent_config` | agent modules | Default payload config: `type` (`coff`, `starlark`, `dll`, `so`), `files` (`files[0]` is Starlark entry), optional `exec` (`"built-in"` for Go builtins). |
| `agent_configs` | no | Per-agent-implementation overrides keyed by `go` or `c` (`type`, `exec`, `files`, optional `coff_export`/`dll_entry`/`dll_file_param`); falls back to `agent_config`. |
| `invocation` | no | `argv` (literal prefix list for Starlark), `coff_export` (required for `coff`, usually `go`), `dll_entry` (default `go`), `dll_file_param` (default `file`). DLL loaders always call export `LoadAndRun`. |

`parameters` fields: `name`, `description` (required), `default`, `type`, `required` (all module types), `choices` and `min`/`max` (`coff`/`dll` only; not enforced for Starlark), `argv_flag` (Starlark only), and `internal` (C2-populated BOF argument with no console flag, e.g. stream tokens).

`module_help` is the authoritative operator usage surface; keep `help`, `examples`, and parameter descriptions complete there rather than duplicating usage in separate markdown files.

## 4. BOF wire format and parameter types

For `coff`/`dll` modules, parameters are packed in declaration order (empty values pack as `0` or `""`):

| Manifest `type` | Wire token | Packed as |
| :--- | :--- | :--- |
| `int`, `int32`, `uint32`, `uint`, `dword`, `port`, `bool` | `i` | 32-bit integer |
| `short`, `int16`, `word` | `s` | 16-bit integer |
| `cstr`, `string`, `str`, `lpstr` | `z` | UTF-8 C string |
| `wstr`, `wstring`, `lpwstr`, `w` | `Z` | UTF-16LE wide string |
| `binary`, `base64` | `b` | Length-prefixed binary blob (base64-decoded when possible) |

Single-letter tokens (`z`, `Z`, `i`, `s`, `b`) are also accepted. Starlark scripts receive all parameters as positional strings in `main(*args)` and perform their own type conversion/validation.

## 5. Building modules and dependency lifetime

- Buildable modules compile on demand in `<EmpWorkSpace>/modules/` (`build` runs every invocation; suites with `make_all.sh` build when declared payloads are missing). Keep outputs next to sources and reference them by relative path in `agent_config.files`.
- Builds run with compiler shims under `<workspace>/.module-toolchain/bin` pointing `gcc`/`clang`/`*-w64-mingw32-*` to the shipped `zig` toolchain (Linux pinned to glibc 2.17; Windows targeting `x86_64-windows-gnu` / `x86-windows-gnu`).
- Always compile BOFs with `-fno-sanitize=all` (otherwise `zig cc` inserts `__ubsan_handle_*` symbols that cannot resolve in memory).
- **Dependency lifetime**: DLL/SO dependencies (`coffloader`, `libbpf`, etc.) are verified against the C2's SHA-256 in memfs, mapped only for the duration of the call via `core/lib/memdeps` (see `core/lib/memdeps/README.md`), and unmapped immediately on return.

## 6. Starlark API reference

Embedded Starlark has no stdlib, `try`/`except`, or `load()`. `main(*args)` receives resolved args (also available in global `argv`; companion memfs paths are in `module_files`). `print()` output and any non-`None` return value go back to the operator.

### Strings, files, network, and streaming

| Functions | Notes |
| :--- | :--- |
| `sprintf`, `hex`, `str_split`, `str_join`, `str_replace`, `str_contains`, `str_trim`, `str_lower`, `str_upper`, `str_startswith`, `str_endswith`, `str_pad`/`pad`, `str_index` | String helpers alongside native `%` and `"".join()`. |
| `read_file(path, default=...)`, `write_file`, `write_bytes`, `list_dir`, `exists`, `mkdir`, `remove`, `read_link(path, default=...)` | `memfs:///`-aware (except `mkdir`); pass `default=` on `read_file`/`read_link` for best-effort reads. |
| `http_get(url)`, `http_post(url, content_type, body)`, `crypto_hash(algo, data)`, `bytes_to_b64`, `b64_to_bytes` | `algo` is `md5`, `sha1`, or `sha256`. |
| `notify(message)` | Stream a message to the operator immediately before the script returns. |
| `agent.sys_info()`, `uptime()`, `user()`, `container()`, `has_root()`, `sign(data)`, `tag()`, `uuid()`, `touch_file(path)`, `fetch_file(file_to_download, peer="", path="", checksum="")` | Also exposed as top-level `agent_<name>()` aliases. |

### Memory, OS interop, in-memory libraries, eBPF, and drivers

| Group | Functions |
| :--- | :--- |
| Memory R/W | `read_u8`/`u16`/`u32`/`u64`/`i32`/`ptr`, `read_wstring`, `read_cstring`/`ansi_string` (`(addr, offset=0)`, return `0`/`""` on fault); `write_byte`/`u8`/`u16`/`u32`/`u64`/`ptr`; unmanaged allocators `utf16_ptr`, `cstring_ptr`, `ansi_ptr`. |
| Windows | `win_call(dll, fn, *args)` -> `{r1, r2, err_code, error}`, `win_alloc`/`win_free`, `win_read_mem`, `current_token()` (close with `CloseHandle`). |
| Linux syscalls & caps | `sys_call(num_or_name, *args)` -> `{r1, r2, errno, error}`, `sys_alloc`/`sys_free`, `sys_read_mem` (also `lin_*`/`linux_*` aliases); `get_caps()`, `has_cap("CAP_...")`. |
| In-memory libs | `mem_load_library(data)`/`mem_load`, `mem_proc_address(mod, name)`, `mem_proc_ordinal(mod, ord)` (Windows), `mem_base_addr`, `mem_free` (auto-freed on script exit; Linux `386`/`amd64`/`arm64` dynamic SO agents only). |
| Linux eBPF (`libbpf`) | `ebpf_progs()`, `ebpf_links()`, `ebpf_maps()`, `ebpf_detach(id)`, `ebpf_map_wipe(id)`, `ebpf_code_offset(path, hex_pattern)`, `ebpf_uprobe_capture(...)`, `ebpf_uprobe_start(...)`, `ebpf_uprobe_stop(id, owner)`, `ebpf_uprobe_sessions()`. Needs `CAP_BPF`/`CAP_SYS_ADMIN`. |
| Windows drivers | `driver_load(path, name)`, `driver_load_bytes(data, name)`, `driver_unload(name)`, `driver_is_loaded(name)`, `driver_is_signed(path)` (signed drivers only). |

## 7. Windows tokens, sessions, and tickets

Windows `starlark`, `coff`, and `dll` modules automatically inherit three per-invocation identity flags (paired with `steal_token --pid <PID>`, `list_tokens`, and `list_sessions`):

- `--token <SID|session>`: run under a cached stolen token or netlogon session.
- `--user <DOMAIN/user>`: create or reuse a disposable netonly logon session (ignored if `--token` is set).
- `--ticket <base64 KRB-CRED>`: import a `.kirbi` ticket into that invocation's logon session only.

Do not add `/ptt` parameters to modules; per-invocation `--user` + `--ticket` avoids mutating the agent's global ticket cache and cleans up after the call.

## 8. Reference modules and troubleshooting

| Module | Demonstrates |
| :--- | :--- |
| `hello_linux` / `procinfo` | Minimal Linux BOF and Starlark modules. |
| `SA/` / `SA_linux/` | Windows Starlark and Linux BOF situational-awareness suites. |
| `fs/` / `file_transfer_bof/` / `socks5/` | C-agent RV32/COFF modules using host-bridge primitives ([fs/README.md](../core/modules/fs/README.md)). |
| `cifs/` / `injection/` | Token/ticket-aware SMB I/O and remote injection. |
| `kkyum/` | Multi-file Starlark module with `module_files_memfs`. |
| `libbpf/` / `ssh_harvest/` | On-demand `libbpf.so` and long-lived eBPF uprobe capture. |
| `loader_windows/` / `stager_linux/` / `donut/` | Local payload/producer modules ([loader_windows](../core/modules/loader_windows/README.md), [stager_linux](../core/modules/stager_linux/README.md), [donut](../core/modules/donut/README.md)). |
| `CS-Situational-Awareness-BOF/` / `C2-Tool-Collection/` / `SQL-BOF/` | Large third-party BOF suites with `make_all.sh`. |

| Symptom | Likely cause |
| :--- | :--- |
| `missing COFF invocation data` | `invocation.coff_export` is missing on a `coff` module. |
| Manifest fails to load | Parameter missing `description`, or invalid/missing `agent_config.type` on a non-local module. |
| `"does not support ..."` | `platform` does not match target OS and is not `Generic`. |
| Linux BOF reports `statically linked` | Native Linux BOF (`--riscv=false`) requires a dynamically linked agent with libc. |
| `unknown arg prefix` / `unsupported COFF wire type` | BOF parameter `type` is not in the §4 table. |
| Starlark receives wrong argument order | `main(*args)` gets `invocation.argv` literals first, then positional string parameters in declaration order. |

# Agent Instructions

## Environment

- On Windows, use WSL. Build and test in the `emp3r0r-builder` container from `Dockerfile`; install podman and build the image if it is missing. Use the container for all work unless you must test a Windows build. Sync files to WSL's native filesystem before testing.
- Mount the tree with a shared SELinux label (`-v /path/to/repo:/work:z`). Without a label a container cannot read a tree that an earlier `:Z` mount relabelled, and zig reports the unreadable source as `CacheCheckFailed` on line 1 of the file.
- The Go module root is `core/`. Read `README.md` and `docs/TESTING.md` before changing code.
- Do not read the whole codebase first. Find the relevant files, start coding, and expand only as needed.
- Do not filter live or long-running command output through `grep`, `head`, or `tail`. Redirect complete stdout and stderr to a log file, then inspect it. Keep stderr and the exit code.
- Do not use `install.py` or `build.py` for tests. They build release tarballs and are slow.
- Never touch `tmux` or try to run emp3r0r operator session.
- An operator MCP is available at `emp3r0r mcp`.

## Build

- Use the pinned zig toolchain for all C builds: `zig cc`, `zig c++`, `zig ar`, and `zig ranlib`. Keep `REQUIRED_ZIG_VERSION` in `core/buildlib/common.py` in sync with `Dockerfile` and `.github/workflows/test.yml`.
- Keep the nasm installed by `core/build.py` available for SilentMoonwalk stubs in `loader_windows` and Crystal-Kit.
- Build agent payloads that link C with zig. `core/build.py` sets `CC="zig cc -target ..."`:
  - Linux cgo stubs (amd64, 386, arm64, riscv64): `*-linux-musl`, static.
  - Linux shared objects: `*-linux-gnu.2.17`; riscv64 uses `*-linux-musl`.
  - Windows shared objects: `*-windows-gnu`.
  - Pure-Go stubs and C2 binaries need no C compiler. The builder image maps mingw-w64 compiler names to zig.
- Build C modules with zig too: Linux stager, `libbpf`, `hello_linux`, and the Windows loader.
- Build freestanding position-independent stages with `-nostdlib` and no libc target.
- Link hosted artifacts (Linux `SO`/`EXE` stagers, the agent `c-shared` object) against glibc dynamically, never statically. Pin the oldest ABI: `*-linux-gnu.2.17` for `__libc_dlopen_mode`, `*-linux-gnu.2.34` for `dlopen`/`dlsym`/`dlclose`. Use the per-arch targets in `core/build.py`.

## Code Style

- Run `gofumpt -w` and `goimports -w` on every changed `.go` file.
- Run `clang-format -i` on every changed C source and header file.
- Build the module and run the affected packages' tests after formatting.
- Reuse code and do not duplicate logic. Hardcoded artifacts (rule/tool/module/platform lists, scoring thresholds, URLs, paths, timeouts, entrypoints, taxonomy maps, or environment-specific strings) are strictly forbidden unless absolutely necessary for protocol invariants or hard safety bounds; drive behavior from manifests, YAML configs, live metadata, or explicit env/CLI overrides.
- Wrap errors with context: `fmt.Errorf("do x: %w", err)`.
- Write comments that explain why, not what.
- Never address the user, answer the prompt, or justify rule compliance in code, comments, or documentation. Do not mention rejected alternatives or absent mechanisms just because a prompt or rule forbade them; describe only what the code actually does.
- Do not add empty tests. Tests must assert real behavior.
- Keep code building on Linux and Windows; operator and C2 code is Linux-only. Put platform code behind `//go:build` tags and provide stubs.

## Architecture and Modularity

- Keep package sizes balanced in shallow (one-level) domain subpackages, targeting roughly 5-25 non-test files per package: split a growing package by cohesive domain before it turns into a monolith, and avoid 1-2 file micro-packages or type-alias forwarding shims across packages. When a package is near the 25-file ceiling, relocate misplaced methods into existing sibling files or fold tiny wrappers before creating new files.
- Keep production file sizes disciplined, targeting roughly 200-800 LOC per first-party file and treating 1,000 LOC as a split threshold. Before adding a new command, tool handler, parser, or subsystem to a file already over ~800 LOC, place the new concern in a cohesive sibling file instead of appending to the monolith.
- Do not artificially split cohesive single-purpose files where one translation unit or script is materially better (such as standalone distributed scripts like `install.py`, tight VM decode loops, uniform syscall or CRT tables, and upstream or vendored sources).
- Split multi-concern C translation units along subsystem boundaries with a private `*_internal.h` header and update the corresponding `Makefile`, `mk/*.mk`, or `build.sh` source list. Move reusable Python tooling out of mega-scripts into a local helper package unless the script must ship standalone.
- Avoid god structs: keep stateful orchestrators small by extracting cohesive sub-structs for distinct concerns (artifacts, verification, debugging, session gates).
- Keep files cohesive: avoid artificial tiny split files (`*_steps.go`, `*_helpers.go`, one-function wrappers) and avoid single files that mix unrelated responsibilities.
- Share setup, validation, and runtime glue across entrypoints (CLI, MCP, library callers) instead of duplicating it per caller.
- Delete dead code, unused wrappers, and superseded tables/commands in the same change rather than leaving compatibility shims behind.

## Concurrency

- Use `sync.Map` for state shared across goroutines, never a plain map.
- Store immutable snapshots in shared maps: copy, modify, publish. Do not mutate a struct through a pointer read from a `sync.Map`.
- Do not reassign a `sync.Map`; clear it with `Delete` or `Clear`.
- Do not hold a lock during network or disk I/O.
- Use `sync.Once` for one-time init and `sync/atomic` for shared counters and flags.
- Run `go test -race` on changed packages.

## Transport Security

- Enforce TOFU.
- Encode all communication with CBOR and encrypt it with the PFS key.
- Use static keys only for the initial check-in, then re-key the session.
- Reject invalid new check-ins before running more work such as CBOR decoding.

## Operator Isolation

- Treat the server as the trust root. Enforce every boundary on the server, never in the operator client. See `docs/SECURITY.md`.
- Derive operator identity from the authenticated WireGuard peer address (`operatorIDFromRemote`). Trust the `operator_session` header only from loopback.
- Call `requireOperatorIdentity` on every operator-facing endpoint and return 401 for unidentified callers.
- Use `acquireAgentLock` for single-owner agent claims. Return 409 for a second claim or a command from a non-owner. Refuse `forget_agent` while another operator owns the agent. Release locks on target switch, disconnect, and idle timeout.
- Keep job ownership immutable with `setJobOwner` (`LoadOrStore`).
- Owner-check SOCKS5 pivots, FTP streams, and WWW relays, and list only the caller's entries. Route agent-initiated work to the agent's owner with `agentLockOwnerSession`; fall back to the sole online operator only in single-operator mode.
- Let only the server change the operator idle timeout in multi-operator mode and refuse operator updates.
- Let `sign_agent` sign only a validated UUID, never arbitrary content.
- Bind SOCKS5 pivots only to loopback or the C2 WireGuard address.
- Bound operator input and maps: request bodies (1 MiB), message-tunnel frames (4 MiB), and per-operator FTP streams and SOCKS5 pivots. Cap and sweep per-agent rate-limiter and replay caches.
- Audit every operator action, including denials, with `auditOperatorAction` in `~/.emp3r0r/operator_audit.log` (0600).

## Agent Identity and tmux

- Derive the operator-facing tag from the verified UUID with `util.GenAgentTag`; overwrite any agent-reported tag.
- Target agents by tag. Show the UUID for reference only. Make `forget_agent <tag>` resolve offline agents, and name the tag in rejection notices.
- Log both identifiers with `util.AgentRef(uuid)`.
- Pass only `util.IsAgentID`-validated identifiers to tmux. Sanitize agent fields before rendering; never send tmux format syntax such as `#{...}` or `#(...)` to a tmux command.

## Logging and I/O

- Use `lib/logging` (`Infof`, `Debugf`, `Warningf`, `Errorf`), never the stdlib `log`.
- Keep release builds free of logging. In C, guard logging with `DEBUG` and minimize string literals.
- Sanitize untrusted text before logging or rendering it.
- Validate lengths, indexes, and types from remote input. Never panic on malformed input and guard before indexing.
- Do not write files with predictable or brand-identifying names. Prefer in-memory storage or `memfs`.
- Use `crypto/rand` or the project's crypto helpers for keys, nonces, and names, never `math/rand`.
- Use `WriteFileAgent` and `memfs` for agent-side file I/O. Do not write files outside `memfs` except its disk spillage. Do not spawn subprocesses on the agent unless explicitly allowed.

## In-Memory Code Loading

- Never use `memfd_create` or `/proc/self/fd/N` plus `dlopen` to load code. A memfd is a named kernel object and a detection signal.
- Map the image anonymously and apply its relocations yourself, as the Go agent does in `lib/memmod` and `lib/memdeps`. In C, use `src/util/elfload.c`.
- Use `dlopen` and `dlsym` only for libraries already present on the host, not for an image held in memory.
- Do not link or load `libdl.so.2` just to use `dlopen`/`dlsym`/`dlclose`. On glibc < 2.34, `libc.so.6` already exports the internal helpers `__libc_dlopen_mode`, `__libc_dlsym`, and `__libc_dlclose`; on glibc >= 2.34, `dlopen`, `dlsym`, and `dlclose` are in `libc.so.6` directly. Resolve them from `libc.so.6` (as `dynload` does) without loading `libdl`.

## Artifact Strings

- Treat every shipped artifact (agent, shellcode, stager, loader, BOF, DLL, and service executable) as inspectable by strings, exports, and symbol tables.
- Do not embed project names, module or tool names, technique names, or author handles. This includes service, mutex, event, pipe, and environment-variable names.
- Do not use a branded fallback name. Derive names from the host binary or module path, build-time input, or `crypto/rand`; fail if none is available.
- Keep exported symbols generic, such as `Run`, or resolve by ordinal.
- Keep project names out of debug-only strings too. Build scripts, module metadata, and C2 log text may describe the module; shipped artifacts must not.

## Compatibility and Legacy Code

- Zero legacy code and zero compatibility debt. Never keep back-compat shims, dual-read/dual-write paths, fallback wrappers, deprecated flags, schema migrations, or historical data backfills.
- Whenever a new feature, schema, API, wire format, or architecture replaces an old one, DELETE the old implementation, tables, columns, wrappers, fallbacks, docs, and obsolete tests in the same change instead of writing compatibility glue that bloats the codebase.
- Build every binary from the same batch. If a wire format, database schema, or contract changes, migrate every producer and consumer in one change and drop the superseded format completely.
- Do not add hardcoded fallbacks or hardcoded lookup tables to paper over old schemas, personal environments, or single-platform assumptions; externalize configurable data and fail explicitly on invalid state.

## memfs

- Use only the `memfs://` scheme, for example `memfs:///test.bin`.
- Treat it as a flat map under `MemFileLock`. Use `memfs:///` as the root and string prefixes as groups.
- Do not create directories; `MkdirAgent` must fail. `ls` lists the root or a key prefix. `rm` deletes a key or prefix and its spill files, never the root.
- Spill over-budget writes as AES-GCM-encrypted `os.CreateTemp(dir, "")` files. Keep disk I/O out of `MemFileLock`.
- Never persist memfs. Advertise keys through mesh gossip for peer pulls.

## Modules

- Read `docs/module_development_guide.md` before adding or changing a module.
- Inspect `core/modules/` for an existing module to extend.
- Use standalone tools such as `core/cmd/bofrunner/` for testing, and add a new tool when needed.

## Documentation

- Do not hard-wrap prose in Markdown. Keep every paragraph, list item, and table row on one line.
- Write only user-facing or developer-facing technical reference. Never put conversational notes, prompt responses, or rule-compliance disclaimers into documentation.
- Put docs where they belong instead of forcing everything into `docs/`. Keep `README.md`, `AGENTS.md`, `CHANGELOG.md`, and `LICENSE` at the repository root, keep top-level operator, protocol, and contributor guides in `docs/`, and keep component or module internals and module-specific usage in that component's or module's own `README.md`.
- Keep user-facing guides in `docs/` concise and usage-focused: prerequisites, commands, options, output, and constraints. Leave implementation internals in code comments or the component's `README.md`.
- Do not duplicate documentation across `docs/`, `README.md`, and component `README.md` files; link to the single source of truth.
- When changing behavior, update or replace the relevant section in place instead of appending more prose onto existing paragraphs, and remove obsolete flags, commands, tables, and images in the same change.
- Keep links relative and valid. Update every reference when moving, renaming, or deleting a doc.
- Do NOT touch `docs/SECURITY.md` or `CHANGELOG.md` unless asked.

## Testing

- Run `go test ./lib/...` plus the packages you changed. The full suite is slower and includes network and integration tests.
- Follow `.github/workflows/test.yml` for CI behavior.
- When fixing a bug, add a regression test that fails before the fix.
- Update tests when behavior changes, add tests for new behavior, and delete obsolete tests whose only purpose is covering removed legacy paths, migrations, backfills, or deprecated wrappers.
- Exercise production code. Do not add dummy cases that only make tests pass.
- Do not commit generated artifacts, compiled binaries, or scratch files.

## Deliverables

- Report what you changed.
- List assumptions and their reasons.
- Prefer small, focused commits with descriptive messages.
- Do not commit unless asked.
- Sign commits. If signing is unavailable, provide the `git` commands for the user to run.

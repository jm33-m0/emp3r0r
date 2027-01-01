# Detection Testing

The detection workflow tests built payloads against a local sandbox and maps detector hits back to the module source. Windows payloads (`loader_windows`) run in [LitterBox](https://github.com/jm33-m0/LitterBox); Linux payloads (`stager_linux`) run in PenguinBox. Everything runs on the operator host and never touches a target.

For the sandbox HTTP contract, `emp3r0r.telemetry/v1` envelope, and 6-tier scoring rules, see [detection_lab.md](detection_lab.md).

## Prerequisites

### Lab endpoints (`labs.json`)

Configure sandbox URLs and optional guest SSH credentials in `<workspace>/detection/labs.json` (`~/.emp3r0r/detection/labs.json` by default). Defaults are `http://127.0.0.1:1337` (Windows) and `http://127.0.0.1:1338` (Linux):

```json
{
  "windows": {
    "url": "http://127.0.0.1:1337",
    "guest_ssh": "litterbox@127.0.0.1:2222",
    "guest_ssh_key": "~/.ssh/litterbox-vm_ed25519"
  },
  "linux": {
    "url": "http://127.0.0.1:1338",
    "guest_ssh": "penguinbox@127.0.0.1:2223",
    "guest_ssh_key": "~/penguinbox/storage/penguinbox/ssh/id_ed25519"
  }
}
```

The console reads `labs.json` on each new loop; restart `emp3r0r mcp` after editing it. `EMP3R0R_DETECTION_LABS` overrides the file path, `EMP3R0R_DETECTION_SANDBOX` is a global URL override, and `--sandbox` overrides the URL for one CLI loop.

### Model credentials (`operator.env`)

`detect_loop` and `detection_feedback analyze=true` read model settings from the environment or `<workspace>/operator.env` (mode `0600`, overridden by `EMP3R0R_OPERATOR_ENV`; existing shell variables always take precedence):

| Variable | Meaning |
| :--- | :--- |
| `EMP3R0R_DETECTION_PROVIDER` | `anthropic` (default), `openai`, or `openai-responses`. |
| `EMP3R0R_DETECTION_MODEL` | Model name (falls back to `ANTHROPIC_MODEL` or `OPENAI_MODEL`). |
| `EMP3R0R_DETECTION_BASE_URL` | Optional custom provider endpoint. |
| `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` | Provider API key. |

## Build-time feedback

Running `loader_windows` or `stager_linux` through MCP attaches a `detection` block with the artifact SHA-256, planned stages, and automatic passive static analysis when the sandbox is reachable. Dynamic and EDR stages detonate the payload and are never started automatically; run them explicitly with `detection_run`.

## MCP tools

| Tool | Purpose |
| :--- | :--- |
| `detection_plan` | Show artifact metadata, sandbox capabilities, stages, and mapped source files. |
| `detection_run` | Upload a built artifact and run selected stages (`static` default; `dynamic` and `edr` require `approve_execution=true` and are mutually exclusive). |
| `detection_feedback` | Return findings mapped to source file/line, pending stages, prior-artifact diff, and optional read-only analyst suggestions (`analyze=true`). |
| `detection_runs` | List recorded runs, newest first, with trace and event counts. |
| `detection_telemetry_import` | Import offline RedEdr, DefenderObserver, Tracee, or Falco telemetry from a file under `<workspace>/detection/` or a configured lab origin. |
| `detection_query` | Run one read-only `SELECT` or `WITH` query against `telemetry.db` (15s timeout, max 500 rows). |
| `detection_loop` | Run the autonomous hardening loop (`approve_execution=true` required). |
| `detection_payloads` | List recorded payloads with per-payload SQLite view names, parents, scores, and verdict counts. |
| `detection_compare` | Diff two payloads' telemetry views. |
| `detection_report` | Return the Markdown report for a loop ID. |

`dynamic` and `edr` cannot run in the same `detection_run` call because each detonates the artifact and the C2 pins the agent identity on first check-in (TOFU). In `detection_loop`, `agent_uuid` must come from `generate`/`generate_c` in the same MCP session, and guest SSH settings can only come from `labs.json` (never tool arguments).

## Autonomous loop (`detect_loop`)

Run `detect_loop` from a connected operator console (live check-in verification uses the console's C2 connection):

```bash
detect_loop --module loader_windows --iterations 3
detect_loop --module stager_linux --sandbox http://127.0.0.1:1338 --cc host.containers.internal
```

- **Windows (`loader_windows`)**: with `--agent-type auto` and no `--shellcode`, builds a Go `windows_dll` wrapped with `crystal_pack` (or `donut` if Crystal Palace is unavailable), or builds a direct C `windows_pico` when using `c_agent`. Pass `--agent-type windows_executable` (uses `donut`), `windows_dll`, or `windows_pico` to override. `--format` selects the loader host container (`exe`, `dll`, or `service`), not the agent format.
- **Linux (`stager_linux`)**: builds a `linux_so` C agent from `c_agent` (default glibc 2.17, `DYNLOAD_MODE=auto`), wraps it with `malasada`, and embeds the PIC in an executable `stager_linux` artifact. `--format` is fixed to `executable` and `--producer` is not selectable.
- **Round workflow**: planner, editor, and optional SSH guest-debugger workers propose isolated source traits in a shadow `go-git` repository under `<workspace>/detection/git/`, build and detonate each trait and pair with fresh per-detonation agent UUIDs, judge candidates over replicates using the [score protocol](detection_lab.md#score-protocol), and merge only winning traits into the champion while restoring live source after each round.
- **Execution verification**: the host latches live C2 check-ins (`verified`, `blocked`, or `offline`). A candidate whose process tree exits before the sandbox execution window ends is downgraded from `verified` to `offline` (or `blocked` when an EDR detection was recorded). Runtime liveness — a successful initial `builtin/pwd` and an in-window reconnect probe — also gates `verified` and `payload_verified`; other probe failures are informational.

### CLI options

| Option | Default | Meaning |
| :--- | :--- | :--- |
| `--module` | inferred | Payload module (`loader_windows` or `stager_linux`). |
| `--module-dir` | installed path | Writable payload module directory. |
| `--agent-source-dir` | platform sibling | Editable agent source tree (`go_agent` or `c_agent`). |
| `--shellcode` | generated | Prebuilt x64 PIC shellcode (`loader_windows`) or C agent PIC (`stager_linux`); skips producer wrapping. |
| `--agent-type` | `auto` | `auto`, `windows_dll`, `windows_executable`, `windows_pico`, or `linux_so`. |
| `--agent-runtime` | `auto` | `auto`, `go`, or `c`. |
| `--agent-resolver` | auto | C agent DNS resolver: empty auto-selects `system` for internal/private/container C2 hosts and `doh` otherwise; `doh` or `system` forces one. |
| `--agent-tags` | derived | Exact Go agent feature tags (empty for slim agent). |
| `--agent-glibc` / `--agent-dynload` / `--agent-libc` | `2.17` / `auto` / `glibc` | Linux C agent ABI and libc settings. |
| `--cc` | runtime C2 | C2 address embedded verbatim into generated agents. |
| `--sandbox` | from `labs.json` | Sandbox URL override for this loop. |
| `--stages` | `static,dynamic` | Stages to run (`static`, `dynamic`, `edr`; `dynamic` and `edr` are mutually exclusive). |
| `--iterations` | `3` | Maximum rounds across all attempts of one logical loop. |
| `--format` / `--inject` / `--process` / `--smw` | `exe` / module default / module default / `on` | Initial `loader_windows` build options (`inject`: `self`, `apc`, `ct`). |
| `--producer` | auto (Windows) | Shellcode producer as `name` or `name=dir` (repeatable on Windows). |
| `--read-root` | default roots | Additional read-only source root (repeatable; `modules`, `common`, and `c_agent/*/util` are always included). |
| `--goal` | empty | High-level objective passed to workers. |
| `--worker-model` | env default | Per-worker model overrides (`planner=...,editor=...,debugger=...`). |
| `--turns` / `--planner-turns` / `--editor-turns` / `--debugger-turns` | `60` / `24` / `60` / `24` | Per-session turn caps. |
| `--planner-timeout` / `--editor-timeout` / `--debugger-timeout` | `10m` / `15m` / `30m` | Per-role decision/checkpoint timeouts. |
| `--planner-read-budget` / `--editor-read-budget` | `12` / `24` | Read-only tool-call caps before forcing action (negative disables). |
| `--debugger-policy` | `candidate` | Guest debugger schedule: `candidate` (after a round with offline candidates), `final` (failed final check only), or `off`. |
| `--sandbox-exec-timeout` | `2m` (max `30m`) | Extended runtime window sent to LitterBox for verified candidates and verified champions. |
| `--timeout` / `--session-timeout` / `--tool-idle-timeout` | `0` / `2h` / `30m` | Loop deadline (`0` = none), single-session cap, and tool-idle cap. |
| `--input-price` / `--output-price` / `--cache-read-price` / `--cache-write-price` | `0` | USD per 1M tokens for heartbeat and final report cost estimates. |
| `--tmux` | `true` | Open a separate tmux window tailing the plain-text loop log. |

### Managing loops

| Command | Purpose |
| :--- | :--- |
| `detect_loop start [options]` | Explicit launch form (`detect_loop [options]` is shorthand). |
| `detect_loop list [--json]` | List running and on-disk loops with status, attempt, resumability, and log path. |
| `detect_loop resume <loop-id>` | Resume a stopped, interrupted, or failed loop from `<workspace>/detection/loops/<id>.json` with its remaining round budget. |
| `detect_loop stop <loop-id>` / `detect_loop stop --all` | Cancel one loop (or all running loops). |
| `detect_loop prompt <loop-id> <instruction...>` | Queue an operator instruction for the next model turn or session start. |
| `detect_loop knowledge-sync` | Sync notebook reference docs into `<workspace>/detection/knowledge.db` for offline `KnowledgeSearch`/`KnowledgeRead`. |
| `detect_loop elastic-rules-sync [--version VER]` | Sync public Elastic SIEM and Endpoint protection rules into `<workspace>/detection/elastic_rules.db` for `edr`-stage lookups. |

Reference cache sync examples (also runnable directly as `emp3r0r knowledge-sync`):

```bash
emp3r0r knowledge-sync --url https://archeotech.r00ted.ch/mcp
emp3r0r knowledge-sync --content
emp3r0r detect_loop elastic-rules-sync
```

### Guest SSH debugging

Enable the guest debugger by setting `guest_ssh` and `guest_ssh_key` in `labs.json` or passing CLI flags (`EMP3R0R_DETECTION_GUEST_SSH` and `EMP3R0R_DETECTION_GUEST_SSH_KEY` also work as CLI fallbacks):

```bash
detect_loop --guest-ssh litterbox@127.0.0.1:2222 --guest-ssh-key ~/.ssh/litterbox-vm_ed25519
```

| Flag | Default | Meaning |
| :--- | :--- | :--- |
| `--guest-ssh` | from `labs.json` | `user@host:port` endpoint (public-key auth only; no implicit host). |
| `--guest-ssh-key` | from `labs.json` | Sandbox-only SSH private key. |
| `--guest-ssh-exclude` | `C:\LitterBox\emp-debug` / `/tmp/emp3r0r-debug` | Guest staging directory (added as a Defender exclusion on Windows). |
| `--guest-ssh-known-hosts` / `--guest-ssh-fingerprint` | `<store>/guest_known_hosts` | TOFU host-key store or pinned `SHA256:...` fingerprint (`--guest-ssh-insecure` disables verification). |
| `--guest-ssh-timeout` | `60s` | Per-command SSH timeout. |

The debugger diagnoses non-executing builds inside the disposable guest and delegates source crash fixes to a restricted editor subagent, verifying the rebuilt binary in the staging directory. Guest-repaired runs never count as clean detection baselines.

### Trust model and isolation

> [!WARNING]
> `detect_loop` executes model-edited source and build scripts (`build.sh`, `Makefile`, `config.json`) with operator privileges. Prompt rules and edit checks are soft guardrails against prompt injection, not a security boundary. Run `detect_loop` only inside a disposable VM or container with no host credentials, no production C2 keys, a sandbox-only guest SSH key, and egress restricted to the model provider and local sandboxes.

## Telemetry database

All runs and loop records are stored in `<workspace>/detection/telemetry.db` (WAL mode, `0600`). Each built artifact also gets a dedicated SQLite view named `payload_<hash>` (listed in `payloads.table_name`).

| Table / View | Contents |
| :--- | :--- |
| `payloads` / `payload_view` | One row per artifact (`payload_key`, `sha256`, `module`, `label`, `table_name`, `parent_id`, latest trace). |
| `traces` | Per-detonation metadata (`platform`, `payload_pid`, `payload_image`, `attribution`, `coverage`, event/finding counts). |
| `events` | Normalized RedEdr, Defender, Tracee, Falco, and analyzer events (`category`, `operation`, `signal`, `payload_role`, raw `attrs` JSON). |
| `findings` | Materialized deterministic findings (`stage`, `tool`, `severity`, `rule`, `indicator`, `detail`, `signal`). |
| `loop_rounds` / `loop_results` | Per-round candidate scores, decisions, final answers, and stored Markdown reports. |
| `loop_edits` / `loop_builds` / `loop_shellcodes` / `loop_workers` | Recorded source diffs, build logs, generated shellcodes, and worker transcripts. |

Useful queries (via `detection_query` or `sqlite3`):

```sql
-- Payloads and their dedicated views
SELECT id, payload_key, table_name, parent_id, score, verdicts FROM payloads ORDER BY id DESC;

-- Event summary for one trace
SELECT category, event, count(*) AS n FROM events WHERE trace_pk = 1 GROUP BY category, event ORDER BY n DESC;

-- Materialized findings for one trace
SELECT severity, stage, tool, rule, indicator FROM findings WHERE trace_pk = 1 ORDER BY severity, rule;

-- ETW-TI memory operations
SELECT operation, pid, target_pid, target_image, count(*), max(size) FROM events WHERE trace_pk = 1 AND category = 'memory' GROUP BY operation, pid, target_pid, target_image;

-- Rounds and decisions for one loop
SELECT round_num, candidate_id, execution, score_model, score, decision FROM loop_rounds WHERE loop_id = 'loop-...' ORDER BY round_num, candidate_id;
```

## Storage

All detection state lives under `<workspace>/detection/` (`0700` directories, `0600` files):

- `labs.json`: lab endpoints and guest SSH settings.
- `telemetry.db`: runs, events, findings, and loop history.
- `knowledge.db` / `elastic_rules.db`: offline reference and Elastic rule caches.
- `loops/<loop-id>.json`: resumable loop manifests.
- `reports/<loop-id>.md` and `<loop-id>-summary.md`: full Markdown reports and executive summaries.
- `git/<loop-id>/`: pure-Go shadow repositories for writable source roots.
- `detect-loop-<timestamp>.log`: plain-text loop logs (colored in the tmux pane; disable with `NO_COLOR=1` or `TERM=dumb`).

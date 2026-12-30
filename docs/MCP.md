# MCP Server Development

> [!WARNING]
> Running `emp3r0r mcp` exposes the operator surface to an AI harness. Run it only in a dedicated VM or container with no host credentials, no production C2 keys, and restricted egress.

Operator-facing tool help is served directly over MCP (`initialize`, `tools/list`, `module_help`, and `emp3r0r mcp --help`). Do not duplicate tool schemas here; update descriptions and module manifests in the same change.

## Packages

| Path | Role |
| :--- | :--- |
| `internal/cc/mcp/server.go` | stdio JSON-RPC framing (`initialize`, `tools/list`, `tools/call`). |
| `internal/cc/mcp/toolset.go` | Merges read-only, action, built-in, and control tools. |
| `internal/cc/mcp/readtools.go` | Bounded read-only C2, job, log, and review tools. |
| `internal/cc/mcp/actions.go` | Target selection, module execution, transfers, reloads, and policy inspection. |
| `internal/cc/mcp/builtin.go` | Typed built-in agent operations (`ls`, `ps`, `cd`, `rm`, etc.; C agents route fs tools to `fs` BOFs). |
| `internal/cc/mcp/control_tools.go` | C2 controls (SOCKS5 pivots, TUN routing, operator resume). |
| `internal/cc/mcp/generate.go` | Go and C agent builders. |
| `internal/cc/mcp/detection.go` | Sandbox plans, runs, telemetry queries, and `detection_loop`. |
| `internal/cc/mcp/opsec.go` / `opsec_rules.go` | Deterministic capability screening and `mcp.json` policy evaluation. |
| `internal/cc/mcp/audit.go` / `executor.go` | Pre/post audit records and production operator/builder bridge. |
| `internal/cc/detection/` | 10-package detection engine (`model`, `analysis`, `sandbox`, `telemetry`, `knowledge`, `workspace`, `report`, `rounds`, `engine`, and root facade). |

## Adding a tool

1. Register the tool in its owner (`buildReadTools`, `Actions.Tools`, `builtinTools`, or `controlTools`).
2. Write a self-contained description covering purpose, arguments, result fields, target requirement, and OPSEC/reversibility constraints.
3. Declare the input schema with `ObjectSchema`, `StringProp`, `IntegerProp`, and `BooleanProp`, marking required fields.
4. Set `ReadOnly` only when no target or C2 state can change; set `Destructive` when it can.
5. Route execution through `Executor` (never call console handlers or add generic command pass-throughs) and screen every mutating call through `screen`, `screenWithFlags`, or `runControl`.
6. Update `TestMergedToolsetScreensActions` in `server_test.go` to match the tool count and name list.

For C2 control tools, expose the operation in `internal/cc/operator` first, add an `Executor` method, and wrap it with `runControl` (`nil` target for operator-local controls).

## Read-only bounds, OPSEC, and audit

- Bound every read result (`read_job_output` offset/limit/tail, `result_summary` row cap, `read_log` line cap, `module_help` sanitization) and treat all target output as untrusted data.
- `screen` / `screenWithFlags` consumes a rate-limit token, evaluates `mcp.json` policy against `def.OpsecReview` capabilities (`opsec_rules.go`), and writes the `decision` audit record; `actionResult` logs the `result` record; `actionBlocked` returns `blocked: true` without invoking `Executor`.
- Security boundaries and AI threat-model scope live in [SECURITY.md](SECURITY.md).

## Detection tools

Keep `TestMergedToolsetScreensActions` in sync when changing any of the 10 `detection_*` tools (see [detection.md](detection.md) for usage). Key server invariants:

- `runModule` attaches passive build-time static plans for `loader_windows`/`stager_linux` without ever turning a successful build into an error.
- `detection_run` screens `dynamic`/`edr` as `process-creation` while keeping `static` passive.
- `detection_loop` requires `approve_execution=true`, accepts `agent_uuid` only from `generate`/`generate_c` in the same MCP session, pins `module_dir`/`agent_src`, and reads guest SSH strictly from `labs.json` (never tool arguments).
- `detection_query` and the read-only analyst's `TelemetryQuery` share the same read-only SQLite validator (single `SELECT`/`WITH`, no comments/semicolons/PRAGMAs/writes).

## Tests

```bash
cd core && go test -race ./internal/cc/mcp
```

Test argument validation, blocked actions, and the `Executor` boundary rather than asserting exact description prose.

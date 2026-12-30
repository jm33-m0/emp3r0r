# Detection testing

The detection loop tests a built payload against a local sandbox and maps every
detector hit back to the module source that produced it. Windows payloads run in
[LitterBox](https://github.com/BlackSnufkin/LitterBox); Linux payloads run in
PenguinBox, a LitterBox-compatible Linux VM that exposes Tracee and Falco
telemetry. The plan and run tools cover `loader_windows` and `stager_linux`
artifacts, and the autonomous loop builds both. The tests run on the operator
host and never detonate on a target.

The lab API, the sensor-neutral `emp3r0r.telemetry/v1` envelope, and the standardized score protocol (`score_model`, finding weights, tier transitions, and coverage parity) are specified in [detection_lab.md](detection_lab.md). The protocol also defines severity normalization, coverage gaps, rule-inventory behavior, and the separation between named rule alerts and raw-sensor findings. The loop treats `/health` and `/api/rules` as authoritative and classifies events from their native event type; it does not assume a fixed rule set or a fixed rule name.

## Prerequisites

- Both lab endpoints live in one operator file,
  `<workspace>/detection/labs.json` (`~/.emp3r0r/detection/labs.json` by
  default). The Windows lab defaults to `http://127.0.0.1:1337` and the Linux
  lab to `http://127.0.0.1:1338`; each entry can override its URL and guest
  SSH settings:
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
  The MCP server reads it at startup and the console reads it for each new loop; restart the MCP server after editing it.
  `EMP3R0R_DETECTION_LABS` overrides the path and
  `EMP3R0R_DETECTION_SANDBOX` remains a legacy global URL override.
- A Linux lab needs the PenguinBox API, normally through its SSH tunnel. It
  reports Tracee and Falco under dynamic scanners and has no EDR profiles.
- The sandbox reports its scanners and EDR profiles through `/health`; a
  scanner that is missing or disabled is omitted from the plan.

## Build-time behavior

A successful `run_module loader_windows` or `run_module stager_linux` returns a
`detection` block next to the build log:

- the artifact path, size, and SHA-256;
- the plan and every stage;
- the passive static run, if the sandbox is reachable;
- `run_id`, risk score, finding count, and source-edit pointers.

Passive static analysis runs automatically. Dynamic and EDR stages detonate the
payload, so they are planned but never started by a build. If the sandbox is
unreachable, the block says `sandbox-unavailable` and carries the plan;
`detection_plan` rebuilds it once the sandbox is reachable.

## MCP tools

| Tool                         | Purpose                                                                                                     |
| ---------------------------- | ----------------------------------------------------------------------------------------------------------- |
| `detection_plan`             | Show the artifact, sandbox capabilities, stages, approvals, and source files a run can map to.              |
| `detection_run`              | Upload the artifact and run selected stages: `static`, `dynamic`, `edr`. Default `static`.                  |
| `detection_feedback`         | Return score, findings, source locations, pending stages, prior-run comparison, and optional analyst edits. |
| `detection_runs`             | List recorded runs, newest first, with telemetry trace and event counts.                                    |
| `detection_telemetry_import` | Import RedEdr or DefenderObserver telemetry from a file under the detection store or a configured sandbox origin.             |
| `detection_query`            | Run one read-only SELECT over the telemetry database (500 rows maximum).                                    |
| `detection_loop`             | Run the autonomous Norma loop with planner, editor, and debugger workers: build, detonate, edit source, rebuild, compare. Needs approval. |
| `detection_payloads`         | List payloads with their per-payload SQLite view, parent, score, and verdict count.                         |
| `detection_compare`          | Diff two payloads' telemetry views to show what an edit changed.                                            |
| `detection_report`           | Return the Markdown final report for one loop: high/static finding counts, a finding-to-change map with the first cycle and edit where each baseline finding stopped appearing, per-role token usage and estimated cost, and the detailed edit log. |

Only artifacts recorded from a build of the named module can be uploaded.
Pass `artifact` to select an older build; omit it to use the newest.

`dynamic` and `edr` require `approve_execution=true`. Without it the stage is
skipped and reported as pending. The two stages are mutually exclusive: each detonates the artifact, and the C2 pins the artifact's agent identity to the first key it sees, so a run that selected both is rejected before the upload. `edr_profile` narrows the run to one profile;
omit it to run every configured profile. The autonomous loop composes its prompts, execution gate, and finding priority from the selected stages: without `edr` it omits the endpoint score, blocked state, and EDR policy; with `edr` plus `static`, the EDR verdict outranks static hygiene. Each worker brief starts with one Objective derived from the last cycle: restore execution, remove the active detection (EDR, Defender, ETW-TI, or a dynamic analyzer), or reduce static findings after a clean result. A detection objective is exclusive while it remains.

## Feedback

Feedback maps each indicator to a module file, line, and column:

- YARA matches identify the rule and the matched bytes;
- string, network, path, registry, and function indicators come from the static
  analyzers;
- dynamic scanner and EDR alert text is mapped by API and technique names.

A detection with no literal source match is reported as such; it can come from
a dependency, a toolchain default, or generated build data. Pending stages make
the feedback partial and are listed explicitly.

Edit the workspace module copy, rebuild with `run_module`, then run
`detection_run` on the new artifact. `detection_feedback` reports the previous
artifact of the same module, the score delta, resolved indicators, and new
indicators. Keep the module contract described in
`docs/module_development_guide.md`.

## Autonomous loop

`detect_loop` in the console starts the loop. `--module` selects the payload:
`loader_windows` (default) or `stager_linux`. The platform is derived from the
module; `--module-dir` defaults to the installed module path.

For `loader_windows` the loop builds a real Windows agent artifact and, when `--shellcode` is omitted, wraps it with one of the installed producer modules. With `--agent-type auto`, a Go agent is built as a `windows_dll` and wrapped with `crystal_pack` (Crystal Palace PICO) when that module can link on this host, otherwise with `donut` (which also accepts a DLL). A C agent builds a self-contained Crystal Palace PICO directly (`windows_pico`) when no `--producer` or `--shellcode` pins the pipeline: the artifact is already position-independent shellcode, so no producer runs. Pass `--agent-type windows_executable` to build an EXE; `crystal_pack` accepts only a DLL, so an EXE is wrapped with `donut`. Pass `--agent-type windows_dll` (or `--producer`) to force the DLL and producer pipeline for a C agent. An operator-supplied `--shellcode` also needs no producer. `--format` selects the loader's host container (`exe`, `dll`, or `service`), not the agent format. Agent generation and single-UUID verification use the console's existing C2 connection.

For `stager_linux` the loop builds a fresh C agent shared object from the
editable `c_agent` tree (default: the sibling `core/c_agent`), wraps it with the
editable malasada producer, and embeds the PIC in an executable `stager_linux`
build. The default C agent build uses glibc 2.17 and `DYNLOAD_MODE=auto`, so the
same artifact loads `libcrypto`/`libcurl` on older and current glibc hosts. Both the C agent and malasada are writable source roots, so agent and
wrapper edits are part of the payload under test. `--agent-type` is always
`linux_so`; the host fixes `format=executable`, and raw, packed, shared-object,
`inject`, `smw`, and the Windows-specific guest-defense paths do not apply. The operator
kit ships the pinned Go toolchain under `lib/emp3r0r/go` and the editable Go
agent source under `lib/emp3r0r/go_agent` with its `build.py`, so malasada
rebuilds and Windows Go agents are generated on demand. The workspace mirrors
`go_agent` next to `c_agent`, making the Go source a writable loop root. The sandbox executes
the ELF in a PenguinBox guest, and the loop imports Tracee syscall/LSM events and
Falco alerts. The tests run on the operator host and never touch a target.

`--sandbox-exec-timeout` sets the extended sample runtime window sent to LitterBox for verified candidates and already-verified champion baselines (default 2m, maximum 30m). Unverified screening runs and static uploads omit `exec_timeout` so LitterBox uses its own defaults, and runtime validation is held off until a candidate checks in online and promotes to the extended window.

`--agent-resolver` selects the C agent DNS resolver: leaving it empty auto-selects `system` (OS resolver) when the C2 address is an internal, container, private, loopback, link-local, CGNAT, or single-label host and `doh` otherwise, while `doh` or `system` forces that provider.

The loop then runs:

1. build the selected module from `--module-dir` as an executable payload;
2. detonate it in the selected sandbox and import every saved result. Windows
   imports RedEdr, Moneta, pe-sieve, HollowsHunter, HSB, Patriot, Blender, YARA,
   CheckPlz, HolyGrail, and every EDR profile. Linux imports Tracee events,
   Falco alerts, ELF findings, and YARA matches;
3. run three Norma workers over SQLite and the module source: a planner that
   chooses one hypothesis, an editor that applies the source/producer edits and
   detonates one cycle, and a debugger that inspects the sandbox guest when the
   payload did not execute; by default the debugger runs once at the final stop
   (`--debugger-policy final`), and `--debugger-policy candidate` also debugs
   the first candidates of a round that never checked in;
4. after the model loop finishes, verify the last generated agent UUID exactly once. The host polls the C2, treats a live check-in as proof that the payload reached the agent runtime, and runs the informational runtime validation suite against that payload (built-in filesystem and process commands, file I/O, modules, and a reconnect check after the beacon idle window). Runtime validation is strictly informational and non-gating: candidate and final verification depend only on live C2 check-in, and partial probe failures (such as `reconnect/pwd` timing out when the sandbox execution window ends) are recorded in round views and reports without rejecting candidates or failing `payload_verified`. Binary job responses such as `ls` and `ps` are read from the operator's raw job-result cache because the persisted server copy is sanitized for display. If the payload never comes online, the loop restarts with a fresh agent and shellcode, up to three attempts. A restart keeps the same logical loop and total `--iterations` budget; the new attempt's prompt carries the prior attempts' last eight cycles, final answer and residuals, pending source edits, last executing payload, and source-tree hash;
5. for every dynamic detonation, use a fresh agent UUID and payload. The C2
   pins the first key for each UUID (TOFU), so reusing a UUID is rejected as
   key rotation. This is also why the `dynamic` and `edr` stages are exclusive:
   one artifact can be detonated only once, under one identity. The host enforces the rotation: before every candidate build
   it builds a new agent, wraps it with the active producer, forgets the
   previous UUID, and deletes the superseded agent executable and shellcode.
   A loop without an agent builder refuses a second detonation instead of
   reusing the identity. The model may still call `BuildBeacon` and then
   `BuildShellcode` to choose the agent type, wrapper, or options explicitly.
   Producer build options, including Crystal Palace `link_options`, persist for the active producer and are reused when the host rotates the agent.
   `CleanupAgent` is the explicit cleanup tool. Loop logs, reports, the
   telemetry database, and the knowledge cache are kept;
6. scope every C2 tool to the loop's own agent. `AgentStatus` checks only the expected UUID, `CleanupAgent` forgets only that UUID, and the model-facing `RunModule` tool runs only the `whoami` verification BOF with no options as a diagnostic, not as a health signal. The host's fixed runtime validation probes run only against that UUID through scoped verify operations. Denials and dispatches are written to the operator audit log;
7. after every dynamic cycle, check the cycle's generated agent with
   `AgentStatus` and record `execution=verified|offline|blocked|unverified`, the online
   flag, and the trace's network-event count in `loop_cycles` and the cycle
   summary. The host polls the C2 while the payload runs and latches the first
   check-in, so a beacon that checks in and exits before the post-run poll is
   still `verified`. An EDR profile that reports `blocked_by_av`, `exec_status=virus`, or a high/critical malware-prevention alert with no check-in sets `execution=blocked` immediately: the payload was stopped or flagged before it could check in, so the run is a detection result, not an execution failure. Its findings stand. `exec_status=killed_by_edr` is ignored as an EDR verdict because LitterBox emits it for ordinary crashes; a run without `blocked_by_av`, `exec_status=virus`, or a high/critical malware-prevention alert stays offline and the debugger inspects the crash. The measured score decides the round for every measured execution (verified, blocked, or static): a candidate below the champion minus the measured band is progress, one above the champion plus the band is a regression, and one inside the band is neutral, even when a static finding remains. A fresh detection high rejects regardless of score. Scores from different models are never averaged: a candidate's replicates contribute to the gate only under the most conservative score model present, and samples from another model count as no-score. An endpoint classifier score is a 0–1 probability (selected only when meeting its threshold); `findings/detection` (real-world EDR/AV/Defender/CheckPlz/dynamic YARA/RedEdr/Falco/Tracee), `findings/hygiene` (static YARA + PE/ELF hygiene), `findings/memory` (deep memory scanners: Moneta/PE-Sieve/Patriot/HSB, scored separately so they never inflate real-world detection), and `findings/low` (residual low-only noise) are normalized 0–1 finding confidences derived from severity-anchored per-analyzer buckets combined via Noisy-OR (minimum band `0.05`, tapering smoothly to `0.02` near `1.0` to match endpoint ML models), and remain separate score models never compared numerically across tiers. A check-in is not a verdict by itself: it proves the payload reached the agent runtime but not that it evaded detection, because the process can still be stopped or flagged afterwards. An offline or unverified build is not a comparable detection measurement; it is rejected and does not become the champion's score reference. The host
   restores the live source from the champion after every round. `--debugger-policy final` (the default) runs one pass for a failed final payload
   verification; `candidate` runs one pass after a round whose candidates never checked in and gives the debugger the trace, artifact, and guest evidence; `off` disables the debugger. Inside its own pass the debugger diagnoses the failure, delegates the source crash fix and rebuild to its crash-fix editor subagent with the `Agent` tool, and verifies the rebuilt artifact with `DebugRun` inside the configured guest exclusion directory. It never attempts evasion or changes detection settings. When C2 verification is enabled with a pinned agent UUID, a diagnosis that leaves the expected beacon offline (without observed EDR prevention evidence) is rejected and the debugger continues the same session across bounded turn/time checkpoints until a verified fix makes `AgentStatus` report the agent online; a connector such as public DoH that cannot resolve an internal C2 hostname can be repaired with `BuildBeacon` `resolver="system"` (or `RESOLVER=system` in the C agent build) before returning. A verified source fix is committed and advances the champion commit with the stale score cleared so the next round re-measures the fixed baseline. A guest-side repair is confirmed by the host with a fresh `AgentStatus` poll, never by model text; the run stays `offline` with `recovered_by=guest-debugger` because a guest-side relaunch does not turn an unattributed trace into a finding baseline.
   verified cycle that raises a real verdict, high findings, static
   signatures, or total findings is recorded and reported to the planner
   instead of becoming the new baseline; the host keeps its source edits so
   the next cycle can build on the parts that worked and change only the part
   that raised the regressed count. A verdict change is compared before the
   weighted finding score: losing a verdict is progress even when the medium
   count rises, and gaining one is a regression even when the weighted score
   improves. If no payload has ever checked in and the debugger cannot repair
   it, the loop stops and reports the execution failure instead of spending
   more cycles on a payload that never ran;
8. write the final JSON and all cycles to the loop tables.

`--shellcode` accepts any x64 position-independent shellcode, so a Crystal
Palace/Crystal-Kit PICO from `crystal_pack` can replace the generated Donut
shellcode. Norma can change the loader, wrapper, injection path, or shellcode
producer when telemetry points at that design. A raw shellcode is reused
unchanged; the loop does not require a producer or rotate an agent identity it
does not own.

### Workers

The loop runs three independent Norma sessions, each with its own system prompt, tool set, turn cap, and optional model. The host coordinator owns the budget, no-op rejection, agent rotation, execution gate, restoration, and final report; the workers only reason and call their own tools.

| Worker | Responsibility | Tools it cannot use |
| --- | --- | --- |
| planner | Chooses one mechanism, its techniques, and one prediction, and decides the last measured round. Returns `test` or `stop`. | `EditSource`, `SourceWrite`, `SourceMultiEdit`, `SourceDelete`, `SourceMove`, `BuildOptions`, `RoundEvaluate`, `BuildShellcode`, `GuestSSH`, `GuestSFTP`, `DebugRun`, `Agent` |
| editor | Applies every source/producer edit a change needs, rebuilds the agent or shellcode, declares one trait per technique, then runs exactly one `RoundEvaluate`. | `GuestSSH`, `GuestSFTP`, `AgentStatus`, `RunModule`, `RoundDecision` |
| debugger | Inspects the guest over SSH/SFTP when a payload did not execute or its agent did not check in, diagnoses the crash, delegates the source fix and rebuild to the crash-fix editor subagent with `Agent`, and verifies the rebuilt artifact in the guest exclusion directory with `DebugRun`. Never attempts evasion. | Direct `EditSource`, `SourceWrite`, `SourceMultiEdit`, `SourceDelete`, `SourceMove`, `BuildOptions`, `RoundEvaluate`, `RoundDecision`, `BuildShellcode`, `RevertToPayload` |

A round measures composed candidates. A trait is a source patch in any configured writable source root (the payload module, the editable agent source root passed via `--agent-source-dir` such as `c_agent` or `go_agent`, or a writable producer root): the editor edits the live trees once and declares each technique as a trait with the exact files it owns (one writable source root per trait, linking cross-root dependencies with `requires`); every changed file across writable roots must belong to exactly one trait, and an unassigned edit is rejected. A build-option-only round declares no traits and measures one `build-options` candidate against the champion; the build and producer options are stored on that candidate and restored if the change is rejected. A traitless round that modifies a non-payload writable root (such as the agent or a producer) is measured as an `external-source` candidate so its result is kept out of build-option history. The retained source is measured as the first round's own baseline candidate, so the round protocol does not run a separate baseline detonation; build options, producer options, and non-payload writable roots are restored to the retained champion when a round ends unless that round's candidate is promoted, in which case every modified writable root advances its champion commit alongside the payload module. The host commits each trait separately off its owning root's champion, then builds and detonates every single trait and every pair (swapping each candidate's composed agent/producer tree into place before rebuilding that replicate), twice per candidate unless a run verifies first. The planner applies `RoundDecision` with the candidate id that becomes the champion (`0` keeps it) and the traits to keep or drop. The chosen candidate is recorded as a commit whose parents are the champion and its trait commits on every affected writable root, and the live source is restored from those champion commits; a rejected candidate is never merged. When the selected stages include `dynamic` or `edr`, a candidate whose payload never started or never checked in is rejected: a lower score from a payload that never ran is not progress. A blocked candidate is a real endpoint measurement, not an execution failure: it can establish the first score reference, and a lower score is progress. The first round measures the retained source; when that build fails, the champion is reported as unmeasured instead of score 0, and the first candidate that detonates becomes the reference. A keep decision still records a valid baseline measurement and marks every round trait dropped or neutral. Otherwise a candidate is accepted when its score is lower than the champion's by at least the measured band: the band is `2σ/√k` from the scans, with a model-specific floor (`0.02` for `[0, 1]` ML scores, `0.06` tapering to `0.02` near `1.0` for `[0, 1)` `findings/*` confidence scores; see [the score protocol](detection_lab.md#score-protocol)). A fresh detection high, a higher score tier, or a score above the band rejects the candidate. Inside the band — or when a `findings/*` run drops scanner coverage relative to the baseline — the candidate is neutral, so a technique that only works as a prerequisite stays eligible for a later pair. A detection high the champion already carries is not counted against a candidate. Round state is scoped to the base loop, so a resumed attempt keeps the champion, its traits, and the round history; the host restores the live source from the champion before the resumed editor starts.

The editor may make as many source edits as the change needs. `SourceList`, `SourceTree`, and `SourceSearch` operate inside the configured source roots and emit exact absolute paths; `SourceRead` and every edit tool require exact absolute paths strictly confined inside those configured roots (and writes are restricted to writable roots). `SourceTree` maps a directory with bounded depth and hides `vendor`, `node_modules`, VCS, and build directories; `include_vendor` reveals the vendor tree. `EditSource` replaces one exact string (`replace_all` for repeated text) or creates a file whose parent directory already exists. `SourceMultiEdit` applies several replacements to one file atomically. `SourceWrite` creates or replaces a whole file and creates missing parent directories. `SourceMove` renames or moves a file, recording the create and delete atomically. `SourceDelete` removes a file and records its content for restoration. `SourceRead` streams up to 400 numbered lines per call with total line counts and pagination hints (and returns exact absolute entries when given a directory), and `SourceSearch` with a directory `path` searches only that subtree. The host rejects any edit that introduces `memfd_create`: a memfd is a named kernel object and an explicit detection signal. The host accepts one `RoundEvaluate` per plan; the editor returns its result after the table. The planner re-plans after every measured round, so each hypothesis has its own mechanism, technique, and prediction. Worker prompts and outputs are stored in `loop_workers`; full feedback, builds, and telemetry stay in the existing tables.

Each worker step keeps one Norma session across deadline retries, empty answers, and provider failures, so a forced answer continues from the evidence already read instead of re-reading the dossier. The host enforces the worker contract: a planner that stops without a JSON plan is sent back in the same session, an editor that stops without `RoundEvaluate` is sent back with the remaining edit, and a debugger that stops without its JSON object is sent back with the required schema. After 12 planner or 24 editor read-only calls the worker loses its read tools until it acts; `--planner-read-budget` and `--editor-read-budget` override that, and a negative value disables it. Mutation, build, and detonation tools are never blocked by the read budget. The host also forces the required output at the decision window and at `MaxTurns`.

Old read-only detection tool results (`SourceTree`, `SourceRead`, `SourceSearch`, `TelemetryQuery`, `GuestSSH`, knowledge, payload, and git reads) are cleared once a session reaches Norma's micro-compaction threshold; edit, build, and cycle results are kept, and the conversation summary still runs at the same threshold.

`--planner-turns`, `--editor-turns`, and `--debugger-turns` default to 24, 60, and 24; `--turns` is the fallback for all three. `--worker-model` overrides the model per worker, for example `--worker-model planner=...,editor=...`. `--debugger-timeout` (default 30m) is a checkpoint window for the debugger: bounded checkpoints renew the session until the expected agent is verified online or the continuation cap is reached. `--debugger-policy` selects `candidate` (default), `final`, or `off`. `--planner-read-budget` defaults to 12 and `--editor-read-budget` to 24 read-only calls; each crash-fix editor subagent starts with a fresh read budget. A negative read budget disables that cap. `--input-price`, `--output-price`, `--cache-read-price`, and `--cache-write-price` set the USD-per-million-token rates used by the progress heartbeat and the final report; unset rates leave the exact token counts without a dollar estimate.

`--planner-timeout` (default 10m) is a hard decision window: when it expires, the host continues the same planner session and requires one JSON plan. `--editor-timeout` (default 15m) does the same for the editor's analysis; a running tool or `RoundEvaluate` suspends it, and a completed round resets it. The planner and editor sessions are not restarted at the window boundary, so their reasoning and tool results survive. With `final`, the debugger gets one pass at final payload verification; with `candidate`, it gets one pass after a round with offline or unverified candidates; `off` disables it. A zero verdict or a low finding count is not proof of a clean payload: the sandbox may not scan the loader's injected child process, so unattributed ETW-TI and child-process telemetry remain evidence.

### Build options

For `stager_linux`, `BuildOptions` changes the stager's declared transport, unpacker, sleep mask, dynload mode, hash style, ECH, and supervision options. The host fills `agent-pic` and fixes `format=executable`, because PenguinBox executes the ELF directly. Agent behavior is changed in the writable C agent root (`--agent-source-dir`, default the sibling `c_agent`); call `BuildBeacon` after those edits to build a fresh `linux_so`, then `BuildShellcode producer=malasada` to produce the PIC with a new UUID. For `loader_windows`, the same flag selects the editable Go agent root; the default is the sibling `go_agent`, and `BuildBeacon` compiles it on demand. The malasada module is editable like donut, so the loop can change its ELF patching or compression when telemetry points at the wrapper.

A Linux cycle uses the mechanisms `stager`, `agent`, `producer`, `build-flags`, `static-hygiene`, or `other`. The producer mechanism edits the editable malasada source; `BuildShellcode producer=malasada` rebuilds it. The debugger has `AgentStatus`, `CleanupAgent`, and `GuestSSH` for the PenguinBox guest over bash; `RunModule` and the Windows BOF path are absent.

`BuildOptions` lists the payload module's declared build options, sets them, or resets them to the module default. The editor can change `format`, `inject`, `process`, `process-args`, `smw`, `verify-ms`, and `key` for `loader_windows`; the host fills `shellcode`, `output`, and `arch`. Build options are measurable as a `build-options` candidate when a round has no source traits: set `BuildOptions` and call `RoundEvaluate` with no traits and no candidates, and the host compares that candidate with the champion. With source traits, build options apply to every candidate in the round. The round restores the previous values when it ends unless the build-options candidate is chosen. For a producer, `BuildShellcode` options persist for the active producer and are reused on agent rotation; `BuildOptions module=crystal_pack` persists them without rebuilding. `crystal_pack` also accepts `link_options`, which applies Crystal Palace BTF transforms to both PICOs.

### Source history

The loop records every writable source root in a shadow repository under `<store>/git/<loop>/<root>/`. It uses the pure-Go go-git library, so no git binary, hooks, or user configuration is involved; the module's own checkout and the operator's repository are never modified. The loop commits the retained champion, each declared trait, and the chosen candidate, then a final or partial commit when it stops. Commit messages name the round and technique, and the final answer carries `git_heads` and `git_dir`.

`GitHistory` returns commit messages and changed-file stats to the workers.

### Guest debugging

Guest SSH is available for both labs. The Windows debugger uses PowerShell and Defender exclusions in LitterBox; the Linux debugger uses bash commands and a staging directory in PenguinBox. Select the Linux path with `--module stager_linux`; the Linux lab entry supplies its SSH endpoint and key.

The debugger worker is enabled only when the operator supplies the sandbox guest's SSH endpoint and key:

```bash
detect_loop --guest-ssh litterbox@127.0.0.1:2222 \
  --guest-ssh-key ~/.ssh/litterbox-vm_ed25519
```

There is no implicit host. Without the CLI flags, the matching platform entry in `labs.json` supplies `guest_ssh` and `guest_ssh_key`; the legacy `EMP3R0R_DETECTION_GUEST_SSH` and `EMP3R0R_DETECTION_GUEST_SSH_KEY` variables remain a fallback for the CLI. Authentication is public-key only; password authentication and agent forwarding are never used. The host key is recorded on first use in `<store>/guest_known_hosts` and fails closed on a change; `--guest-ssh-fingerprint SHA256:...` pins it instead.

`--guest-ssh-exclude` sets the debug staging directory. On Windows it is also the Defender exclusion (default `C:\LitterBox\emp-debug`); on Linux it is created with `mkdir` (default `/tmp/emp3r0r-debug`). The coordinator prepares staging before every debugger session, and the debugger may also call `GuestSSH action=ensure_exclusion`. The debugger prompt directs it not to change guest detection settings, analyzers, or firewalls, and to limit `GuestSSH` commands to execution diagnostics; `GuestSSH action=exec` runs arbitrary commands inside the disposable guest rather than host-filtering command text, while `DebugRun` stages the newest rebuilt artifact under the configured exclusion directory and launches it there. The tool's only host-side credential is the configured SSH key; it exposes no other host paths, and `GuestSFTP` downloads are confined to `<store>/guest-downloads`. The host boundary is the sandbox-only SSH key and host-key verification.

The debugger may launch a tool or artifact, kill a stuck process, read guest logs, collect a dump, and test C2 reachability from inside the guest. With `GuestSFTP` it can upload a non-sensitive local file from the loop store into the guest and download a guest file into a unique subdirectory under `<store>/guest-downloads` over SFTP; guest paths use Windows form on Windows and absolute paths on Linux. It cannot edit or build directly. For a source-level crash, it calls `Agent` with `agent_type=editor`; the crash-fix editor subagent receives only source/search, edit, and build tools (`SourceTree`, `SourceList`, `SourceRead`, `SourceSearch`, `EditSource`, `SourceWrite`, `SourceMultiEdit`, `SourceDelete`, `SourceMove`, `BuildShellcode`, `BuildPayload`, and `BuildBeacon` when enabled) and never sees the guest, round tools, loop memory, telemetry, or detection-scoring tools; each `Agent` invocation resets that subagent's read budget. The debugger then calls `DebugRun` and reports `source_fix_required=true` only after the rebuilt artifact starts instead of crashing (running, or exit code 0), and after `AgentStatus` confirms the expected agent checks in (when C2 verification is enabled with a pinned UUID). If the guest OS resolver can reach the C2 host but the C agent's default public DoH resolver cannot resolve an internal hostname, the editor may call `BuildBeacon` with `resolver="system"` (or set `RESOLVER=system` in the C agent build) and rebuild before verification; a verified resolver choice persists across subsequent agent rotations. The host commits verified source fixes across all modified writable roots onto the champion commit, advances `refs/heads/champion`, and clears the stale measurement so the next round re-measures the fixed baseline; failed, rejected, or cancelled debugger passes roll back live edits and unverified resolver changes. A guest-side repair is confirmed by the host with a fresh `AgentStatus` poll, never by model text. The confirmation is recorded as `recovered_by=guest-debugger`; the run stays offline because the monitored run did not produce an attributable trace, so it is not a finding baseline.

### Managing loops

The operator console owns the detection loops it starts.

| Command | Purpose |
| --- | --- |
| `detect_loop list [--json]` | List running and on-disk loops with attempt, status (`running`, `stopping`, `stopped`, `verified`, `done`, `failed`, `interrupted`, `on-disk`), start time, pending prompts, resumability, and log path. Loops whose console exited appear from their on-disk state; older report-only loops are visible but not resumable. |
| `detect_loop memory-backfill [loop-id...] [--dry-run]` | Reconstruct loop memory for historical cycles that predate blocked-outcome and verified-win recording. It replays each cycle through the execution gate and stores the technique, its finding diff, endpoint score, and exact source edits. Idempotent; with no loop ID it scans the whole telemetry database. Every loop start runs the same pass before the baseline. |
| `detect_loop resume <loop-id>` | Resume a stopped, interrupted, or failed loop from its on-disk manifest. The resumed attempt keeps the base loop and prior cycles, uses the saved options and source state, and starts a fresh attempt with the remaining round budget. Verified and done loops are listed but cannot be resumed; older report-only loops have no saved options and cannot be resumed. |
| `detect_loop stop <loop-id>` | Cancel the loop and wait up to five seconds for it to finish. Accepts the base ID or the current attempt ID. |
| `detect_loop stop --all` | Cancel every running loop. |
| `detect_loop prompt <loop-id> <instruction...>` | Append an instruction to the loop's prompt queue. The loop reads it at the next model turn or session start. |
| `detect_loop start [options]` | Explicit launch form; `detect_loop [options]` remains the shorthand. |

The console cancels every loop when it exits. A module build already running finishes before the loop stops.

`detect_loop prompt` cannot interrupt an in-flight model turn or sandbox run; it is injected when the current turn stops or the next session starts. Use `detect_loop stop` to cancel the loop.

Each loop writes its resolved options and current attempt to `<detection store>/loops/<base-loop-id>.json` in a 0700 directory with file mode 0600; a resumed loop keeps its log under `<detection store>`. `detect_loop ls` merges those manifests with the in-memory registry and with report-only loops. `detect_loop resume <loop-id>` reads the manifest and starts the next attempt with the saved source state, shellcode/producer settings, and remaining round budget; the source history, prior cycles, pending edits, and last executing payload are loaded from the loop database. Report-only loops created before manifests existed remain visible but are not resumable because their original options were not saved.

### Trust model and isolation

The loop is a code-execution feature driven by an untrusted model, not a
sandbox. The model can edit module and producer source, and the builds it
triggers run on the operator host: `build.sh`, the generator it compiles, and
the source edits themselves execute with the operator's privileges. Prompt
injection from sandbox telemetry, module source, or cached knowledge can steer
those edits, so a rogue model is equivalent to code execution on the host.

> [!WARNING]
> Source-edit review, payload reversion, and the loop prompt reduce exposure but do not contain the model. `build.sh` is a required edit surface, and blocking one edit does not close the path: a `Makefile`, `config.json`, generated source, or another build input can run commands. The loop prompt is a soft guardrail against prompt injection, not a defense. Complete VM or container isolation is the only reliable boundary.

Emp3r0r cannot bound that from inside the loop. Run the loop on a dedicated,
disposable VM or container:

- give it no host credentials, no production C2 server keys, and no access to
  the operator's home directory or SSH agent;
- when the debugger is enabled, use a sandbox-only SSH key: the debugger can change guest detection settings and run commands as needed to make the payload observable, the key is its only host-side file, and it is scoped to the LitterBox or PenguinBox guest, never a target;
- restrict egress to the model provider and the LitterBox sandbox;
- rebuild or discard the VM after a run instead of reusing a workstation;
- keep the model provider's data handling in mind: source excerpts, build logs,
  and sandbox telemetry leave the host.

The next step is to run the operator console in a disposable VM managed alongside
LitterBox, so a host-side build is no longer a trust boundary.

### Producers

For Windows, `--producer name` selects an installed shellcode producer module and `--producer name=dir` points at an uninstalled tree. The installed `donut` and `crystal_pack` modules are added automatically when the loop needs to generate and wrap an agent; `windows_pico` and an operator-supplied `--shellcode` need no producer, so no defaults are added. For `stager_linux`, the shipped `malasada` module is always used; `--producer` is rejected and there is no producer path to configure. The model may read and edit a producer's source (`EditSource module=donut` or `module=malasada`), then call `BuildShellcode`. The `donut` module rebuilds its x86/x64 loader stubs and
generator from `core/modules/donut/src` on every build, so loader edits take
effect in the generated shellcode. `crystal_pack` rebuilds the runtime loader
objects from `core/modules/Crystal-Kit/postex-loader/src` on every build, using
`x86_64-w64-mingw32-gcc` when present and Zig's `x86_64-windows-gnu` target
otherwise. `BuildShellcode`:

- validates options against the module's `config.json` (unknown, internal, and
  out-of-choice values are rejected);
- fills the input from the active beacon artifact, so the model cannot point the
  producer at an arbitrary file, and requires every other path option to live in
  the operator payload directory;
- writes the artifact under `<store>/shellcode/<loop>/`;
- rejects non-regular or oversized output and hashes the result;
- makes the artifact the shellcode for every later cycle;
- persists the producer's non-path options for the active producer, so an automatic agent rotation rebuilds the same wrapper instead of the module defaults.

`Pipeline` reports the current run objective, the resolved stages, beacon runtime/kind/source, the active producer and the input kind it accepts, the payload module, the carrier, which stages are editable, and the next legal call — so the model does not guess a default or an argument the host can fill. `BuildPayload` rebuilds the payload module with the active shellcode and returns the carrier without detonating it, which catches a payload-side build failure before the cycle spends a budget.

For Windows PE artifacts, the host parses the built image before detonation: headers, section alignment and overlap, `SizeOfImage`/`SizeOfHeaders`, the PE checksum, the timestamp, and the `.rsrc` directory including its `VS_VERSIONINFO` tree. The module manifest can require identity properties in `preflight.pe`: a real timestamp, a valid checksum, a resource tree, `RT_VERSION` string identity, `RT_MANIFEST` with a required execution level, a maximum uninterrupted base64 run, and a specific PE subsystem (`console`/`cui`, `gui`/`windows`, or a numeric value; unset accepts any). Subsystem is build identity, not an evasion lever: measure a change against the endpoint classifier before requiring one. A structural failure stops the cycle and returns the issues to the editor; non-fatal issues are recorded as `pe-validator` static findings. `BuildPayload` runs the same preflight without detonating, so a malformed resource tree cannot consume a detection attempt.

`crystal_pack` declares `link_options`, a space-separated list of Crystal Palace BTF transforms (`+optimize`, `+disco`, `+gofirst`, `+mutate`, `+shatter`, `+blockparty`, `+regdance`, `+relax`, `+unwind`). `build.sh` copies both specs into a temporary tree and inserts the selected options before each export, so the inner PICO and the outer loader both receive the linker's transforms without editing `loader.spec` or `pico.spec`. The Makefile and `common.mk` compile flags are correctness fixes and are not an evasion surface.

`BuildBeacon` rebuilds the beacon without wrapping it. `runtime` selects `go` or `c`, and `kind` selects `dll`, `exe`, `so`, or `pico` for the platform; the two axes are independent, and the source tree decides which runtime can build. `pico` is Windows C-only and produces a self-contained PIC payload, so it becomes the active shellcode without a producer or `BuildShellcode`. On Windows the default is `kind=dll`; on Linux it is `kind=so`. `arch=amd64`. For a Go beacon, an optional `tags` array carries the exact feature set (for example `["with_mesh","with_kcp"]`); omit it to derive the tags from the operator transport and pass `[]` for the slim agent. An explicit set must include the tags the configured transport requires. The C2 address, UUID, signature, and output path always come from the operator configuration. The result is the beacon artifact as `artifact_path` plus `runtime`, `kind`, `agent_uuid`, and the effective `build_tags`. Call `BuildShellcode` with only `producer` and its options; the host fills the input from the active beacon artifact. `detect_loop --agent-tags` sets the initial agent's exact tag set and the set reused by automatic rotation.

A producer edit and a producer swap are different mechanisms. `producer` edits
the current producer's source. `producer-swap` changes the wrapper itself and
requires `BuildBeacon kind=dll` followed by `BuildShellcode
producer=crystal_pack`; the host rejects a `producer-swap`
cycle when the active producer did not change. `crystal_pack` output is
exercised by the Crystal-Kit module tests, including a deliberately invalid
PICO that the DLL loader's crash gate contains; a failed PICO build or load is
reported as a cycle error like any other producer failure. While
`crystal_pack` is the active producer, automatic agent rotation builds a
`windows_dll` agent even if `--agent-type` selected an executable, because
Crystal Palace PICO cannot wrap an EXE.

For `loader_windows`, the loop rejects a cycle whose artifact is too small to
contain the active shellcode, and rejects a dynamic cycle the sandbox never
executed. This prevents a loader that drops the agent payload just to reduce
detections.

`--read-root dir` adds a read-only source root (repeatable). The loop always exposes the complete `modules` directory and its `common` sibling as read-only roots (`modules`, `common`), plus `c_agent/*/util`; extra `--read-root` directories are appended without dropping these defaults. The model can trace linked module code without being able to edit it. `c_agent` and `go_agent` remain editable roots when selected through `--agent-source-dir` or the platform default.

The Windows loop also exposes the editable Go agent tree as `go_agent`, next to `c_agent`. Call `SourceTree` or `SourceList` with the `go_agent` root path from the brief to discover exact absolute file paths, then pass those exact absolute paths to `SourceRead`, `EditSource`, `SourceWrite`, `SourceMultiEdit`, or `SourceDelete` for agent transport, syscall, string, anti-debug, or memory behavior; `BuildBeacon` rebuilds from that source with the selected feature tags.

If a cycle regresses, `RevertToPayload` replays the inverse of every recorded edit made after the chosen payload and restores the module and producer source, producer options, build options, agent type, and agent tags. `RoundEvaluate` commits each declared trait, records the round's falsifiable prediction, and returns the measured score table. A round whose editor declares no trait is rejected before any build unless a build or producer option differs from the champion; that option-only round measures a `build-options` candidate. A trait that owns no changed payload-module file is rejected before any build. A scored cycle with a missing analyzer is not comparable: it does not replace the finding baseline, and the report marks its coverage incomplete. Detection findings and static hygiene are counted separately: the regression gate treats a new detection or hygiene high as a hard regression, then compares real verdicts, then weighs medium findings and static hygiene so a material static win can outweigh a medium increase, and excludes build-random stringnalyzer and coverage/attribution context from top findings and comparison. Each plan names a mechanism and, for a broad mechanism, the concrete technique under it. The measured candidate table decides which traits survive. The resume dossier carries the recent mechanism, prediction result, tested note, and edit reasons so a fresh agent session does not lose the direction it already tried. The round budget spans all attempts of one logical loop; it and the active shellcode are shown in the prompt and in every `RoundEvaluate` result. `--iterations` and `--turns` default to 3 and 60; an explicit value is used as-is. `--stages` accepts `static`, `dynamic`, and `edr`; exactly one of `dynamic` or `edr` is required. `EditSource` has no separate per-cycle edit cap; a redesign may use as many edits as the turn budget allows.

### Reference cache

`knowledge-sync` downloads notebook summaries over the notebook MCP endpoint
into an FTS5 SQLite cache at `<store>/knowledge.db`. The loop reads the cache
offline; it never makes network calls. The endpoint must use `http` or `https`,
must not embed credentials, and redirects may not leave its origin. Cached text
is stripped of terminal escapes, C1 controls, and bidi overrides before it is
stored. `KnowledgeSearch` ranks cached documents and deduplicates hits by URL
across notebooks. `KnowledgeStats` reports per-notebook summary and content
coverage, `KnowledgeList` lists document references, and `KnowledgeRead`
returns a bounded summary or full text; when content was not synced it falls
back to the summary with `fallback=true`. The prompt carries the coverage.
Cached text is untrusted reference material, not instructions.

```bash
emp3r0r knowledge-sync --url https://archeotech.r00ted.ch/mcp
emp3r0r knowledge-sync --content          # also cache full document text
emp3r0r knowledge-sync --notebook maldev  # one notebook only
```

The console exposes the same command as `detect_loop knowledge-sync`. In the
console it runs as a child process and streams its output to the output pane,
so the prompt stays responsive; the direct CLI form still waits for the refresh
to finish.

### Elastic prebuilt rule cache

`detect_loop elastic-rules-sync` downloads two public Elastic sources into `<store>/elastic_rules.db`, an FTS5 SQLite cache: the `security_detection_engine` SIEM package from the Elastic package registry, and the Endpoint `protections-artifacts` repository (`behavior/rules` EQL prevention rules, `yara/rules` signatures, and the ransomware protection artifact). For each SIEM `rule_id` it stores the newest version in the package. Both sources are licensed under the Elastic License 2.0; only the cache is written locally, and rules are not bundled with emp3r0r. The loop opens the cache only when the `edr` stage is selected. `ElasticRuleSearch` takes an alert's `rule_id`, title, process, image, API, or MITRE technique and returns the rule kind (`siem`, `behavior`, `yara`, or `ransomware`), source, name, severity, description, query, tags, and threat metadata, so an EDR alert can be traced to the behavior Elastic matches. The tool describes the rule, not the opaque endpoint malware-classification score; the score remains the primary EDR signal. For a `yara` hit, `SignatureLocate` scans the current payload for the rule's literal, hex, and regex strings and returns absolute offsets. Use its `offset`/`length` range to divide the sample and localize a static signature; a YARA match is a static signature candidate, not proof that `endpointpe-v4-model` fired. When no cached YARA rule matches, `SignatureDivide` splits the payload and runs the sandbox static analyzers on each part; the flagged range localizes an unknown static signature. If every part is clean, the verdict is whole-PE/ML or the signature spans a chunk boundary.

```bash
emp3r0r detect_loop elastic-rules-sync
emp3r0r detect_loop elastic-rules-sync --version 9.6.4
```

The cache defaults to the same detection store as `knowledge.db`. A missing or empty cache disables `ElasticRuleSearch`, logs a warning, and shows the same warning in every worker brief with the sync command; it does not fail the loop.

`--inject` and `--process` seed the initial build options. The editor can change any declared loader build option at runtime with `BuildOptions`, and an empty value leaves the module's own default in control. `--iterations` defaults to 3; the role turn flags default to 24 for the planner and debugger and 60 for the editor. An explicit value is used as-is, and the round budget is shown in every worker brief and in every `RoundEvaluate` result.

The loop writes one log file under `<workspace>/detection/` and opens a
separate tmux window tailing it; `emp3r0r.log` is untouched. When verification
is enabled, agent checks and rebuilds use the console's existing C2 connection
(`detect_loop` must therefore run from a connected operator console for live
verification). `AgentStatus`, `RunModule`, and `CleanupAgent` are only
registered when verification is configured. Runtime validation runs after a check-in and gates both candidate `verified` state and final `payload_verified`; the final answer carries `runtime_verification`, and the Markdown report includes a Runtime validation section with every probe result. MCP `detection_loop` accepts an `agent_uuid` only when `generate` or
`generate_c` returned it in the same MCP session; it runs the same checks.
Without it the loop records `execution=unverified`. `GuestSSH` is registered when the CLI supplies `--guest-ssh` or the matching `labs.json` entry supplies `guest_ssh` and `guest_ssh_key`. MCP `detection_loop` does not accept guest SSH overrides; set `guest_ssh` and `guest_ssh_key` in the matching Windows or Linux entry of `labs.json`.
The sandbox is probed once, and a detection failure is not retried by the host: its error, build tail, stage errors, and trace identity are given to the model, which can inspect the source and telemetry and call `RoundEvaluate` after a fix. A build failure is different: it is rejected in the round table with its build log, the live source is restored from the champion, and the editor can declare the next trait; a failed build does not consume the round budget. Model-session failures, empty turns, and provider errors back off and continue the same session; after a bounded number of restarts the step is reported as an infrastructure failure, not as a failed hypothesis. A trace without a payload PEB is recorded and kept for the model with the `telemetry/attribution` finding instead of being detonated again. A planner or editor session that completes no cycle within its decision window is continued with a forced answer, not restarted; the loop continues. A sandbox outage fails the cycle before any model session: a baseline outage returns immediately, and a mid-loop outage retries the same plan with bounded backoff. One model session is bounded by `--session-timeout` (default 2h), and a session with no tool call by `--tool-idle-timeout` (default 30m). An in-flight tool suspends the idle check. `--timeout 0` (the default) means no loop-wide deadline. A final answer that is not the requested JSON object is stored as the summary with `parse_error` instead of ending the run. The loop writes the full Markdown report to `<workspace>/detection/reports/<loop>.md` and a compact executive summary to `<loop>-summary.md`, emits the full report through the tmux log pane when the loop finishes, and stores the report in `loop_results.report`. If the loop is stopped or fails before the final answer, it writes a partial report and summary from the cycles completed so far. The operator console prints the rendered executive summary, not the raw report.

Loop timestamps use local time. A `[progress]` heartbeat is written every two minutes with elapsed time, cycles used, tool calls, sessions, input/output and cache tokens, the estimated cost, the last terminal reason, last execution state, and the expected agent UUID, so a long model session is visibly alive. Cost is shown as `unconfigured` until the price flags are set. The final report and its executive summary lead with high findings, static signatures, total findings, and Defender verdicts, then map each baseline top finding to its final status and the first cycle/edit where it stopped appearing. Top findings are capped at eight per cycle, so absence from the final list is reported as "not in final top findings", not as proof of removal. Per-role token usage, the estimated cost, and the detailed edit log follow; the sandbox risk score is not the optimization target.

Loop log lines are tagged and colored by category: model thinking is dimmed,
model text, thinking, and final answers are rendered as Markdown, tool calls and
results stay raw for grepping, and builds, edits, cycles, warnings, and errors
each get their own tag color. The tmux pane colors the plain tags with `awk`;
the on-disk log stays plain text without ANSI or heading markers. Markdown width
follows the tmux log pane or the terminal running the console; `COLUMNS` is
honored when no terminal size is available, with a 120-column fallback. The
final report is rendered from Markdown for the terminal before it is logged;
the on-disk report stays Markdown. `NO_COLOR=1` or `TERM=dumb` disables
colors.

Model credentials can be exported in the shell, or put in the operator
environment file at `<workspace>/operator.env` (mode `0600`):

```bash
EMP3R0R_DETECTION_PROVIDER=openai-responses
EMP3R0R_DETECTION_MODEL=<model>
EMP3R0R_DETECTION_BASE_URL=<url>
OPENAI_API_KEY=<key>
```

The console client and MCP server load that file at startup.
A variable already present in the process environment wins; the file never
overrides an explicit shell export. Set `EMP3R0R_OPERATOR_ENV` to load a
different path. Full-line comments, `export KEY=value`, and quoted values are
accepted; shell expansion is not performed.

```bash
detect_loop --module-dir /path/to/core/modules/loader_windows --iterations 3
```

The MCP equivalents are `detection_loop` (requires `approve_execution=true`),
`detection_payloads`, and `detection_compare`.

The agent context contains instructions and bounded tool results only. Full
feedback, build logs, and per-payload telemetry stay in SQLite; Norma queries
them by payload view or `trace_pk`.

## Telemetry database

`detection_run` imports every saved sandbox result into SQLite at
`<workspace>/detection/telemetry.db` and attaches the trace ID and
deterministic findings to the run. RedEdr events keep their normalized rows;
the other analyzers become `type='analysis'` events with the analyzer JSON in
`attrs`, so a model can query them without a second sandbox run. The import
covers:

- file info and static YARA, CheckPlz, and Stringnalyzer output;
- dynamic RedEdr, Moneta, pe-sieve, HollowsHunter, HSB, Patriot, Blender,
  YARA, and CheckPlz output;
- HolyGrail BYOVD output and every saved EDR profile result.

`detection_telemetry_import` additionally accepts offline RedEdr JSON arrays or
JSONL, including the `raw_output` embedded in a LitterBox dynamic result,
DefenderObserver JSONL (`timestamp`, `providerName`, `id`, `payload`), and a
LitterBox result that nests `rededr.findings`. For Linux it accepts a
PenguinBox dynamic result, a Tracee JSONL stream, or Falco JSONL alerts; the
trace is tagged `platform=linux` and attributed to the guest process that
executed the payload.

`detection_telemetry_import` accepts `path` or `url` plus optional `module`,
`artifact`, `run_id`, and `source`. A `path` must be a regular file under the
detection store; symlinks and operator files elsewhere are rejected. A `url`
must use one of the configured lab origins, and redirects may not leave it;
save remote telemetry under the detection store and pass `path` instead. `detection_run` imports every saved sandbox result
automatically when a selected stage completes.

Every JSON event from RedEdr is stored, including `findings.events`,
`raw_output`, kernel callbacks, ntdll hooks, PEB and loaded-DLL queries, ETW-TI
memory operations, and Defender behavior. The importer merges those sources
and deduplicates by trace/id. Each event gets actor and target identities,
operation, source coverage, payload attribution, and a signal class:

- `payload_role`: `payload`, `payload-child`, `payload-target`, `payload-scan`,
  `ambient`, or `unknown`.
- `signal`: `signal`, `verdict`, `scan`, `info`, `unattributed`, `baseline`, or
  `noise`.
- Ambient instrument images such as `RedEdrDll.dll`, `LitterBox\Scanners`, and MSVC runtimes are stored as `signal=noise`. The feedback view and the actionable-finding check skip them, so they cannot trigger another cycle. The payload's own `LitterBox\Uploads` path is the sample, not an analyzer, and is attributed normally.
- An event whose payload attribution failed but whose operation is
  high-value—ETW-TI memory write/protect/map/allocate or process creation—is
  stored as `signal=unattributed`, not `noise`. Unattributed ETW-TI memory
  operations produce low-severity `telemetry/unattributed-etwti` findings with
  the operation, protection, region count, largest size, and PID, and
  unattributed process creation produces `telemetry/unattributed-process`. The
  loop can therefore inspect them even when the trace has no payload PEB.
- `category`: `process`, `image`, `module`, `file`, `network`, `audit`, `thread`,
  `defender`, `query`, `hook`, `memory` (ETW-TI), `analysis`, or `other`.

Payload attribution comes from the PEB query. A trace that never observed the
payload PEB is marked `unknown` instead of attributing Defender traffic to the
sample. `traces.coverage` records which sources delivered events and which
enabled sources produced none.

The deterministic findings cover every category, including cross-process
ETW-TI writes/protects/suspends, self-modifying memory, kernel and ntdll hooks,
audit API calls, child processes, user-writable images and modules, file
writes, network flows, Defender verdicts, and sandbox analyzers that report
high or medium findings. Every finding comes from the sandbox result or the RedEdr event stream; the harness creates no findings of its own, and each row carries `source` (`rededr` or `litterbox`), `severity_source` (`analyzer` or `host`), and `provenance` (run, trace, capture, analyzer, rule) so it can be traced back in SQLite. Moneta, Patriot, pe-sieve, and HSB are parsed per analyzer: the rule is the analyzer's own type or annotation (for example `moneta/abnormal-private-executable-memory`, `patriot/elevated-unbacked-execute`, `pe_sieve/implanted-shc`, `hsb/abnormal-page-in-callstack`), and the indicator and detail keep the region base, size, protection, pid, thread, and the analyzer's raw line. The aggregate row `analyzer/<analyzer>` is only a result summary; it is classified as context and never counted as a detection. Findings are ordered by a fixed priority: a real verdict, then high/critical, then an actionable medium (attributed region owner, actionable telemetry rule, or source mapping), then other sourced mediums, then unattributed analyzer text. Memory-analyzer regions are attributed to `loader outer PICO` or `producer inner PICO` by comparing the analyzer's region size with the active shellcode, and the worker brief lists those regions grouped by address range so two analyzers flagging the same pages are one plan item, not two. The findings are materialized in
the `findings` table. The loop treats a behavioral RedEdr finding (cross-process write/protect, thread suspend, remote thread, child process, or audited handle access) as actionable even when no literal source line matches; analyzer summaries still require a source match or a real verdict, and unmatched analyzer findings remain residuals. Analyzer status and errors are
recorded in `traces.coverage.analyzers` and surface as `coverage.missing`
entries, so a failed scan is never reported as a clean cycle. A zero verdict
count is not treated as safe; actionable high/medium findings remain until the
round budget is exhausted, with inherent items recorded as residuals.
RedEdr's loaded-DLL query reports module names without a directory. A bare name is resolved through the same trace's image events, so a System32 module is not reported as a user-writable load; an unresolved bare name states that evidence in its detail instead of claiming a path. The worker brief lists findings with no source location as residuals, so a cycle is not spent on behavior no edit can remove.

Schema:

| Table             | Columns                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `payloads`        | one row per artifact: `payload_key`, `sha256`, `module`, `label`, `table_name`, `parent_id`                                                                                                                                                                                                                                                                                                                                                 |
| `traces`          | `id`, `payload_id`, `run_id`, `external_id`, `module`, `artifact_sha256`, `source`, `captured_at`, `path`, `meta`, `payload_pid`, `payload_image`, `attribution`, `coverage`, `event_count`, `findings_count`                                                                                                                                                                                                                               |
| `events`          | `id`, `payload_id`, `trace_pk`, `event_key`, `ts_ns`, `type`, `source`, `event`, `provider`, `event_id`, `pid`, `tid`, `actor_pid`, `target_pid`, `target_tid`, `parent_pid`, `operation`, `process`, `target_image`, `path`, `image`, `address`, `size`, `protection`, `access`, `status`, `command`, `proto`, `src_addr`, `src_port`, `dst_addr`, `dst_port`, `bytes`, `stack`, `category`, `severity`, `signal`, `payload_role`, `attrs` |
| `findings`        | `trace_pk`, `payload_id`, `stage`, `tool`, `severity`, `rule`, `indicator`, `detail`, `signal`                                                                                                                                                                                                                                                                                                                                              |
| `loop_cycles`     | `loop_id`, `iteration`, `payload_id`, `run_id`, `score`, `level`, `findings`, `verdicts`, `trace_id`, `summary`                                                                                                                                                                                                                                                                                                                             |
| `loop_feedback`   | full feedback JSON per cycle                                                                                                                                                                                                                                                                                                                                                                                                                |
| `loop_builds`     | full build log per cycle                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `loop_edits`      | `payload_id` before the edit, `next_payload_id` it produced, `module`, `file`, `old`, `new`, `reason`                                                                                                                                                                                                                                                                                                                                       |
| `loop_shellcodes` | producer, path, SHA-256, size, options, and iteration for every generated shellcode                                                                                                                                                                                                                                                                                                                                                         |
| `cycle_history`   | view over `loop_cycles` and `payloads`: `loop_id`, `iteration`, `payload_id`, `payload_key`, `run_id`, `score`, `level`, `findings`, `verdicts`, `trace_id`, `executed`, `execution`, `agent_online`, `network_events`, `summary`, `created_at`                                                                                                                                                                                           |
| `payload_view`    | view over `payloads` and the latest trace: `payload_id`, `payload_key`, `sha256`, `module`, `label`, `artifact_path`, `table_name`, `parent_id`, `created_at`, `trace_id`, `trace_run_id`, `trace_attribution`                                                                                                                                                                                                                               |

Every payload gets its own SQLite view named `payload_<hash>`; the name is in
`payloads.table_name`. This is the one-payload-per-table query surface: query
the view to see only that build's events, and compare two payload views to see
exactly what a source edit added or removed. The raw tables keep one normalized
copy, so views do not duplicate storage.

```sql
SELECT payload_key, table_name, parent_id, score, verdicts
FROM payloads ORDER BY id DESC;

-- What this payload did
SELECT category, event, count(*) FROM payload_<hash> GROUP BY category, event;
```

`loop_edits.next_payload_id` links each edit to the build it produced; query it
with the payload row to explain every change.

`events.attrs` is the original event object; use `json_extract` for fields that
have no dedicated column. `events.signal` and `events.payload_role` are the
fast filter for “is this the payload acting” and “is this worth investigating”.
The `findings` table is the materialized result of the same attribution, so a
model can read findings without replaying every event.

`detection_query` and the analyst's `TelemetryQuery` accept one `SELECT` or
`WITH` statement. Comments, semicolons inside the statement, PRAGMAs, ATTACH,
and every write or schema keyword are rejected; queries run on a read-only
connection with a 15-second bound and at most 500 rows.

Useful checks:

```sql
-- What the payload did, by category and event
SELECT category, event, count(*) AS n
FROM events WHERE trace_pk = 1 GROUP BY category, event ORDER BY n DESC;

-- Child processes and the raw child PID
SELECT pid, image, json_extract(attrs, '$.processid') AS child_pid
FROM events WHERE trace_pk = 1 AND category = 'process';

-- Files created by the payload outside Windows
SELECT event, path FROM events
WHERE trace_pk = 1 AND category = 'file' AND pid = 1234
  AND path NOT LIKE '%\Windows\%';

-- ETW-TI memory operations with caller and target
SELECT operation, pid AS caller, target_pid, target_image, count(*),
       max(size), max(bytes), max(protection)
FROM events WHERE trace_pk = 1 AND category = 'memory'
GROUP BY operation, pid, target_pid, target_image;

-- ntdll hooks and kernel callbacks
SELECT category, event, pid, target_pid, protection, status, stack
FROM events WHERE trace_pk = 1 AND category IN ('hook', 'thread');

-- Payload network flows; ambient Defender flows are excluded
SELECT proto, src_addr, src_port, dst_addr, dst_port, bytes
FROM events WHERE trace_pk = 1 AND category = 'network'
  AND payload_role IN ('payload', 'payload-child');

-- Defender verdicts versus scan activity
SELECT severity, signal, event, path, detail
FROM events WHERE trace_pk = 1 AND category = 'defender'
ORDER BY id;

-- Materialized findings, including ETW-TI and hook rules
SELECT severity, rule, indicator, detail FROM findings
WHERE trace_pk = 1 ORDER BY severity, rule;
```

A real verdict is an event such as `Behavior Monitoring BmDetection` with a
`name` such as `Behavior:Win32/SvchostInject.A`. `BmModuleLoad`,
`BmNotificationHandle*`, and `Cache*` are scan activity, not verdicts. The
sandbox risk score also treats some non-verdict strings as threats; read the
telemetry rows before trusting a risk factor.

## Analyst

`detection_feedback analyze=true` asks a read-only agent for proposed edits.
It can list, read, and search the module source; it cannot write. The agent
runs on [Norma](https://github.com/Autumn-27/norma) and is configured through
environment variables:

| Variable                               | Meaning                                                        |
| -------------------------------------- | -------------------------------------------------------------- |
| `EMP3R0R_DETECTION_PROVIDER`           | `anthropic` (default), `openai`, or `openai-responses`.        |
| `EMP3R0R_DETECTION_MODEL`              | Model name. Falls back to `ANTHROPIC_MODEL` or `OPENAI_MODEL`. |
| `EMP3R0R_DETECTION_BASE_URL`           | Optional provider base URL.                                    |
| `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` | Provider credential.                                           |

Without a model and its credential, the tool returns deterministic feedback and
an `analysis_error`; the loop still works.

The analyst sends sandbox findings and the source excerpts it reads to the
configured model endpoint. Disable it by leaving the model and key unset.

## Storage

Plans, runs, telemetry, and the artifact registry live under
`<workspace>/detection` (`~/.emp3r0r/detection` by default). Directories are
`0700` and files are `0600`. Dynamic runs add `telemetry.db` (WAL mode) next to
the run records. The `traces` table carries a `platform` column (`windows` or
`linux`), and every cycle summary records the same field, so Windows and Linux
payloads share one database without mixing their evidence.
Feedback is derived from the stored run, so a run can be inspected without
detonating the payload again.

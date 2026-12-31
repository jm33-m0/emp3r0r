# Detection Lab Protocol

A detection lab is a Windows or Linux sandbox exposing the [LitterBox](https://github.com/jm33-m0/LitterBox) HTTP contract and returning sensor-neutral telemetry so the detection loop needs no per-sensor parser. For operator configuration (`labs.json`, `EMP3R0R_DETECTION_*`), see [detection.md](detection.md).

## Lab API

A payload module opts into the detection loop with `"detection": true` and `"platform": "Windows"` or `"Linux"` in its `config.json`. The lab must expose:

- `GET /health`: authoritative inventory of available static, dynamic, and EDR scanners.
- `POST /upload`: upload a payload artifact.
- `POST /analyze/static/<id>` / `POST /analyze/dynamic/<id>`: run static or dynamic analysis.
- `GET /api/results/{info,static,dynamic,risk}/<id>`: fetch saved analyzer results.
- `GET /api/edr/profiles`: list configured EDR profiles.
- `GET /api/rules`: list active static and behavioral rule files.

## Sensor-neutral telemetry (`emp3r0r.telemetry/v1`)

Sensors (RedEdr, Defender, ETW, Tracee, Falco, or custom) normalize native events into one JSON envelope returned in the dynamic result (legacy LitterBox/PenguinBox formats remain accepted):

```json
{
  "schema": "emp3r0r.telemetry/v1",
  "lab": "windows-lab-a",
  "platform": "windows",
  "run": {
    "id": "run-20261122T120000Z-abc123",
    "artifact": "/var/lib/lab/uploads/abc123/payload",
    "md5": "abc123",
    "sha256": "...",
    "payload_pid": 4120,
    "payload_image": "C:\\Users\\Public\\payload.exe",
    "started_at": "2026-11-22T12:00:00Z",
    "finished_at": "2026-11-22T12:00:30Z",
    "warnings": [],
    "error": ""
  },
  "coverage": {
    "delivered": ["defender", "etw"],
    "expected": ["defender", "etw"],
    "analyzers": {"defender": "ok", "etw": "ok"}
  },
  "events": [
    {
      "timestamp": "2026-11-22T12:00:01.250Z",
      "sensor": "defender",
      "provider": "Microsoft-Windows-Defender",
      "event": "Behavior:Win32/Example",
      "category": "defender",
      "operation": "verdict",
      "pid": 4120,
      "ppid": 4000,
      "process": "payload.exe",
      "image": "C:\\Users\\Public\\payload.exe",
      "path": "C:\\Users\\Public\\payload.exe",
      "severity": "critical",
      "signal": "verdict",
      "attrs": {"etw_event_id": 1116}
    }
  ]
}
```

### Required and common fields

Required: `schema` (`emp3r0r.telemetry/v1`), `platform` (`windows` or `linux`), and per-event `category` and `operation`. `timestamp` should be RFC3339 or RFC3339Nano; sensor-specific fields go in `attrs` (queryable via `json_extract`).

| Field | Meaning |
| :--- | :--- |
| `sensor` / `provider` | Sensor identity (`sensor` used when `provider` is absent). |
| `event` | Sensor event or rule name. |
| `category` | Normalized category: `process`, `file`, `network`, `memory`, `kernel`, `namespace`, `defender`, `analysis`, `ipc`. |
| `operation` | Normalized operation derived from native event/syscall type (e.g. `create`, `open`, `connect`, `protect`, `ptrace`, `verdict`). |
| `pid`, `tid`, `ppid`, `actor_pid`, `target_pid` | Process and thread IDs. |
| `process`, `image`, `path`, `command` | Process and object context. |
| `proto`, `src_addr`, `src_port`, `dst_addr`, `dst_port`, `bytes` | Network flow context. |
| `severity` | Normalized priority: `critical`, `high`, `medium`, `low`, or `info`. |
| `signal` | `verdict` (named high-confidence hit), `signal` (rule/behavioral hit), `baseline` (expected startup), or `noise` (harness/runtime; excluded from findings). |

### Sensor requirements

- Derive `category` and `operation` from the native event or syscall (`evt.type`, syscall name, hook name), never from rule titles.
- Keep named rule alerts (e.g. Falco) and raw syscall telemetry (e.g. Tracee) distinct in `provider` without duplicating generic findings from named alerts. Static YARA matches emit one finding per rule with `meta.severity` and matched offsets in `attrs`.
- Report missing or failed sensors in `coverage.missing` or `coverage.analyzers`; a missing sensor is a coverage gap, never a clean run.
- Keep control-plane and container-runtime events attributed to the runtime, not the payload.

Falco priority normalization: `emergency`/`alert`/`critical` -> `critical`; `error`/`warning` -> `high`; `notice` -> `medium`; `informational`/`info`/`debug` -> `info`.

## Score protocol

Every evaluated candidate records a `(score_model, score)` pair (plus an independent `memory_score`) selected from the highest-priority tier that produced an actionable signal:

| Tier | `score_model` | Source | Scale | Minimum band |
| :--- | :--- | :--- | :--- | :--- |
| 5 | `<edr-model>` (e.g. `endpointpe-v4-model`) | Endpoint ML prevention classifier probability (when above threshold) | `[0, 1]` | `0.02` |
| 4 | `findings/detection` | Actionable (`medium`+) real-world detections (EDR rules, Defender, CheckPlz, dynamic YARA, RedEdr/Tracee/Falco) | `[0, 1)` | `0.05` (`0.02` near `1.0`) |
| 3 | `findings/hygiene` | Actionable static hygiene findings (static YARA, PE/ELF hygiene) | `[0, 1)` | `0.05` (`0.02` near `1.0`) |
| 2 | `findings/memory` | Actionable deep memory-scanner findings (Moneta, PE-Sieve, Patriot, HSB) | `[0, 1)` | `0.05` (`0.02` near `1.0`) |
| 1 | `findings/low` | Residual `low`-severity findings only | `[0, 0.25)` | `0.05` |
| 0 | `""` (`clean`) | No ML verdict and no findings | `0` | none |

### Weighting and comparison rules

- **Weights and Noisy-OR**: `findings/*` models weight findings (`critical=10.0`, `high=4.0`, `medium=1.5`, `low=0.5`, `info=0`), deduplicate overlapping memory-scanner hits by region base inside `findings/memory`, anchor each analyzer bucket by its highest severity (`low` `0.05-0.25`, `medium` `0.20-0.50`, `high` `0.55-0.78`, `critical` `0.90-0.98`, saturation scale `8.0`), and combine buckets via `1 - prod(1 - p_b)`. Events marked `noise`, `baseline`, or `context` are excluded.
- **Same-tier acceptance band**: numeric scores are compared only when `champion.score_model == candidate.score_model`, with acceptance band `max(2*sigma/sqrt(k), min_band)` where `min_band` is `0.02` for ML models and `min(0.05, max(0.02, 0.25*(1-ref_score)))` for `findings/*`.
- **Tier transitions**: dropping to a lower tier with usable execution and no fresh detection high is `accepted`; moving to a higher tier is `rejected`; different models in the same tier are `neutral`.
- **Option-drift guard**: if `build_options` or `producer_options` change, the round re-measures a baseline under the new options and judges candidates against `min(drifted_baseline, retained_champion)` when models match. Unpromoted option edits are restored after the round.
- **Coverage parity**: for `findings/*` models, every baseline sensor in `coverage.delivered` and every non-failing analyzer in `coverage.analyzers` must also succeed in the candidate run; missing coverage downgrades a lower score to `neutral`.

## Reference Linux lab (PenguinBox)

PenguinBox normalizes `collector=falco` (`rule`, `priority`, `output_fields`, `evt.type`) and `collector=tracee` (`eventName`, process/container identity, syscall/LSM args) and declares both in `coverage.expected`. Rule profiles and local harness-tuning overrides are maintained on the lab host without rebuilding the guest.

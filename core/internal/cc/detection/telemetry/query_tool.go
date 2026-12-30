package telemetry

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

const TelemetrySchemaHint = `Tables:
payloads(id, payload_key, sha256, module, label, artifact_path, table_name,
  parent_id, created_at) — one row per build; table_name is a view containing
  that payload's events only.
traces(id, payload_id, run_id, external_id, module, artifact_sha256, source,
  captured_at, path, meta JSON, payload_pid, payload_image, attribution,
  coverage JSON, event_count, findings_count)
events(id, payload_id, trace_pk, event_key, ts_ns, type, source, event,
  provider, event_id, pid, tid, actor_pid, target_pid, target_tid, parent_pid,
  operation, process, target_image, path, image, address, size, protection,
  access, status, command, proto, src_addr, src_port, dst_addr, dst_port, bytes,
  stack, category, severity, signal, payload_role, attrs JSON)
findings(id, trace_pk, payload_id, stage, tool, severity, rule, indicator,
  detail, signal, created_at)
loop_cycles(loop_id, iteration, payload_id, run_id, score, level, findings,
  verdicts, trace_id, executed, execution, agent_online, network_events,
  summary JSON), loop_feedback(loop_id, iteration,
  payload_id, run_id, body JSON), loop_results(loop_id, answer JSON),
  loop_builds(loop_id, iteration, payload_id,
  artifact, sha256, log), loop_edits(loop_id, iteration, payload_id,
  next_payload_id, file, old, new, reason, kind, reverted)
loop_rounds(loop_id, round, plan, decision, champion_before, champion_after,
  champion_candidate, verdict, note, mechanism, sigma, band, created_at)
loop_candidates(id, loop_id, name, round, base_commit, trait_names JSON,
  trait_ids JSON, composition_commits JSON, tree_sha, build_options JSON,
  producer_options JSON, agent_uuid, agent_type, shellcode_sha, pack_key,
  design_key, state, verdict, reason, updated_at)
loop_evaluations(id, candidate_id, replicate, artifact_sha256, trace_pk,
  ml_model, ml_score, memory_score, ml_threshold, blocked, execution,
  detection_high, verified, runtime_summary, findings JSON, coverage JSON,
  created_at)
loop_traits(id, loop_id, name, kind, module, files JSON, effect_class, status,
  note, round, base_commit, commit_sha, branch, updated_at)
loop_champion(loop_id, commit_sha, candidate_id, traits JSON, carry JSON,
  measured, score, score_model, detection_high, findings JSON, execution,
  build_options JSON, producer_options JSON, updated_at)
loop_memory_techniques(id, mechanism, name, score_model, module, files,
  commit_sha, note, samples, wins, losses, neutral, avg_score, best_score,
  last_loop, last_iteration, last_execution, last_ml_score, best_ml_score,
  updated_at)
loop_memory_combinations(id, mechanism, module, traits JSON, commits JSON,
  score_model, note, samples, wins, losses, neutral, avg_score, best_score,
  last_score, last_loop, last_iteration, last_execution, last_ml_score,
  best_ml_score, updated_at)
Views:
cycle_history(loop_id, iteration, payload_id, payload_key, run_id, score,
  level, findings, verdicts, trace_id, executed, execution, agent_online,
  network_events, summary JSON, created_at) — includes legacy loop_cycles rows
  and round loop_evaluations joined to loop_candidates, keyed by payload.
payload_view(payload_id, payload_key, sha256, module, label, artifact_path,
  table_name, parent_id, created_at, trace_id, trace_run_id, trace_attribution)
Query cycle_history instead of joining loop_cycles or loop_evaluations by hand;
the round tables above are authoritative for modern round loops.
payload_view for stable payload_id, payload_key, and trace_id names.
Categories: process, image, module, file, network, audit, thread, defender,
query, hook, memory (ETW-TI), other.
payload_role: payload, payload-child, payload-target, payload-scan, ambient, unknown.
signal: signal, verdict, scan, info, unattributed, baseline, noise.
Use trace_pk to scope one trace, or query payloads.table_name for one payload.
Use findings for the deterministic result and events for evidence; ignore
signal='noise' and signal='baseline' unless corroborating another finding.
signal='unattributed' means payload attribution failed but the operation is
high-value; treat it as evidence and inspect the ETW-TI operation, protection,
and size.
execution=verified means the generated agent checked in; offline means the
payload never executed and its score must not be compared with an executing
cycle; unverified means verification was not configured.
json_extract(attrs,'$.field') reads raw ETW fields that have no column.
Loop tables: loop_candidates holds trait/verdict/state/reason/build_options only;
scores, execution, blocked, and ml_model live in loop_evaluations joined by
candidate_id. loop_cycles has no candidate_id; use cycle_history for loop
history and payload_view for payload keys.`

// QueryTool builds the read-only SQLite telemetry query tool.
func QueryTool(db *TelemetryDB) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "TelemetryQuery",
		Description: "Run one read-only SQLite SELECT or WITH query against the imported telemetry database.\n" + TelemetrySchemaHint,
		Prompt:      "Query imported telemetry in SQLite.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"sql":   map[string]any{"type": "string", "description": "One SELECT or WITH statement."},
				"limit": map[string]any{"type": "integer", "description": "Maximum rows to return (1-200)."},
			},
			"required": []string{"sql"},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			if db == nil {
				return tool.Errorf("telemetry database is not available"), nil
			}
			var args struct {
				SQL   string `json:"sql"`
				Limit int    `json:"limit"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return tool.Errorf("invalid arguments"), nil
			}
			res, err := db.Query(ctx, args.SQL, args.Limit)
			if err != nil {
				return tool.Errorf(db.ExplainQueryError(ctx, args.SQL, err)), nil
			}
			encoded, err := json.Marshal(res)
			if err != nil {
				return tool.Errorf(fmt.Sprintf("encode query result: %v", err)), nil
			}
			return tool.Text(model.ClipUTF8(strings.TrimSpace(string(encoded)), 32<<10)), nil
		},
	})
}

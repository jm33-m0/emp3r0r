package sourcetree

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/gitstore"
)

func GitHistoryTool(rec *gitstore.Recorder, defaultRoot string) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: evolvecore.ToolGitHistory,
		Description: "Read the loop's source-versioning record. Without commit, return the most recent commits " +
			"reachable from the retained champion branch (the live source; rejected trait branches are excluded), " +
			"with messages and changed files. With commit, return that commit's message, file stats, and unified " +
			"source diff; commit accepts a full hash or a unique 7+ hex prefix. Use LoopMemory commit_sha/commit_loop " +
			"or commits/commit_loops values and pass loop_id so the commit resolves against the owning loop's git tree.",
		Prompt: "Inspect the source commit history.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"root":    map[string]any{"type": "string", "description": "Versioned source root; defaults to the payload module."},
				"limit":   map[string]any{"type": "integer", "description": "Commit rows, default 10, at most 50."},
				"commit":  map[string]any{"type": "string", "description": "Full 40-character or unique 7+ hex commit prefix to show with its source diff."},
				"loop_id": map[string]any{"type": "string", "description": "Loop that owns the commit; use LoopMemory commit_loop/commit_loops values."},
			},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var args struct {
				Root   string `json:"root"`
				Limit  int    `json:"limit"`
				Commit string `json:"commit"`
				LoopID string `json:"loop_id"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return tool.Errorf("invalid arguments"), nil
			}
			if rec == nil {
				return tool.Errorf("git versioning is disabled for this loop"), nil
			}
			rootName := strings.TrimSpace(args.Root)
			if rootName == "" {
				rootName = defaultRoot
			}
			root, err := rec.RootByName(rootName)
			if err != nil {
				return tool.Errorf(fmt.Sprintf("%v", err)), nil
			}
			var out string
			if strings.TrimSpace(args.Commit) != "" {
				out, err = rec.ShowInLoop(ctx, root, args.LoopID, args.Commit)
			} else {
				out, err = rec.Log(ctx, root, args.Limit)
			}
			if err != nil {
				return tool.Errorf(fmt.Sprintf("%v", err)), nil
			}
			return tool.Text(out), nil
		},
	})
}

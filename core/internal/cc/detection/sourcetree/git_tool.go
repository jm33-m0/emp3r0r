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
		Description: "Read the loop's source-versioning record. Without commit, return the most recent commit messages " +
			"and changed files for a versioned root. With commit, return that commit's message and file stats. Use it " +
			"to see what earlier cycles actually changed when the SQLite edit summary is not enough.",
		Prompt: "Inspect the source commit history.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"root":   map[string]any{"type": "string", "description": "Versioned source root; defaults to the payload module."},
				"limit":  map[string]any{"type": "integer", "description": "Commit rows, default 10, at most 50."},
				"commit": map[string]any{"type": "string", "description": "Full 40-character hex commit object name to show."},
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
				out, err = rec.Show(ctx, root, args.Commit)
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

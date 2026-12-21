package sourcetree

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/sandbox"
)

const (
	defaultSignatureParts = 8
	maxSignatureParts     = 32
)

type signatureChunk struct {
	Index      int      `json:"index"`
	Offset     int64    `json:"offset"`
	Size       int64    `json:"size"`
	Findings   int      `json:"findings"`
	High       int      `json:"high"`
	Flagged    bool     `json:"flagged"`
	Rules      []string `json:"rules,omitempty"`
	Error      string   `json:"error,omitempty"`
	MD5        string   `json:"md5,omitempty"`
	UploadName string   `json:"upload_name,omitempty"`
}

// signatureDivideTool is the unknown-signature fallback: split the current
// payload into parts, statically analyze each part, and report which part
// still triggers a static detector. It does not prove an endpoint ML verdict;
// it locates a static signature when no cached YARA rule matches.
func SignatureDivideTool(client *sandbox.Client, resolveArtifact func(context.Context) (string, error)) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: evolvecore.ToolSignatureDivide,
		Description: "Split the current payload into equal parts and run the sandbox static analyzers on each part. " +
			"Use it when no cached YARA rule matches but a static signature is still suspected: the flagged part " +
			"localizes an unknown signature. Narrow offset/length and parts to bisect. This is static evidence; " +
			"the endpoint ML verdict can still be a whole-file decision.",
		Prompt: "Divide an unmatched static signature instead of reshuffling the PE.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"offset": map[string]any{"type": "integer", "description": "Range start; default 0."},
				"length": map[string]any{"type": "integer", "description": "Range length; default to end of file."},
				"parts":  map[string]any{"type": "integer", "description": "Equal parts, default 8, at most 32."},
			},
		},
		ReadOnly: func(json.RawMessage) bool { return true },
		// One call already uploads and scans every part. Do not let parallel
		// tool calls multiply that burst against the sandbox.
		Concurrent: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var args struct {
				Offset int64 `json:"offset"`
				Length int64 `json:"length"`
				Parts  int   `json:"parts"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return tool.Errorf("invalid arguments"), nil
			}
			if args.Parts <= 0 {
				args.Parts = defaultSignatureParts
			}
			if args.Parts > maxSignatureParts {
				args.Parts = maxSignatureParts
			}
			if resolveArtifact == nil {
				return tool.Errorf("resolve payload artifact: artifact resolver is not configured"), nil
			}
			path, err := resolveArtifact(ctx)
			if err != nil {
				return tool.Errorf(fmt.Sprintf("resolve payload artifact: %v", err)), nil
			}
			info, err := os.Stat(path)
			if err != nil {
				return tool.Errorf(fmt.Sprintf("stat payload artifact: %v", err)), nil
			}
			if info.Size() > maxSignatureArtifact {
				return tool.Errorf(fmt.Sprintf("payload artifact is too large to split: %d bytes", info.Size())), nil
			}
			start, end := signatureRange(args.Offset, args.Length, info.Size())
			if end <= start {
				return tool.Errorf("empty range"), nil
			}
			ranges := splitSignatureRange(start, end, args.Parts)
			if client == nil {
				return tool.Errorf("sandbox client is not configured"), nil
			}
			chunks := make([]signatureChunk, 0, len(ranges))
			for index, bounds := range ranges {
				chunk := signatureChunk{Index: index, Offset: bounds[0], Size: bounds[1] - bounds[0]}
				data, readErr := readSignatureRange(path, bounds[0], bounds[1])
				if readErr != nil {
					chunk.Error = analysis.Clip(readErr.Error(), 300)
					chunks = append(chunks, chunk)
					continue
				}
				upload, uploadErr := uploadSignatureChunk(ctx, client, data)
				if uploadErr != nil {
					chunk.Error = analysis.Clip(uploadErr.Error(), 300)
					chunks = append(chunks, chunk)
					continue
				}
				chunk.MD5 = upload.MD5
				chunk.UploadName = upload.Name
				static, analyzeErr := client.Analyze(ctx, upload.MD5, model.StageStatic, true, nil)
				if analyzeErr != nil {
					chunk.Error = analysis.Clip(analyzeErr.Error(), 300)
					chunks = append(chunks, chunk)
					continue
				}
				findings := analysis.ParseStatic(static)
				chunk.Findings = len(findings)
				for _, finding := range findings {
					if finding.Severity == "high" || finding.Severity == "critical" || finding.Signal == "verdict" {
						chunk.High++
						chunk.Flagged = true
					}
					rule := analysis.FirstNonEmpty(finding.Rule, finding.Tool, finding.Indicator)
					if rule = strings.TrimSpace(rule); rule != "" {
						chunk.Rules = analysis.AppendUnique(chunk.Rules, analysis.Clip(rule, 200))
					}
				}
				chunks = append(chunks, chunk)
			}
			data, _ := json.Marshal(map[string]any{
				"artifact": path, "offset": start, "length": end - start, "parts": args.Parts,
				"chunks": chunks,
				"note":   "flagged chunks are static-detector evidence. If every part is clean, the signature spans chunks or the verdict is whole-PE/ML; bisect a flagged range before editing source.",
			})
			return tool.Text(string(data)), nil
		},
	})
}

func splitSignatureRange(start, end int64, parts int) [][2]int64 {
	if parts < 2 {
		parts = 2
	}
	if int64(parts) > end-start {
		parts = int(end - start)
	}
	if parts < 1 {
		return nil
	}
	size := end - start
	step := (size + int64(parts) - 1) / int64(parts)
	out := make([][2]int64, 0, parts)
	for offset := start; offset < end; offset += step {
		next := offset + step
		if next > end {
			next = end
		}
		out = append(out, [2]int64{offset, next})
	}
	return out
}

func readSignatureRange(path string, start, end int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	data := make([]byte, end-start)
	if _, err := file.ReadAt(data, start); err != nil {
		return nil, err
	}
	return data, nil
}

func uploadSignatureChunk(ctx context.Context, client *sandbox.Client, data []byte) (model.Upload, error) {
	file, err := os.CreateTemp("", "")
	if err != nil {
		return model.Upload{}, err
	}
	path := file.Name()
	defer func() { _ = os.Remove(path) }()
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return model.Upload{}, err
	}
	if err := file.Close(); err != nil {
		return model.Upload{}, err
	}
	return client.Upload(ctx, path)
}

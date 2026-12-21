package sourcetree

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/elastic"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/pathutil"
)

const maxSignatureArtifact = pathutil.MaxArtifactBytes

var (
	yaraStringPattern = regexp.MustCompile(`(\$[A-Za-z0-9_]+)\s*=\s*(?:"((?:\\.|[^"\\])*)"|'((?:\\.|[^'\\])*)'|\{\s*([0-9A-Fa-f?\s]+)\s*\}|/((?:\\.|[^/\\])*)/)\s*([A-Za-z ]*)`)
	yaraCountOfThem   = regexp.MustCompile(`(?i)\b(\d+)\s+of\s+them\b`)
)

// yaraPattern is one literal from a YARA strings section. Conditions that need
// offset arithmetic, file size, or modules are reported as unsupported rather
// than guessed.
type yaraPattern struct {
	ID     string
	Text   []byte
	Mask   []byte // non-nil for a hex string with wildcard nibbles
	Regex  *regexp.Regexp
	Nocase bool
	Wide   bool
}

type yaraPatternHit struct {
	ID     string `json:"id"`
	Offset int64  `json:"offset"`
	Length int    `json:"length"`
}

// yaraPatternMatch keeps the matched span, not just its start. Regex patterns
// have no literal Text, so the length must come from the match indexes.
type yaraPatternMatch struct {
	Offset int64
	Length int
}

type yaraRuleHit struct {
	RuleID         string           `json:"rule_id"`
	Name           string           `json:"name"`
	Matched        bool             `json:"matched"`
	Condition      string           `json:"condition,omitempty"`
	Patterns       []yaraPatternHit `json:"patterns,omitempty"`
	PatternTotal   int              `json:"pattern_total"`
	PatternMatched int              `json:"pattern_matched"`
	FirstOffset    int64            `json:"first_offset,omitempty"`
	LastEnd        int64            `json:"last_end,omitempty"`
	RegionHex      string           `json:"region_hex,omitempty"`
	Unsupported    bool             `json:"unsupported,omitempty"`
}

// signatureLocateTool turns the public YARA corpus into an offset probe. It
// does not run YARA; it extracts literal and simple hex/regex strings and
// reports where they occur in the current payload. A match is a static
// signature candidate, not proof that the endpoint ML classifier fired.
func SignatureLocateTool(rulesDB *elastic.DB, resolveArtifact func(context.Context) (string, error)) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: evolvecore.ToolSignatureLocate,
		Description: "Scan the current payload against cached Elastic YARA rules and report matching string offsets. " +
			"Use ElasticRuleSearch first to find the rule kind/yara; pass its rule_id here. Use offset/length to divide " +
			"the sample and localize a hit. YARA matches are static signature candidates; they do not prove the " +
			"endpointpe-v4-model verdict came from the same rule.",
		Prompt: "Locate the static signature bytes before changing PE shape.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"rule_id": map[string]any{"type": "string", "description": "Exact YARA rule_id from ElasticRuleSearch."},
				"query":   map[string]any{"type": "string", "description": "YARA name, family, API, or string when rule_id is unknown."},
				"offset":  map[string]any{"type": "integer", "description": "Range start; default 0."},
				"length":  map[string]any{"type": "integer", "description": "Range length; default to end of file."},
				"limit":   map[string]any{"type": "integer", "description": "Maximum rules, default 10, at most 20."},
			},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var args struct {
				RuleID string `json:"rule_id"`
				Query  string `json:"query"`
				Offset int64  `json:"offset"`
				Length int64  `json:"length"`
				Limit  int    `json:"limit"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return tool.Errorf("invalid arguments"), nil
			}
			if rulesDB == nil {
				return tool.Errorf("Elastic rule cache is empty; ask the operator to run detect_loop elastic-rules-sync"), nil
			}
			if strings.TrimSpace(args.RuleID) == "" && strings.TrimSpace(args.Query) == "" {
				return tool.Errorf("rule_id or query is required"), nil
			}
			if args.Limit <= 0 || args.Limit > 20 {
				args.Limit = 10
			}
			rules, err := rulesDB.SearchKind(ctx, args.Query, args.RuleID, "yara", args.Limit)
			if err != nil {
				return tool.Errorf(fmt.Sprintf("read YARA rules: %v", err)), nil
			}
			if len(rules) == 0 {
				return tool.Text("no cached YARA rule matched; query ElasticRuleSearch for a behavior rule or use the alert evidence"), nil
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
				return tool.Errorf(fmt.Sprintf("payload artifact is too large to scan: %d bytes", info.Size())), nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return tool.Errorf(fmt.Sprintf("read payload artifact: %v", err)), nil
			}
			start, end := signatureRange(args.Offset, args.Length, int64(len(data)))
			hits := make([]yaraRuleHit, 0, len(rules))
			for _, rule := range rules {
				parsed, condition := parseYARAPatterns(rule.Query)
				hit := scanYARARule(rule, parsed, condition, data, start, end)
				if hit.PatternTotal > 0 || hit.Unsupported {
					hits = append(hits, hit)
				}
			}
			sum := sha256.Sum256(data)
			dataJSON, _ := json.Marshal(map[string]any{
				"artifact": path, "sha256": hex.EncodeToString(sum[:]), "offset": start, "length": end - start,
				"rules": hits,
				"note":  "YARA strings are static signature candidates; a match does not prove endpointpe-v4-model fired. Narrow offset/length to divide the sample and localize a hit.",
			})
			return tool.Text(string(dataJSON)), nil
		},
	})
}

func signatureRange(offset, length, size int64) (int64, int64) {
	if size < 0 {
		size = 0
	}
	if offset < 0 {
		offset = 0
	}
	if offset > size {
		offset = size
	}
	end := size
	// Compare against the remaining size so a huge length cannot overflow
	// offset+length. offset <= size here, so end-offset is non-negative.
	if length > 0 && length < end-offset {
		end = offset + length
	}
	return offset, end
}

// parseYARAPatterns extracts literal, hex, and regex strings and returns the
// condition text for a best-effort all/any/N-of-them evaluation.
func parseYARAPatterns(query string) ([]yaraPattern, string) {
	matches := yaraStringPattern.FindAllStringSubmatch(query, 256)
	patterns := make([]yaraPattern, 0, len(matches))
	for _, match := range matches {
		id := match[1]
		modifiers := strings.ToLower(match[6])
		pattern := yaraPattern{ID: id, Nocase: strings.Contains(modifiers, "nocase"), Wide: strings.Contains(modifiers, "wide")}
		switch {
		case match[2] != "" || match[3] != "":
			text := match[2]
			if match[3] != "" {
				text = match[3]
			}
			pattern.Text = yaraUnescape(text)
			if pattern.Wide {
				pattern.Text = utf16LE(pattern.Text)
			}
		case match[4] != "":
			raw, mask, ok := yaraHex(match[4])
			if !ok {
				continue
			}
			pattern.Text = raw
			pattern.Mask = mask
		case match[5] != "":
			expr := match[5]
			if pattern.Wide {
				continue
			}
			if pattern.Nocase {
				expr = "(?i)" + expr
			}
			re, err := regexp.Compile(expr)
			if err != nil {
				continue
			}
			pattern.Regex = re
		default:
			continue
		}
		if len(pattern.Text) > 0 || pattern.Regex != nil {
			patterns = append(patterns, pattern)
		}
	}
	condition := ""
	if index := strings.LastIndex(strings.ToLower(query), "condition:"); index >= 0 {
		condition = strings.TrimSpace(query[index+len("condition:"):])
	}
	return patterns, condition
}

func scanYARARule(rule elastic.RuleHit, patterns []yaraPattern, condition string, data []byte, start, end int64) yaraRuleHit {
	hit := yaraRuleHit{RuleID: rule.RuleID, Name: rule.Name, Condition: analysis.Clip(condition, 300), PatternTotal: len(patterns)}
	if len(patterns) == 0 {
		hit.Unsupported = true
		return hit
	}
	startIndex, endIndex := int(start), int(end)
	if startIndex < 0 {
		startIndex = 0
	}
	if endIndex > len(data) {
		endIndex = len(data)
	}
	if startIndex > endIndex {
		startIndex = endIndex
	}
	scoped := data[startIndex:endIndex]
	hasHit := false
	for _, pattern := range patterns {
		// Scan the selected range directly. Scanning the whole file with a hit
		// limit lets earlier matches exhaust the limit before the range starts.
		for _, match := range matchYARAPattern(pattern, scoped, 8) {
			offset := match.Offset + start
			hit.Patterns = append(hit.Patterns, yaraPatternHit{ID: pattern.ID, Offset: offset, Length: match.Length})
			if !hasHit || offset < hit.FirstOffset {
				hit.FirstOffset = offset
				hasHit = true
			}
			if end := offset + int64(match.Length); end > hit.LastEnd {
				hit.LastEnd = end
			}
		}
	}
	matchedIDs := make(map[string]bool)
	for _, match := range hit.Patterns {
		matchedIDs[match.ID] = true
	}
	hit.PatternMatched = len(matchedIDs)
	if hasHit {
		hit.RegionHex = hexPreview(data, hit.FirstOffset, 64)
	}
	lower := strings.ToLower(condition)
	switch {
	case strings.Contains(lower, "all of them"):
		hit.Matched = hit.PatternMatched == hit.PatternTotal
	case strings.Contains(lower, "any of them"):
		hit.Matched = hit.PatternMatched > 0
	case yaraCountOfThem.MatchString(condition):
		count, err := strconv.ParseUint(yaraCountOfThem.FindStringSubmatch(condition)[1], 10, 64)
		hit.Matched = err == nil && hit.PatternMatched >= 0 && uint64(hit.PatternMatched) >= count
	default:
		hit.Matched = hit.PatternMatched > 0
	}
	return hit
}

func matchYARAPattern(pattern yaraPattern, data []byte, limit int) []yaraPatternMatch {
	if limit <= 0 {
		return nil
	}
	if pattern.Regex != nil {
		indexes := pattern.Regex.FindAllIndex(data, limit)
		out := make([]yaraPatternMatch, 0, len(indexes))
		for _, index := range indexes {
			out = append(out, yaraPatternMatch{Offset: int64(index[0]), Length: index[1] - index[0]})
		}
		return out
	}
	if len(pattern.Text) == 0 {
		return nil
	}
	if pattern.Mask != nil {
		offsets := matchMasked(data, pattern.Text, pattern.Mask, limit)
		out := make([]yaraPatternMatch, 0, len(offsets))
		for _, offset := range offsets {
			out = append(out, yaraPatternMatch{Offset: offset, Length: len(pattern.Text)})
		}
		return out
	}
	needle := pattern.Text
	haystack := data
	if pattern.Nocase {
		needle = bytes.ToLower(needle)
		haystack = bytes.ToLower(data)
	}
	out := make([]yaraPatternMatch, 0, limit)
	offset := 0
	for len(out) < limit {
		index := bytes.Index(haystack[offset:], needle)
		if index < 0 {
			break
		}
		out = append(out, yaraPatternMatch{Offset: int64(offset + index), Length: len(needle)})
		offset += index + 1
	}
	return out
}

func matchMasked(data, text, mask []byte, limit int) []int64 {
	var out []int64
	for start := 0; start+len(text) <= len(data) && len(out) < limit; start++ {
		matched := true
		for i := range text {
			if data[start+i]&mask[i] != text[i]&mask[i] {
				matched = false
				break
			}
		}
		if matched {
			out = append(out, int64(start))
		}
	}
	return out
}

func yaraUnescape(text string) []byte {
	if unquoted, err := strconv.Unquote(`"` + text + `"`); err == nil {
		return []byte(unquoted)
	}
	return []byte(text)
}

func yaraHex(text string) ([]byte, []byte, bool) {
	tokens := strings.Fields(text)
	out := make([]byte, 0, len(tokens))
	mask := make([]byte, 0, len(tokens))
	for _, token := range tokens {
		if len(token) != 2 {
			return nil, nil, false
		}
		value, tokenMask, ok := yaraHexByte(token)
		if !ok {
			return nil, nil, false
		}
		out = append(out, value)
		mask = append(mask, tokenMask)
	}
	if len(out) == 0 {
		return nil, nil, false
	}
	for _, item := range mask {
		if item != 0xFF {
			return out, mask, true
		}
	}
	return out, nil, true
}

func yaraHexByte(token string) (byte, byte, bool) {
	var value, mask byte
	for i := 0; i < 2; i++ {
		shift := uint(4 * (1 - i))
		switch char := token[i]; {
		case char == '?':
			// wildcard nibble
		case char >= '0' && char <= '9':
			value |= (char - '0') << shift
			mask |= 0xF << shift
		case char >= 'a' && char <= 'f':
			value |= (char - 'a' + 10) << shift
			mask |= 0xF << shift
		case char >= 'A' && char <= 'F':
			value |= (char - 'A' + 10) << shift
			mask |= 0xF << shift
		default:
			return 0, 0, false
		}
	}
	return value, mask, true
}

func utf16LE(text []byte) []byte {
	if len(text) > int(^uint(0)>>1)/2 {
		return nil
	}
	out := make([]byte, 0, len(text)*2)
	for _, char := range text {
		out = append(out, char, 0)
	}
	return out
}

// hexPreview is reserved for a bounded local view of a hit.
func hexPreview(data []byte, start, length int64) string {
	if start < 0 || start >= int64(len(data)) {
		return ""
	}
	end := start + length
	if end > int64(len(data)) {
		end = int64(len(data))
	}
	return hex.EncodeToString(data[start:end])
}

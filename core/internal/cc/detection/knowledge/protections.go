package knowledge

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	elasticProtectionsURL    = "https://github.com/elastic/protections-artifacts/archive/refs/heads/main.tar.gz"
	elasticProtectionsSource = "protections-artifacts"
)

// ProtectionsOptions controls one download of Elastic Endpoint behavior
// and YARA artifacts. Only this sync writes the cache.
type ProtectionsOptions struct {
	URL    string
	Client *http.Client
	Logf   func(string)
}

var yaraRuleName = regexp.MustCompile(`(?m)^\s*rule\s+([A-Za-z_][A-Za-z0-9_]*)`)

func TOMLVersion(value string) int { return tomlVersion(value) }

func DownloadProtectionsArtifacts(ctx context.Context, client *http.Client, source string, logf func(string)) (int, error) {
	_, count, err := downloadProtectionsArtifacts(ctx, client, source, logf)
	return count, err
}

func protectionsRefFromURL(rawURL string) string {
	u := strings.TrimSpace(rawURL)
	if u == "" {
		return "main"
	}
	if idx := strings.LastIndex(u, "/"); idx >= 0 && idx+1 < len(u) {
		base := u[idx+1:]
		for _, suffix := range []string{".tar.gz", ".tgz", ".zip"} {
			base = strings.TrimSuffix(base, suffix)
		}
		if base = strings.TrimSpace(base); base != "" {
			return base
		}
	}
	return "main"
}

func writeProtectionsRules(
	ctx context.Context, tx *sql.Tx, rules map[string]storedElasticRule, ref string, stats *SyncStats,
) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM elastic_rules_fts
		WHERE rule_id IN (SELECT rule_id FROM elastic_rules WHERE source = ?)`, elasticProtectionsSource); err != nil {
		return fmt.Errorf("clear protections index: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM elastic_rules WHERE source = ?`, elasticProtectionsSource); err != nil {
		return fmt.Errorf("clear protections rules: %w", err)
	}
	if ref == "" {
		ref = "main"
	}
	now := time.Now().Unix()
	for _, id := range sortedElasticRuleIDs(rules) {
		rule := rules[id]
		if err := insertElasticRuleRows(ctx, tx, "protections rule", rule, rule.Kind,
			elasticProtectionsSource, ref, now); err != nil {
			return err
		}
		switch rule.Kind {
		case "behavior":
			stats.BehaviorRules++
		case "yara":
			stats.YARARules++
		case "ransomware":
			stats.RansomwareRules++
		}
		stats.Rules++
	}
	return nil
}

// SyncProtectionsArtifacts downloads the public Elastic Endpoint protections
// repository and replaces the Endpoint behavior and YARA rows in the cache.
// The SIEM rows from SyncElasticRules are left untouched.
func SyncProtectionsArtifacts(ctx context.Context, db *DB, opts ProtectionsOptions) (SyncStats, error) {
	stats := SyncStats{Path: db.Path()}
	if db == nil || db.db == nil {
		return stats, fmt.Errorf("elastic rules database is not open for writing")
	}
	source := strings.TrimSpace(opts.URL)
	if source == "" {
		source = elasticProtectionsURL
	}
	client := opts.Client
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Minute}
	}
	logf := opts.Logf
	if logf == nil {
		logf = func(string) {}
	}
	rules, skipped, err := downloadProtectionsArtifacts(ctx, client, source, logf)
	if err != nil {
		return stats, err
	}
	stats.Skipped = skipped
	tx, err := db.db.BeginTx(ctx, nil)
	if err != nil {
		return stats, fmt.Errorf("begin protections sync: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	ref := protectionsRefFromURL(source)
	if err := writeProtectionsRules(ctx, tx, rules, ref, &stats); err != nil {
		return stats, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO elastic_rules_meta(key, value) VALUES('protections_version', ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, ref); err != nil {
		return stats, fmt.Errorf("record protections version: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return stats, fmt.Errorf("commit protections sync: %w", err)
	}
	logf(fmt.Sprintf("protections artifacts: cached %d endpoint rules (%d behavior, %d YARA) in %s",
		stats.Rules, stats.BehaviorRules, stats.YARARules, db.Path()))
	return stats, nil
}

func downloadProtectionsArtifacts(ctx context.Context, client *http.Client, source string, logf func(string)) (map[string]storedElasticRule, int, error) {
	source = strings.TrimSpace(source)
	if source == "" {
		source = elasticProtectionsURL
	}
	parsed, err := url.Parse(source)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, 0, fmt.Errorf("invalid protections archive URL %q", source)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("download protections artifacts: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("download protections artifacts: HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > maxElasticPackageSize {
		return nil, 0, fmt.Errorf("protections archive is too large: %d bytes (limit %d)", resp.ContentLength, maxElasticPackageSize)
	}
	gz, err := gzip.NewReader(io.LimitReader(resp.Body, maxElasticPackageSize+1))
	if err != nil {
		return nil, 0, fmt.Errorf("read protections archive: %w", err)
	}
	defer func() { _ = gz.Close() }()
	decompressed := &io.LimitedReader{R: gz, N: maxElasticUncompressed + 1}
	tr := tar.NewReader(decompressed)
	rules := make(map[string]storedElasticRule)
	skipped := 0
	entries := 0
	var total int64
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, skipped, fmt.Errorf("read protections archive: %w", err)
		}
		entries++
		if entries > maxElasticArchiveEntries {
			return nil, skipped, fmt.Errorf("protections archive has too many entries: %d (limit %d)", entries, maxElasticArchiveEntries)
		}
		if header.Typeflag != tar.TypeReg {
			continue
		}
		name := strings.TrimPrefix(header.Name, "./")
		kind := protectionsArtifactKind(name)
		if kind == "" {
			continue
		}
		raw, ok := readProtectionsArtifact(tr, header)
		if !ok {
			skipped++
			continue
		}
		total += int64(len(raw))
		if total > maxElasticUncompressed {
			return nil, skipped, fmt.Errorf("protections archive expands beyond %d bytes", maxElasticUncompressed)
		}
		rule, ok := parseProtectionsArtifact(kind, name, raw)
		if !ok {
			skipped++
			continue
		}
		rules[rule.RuleID] = rule
	}
	if decompressed.N <= 0 {
		return nil, skipped, fmt.Errorf("protections archive expands beyond %d bytes", maxElasticUncompressed)
	}
	if len(rules) == 0 {
		return nil, skipped, fmt.Errorf("protections archive contained no usable rules")
	}
	logf(fmt.Sprintf("protections artifacts: parsed %d rules from %s", len(rules), source))
	return rules, skipped, nil
}

func protectionsArtifactKind(name string) string {
	lower := strings.ToLower(name)
	switch {
	case strings.Contains(lower, "/behavior/rules/") && strings.HasSuffix(lower, ".toml"):
		return "behavior"
	case strings.Contains(lower, "/yara/rules/") &&
		(strings.HasSuffix(lower, ".yar") || strings.HasSuffix(lower, ".yara")):
		return "yara"
	case strings.Contains(lower, "/ransomware/artifact.lua"):
		return "ransomware"
	}
	return ""
}

func readProtectionsArtifact(tr *tar.Reader, header *tar.Header) ([]byte, bool) {
	if header.Size <= 0 || header.Size > maxElasticRuleFile {
		return nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(tr, maxElasticRuleFile+1))
	if err != nil || len(raw) > maxElasticRuleFile {
		return nil, false
	}
	return raw, true
}

func parseProtectionsArtifact(kind, name string, raw []byte) (storedElasticRule, bool) {
	switch kind {
	case "behavior":
		return parseBehaviorRule(name, raw)
	case "yara":
		return parseYARARule(name, raw)
	case "ransomware":
		return parseRansomwareArtifact(raw)
	}
	return storedElasticRule{}, false
}

func elasticProtectionsTags(tags []string) (tagsJSON, tagsText string) {
	data, _ := json.Marshal(tags)
	return string(data), strings.Join(tags, " ")
}

func behaviorRuleTags(name string) []string {
	tags := []string{"Endpoint: Behavior", "License: Elastic License 2.0"}
	for _, osName := range []string{"windows", "linux", "macos"} {
		if strings.Contains(strings.ToLower(name), "/"+osName+"/") {
			tags = append(tags, "OS: "+osName)
		}
	}
	return tags
}

func parseBehaviorRule(name string, raw []byte) (storedElasticRule, bool) {
	text := string(raw)
	id := tomlString(text, "id")
	ruleName := tomlString(text, "name")
	query := tomlMultiline(text, "query")
	if id == "" || ruleName == "" || query == "" {
		return storedElasticRule{}, false
	}
	description := tomlMultiline(text, "description")
	version := tomlString(text, "version")
	threats := tomlSection(text, "[[threat]]", "[internal]")
	if threats == "" {
		threats = "[]"
	}
	tags := behaviorRuleTags(name)
	tagsJSON, tagsText := elasticProtectionsTags(tags)
	return storedElasticRule{
		RuleHit: RuleHit{
			RuleID: "behavior:" + id, Name: ruleName, Kind: "behavior", Source: elasticProtectionsSource,
			Description: description, Query: query, Language: "eql", Severity: "high",
			Tags: tags, Version: tomlVersion(version), Threats: threats,
		},
		TagsJSON:    tagsJSON,
		ThreatsJSON: threats,
		TagsText:    tagsText,
		ThreatsText: threats,
	}, true
}

func parseRansomwareArtifact(raw []byte) (storedElasticRule, bool) {
	if len(raw) == 0 {
		return storedElasticRule{}, false
	}
	tags := []string{"Endpoint: Ransomware Protection", "License: Elastic License 2.0"}
	tagsJSON, tagsText := elasticProtectionsTags(tags)
	return storedElasticRule{
		RuleHit: RuleHit{
			RuleID: "ransomware:artifact.lua", Name: "Elastic ransomware protection artifact",
			Kind: "ransomware", Source: elasticProtectionsSource,
			Description: "Elastic Endpoint ransomware protection behavior artifact",
			Query:       string(raw), Language: "lua", Severity: "critical", Tags: tags,
		},
		TagsJSON: tagsJSON, ThreatsJSON: "[]", TagsText: tagsText,
	}, true
}

func yaraRuleID(name string) string {
	relative := name
	if index := strings.Index(strings.ToLower(relative), "/yara/rules/"); index >= 0 {
		relative = relative[index+len("/yara/rules/"):]
	}
	return "yara:" + strings.TrimSuffix(path.Clean(relative), path.Ext(relative))
}

func parseYARARule(name string, raw []byte) (storedElasticRule, bool) {
	match := yaraRuleName.FindSubmatch(raw)
	if len(match) < 2 {
		return storedElasticRule{}, false
	}
	ruleName := string(match[1])
	tags := []string{"YARA", "Endpoint: Malware Protection", "License: Elastic License 2.0"}
	tagsJSON, tagsText := elasticProtectionsTags(tags)
	return storedElasticRule{
		RuleHit: RuleHit{
			RuleID: yaraRuleID(name), Name: ruleName, Kind: "yara", Source: elasticProtectionsSource,
			Description: "Elastic Endpoint YARA rule", Query: string(raw), Language: "yara",
			Severity: "high", Tags: tags,
		},
		TagsJSON:    tagsJSON,
		ThreatsJSON: "[]",
		TagsText:    tagsText,
		ThreatsText: "",
	}, true
}

// tomlString reads one basic string value. Behavior rules keep simple names and
// ids, so a full TOML parser would add a dependency for no information.
func tomlString(text, key string) string {
	prefix := key + " = "
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, prefix) && !strings.HasPrefix(line, key+"=") {
			continue
		}
		value := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(strings.TrimPrefix(line, key)), "="))
		if unquoted, err := strconv.Unquote(value); err == nil {
			return unquoted
		}
		return strings.Trim(value, `"'`)
	}
	return ""
}

// tomlMultiline reads a triple-quoted TOML string used for descriptions and
// EQL queries.
func tomlMultiline(text, key string) string {
	for _, quote := range []string{`"""`, `'''`} {
		marker := key + " = " + quote
		start := strings.Index(text, marker)
		if start < 0 {
			continue
		}
		start += len(marker)
		end := strings.Index(text[start:], quote)
		if end < 0 {
			continue
		}
		return strings.TrimSpace(text[start : start+end])
	}
	return ""
}

// tomlSection returns the text from marker to stop, used for MITRE threat
// blocks without parsing every nested table.
func tomlSection(text, marker, stop string) string {
	start := strings.Index(text, marker)
	if start < 0 {
		return ""
	}
	rest := text[start:]
	if end := strings.Index(rest, stop); end >= 0 {
		rest = rest[:end]
	}
	return strings.TrimSpace(rest)
}

func tomlVersion(value string) int {
	value = strings.Trim(strings.TrimSpace(value), `"'`)
	if value == "" {
		return 0
	}
	parts := strings.Split(value, ".")
	digits := strings.TrimFunc(parts[len(parts)-1], func(r rune) bool {
		return r < '0' || r > '9'
	})
	n, err := strconv.Atoi(digits)
	if err != nil {
		return 0
	}
	return n
}

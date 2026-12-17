package detection

import (
	"archive/zip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	elasticRulesSchemaVersion = 2
	elasticRulesPackage       = "security_detection_engine"
	elasticRulesRegistry      = "https://epr.elastic.co"
	elasticRulesSource        = "detection-rules"
	maxElasticRuleFile        = 2 << 20
	maxElasticRuleHits        = 20
	// The registry package and the protections archive are public but remote.
	// Cap the compressed download, the decompressed total, and the archive
	// entry count so a compromised mirror or a custom --protections-url cannot
	// exhaust disk or memory with a zip/gzip bomb.
	maxElasticPackageSize    = 128 << 20
	maxElasticUncompressed   = 512 << 20
	maxElasticArchiveEntries = 100_000
)

// ElasticRulesPath returns the prebuilt-rule cache path inside a detection
// store.
func ElasticRulesPath(storeRoot string) string {
	return filepath.Join(strings.TrimSpace(storeRoot), "elastic_rules.db")
}

// ElasticRule hit is one prebuilt rule. Query and threat data are the public
// rule definition, not an Elastic Defend alert or its ML verdict.
type ElasticRuleHit struct {
	RuleID      string   `json:"rule_id"`
	Name        string   `json:"name"`
	Kind        string   `json:"kind,omitempty"`
	Source      string   `json:"source,omitempty"`
	Description string   `json:"description,omitempty"`
	Query       string   `json:"query,omitempty"`
	Language    string   `json:"language,omitempty"`
	Severity    string   `json:"severity,omitempty"`
	RiskScore   int      `json:"risk_score,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	Threats     string   `json:"threats,omitempty"`
	Version     int      `json:"version,omitempty"`
}

// ElasticRulesSyncStats reports one cache refresh.
type ElasticRulesSyncStats struct {
	Path            string `json:"path"`
	PackageVersion  string `json:"package_version"`
	Rules           int    `json:"rules"`
	BehaviorRules   int    `json:"behavior_rules,omitempty"`
	YARARules       int    `json:"yara_rules,omitempty"`
	RansomwareRules int    `json:"ransomware_rules,omitempty"`
	Skipped         int    `json:"skipped"`
}

// ElasticRulesSyncOptions controls one download from the public Elastic
// package registry. The loop reads the cache offline; only this sync writes it.
type ElasticRulesSyncOptions struct {
	Registry string
	Package  string
	Version  string
	Client   *http.Client
	Logf     func(string)
}

// ElasticRulesDB is the SQLite FTS cache of Elastic prebuilt detection rules.
type ElasticRulesDB struct {
	path string
	db   *sql.DB
}

const elasticRulesSchema = `
CREATE TABLE IF NOT EXISTS elastic_rules (
	rule_id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	kind TEXT NOT NULL DEFAULT 'siem',
	description TEXT NOT NULL DEFAULT '',
	query TEXT NOT NULL DEFAULT '',
	language TEXT NOT NULL DEFAULT '',
	severity TEXT NOT NULL DEFAULT '',
	risk_score INTEGER NOT NULL DEFAULT 0,
	tags TEXT NOT NULL DEFAULT '[]',
	threats TEXT NOT NULL DEFAULT '[]',
	version INTEGER NOT NULL DEFAULT 0,
	package_version TEXT NOT NULL DEFAULT '',
	source TEXT NOT NULL DEFAULT '',
	synced_at INTEGER NOT NULL DEFAULT 0
);
CREATE VIRTUAL TABLE IF NOT EXISTS elastic_rules_fts USING fts5(
	rule_id UNINDEXED, name, description, rule_query, tags, threats,
	tokenize='porter'
);
CREATE TABLE IF NOT EXISTS elastic_rules_meta (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
);`

// OpenElasticRulesDB opens the cache. A read-only open of a missing or empty
// cache returns an error the caller surfaces as "run elastic-rules-sync".
func OpenElasticRulesDB(path string, writable bool) (*ElasticRulesDB, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, fmt.Errorf("elastic rules database path is required")
	}
	if writable {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, fmt.Errorf("create elastic rules directory: %w", err)
		}
	}
	dsn := "file:" + (&url.URL{Path: path}).EscapedPath()
	if writable {
		return openWritableElasticRulesDB(path, dsn)
	}
	return openReadOnlyElasticRulesDB(path, dsn)
}

func execElasticPragmas(db *sql.DB, pragmas []string) error {
	for _, pragma := range pragmas {
		if _, err := db.Exec(pragma); err != nil {
			return err
		}
	}
	return nil
}

func openWritableElasticRulesDB(path, dsn string) (*ElasticRulesDB, error) {
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open elastic rules database: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	pragmas := []string{"PRAGMA journal_mode=WAL", "PRAGMA synchronous=NORMAL", "PRAGMA busy_timeout=5000"}
	if err := execElasticPragmas(db, pragmas); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("configure elastic rules database: %w", err)
	}
	var storedSchema string
	_ = db.QueryRow(`SELECT value FROM elastic_rules_meta WHERE key = 'schema_version'`).Scan(&storedSchema)
	if storedSchema != fmt.Sprint(elasticRulesSchemaVersion) {
		// The cache is derived data; a layout change is a clean rebuild.
		if _, err := db.Exec(`DROP TABLE IF EXISTS elastic_rules_fts; DROP TABLE IF EXISTS elastic_rules;`); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("reset elastic rules schema: %w", err)
		}
	}
	if _, err := db.Exec(elasticRulesSchema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("create elastic rules schema: %w", err)
	}
	if _, err := db.Exec(`INSERT INTO elastic_rules_meta(key, value) VALUES('schema_version', ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, fmt.Sprint(elasticRulesSchemaVersion)); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("record elastic rules schema: %w", err)
	}
	if err := restrictElasticRuleFiles(path); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("restrict elastic rules database: %w", err)
	}
	return &ElasticRulesDB{path: path, db: db}, nil
}

func openReadOnlyElasticRulesDB(path, dsn string) (*ElasticRulesDB, error) {
	ro, err := sql.Open("sqlite", dsn+"?mode=rw")
	if err != nil {
		return nil, fmt.Errorf("open elastic rules database: %w", err)
	}
	ro.SetMaxOpenConns(1)
	ro.SetMaxIdleConns(1)
	pragmas := []string{"PRAGMA busy_timeout=5000", "PRAGMA query_only=ON"}
	if err := execElasticPragmas(ro, pragmas); err != nil {
		_ = ro.Close()
		return nil, fmt.Errorf("configure elastic rules query connection: %w", err)
	}
	var name string
	if err := ro.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name='elastic_rules_fts'`).Scan(&name); err != nil {
		_ = ro.Close()
		return nil, fmt.Errorf("elastic rules cache is empty; run detect_loop elastic-rules-sync")
	}
	if err := restrictElasticRuleFiles(path); err != nil {
		_ = ro.Close()
		return nil, fmt.Errorf("restrict elastic rules database: %w", err)
	}
	return &ElasticRulesDB{path: path, db: ro}, nil
}

func restrictElasticRuleFiles(path string) error {
	var errs []error
	for _, name := range []string{path, path + "-wal", path + "-shm"} {
		if err := os.Chmod(name, 0o600); err != nil && !os.IsNotExist(err) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Path returns the database path.
func (db *ElasticRulesDB) Path() string {
	if db == nil {
		return ""
	}
	return db.path
}

// Close releases the database handle.
func (db *ElasticRulesDB) Close() error {
	if db == nil || db.db == nil {
		return nil
	}
	return errors.Join(restrictElasticRuleFiles(db.path), db.db.Close())
}

// Stats returns the rule count and package version.
func (db *ElasticRulesDB) Stats(ctx context.Context) (ElasticRulesSyncStats, error) {
	stats := ElasticRulesSyncStats{Path: db.Path()}
	if db == nil || db.db == nil {
		return stats, fmt.Errorf("elastic rules database is not open")
	}
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM elastic_rules`).Scan(&stats.Rules); err != nil {
		return stats, err
	}
	_ = db.db.QueryRowContext(ctx, `SELECT value FROM elastic_rules_meta WHERE key = 'package_version'`).Scan(&stats.PackageVersion)
	return stats, nil
}

// Search looks up a rule by exact rule_id or by full-text query. The result is
// bounded so a model turn cannot pull the entire rule set.
func (db *ElasticRulesDB) Search(ctx context.Context, query, ruleID string, limit int) ([]ElasticRuleHit, error) {
	return db.search(ctx, query, ruleID, "", limit)
}

// SearchKind is Search restricted to one rule kind (siem, behavior, yara, or
// ransomware). SignatureLocate uses it to read the YARA corpus.
func (db *ElasticRulesDB) SearchKind(ctx context.Context, query, ruleID, kind string, limit int) ([]ElasticRuleHit, error) {
	return db.search(ctx, query, ruleID, strings.TrimSpace(kind), limit)
}

func (db *ElasticRulesDB) search(ctx context.Context, query, ruleID, kind string, limit int) ([]ElasticRuleHit, error) {
	if db == nil || db.db == nil {
		return nil, fmt.Errorf("elastic rules cache is empty; run detect_loop elastic-rules-sync")
	}
	if limit <= 0 || limit > maxElasticRuleHits {
		limit = 5
	}
	ruleID = strings.TrimSpace(ruleID)
	if ruleID != "" {
		return db.searchElasticRuleID(ctx, ruleID, kind)
	}
	if strings.TrimSpace(query) == "" {
		return db.listElasticRules(ctx, kind, limit)
	}
	return db.searchElasticRulesFTS(ctx, query, kind, limit)
}

func (db *ElasticRulesDB) searchElasticRuleID(ctx context.Context, ruleID, kind string) ([]ElasticRuleHit, error) {
	row := db.db.QueryRowContext(ctx, `
		SELECT rule_id, name, kind, source, description, query, language, severity, risk_score,
		       tags, threats, version FROM elastic_rules
		WHERE (rule_id = ? OR rule_id = 'behavior:' || ?) AND (? = '' OR kind = ?)`,
		ruleID, ruleID, kind, kind)
	hit, err := scanElasticRule(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return []ElasticRuleHit{hit}, nil
}

func (db *ElasticRulesDB) listElasticRules(ctx context.Context, kind string, limit int) ([]ElasticRuleHit, error) {
	rows, err := db.db.QueryContext(ctx, `
		SELECT rule_id, name, kind, source, description, query, language, severity, risk_score,
		       tags, threats, version FROM elastic_rules
		WHERE (? = '' OR kind = ?) ORDER BY name LIMIT ?`, kind, kind, limit)
	if err != nil {
		return nil, fmt.Errorf("list elastic rules: %w", err)
	}
	defer rows.Close()
	return scanElasticRuleRows(rows)
}

func (db *ElasticRulesDB) searchElasticRulesFTS(ctx context.Context, query, kind string, limit int) ([]ElasticRuleHit, error) {
	match := elasticFTSQuery(query)
	rows, err := db.db.QueryContext(ctx, `
		SELECT r.rule_id, r.name, r.kind, r.source, r.description, r.query, r.language, r.severity,
		       r.risk_score, r.tags, r.threats, r.version
		FROM elastic_rules_fts f JOIN elastic_rules r ON r.rule_id = f.rule_id
		WHERE elastic_rules_fts MATCH ? AND (? = '' OR r.kind = ?) ORDER BY rank LIMIT ?`,
		match, kind, kind, limit)
	if err != nil {
		return nil, fmt.Errorf("search elastic rules: %w", err)
	}
	defer rows.Close()
	return scanElasticRuleRows(rows)
}

func scanElasticRuleRows(rows *sql.Rows) ([]ElasticRuleHit, error) {
	var out []ElasticRuleHit
	for rows.Next() {
		hit, err := scanElasticRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, hit)
	}
	return out, rows.Err()
}

type elasticRuleScanner interface {
	Scan(dest ...any) error
}

func scanElasticRule(row elasticRuleScanner) (ElasticRuleHit, error) {
	var hit ElasticRuleHit
	var tags, threats string
	err := row.Scan(&hit.RuleID, &hit.Name, &hit.Kind, &hit.Source, &hit.Description, &hit.Query, &hit.Language,
		&hit.Severity, &hit.RiskScore, &tags, &threats, &hit.Version)
	if err != nil {
		return hit, err
	}
	_ = json.Unmarshal([]byte(tags), &hit.Tags)
	hit.Threats = threats
	return hit, nil
}

// elasticFTSQuery quotes every token so punctuation in an alert title cannot
// become FTS5 syntax. A query with no usable token matches nothing.
func elasticFTSQuery(query string) string {
	terms := strings.FieldsFunc(strings.ToLower(query), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' && r != '-' && r != '.'
	})
	if len(terms) == 0 {
		return `""`
	}
	if len(terms) > 8 {
		terms = terms[:8]
	}
	for i, term := range terms {
		terms[i] = `"` + strings.ReplaceAll(term, `"`, `""`) + `"`
	}
	return strings.Join(terms, " OR ")
}

func normalizeElasticRulesRegistry(registry string) (string, error) {
	registry = strings.TrimRight(strings.TrimSpace(registry), "/")
	if registry == "" {
		registry = elasticRulesRegistry
	}
	parsed, err := url.Parse(registry)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return "", fmt.Errorf("invalid Elastic package registry %q", registry)
	}
	return registry, nil
}

func sortedElasticRuleIDs(rules map[string]storedElasticRule) []string {
	ids := make([]string, 0, len(rules))
	for id := range rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func insertElasticRuleRows(
	ctx context.Context, tx *sql.Tx, label string, rule storedElasticRule,
	kind, source, packageVersion string, syncedAt int64,
) error {
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO elastic_rules(rule_id, name, kind, description, query, language, severity,
			risk_score, tags, threats, version, package_version, source, synced_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		rule.RuleID, rule.Name, kind, rule.Description, rule.Query, rule.Language, rule.Severity,
		rule.RiskScore, rule.TagsJSON, rule.ThreatsJSON, rule.Version, packageVersion,
		source, syncedAt); err != nil {
		return fmt.Errorf("store %s %s: %w", label, rule.RuleID, err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO elastic_rules_fts(rule_id, name, description, rule_query, tags, threats)
		VALUES(?,?,?,?,?,?)`,
		rule.RuleID, rule.Name, rule.Description, rule.Query, rule.TagsText, rule.ThreatsText); err != nil {
		return fmt.Errorf("index %s %s: %w", label, rule.RuleID, err)
	}
	return nil
}

func writeElasticRules(
	ctx context.Context, tx *sql.Tx, version string,
	rules map[string]storedElasticRule, stats *ElasticRulesSyncStats,
) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM elastic_rules_fts
		WHERE rule_id IN (SELECT rule_id FROM elastic_rules WHERE source = ?)`, elasticRulesSource); err != nil {
		return fmt.Errorf("clear elastic rule index: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM elastic_rules WHERE source = ?`, elasticRulesSource); err != nil {
		return fmt.Errorf("clear elastic rules: %w", err)
	}
	now := time.Now().Unix()
	for _, id := range sortedElasticRuleIDs(rules) {
		rule := rules[id]
		if err := insertElasticRuleRows(ctx, tx, "elastic rule", rule, "siem",
			elasticRulesSource, version, now); err != nil {
			return err
		}
		stats.Rules++
	}
	return nil
}

// SyncElasticRules downloads the public Elastic prebuilt-rule package and
// replaces the local cache. Rules are deduplicated by rule_id keeping the
// highest rule version in the package.
func SyncElasticRules(ctx context.Context, db *ElasticRulesDB, opts ElasticRulesSyncOptions) (ElasticRulesSyncStats, error) {
	stats := ElasticRulesSyncStats{Path: db.Path()}
	if db == nil || db.db == nil {
		return stats, fmt.Errorf("elastic rules database is not open for writing")
	}
	registry, err := normalizeElasticRulesRegistry(opts.Registry)
	if err != nil {
		return stats, err
	}
	pkg := strings.TrimSpace(opts.Package)
	if pkg == "" {
		pkg = elasticRulesPackage
	}
	client := opts.Client
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Minute}
	}
	version, download, err := resolveElasticRulesPackage(ctx, client, registry, pkg, opts.Version)
	if err != nil {
		return stats, err
	}
	stats.PackageVersion = version
	logf := opts.Logf
	if logf == nil {
		logf = func(string) {}
	}
	logf(fmt.Sprintf("elastic rules: package %s %s (%s)", pkg, version, download))
	zipPath, err := downloadElasticRulesPackage(ctx, client, registry+download)
	if err != nil {
		return stats, err
	}
	defer os.Remove(zipPath)
	rules, skipped, err := readElasticRulesPackage(zipPath)
	if err != nil {
		return stats, err
	}
	stats.Skipped = skipped
	tx, err := db.db.BeginTx(ctx, nil)
	if err != nil {
		return stats, fmt.Errorf("begin elastic rules sync: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := writeElasticRules(ctx, tx, version, rules, &stats); err != nil {
		return stats, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO elastic_rules_meta(key, value) VALUES('package_version', ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, version); err != nil {
		return stats, fmt.Errorf("record elastic rules package: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return stats, fmt.Errorf("commit elastic rules sync: %w", err)
	}
	logf(fmt.Sprintf("elastic rules: cached %d rules in %s", stats.Rules, db.Path()))
	return stats, nil
}

type eprSearchItem struct {
	Version  string `json:"version"`
	Release  string `json:"release"`
	Download string `json:"download"`
}

func fetchElasticPackageItems(ctx context.Context, client *http.Client, searchURL string) ([]eprSearchItem, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, searchURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("query Elastic package registry: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("query Elastic package registry: HTTP %d", resp.StatusCode)
	}
	var items []eprSearchItem
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&items); err != nil {
		return nil, fmt.Errorf("decode Elastic package registry: %w", err)
	}
	return items, nil
}

func pickElasticPackageItem(items []eprSearchItem, want string) eprSearchItem {
	var best eprSearchItem
	for _, item := range items {
		if !strings.EqualFold(item.Release, "ga") {
			continue
		}
		if want != "" {
			if item.Version == want {
				return item
			}
			continue
		}
		if best.Version == "" || compareElasticVersion(item.Version, best.Version) > 0 {
			best = item
		}
	}
	return best
}

func resolveElasticRulesPackage(ctx context.Context, client *http.Client, registry, pkg, want string) (string, string, error) {
	searchURL := registry + "/search?" + url.Values{"package": {pkg}, "prerelease": {"false"}}.Encode()
	items, err := fetchElasticPackageItems(ctx, client, searchURL)
	if err != nil {
		return "", "", err
	}
	best := pickElasticPackageItem(items, want)
	if best.Version == "" || best.Download == "" {
		return "", "", fmt.Errorf("Elastic package registry returned no matching %s package", pkg)
	}
	if !strings.HasPrefix(best.Download, "/") {
		return "", "", fmt.Errorf("Elastic package download path is not absolute: %q", best.Download)
	}
	return best.Version, best.Download, nil
}

func compareElasticVersion(a, b string) int {
	split := func(v string) []int {
		parts := strings.Split(v, ".")
		out := make([]int, len(parts))
		for i, part := range parts {
			digits := strings.TrimFunc(part, func(r rune) bool { return r < '0' || r > '9' })
			n, err := strconv.Atoi(digits)
			if err == nil {
				out[i] = n
			}
		}
		return out
	}
	aa, bb := split(a), split(b)
	for i := 0; i < len(aa) || i < len(bb); i++ {
		var av, bv int
		if i < len(aa) {
			av = aa[i]
		}
		if i < len(bb) {
			bv = bb[i]
		}
		if av != bv {
			return av - bv
		}
	}
	return 0
}

func downloadElasticRulesPackage(ctx context.Context, client *http.Client, source string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("download Elastic rules package: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download Elastic rules package: HTTP %d", resp.StatusCode)
	}
	return saveElasticRulesPackage(resp.Body, resp.ContentLength)
}

func saveElasticRulesPackage(body io.Reader, contentLength int64) (string, error) {
	if contentLength > maxElasticPackageSize {
		return "", fmt.Errorf("Elastic rules package is too large: %d bytes (limit %d)", contentLength, maxElasticPackageSize)
	}
	tmp, err := os.CreateTemp("", "elastic-rules-*.zip")
	if err != nil {
		return "", fmt.Errorf("create Elastic rules temp file: %w", err)
	}
	path := tmp.Name()
	written, err := io.Copy(tmp, io.LimitReader(body, maxElasticPackageSize+1))
	if err != nil {
		_ = tmp.Close()
		_ = os.Remove(path)
		return "", fmt.Errorf("download Elastic rules package: %w", err)
	}
	if written > maxElasticPackageSize {
		_ = tmp.Close()
		_ = os.Remove(path)
		return "", fmt.Errorf("Elastic rules package is too large: %d bytes (limit %d)", written, maxElasticPackageSize)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}

type elasticRuleAttrs struct {
	RuleID      string          `json:"rule_id"`
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Query       json.RawMessage `json:"query"`
	Language    string          `json:"language"`
	Severity    string          `json:"severity"`
	RiskScore   int             `json:"risk_score"`
	Tags        []string        `json:"tags"`
	Threat      json.RawMessage `json:"threat"`
	Version     int             `json:"version"`
}

type storedElasticRule struct {
	ElasticRuleHit
	TagsJSON    string
	ThreatsJSON string
	TagsText    string
	ThreatsText string
}

func isElasticRulePackageEntry(name string) bool {
	return strings.Contains(name, "/kibana/security_rule/") && strings.HasSuffix(name, ".json")
}

func parseElasticRuleDocument(raw []byte) (storedElasticRule, bool) {
	var document struct {
		Attributes elasticRuleAttrs `json:"attributes"`
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		return storedElasticRule{}, false
	}
	attrs := document.Attributes
	if strings.TrimSpace(attrs.RuleID) == "" || strings.TrimSpace(attrs.Name) == "" {
		return storedElasticRule{}, false
	}
	rule := storedElasticRule{
		ElasticRuleHit: ElasticRuleHit{
			RuleID: attrs.RuleID, Name: attrs.Name, Description: attrs.Description,
			Query: decodeElasticQuery(attrs.Query), Language: attrs.Language,
			Severity: attrs.Severity, RiskScore: attrs.RiskScore,
			Tags: attrs.Tags, Version: attrs.Version,
		},
		ThreatsJSON: "[]",
	}
	if len(attrs.Threat) > 0 {
		rule.ThreatsJSON = string(attrs.Threat)
	}
	tags, _ := json.Marshal(attrs.Tags)
	rule.TagsJSON = string(tags)
	rule.TagsText = strings.Join(attrs.Tags, " ")
	rule.ThreatsText = stripJSONText(attrs.Threat)
	return rule, true
}

func readElasticRulesPackage(path string) (map[string]storedElasticRule, int, error) {
	reader, err := zip.OpenReader(path)
	if err != nil {
		return nil, 0, fmt.Errorf("open Elastic rules package: %w", err)
	}
	defer reader.Close()
	if len(reader.File) > maxElasticArchiveEntries {
		return nil, 0, fmt.Errorf("Elastic rules package has too many entries: %d (limit %d)", len(reader.File), maxElasticArchiveEntries)
	}
	rules := make(map[string]storedElasticRule)
	skipped := 0
	var total int64
	for _, file := range reader.File {
		if !isElasticRulePackageEntry(file.Name) {
			continue
		}
		if file.UncompressedSize64 == 0 || file.UncompressedSize64 > maxElasticRuleFile {
			skipped++
			continue
		}
		raw, err := readZipFile(file)
		if err != nil {
			skipped++
			continue
		}
		total += int64(len(raw))
		if total > maxElasticUncompressed {
			return nil, skipped, fmt.Errorf("Elastic rules package expands beyond %d bytes", maxElasticUncompressed)
		}
		rule, ok := parseElasticRuleDocument(raw)
		if !ok {
			skipped++
			continue
		}
		if previous, ok := rules[rule.RuleID]; ok && previous.Version >= rule.Version {
			continue
		}
		rules[rule.RuleID] = rule
	}
	if len(rules) == 0 {
		return nil, skipped, fmt.Errorf("Elastic rules package contained no valid rules")
	}
	return rules, skipped, nil
}

func readZipFile(file *zip.File) ([]byte, error) {
	rc, err := file.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, maxElasticRuleFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxElasticRuleFile {
		return nil, fmt.Errorf("zip entry %q expands beyond %d bytes", file.Name, maxElasticRuleFile)
	}
	return data, nil
}

func decodeElasticQuery(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return text
	}
	return string(raw)
}

// stripJSONText turns the threat JSON into indexed prose without keeping a
// second copy of the document.
func stripJSONText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var builder strings.Builder
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	for {
		token, err := decoder.Token()
		if err != nil {
			break
		}
		if text, ok := token.(string); ok {
			builder.WriteString(text)
			builder.WriteByte(' ')
		}
	}
	return strings.TrimSpace(builder.String())
}

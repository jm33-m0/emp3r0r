package detection

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

func TestOpenElasticRulesWarnsWhenMissing(t *testing.T) {
	e := &evolver{
		cfg:  EvolveConfig{StoreRoot: t.TempDir(), Stages: []string{"edr"}},
		logf: func(logging.Class, string, ...any) {},
	}
	e.openElasticRules()
	if e.rules != nil {
		t.Fatal("opened a rules database that does not exist")
	}
	if !strings.Contains(e.rulesState, "elastic-rules-sync") {
		t.Fatalf("rules state = %q", e.rulesState)
	}
}

func TestElasticRulesSyncAndSearch(t *testing.T) {
	zipData := elasticRulesFixtureZip(t)
	protections := protectionsFixtureTar(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/search":
			_, _ = w.Write([]byte(`[{"version":"9.0.0","release":"ga","download":"/epr/rules.zip"}]`))
		case "/epr/rules.zip":
			_, _ = w.Write(zipData)
		case "/protections.tar.gz":
			_, _ = w.Write(protections)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "elastic_rules.db")
	db, err := OpenElasticRulesDB(path, true)
	if err != nil {
		t.Fatal(err)
	}
	stats, err := SyncElasticRules(context.Background(), db, ElasticRulesSyncOptions{Registry: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Rules != 2 || stats.PackageVersion != "9.0.0" {
		t.Fatalf("stats = %+v", stats)
	}
	endpoint, err := SyncProtectionsArtifacts(context.Background(), db, ProtectionsSyncOptions{URL: server.URL + "/protections.tar.gz"})
	if err != nil {
		t.Fatal(err)
	}
	if endpoint.BehaviorRules != 1 || endpoint.YARARules != 1 || endpoint.RansomwareRules != 1 {
		t.Fatalf("protections stats = %+v", endpoint)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	ro, err := OpenElasticRulesDB(path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	hits, err := ro.Search(context.Background(), "credential dumping", "", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 || hits[0].RuleID != "rule-a" || hits[0].Name != "LSASS Credential Access" {
		t.Fatalf("hits = %+v", hits)
	}
	exact, err := ro.Search(context.Background(), "", "rule-a", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(exact) != 1 || exact[0].Version != 2 {
		t.Fatalf("exact = %+v", exact)
	}
	behavior, err := ro.Search(context.Background(), "", "behavior:behavior-1", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(behavior) != 1 || behavior[0].Kind != "behavior" {
		t.Fatalf("behavior = %+v", behavior)
	}
	yaraHits, err := ro.Search(context.Background(), "DirectInput", "", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(yaraHits) == 0 {
		t.Fatal("no behavior/YARA hit for DirectInput")
	}
	e := &evolver{cfg: EvolveConfig{Stages: []string{"edr"}}, rules: ro}
	result, err := e.elasticRuleSearchTool().Call(context.Background(), json.RawMessage(`{"query":"credential"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := result.Flatten(); !strings.Contains(got, "LSASS Credential Access") || !strings.Contains(got, "Elastic License 2.0") {
		t.Fatalf("tool result = %s", got)
	}
}

func elasticRulesFixtureZip(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	files := map[string]string{
		"security_detection_engine-9.0.0/kibana/security_rule/rule-a_1.json": `{"attributes":{"rule_id":"rule-a","name":"Old Credential Rule","description":"old","query":"process.name : \"old.exe\"","language":"eql","severity":"low","risk_score":21,"tags":["Windows"],"threat":[],"version":1}}`,
		"security_detection_engine-9.0.0/kibana/security_rule/rule-a_2.json": `{"attributes":{"rule_id":"rule-a","name":"LSASS Credential Access","description":"credential dumping via lsass","query":"process.name : \"lsass.exe\"","language":"eql","severity":"high","risk_score":73,"tags":["Windows","Credential Access"],"threat":[{"framework":"MITRE ATT&CK","technique":{"id":"T1003","name":"OS Credential Dumping"}}],"version":2}}`,
		"security_detection_engine-9.0.0/kibana/security_rule/rule-b_1.json": `{"attributes":{"rule_id":"rule-b","name":"Process Injection","description":"remote thread creation","query":"event.action : \"create_remote_thread\"","language":"eql","severity":"medium","risk_score":47,"tags":["Windows"],"threat":[],"version":1}}`,
	}
	for name, body := range files {
		entry, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func protectionsFixtureTar(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	files := map[string]string{
		"protections-artifacts-main/behavior/rules/windows/keystroke_directinput.toml": `[rule]
description = """
Detects attempts to enumerate keystroke state using the Windows DirectInput API.
"""
id = "behavior-1"
name = "Keystroke Input Capture via DirectInput"
version = "1.0.13"
query = '''
api where process.Ext.api.name == "RegisterRawInputDevices"
'''
[[threat]]
framework = "MITRE ATT&CK"
[[threat.technique]]
id = "T1056"
name = "Input Capture"
[threat.tactic]
id = "TA0009"
name = "Collection"
[internal]
min_endpoint_version = "8.10.0"
`,
		"protections-artifacts-main/ransomware/artifact.lua": `return {}`,
		"protections-artifacts-main/yara/rules/test_keylogger.yar": `rule Test_Yara_Keylogger {
 meta:
  description = "test DirectInput keylogger"
 strings:
  $a = "DirectInput"
 condition:
  $a
}`,
	}
	for name, body := range files {
		header := &tar.Header{Name: name, Mode: 0o600, Size: int64(len(body))}
		if err := tw.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestElasticFTSQueryQuotesPunctuation(t *testing.T) {
	got := elasticFTSQuery("Malware Prevention Alert! rule_id=abc")
	want := `"malware" OR "prevention" OR "alert" OR "rule_id" OR "abc"`
	if got != want {
		t.Fatalf("query = %q, want %q", got, want)
	}
}

func TestTomlVersionParsesExtractedValue(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  int
	}{
		{"1.0.13", 13},
		{`"2.3"`, 3},
		{" 1.0.7 ", 7},
		{"", 0},
	} {
		if got := tomlVersion(tc.value); got != tc.want {
			t.Fatalf("tomlVersion(%q) = %d, want %d", tc.value, got, tc.want)
		}
	}
}

func TestDownloadProtectionsRejectsNonHTTPURL(t *testing.T) {
	_, _, err := downloadProtectionsArtifacts(context.Background(), http.DefaultClient, "file:///etc/passwd", func(string) {})
	if err == nil || !strings.Contains(err.Error(), "invalid protections archive URL") {
		t.Fatalf("error = %v, want URL scheme rejection", err)
	}
}

func TestDownloadElasticRulesPackageRejectsOversizedContentLength(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", strconv.FormatInt(maxElasticPackageSize+1, 10))
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	_, err := downloadElasticRulesPackage(context.Background(), server.Client(), server.URL)
	if err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("error = %v, want size rejection", err)
	}
}

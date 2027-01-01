package knowledge

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

const knowledgeTechniquesSchema = `
CREATE TABLE IF NOT EXISTS knowledge_techniques (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	doc_id INTEGER NOT NULL REFERENCES knowledge_documents(id) ON DELETE CASCADE,
	doc_ref TEXT NOT NULL UNIQUE,
	notebook TEXT NOT NULL DEFAULT '',
	title TEXT NOT NULL DEFAULT '',
	platform TEXT NOT NULL DEFAULT 'windows',
	detectors TEXT NOT NULL DEFAULT '',
	mechanisms TEXT NOT NULL DEFAULT '',
	apis TEXT NOT NULL DEFAULT '',
	summary_excerpt TEXT NOT NULL DEFAULT '',
	updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS knowledge_techniques_platform ON knowledge_techniques(platform);
`

// ReindexStats reports what one offline reindex pass updated.
type ReindexStats struct {
	Documents   int  `json:"documents"`
	Indexed     int  `json:"indexed"`
	FTSRebuilt  bool `json:"fts_rebuilt"`
	SchemaFrom  string `json:"schema_from,omitempty"`
	SchemaTo    int  `json:"schema_to"`
}

// TechniqueCard is a compact, structured view of one knowledge document
// indexed by target detectors, platform, mechanisms, and key APIs.
type TechniqueCard struct {
	DocRef         string   `json:"document_ref"`
	Notebook       string   `json:"notebook"`
	Title          string   `json:"title"`
	Platform       string   `json:"platform"`
	Detectors      []string `json:"detectors,omitempty"`
	Mechanisms     []string `json:"mechanisms,omitempty"`
	APIs           []string `json:"apis,omitempty"`
	SummaryExcerpt string   `json:"summary_excerpt,omitempty"`
	Score          float64  `json:"score,omitempty"`
}

type tagRule struct {
	tag      string
	patterns []string
}

var detectorTagRules = []tagRule{
	{tag: "moneta", patterns: []string{"moneta"}},
	{tag: "moneta/abnormal-private-executable-memory", patterns: []string{"abnormal private executable", "private executable memory", "unbacked executable", "private rx", "private rwx"}},
	{tag: "moneta/modified-code", patterns: []string{"modified code", "stomped module", "module stomping", "dll hollowing", "module overloading", "working set"}},
	{tag: "moneta/modified-pe-header", patterns: []string{"modified pe header", "pe header", "headerless"}},
	{tag: "moneta/thread-non-image", patterns: []string{"thread within non-image", "non-image memory", "unbacked thread", "start address"}},
	{tag: "pe_sieve", patterns: []string{"pe-sieve", "pe_sieve", "pesieve", "hollows_hunter", "hollows hunter"}},
	{tag: "pe_sieve/implanted-shc", patterns: []string{"implanted_shc", "implanted shellcode", "shellcode fluctuation", "private shellcode", "unbacked shellcode", "memory scanner"}},
	{tag: "pe_sieve/implanted-pe", patterns: []string{"implanted_pe", "implanted pe", "reflective dll", "module overloading", "module shifting", "phantom dll"}},
	{tag: "pe_sieve/hooked", patterns: []string{"hooked", "iat hook", "inline hook", "module stomping"}},
	{tag: "hsb", patterns: []string{"hunt-sleeping-beacons", "hunt sleeping beacons", "sleeping beacons", "hsb"}},
	{tag: "hsb/suspicious-timer", patterns: []string{"ntcontinue", "createtimerqueuetimer", "tpalloctimer", "ekko", "foliage", "zilean", "deathsleep", "comegon", "sleep obfuscation", "sleepmask", "sleep mask"}},
	{tag: "hsb/callstack", patterns: []string{"call stack spoof", "callstack spoof", "stack spoof", "silentmoonwalk", "draugr", "callstackmasker", "unwind", "return address", "non-executable page", "abnormal page in callstack"}},
	{tag: "patriot", patterns: []string{"patriot", "elevated unbacked", "pe integrity"}},
	{tag: "etwti", patterns: []string{"etw-ti", "etwti", "threat-intelligence", "threat intelligence", "kernel_threatint"}},
	{tag: "telemetry/thread-context", patterns: []string{"setcontextthread", "ntsetcontextthread", "setthreadcontext", "thread hijacking"}},
	{tag: "telemetry/self-rwx", patterns: []string{"rwx", "page_execute_readwrite", "virtualalloc", "ntallocatevirtualmemory"}},
	{tag: "telemetry/self-exec-protect", patterns: []string{"virtualprotect", "ntprotectvirtualmemory", "page_execute_read", "fluctuation"}},
	{tag: "telemetry/cross-process", patterns: []string{"writeprocessmemory", "virtualallocex", "virtualprotectex", "createremotethread", "queueuserapc", "process injection", "threadpool"}},
	{tag: "defender", patterns: []string{"windows defender", "msmpeng", "mpclient", "defender", "behavior:win32"}},
	{tag: "elastic", patterns: []string{"elastic", "endpointpe", "elastic defend", "eql"}},
	{tag: "yara", patterns: []string{"yara", "signature", "static detection"}},
	{tag: "amsi", patterns: []string{"amsi", "etw patch", "etw bypass", "clr"}},
	{tag: "pe-hygiene", patterns: []string{"pe checksum", "pe header", "entropy", "import address table", "rich header", "versioninfo", "code signing", "overlay"}},
	{tag: "linux", patterns: []string{"memfd", "ebpf", "falco", "tracee", "ptrace", "ld_preload", "io_uring", "elf"}},
}

var mechanismTagRules = []tagRule{
	{tag: "sleep-obfuscation", patterns: []string{"sleep obfuscation", "sleepmask", "sleep mask", "ekko", "foliage", "zilean", "cronos", "deathsleep", "comegon", "gargoyle", "deepsleep", "shelter"}},
	{tag: "shellcode-fluctuation", patterns: []string{"shellcodefluctuation", "shellcode fluctuation", "page_noaccess", "page_guard", "fluctuate", "veh"}},
	{tag: "module-stomp", patterns: []string{"module stomping", "module stomp", "dll hollowing", "stomping"}},
	{tag: "module-overloading", patterns: []string{"module overloading", "module shifting", "moduleshifting", "phantom dll", "transacted hollowing", "txf", "ghosting", "doppelganging", "herpaderping"}},
	{tag: "section-map", patterns: []string{"ntcreatesection", "ntmapviewofsection", "sec_image", "section mapping", "mapped section"}},
	{tag: "callstack-spoofing", patterns: []string{"call stack spoof", "callstack spoof", "stack spoof", "silentmoonwalk", "draugr", "loudsunrun", "callstackmasker", "desync", "cet"}},
	{tag: "indirect-syscall", patterns: []string{"indirect syscall", "direct syscall", "hell's gate", "halos gate", "tartarus", "syswhispers", "recycledgate", "freshycalls", "unhooking"}},
	{tag: "crystal-palace", patterns: []string{"crystal palace", "tradecraft garden", "pico", "udrl", "reflective loader", "aceldr", "kaynldr", "boku"}},
	{tag: "threadpool-injection", patterns: []string{"pool party", "poolparty", "tpalloc", "thread pool", "threadpool", "work item", "timer queue"}},
	{tag: "veh-hwbp", patterns: []string{"hardware breakpoint", "hwbp", "vectored exception", "veh", "dr0", "tampering syscall"}},
	{tag: "com-evasion", patterns: []string{"comegon", "com hijack", "dcom", "rpc", "alpc"}},
	{tag: "pe-carrier", patterns: []string{"pe overlay", "resource section", "versioninfo", "import table", "entropy", "signature", "certificate"}},
	{tag: "apc-injection", patterns: []string{"early bird", "ntqueueapcthread", "queueuserapc", "special user apc"}},
	{tag: "linux-memfd", patterns: []string{"memfd_create", "fexecve", "elf loader", "userland exec", "shared object"}},
}

var trackedAPIs = []string{
	"NtCreateSection", "NtMapViewOfSection", "NtUnmapViewOfSection",
	"NtAllocateVirtualMemory", "NtProtectVirtualMemory", "NtWriteVirtualMemory",
	"NtCreateThreadEx", "NtSetContextThread", "NtGetContextThread", "NtContinue",
	"NtQueueApcThread", "NtQueueApcThreadEx", "NtTestAlert", "NtWaitForSingleObject",
	"NtSetInformationVirtualMemory", "NtCreateTransaction",
	"VirtualAlloc", "VirtualProtect", "LoadLibraryEx", "LdrLoadDll",
	"SystemFunction032", "CreateTimerQueueTimer", "TpAllocTimer", "TpSetTimer",
	"AddVectoredExceptionHandler", "RtlCaptureContext", "SetThreadContext",
	"CreateFileMapping", "MapViewOfFile", "memfd_create", "io_uring",
}

var (
	hexAddrRE        = regexp.MustCompile(`\b(?:0x)?[0-9a-fA-F]{7,16}(?::(?:0x)?[0-9a-fA-F]+)?\b`)
	summaryHeaderRE  = regexp.MustCompile(`(?is)^title:\s*[^\n]*\n+(?:type:\s*[^\n]*\n+)?(?:short summary[^:]*:\s*)?`)
	querySynonyms    = map[string][]string{
		"pe_sieve":      {"pe-sieve", "pesieve", "sieve"},
		"pe-sieve":      {"pe_sieve", "pesieve", "sieve"},
		"pesieve":       {"pe-sieve", "pe_sieve", "sieve"},
		"hsb":           {"hunt", "sleeping", "beacons"},
		"implanted_shc": {"implanted", "shellcode", "unbacked"},
		"implanted-shc": {"implanted", "shellcode", "unbacked"},
		"implanted_pe":  {"implanted", "module", "overloading", "stomping"},
		"implanted-pe":  {"implanted", "module", "overloading", "stomping"},
		"etwti":         {"etw", "threat", "intelligence"},
		"etw-ti":        {"etw", "threat", "intelligence"},
		"sleepmask":     {"sleep", "obfuscation", "mask"},
		"smw":           {"call", "stack", "spoofing"},
		"unbacked":      {"private", "executable", "unbacked"},
	}
	queryStopWords = map[string]bool{
		"detection": true, "evasion": true, "bypass": true, "finding": true,
		"findings": true, "rule": true, "rules": true, "payload": true,
		"windows": true, "linux": true, "scanner": true, "scanners": true,
		"memory": true, "region": true, "regions": true, "abnormal": true,
		"likely": true, "contains": true, "high": true, "medium": true,
		"low": true, "critical": true, "telemetry": true,
	}
)

// extractTechniqueCard derives structured detector, mechanism, platform, and
// API tags from one document deterministically (no LLM or network calls).
func extractTechniqueCard(docRef, notebook, title, summary, content string) TechniqueCard {
	combined := strings.ToLower(title + "\n" + summary + "\n" + clipUTF8(content, 24000))
	head := strings.ToLower(title + "\n" + summary)

	platform := inferDocPlatform(notebook, combined)
	detectors := matchTagRules(detectorTagRules, head, combined)
	mechanisms := matchTagRules(mechanismTagRules, head, combined)
	apis := matchTrackedAPIs(title + "\n" + summary + "\n" + clipUTF8(content, 16000))
	excerpt := cleanSummaryExcerpt(summary, content, 280)

	return TechniqueCard{
		DocRef:         docRef,
		Notebook:       strings.ToLower(strings.TrimSpace(notebook)),
		Title:          sanitizeKnowledgeText(title),
		Platform:       platform,
		Detectors:      detectors,
		Mechanisms:     mechanisms,
		APIs:           apis,
		SummaryExcerpt: excerpt,
	}
}

func inferDocPlatform(notebook, combined string) string {
	nb := strings.ToLower(strings.TrimSpace(notebook))
	winHints := 0
	linHints := 0
	for _, w := range []string{"ntdll", "kernel32", "virtualalloc", "virtualprotect", "pe-sieve", "moneta", "amsi", "lsass", "defender", "sysmon", "etw", "win32", "dll", "coff", "bof", "peb"} {
		if strings.Contains(combined, w) {
			winHints++
		}
	}
	for _, l := range []string{"memfd_create", "ld_preload", "io_uring", "/proc/self", "falco", "tracee", "ebpf", "elf binary", "linux kernel", "glibc", "ptrace"} {
		if strings.Contains(combined, l) {
			linHints++
		}
	}
	if nb == "amsi" || nb == "lsass" || nb == "defender" || nb == "com" || nb == "vulndrivers" || nb == "crystalstardust" {
		winHints += 3
	}
	switch {
	case linHints >= 2 && winHints >= 2:
		return "both"
	case linHints >= 2 && winHints == 0:
		return "linux"
	default:
		return "windows"
	}
}

func matchTagRules(rules []tagRule, head, combined string) []string {
	type hit struct {
		tag   string
		score int
	}
	var hits []hit
	for _, rule := range rules {
		score := 0
		for _, pat := range rule.patterns {
			if strings.Contains(head, pat) {
				score += 3
			} else if strings.Contains(combined, pat) {
				score++
			}
		}
		if score > 0 {
			hits = append(hits, hit{tag: rule.tag, score: score})
		}
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].score != hits[j].score {
			return hits[i].score > hits[j].score
		}
		return hits[i].tag < hits[j].tag
	})
	out := make([]string, 0, min(len(hits), 10))
	for _, h := range hits {
		out = append(out, h.tag)
		if len(out) >= 10 {
			break
		}
	}
	return out
}

func matchTrackedAPIs(text string) []string {
	var out []string
	for _, api := range trackedAPIs {
		if strings.Contains(text, api) {
			out = append(out, api)
			if len(out) >= 8 {
				break
			}
		}
	}
	return out
}

func cleanSummaryExcerpt(summary, content string, limit int) string {
	src := strings.TrimSpace(summary)
	if src == "" {
		src = strings.TrimSpace(content)
	}
	src = summaryHeaderRE.ReplaceAllString(src, "")
	src = strings.TrimLeft(src, "-*• \t\r\n")
	lines := strings.Split(src, "\n")
	var kept []string
	for _, line := range lines {
		t := strings.TrimSpace(strings.TrimLeft(line, "-*• "))
		if t == "" {
			continue
		}
		low := strings.ToLower(t)
		if strings.HasPrefix(low, "title:") || strings.HasPrefix(low, "type:") || strings.HasPrefix(low, "url:") || strings.HasPrefix(low, "short summary") {
			continue
		}
		kept = append(kept, t)
		if len(strings.Join(kept, " ")) >= limit {
			break
		}
	}
	joined := sanitizeKnowledgeText(strings.Join(kept, " "))
	return clipUTF8(joined, limit)
}

func upsertTechniqueCardTx(ctx context.Context, tx *sql.Tx, docID int64, docRef, notebook, title, summary, content string) error {
	card := extractTechniqueCard(docRef, notebook, title, summary, content)
	_, err := tx.ExecContext(ctx, `
		INSERT INTO knowledge_techniques
			(doc_id, doc_ref, notebook, title, platform, detectors, mechanisms, apis, summary_excerpt, updated_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(doc_ref) DO UPDATE SET
			doc_id = excluded.doc_id,
			notebook = excluded.notebook,
			title = excluded.title,
			platform = excluded.platform,
			detectors = excluded.detectors,
			mechanisms = excluded.mechanisms,
			apis = excluded.apis,
			summary_excerpt = excluded.summary_excerpt,
			updated_at = excluded.updated_at`,
		docID, card.DocRef, card.Notebook, card.Title, card.Platform,
		strings.Join(card.Detectors, ","), strings.Join(card.Mechanisms, ","),
		strings.Join(card.APIs, ","), card.SummaryExcerpt, time.Now().UTC().Unix())
	return err
}

// Reindex upgrades knowledge.db to schema v2 (porter FTS5 tokenizer +
// structured knowledge_techniques table) in place without any network calls.
func (k *KnowledgeDB) Reindex(ctx context.Context) (ReindexStats, error) {
	stats := ReindexStats{SchemaTo: knowledgeSchemaVersion}
	if k == nil || k.db == nil {
		return stats, fmt.Errorf("knowledge database is not open for writing")
	}
	defer func() { _ = restrictKnowledgeFiles(k.path) }()

	_ = k.db.QueryRowContext(ctx, `SELECT value FROM knowledge_meta WHERE key = 'schema_version'`).Scan(&stats.SchemaFrom)

	tx, err := k.db.BeginTx(ctx, nil)
	if err != nil {
		return stats, err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, knowledgeTechniquesSchema); err != nil {
		return stats, fmt.Errorf("create knowledge_techniques: %w", err)
	}

	// Rebuild FTS5 with porter stemming whenever upgrading from v1 or when the
	// FTS table definition does not use the porter tokenizer.
	var ftsSQL string
	_ = tx.QueryRowContext(ctx, `SELECT COALESCE(sql, '') FROM sqlite_master WHERE type='table' AND name='knowledge_fts'`).Scan(&ftsSQL)
	if !strings.Contains(strings.ToLower(ftsSQL), "porter") {
		if _, err := tx.ExecContext(ctx, `DROP TABLE IF EXISTS knowledge_fts`); err != nil {
			return stats, fmt.Errorf("drop legacy knowledge_fts: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `CREATE VIRTUAL TABLE knowledge_fts USING fts5(
			title, summary, content, tokenize='porter unicode61 remove_diacritics 2'
		)`); err != nil {
			return stats, fmt.Errorf("recreate knowledge_fts: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO knowledge_fts(rowid, title, summary, content)
			SELECT id, title, summary, content FROM knowledge_documents`); err != nil {
			return stats, fmt.Errorf("populate knowledge_fts: %w", err)
		}
		stats.FTSRebuilt = true
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM knowledge_techniques`); err != nil {
		return stats, fmt.Errorf("clear knowledge_techniques: %w", err)
	}

	type rawDoc struct {
		id       int64
		docRef   string
		notebook string
		title    string
		summary  string
		content  string
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, doc_ref, notebook, title, summary, content FROM knowledge_documents ORDER BY id`)
	if err != nil {
		return stats, fmt.Errorf("scan knowledge_documents: %w", err)
	}
	var docs []rawDoc
	for rows.Next() {
		var d rawDoc
		if err := rows.Scan(&d.id, &d.docRef, &d.notebook, &d.title, &d.summary, &d.content); err != nil {
			_ = rows.Close()
			return stats, err
		}
		docs = append(docs, d)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return stats, err
	}
	_ = rows.Close()

	stats.Documents = len(docs)
	for _, d := range docs {
		if err := upsertTechniqueCardTx(ctx, tx, d.id, d.docRef, d.notebook, d.title, d.summary, d.content); err != nil {
			return stats, fmt.Errorf("index technique %s: %w", d.docRef, err)
		}
		stats.Indexed++
	}

	if _, err := tx.ExecContext(ctx, `INSERT INTO knowledge_meta(key, value) VALUES('schema_version', ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, fmt.Sprint(knowledgeSchemaVersion)); err != nil {
		return stats, fmt.Errorf("update schema_version: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return stats, err
	}
	return stats, nil
}

func (k *KnowledgeDB) hasTechniquesTable(ctx context.Context) bool {
	if k == nil {
		return false
	}
	var count int
	err := k.reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='knowledge_techniques'`).Scan(&count)
	if err != nil || count == 0 {
		return false
	}
	err = k.reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM knowledge_techniques`).Scan(&count)
	return err == nil && count > 0
}

// StripVolatileAddresses removes hex virtual addresses (e.g. 0x7ffbcbc81000:0x2e9000)
// from finding strings so KB searches and LoopMemory keys stay stable across runs.
func StripVolatileAddresses(text string) string {
	cleaned := hexAddrRE.ReplaceAllString(text, " ")
	return strings.Join(strings.Fields(cleaned), " ")
}

// findingRulesToDetectorTags expands active normalized finding lines/rules into
// structured detector tags for knowledge_techniques matching.
func findingRulesToDetectorTags(findings []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(tag string) {
		if tag != "" && !seen[tag] {
			seen[tag] = true
			out = append(out, tag)
		}
	}
	for _, raw := range findings {
		low := strings.ToLower(StripVolatileAddresses(raw))
		if strings.Contains(low, "analyzer/") {
			continue
		}
		switch {
		case strings.Contains(low, "moneta/abnormal-private-executable") || strings.Contains(low, "abnormal private executable"):
			add("moneta/abnormal-private-executable-memory")
			add("moneta")
		case strings.Contains(low, "moneta/modified-code") || strings.Contains(low, "modified code"):
			add("moneta/modified-code")
			add("moneta")
		case strings.Contains(low, "moneta/modified-p-e-header") || strings.Contains(low, "modified pe header"):
			add("moneta/modified-pe-header")
			add("moneta")
		case strings.Contains(low, "moneta/thread-within-non-image"):
			add("moneta/thread-non-image")
			add("moneta")
		case strings.Contains(low, "moneta"):
			add("moneta")
		}
		if strings.Contains(low, "pe_sieve/implanted-shc") || strings.Contains(low, "implanted_shc") {
			add("pe_sieve/implanted-shc")
			add("pe_sieve")
		} else if strings.Contains(low, "pe_sieve/implanted-pe") || strings.Contains(low, "implanted_pe") {
			add("pe_sieve/implanted-pe")
			add("pe_sieve")
		} else if strings.Contains(low, "pe_sieve/hooked") {
			add("pe_sieve/hooked")
			add("pe_sieve")
		} else if strings.Contains(low, "pe_sieve") || strings.Contains(low, "pe-sieve") {
			add("pe_sieve")
		}
		if strings.Contains(low, "hsb/suspicious-timer") || strings.Contains(low, "ntcontinue") {
			add("hsb/suspicious-timer")
			add("hsb")
		}
		if strings.Contains(low, "hsb/abnormal-page") || strings.Contains(low, "hsb/non-executable") || strings.Contains(low, "callstack") {
			add("hsb/callstack")
			add("hsb")
		}
		if strings.Contains(low, "hsb/module-stomping") {
			add("moneta/modified-code")
			add("hsb")
		}
		if strings.Contains(low, "patriot/") || strings.Contains(low, "elevated-unbacked") {
			add("patriot")
			add("moneta/abnormal-private-executable-memory")
		}
		if strings.Contains(low, "telemetry/thread-context") || strings.Contains(low, "setcontextthread") {
			add("telemetry/thread-context")
		}
		if strings.Contains(low, "telemetry/self-rwx") {
			add("telemetry/self-rwx")
			add("etwti")
		}
		if strings.Contains(low, "telemetry/self-exec-protect") || strings.Contains(low, "telemetry/self-protect") {
			add("telemetry/self-exec-protect")
			add("etwti")
		}
		if strings.Contains(low, "cross-process") || strings.Contains(low, "remote-thread") {
			add("telemetry/cross-process")
			add("etwti")
		}
		if strings.Contains(low, "defender/") {
			add("defender")
		}
		if strings.Contains(low, "elastic/") || strings.Contains(low, "endpointpe") {
			add("elastic")
		}
		if strings.Contains(low, "yara/") {
			add("yara")
		}
		if strings.Contains(low, "pe/") {
			add("pe-hygiene")
		}
		if strings.Contains(low, "falco/") || strings.Contains(low, "tracee/") {
			add("linux")
		}
	}
	return out
}

// RecommendForFindings retrieves high-signal, diverse offensive-security
// references from knowledge.db tailored to the active findings, platform, and
// planned mechanism while deprioritizing already-tried technique families.
// Works on both v2 (knowledge_techniques) and legacy v1 (FTS-only) caches.
func (k *KnowledgeDB) RecommendForFindings(ctx context.Context, findings []string, mechanism, platform string, triedTerms []string, limit int) ([]KnowledgeHit, error) {
	if k == nil {
		return nil, nil
	}
	if limit <= 0 || limit > 10 {
		limit = 5
	}
	tags := findingRulesToDetectorTags(findings)
	mechanism = strings.ToLower(strings.TrimSpace(mechanism))
	platform = strings.ToLower(strings.TrimSpace(platform))

	if k.hasTechniquesTable(ctx) && (len(tags) > 0 || mechanism != "") {
		hits, err := k.recommendFromTechniques(ctx, tags, mechanism, platform, triedTerms, limit)
		if err == nil && len(hits) > 0 {
			return hits, nil
		}
	}

	// Fallback for legacy v1 knowledge.db (or findings with no structured tag):
	// build a clean, ASLR-free query from the findings and mechanism.
	var qParts []string
	for _, f := range findings {
		if strings.Contains(strings.ToLower(f), "analyzer/") {
			continue
		}
		clean := StripVolatileAddresses(f)
		for _, sev := range []string{"critical ", "high ", "medium ", "low "} {
			clean = strings.TrimPrefix(strings.ToLower(clean), sev)
		}
		clean = strings.ReplaceAll(clean, "/", " ")
		clean = strings.ReplaceAll(clean, "_", " ")
		clean = strings.ReplaceAll(clean, "-", " ")
		if clean != "" {
			qParts = append(qParts, clean)
		}
		if len(qParts) >= 3 {
			break
		}
	}
	if mechanism != "" {
		qParts = append(qParts, strings.ReplaceAll(mechanism, "-", " "))
	}
	if len(qParts) == 0 {
		return nil, nil
	}
	return k.Search(ctx, strings.Join(qParts, " "), "", limit)
}

func (k *KnowledgeDB) recommendFromTechniques(ctx context.Context, tags []string, mechanism, platform string, triedTerms []string, limit int) ([]KnowledgeHit, error) {
	sqlText := `SELECT t.doc_ref, t.notebook, t.title, d.url, t.platform, t.detectors, t.mechanisms, t.apis, t.summary_excerpt
		FROM knowledge_techniques t
		JOIN knowledge_documents d ON d.id = t.doc_id`
	var args []any
	if platform == "windows" || platform == "linux" {
		sqlText += ` WHERE t.platform IN (?, 'both')`
		args = append(args, platform)
	}
	rows, err := k.reader().QueryContext(ctx, sqlText, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	tagSet := make(map[string]bool, len(tags))
	for _, t := range tags {
		tagSet[t] = true
	}
	triedLow := make([]string, 0, len(triedTerms))
	for _, term := range triedTerms {
		term = strings.ToLower(strings.TrimSpace(strings.NewReplacer("-", " ", "_", " ").Replace(term)))
		if len(term) >= 4 {
			triedLow = append(triedLow, term)
		}
	}

	type scored struct {
		hit        KnowledgeHit
		urlKey     string
		primaryMec string
		score      float64
	}
	var candidates []scored

	for rows.Next() {
		var docRef, notebook, title, urlStr, docPlatform, detCSV, mecCSV, apiCSV, excerpt string
		if err := rows.Scan(&docRef, &notebook, &title, &urlStr, &docPlatform, &detCSV, &mecCSV, &apiCSV, &excerpt); err != nil {
			return nil, err
		}
		dets := splitCSV(detCSV)
		mecs := splitCSV(mecCSV)
		apis := splitCSV(apiCSV)

		score := 0.0
		matchedDets := 0
		for _, d := range dets {
			if tagSet[d] {
				if strings.Contains(d, "/") {
					score += 4.0 // specific rule match (e.g. moneta/abnormal-private-executable-memory)
				} else {
					score += 2.0 // detector family match (e.g. moneta, pe_sieve, hsb)
				}
				matchedDets++
			}
		}
		if mechanism != "" {
			for _, m := range mecs {
				if m == mechanism || strings.Contains(m, mechanism) || strings.Contains(mechanism, m) {
					score += 3.5
				}
			}
		}
		if score <= 0 {
			continue
		}
		// Boost curated offensive tradecraft notebooks over generic notes.
		if notebook == "maldev" || notebook == "crystalstardust" || notebook == "edrdev" {
			score += 0.6
		}
		if len(apis) > 0 {
			score += 0.4
		}
		// Novelty penalty: if the candidate's primary mechanism or title matches
		// techniques already tried on the current champion, demote it so fresh
		// approaches rise to the top of the brief.
		if len(triedLow) > 0 && mechanism == "" {
			haystack := strings.ToLower(title + " " + strings.ReplaceAll(mecCSV, "-", " "))
			for _, tried := range triedLow {
				if strings.Contains(haystack, tried) {
					score -= 1.8
					break
				}
			}
		}
		if score <= 0 {
			score = 0.1
		}

		primaryMec := ""
		if len(mecs) > 0 {
			primaryMec = mecs[0]
		}
		snippet := excerpt
		if len(mecs) > 0 || len(apis) > 0 {
			var meta []string
			if len(mecs) > 0 {
				meta = append(meta, "mechanisms="+strings.Join(mecs[:min(len(mecs), 3)], ","))
			}
			if len(apis) > 0 {
				meta = append(meta, "apis="+strings.Join(apis[:min(len(apis), 4)], ","))
			}
			snippet = "[" + strings.Join(meta, "; ") + "] " + excerpt
		}
		urlKey := knowledgeURLKey(urlStr)
		if urlKey == "" {
			urlKey = docRef
		}
		candidates = append(candidates, scored{
			hit: KnowledgeHit{
				DocRef:     docRef,
				Notebook:   notebook,
				Title:      sanitizeKnowledgeText(title),
				URL:        sanitizeKnowledgeText(urlStr),
				Snippet:    sanitizeKnowledgeText(snippet),
				Score:      score,
				Detectors:  dets,
				Mechanisms: mecs,
				APIs:       apis,
			},
			urlKey:     urlKey,
			primaryMec: primaryMec,
			score:      score,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].score != candidates[j].score {
			return candidates[i].score > candidates[j].score
		}
		return candidates[i].hit.DocRef < candidates[j].hit.DocRef
	})

	// Pick diverse top hits (deduped by URL, at most 2 per primary mechanism
	// unless no other mechanisms exist) so the planner gets distinct levers.
	seenURL := map[string]bool{}
	mecCount := map[string]int{}
	var out []KnowledgeHit
	var overflow []KnowledgeHit
	for _, c := range candidates {
		if seenURL[c.urlKey] {
			continue
		}
		seenURL[c.urlKey] = true
		if c.primaryMec != "" && mecCount[c.primaryMec] >= 2 {
			overflow = append(overflow, c.hit)
			continue
		}
		if c.primaryMec != "" {
			mecCount[c.primaryMec]++
		}
		out = append(out, c.hit)
		if len(out) >= limit {
			return out, nil
		}
	}
	for _, hit := range overflow {
		out = append(out, hit)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func expandQuerySynonyms(terms []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(terms)*2)
	add := func(t string) {
		if len(t) < 2 || len(t) > 48 || seen[t] {
			return
		}
		seen[t] = true
		out = append(out, t)
	}
	for _, t := range terms {
		add(t)
		if alts, ok := querySynonyms[t]; ok {
			for _, alt := range alts {
				add(alt)
			}
		}
		if strings.Contains(t, "_") {
			for _, sub := range strings.Split(t, "_") {
				add(sub)
			}
		}
	}
	slices.Sort(out)
	if len(out) > 16 {
		out = out[:16]
	}
	return out
}

func pruneQueryStopWords(terms []string) []string {
	var out []string
	for _, t := range terms {
		if !queryStopWords[t] {
			out = append(out, t)
		}
	}
	return out
}

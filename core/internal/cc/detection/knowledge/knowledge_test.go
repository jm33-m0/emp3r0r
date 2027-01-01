package knowledge

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

func openKnowledgeFixture(t *testing.T) *KnowledgeDB {
	t.Helper()
	db, err := OpenKnowledgeDB(filepath.Join(t.TempDir(), "knowledge.db"), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func addKnowledgeDoc(t *testing.T, db *KnowledgeDB, ref, notebook, title, url, summary, content string) {
	t.Helper()
	res, err := db.DBHandle().Exec(`INSERT INTO knowledge_documents(doc_ref, notebook, title, url, summary, content)
		VALUES(?, ?, ?, ?, ?, ?)`, ref, notebook, title, url, summary, content)
	if err != nil {
		t.Fatal(err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.DBHandle().Exec(`INSERT INTO knowledge_fts(rowid, title, summary, content) VALUES(?, ?, ?, ?)`,
		id, title, summary, content); err != nil {
		t.Fatal(err)
	}
}

func TestKnowledgeReadFallsBackToSummary(t *testing.T) {
	db := openKnowledgeFixture(t)
	addKnowledgeDoc(t, db, "maldev/stomp", "maldev", "Stomping", "https://example/stomp",
		"Module stomping maps payload bytes over a legitimate module.", "")
	doc, err := db.Read(context.Background(), "maldev/stomp", "content", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !doc.Fallback || doc.Artifact != "summary" {
		t.Fatalf("document = %+v, want summary fallback", doc)
	}
	if !strings.Contains(doc.Content, "legitimate module") {
		t.Fatalf("fallback content = %q", doc.Content)
	}
}

func TestKnowledgeSearchDeduplicatesURLs(t *testing.T) {
	db := openKnowledgeFixture(t)
	addKnowledgeDoc(t, db, "maldev/stomp", "maldev", "Module stomping", "https://example/stomp/",
		"module stomping with doppelganging", "")
	addKnowledgeDoc(t, db, "redteam/stomp", "redteam", "Module stomping copy", "https://example/stomp",
		"module stomping with doppelganging", "")
	hits, err := db.Search(context.Background(), "module stomping", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 {
		t.Fatalf("hits = %+v, want one URL", hits)
	}
	if hits[0].DocRef != "maldev/stomp" {
		t.Fatalf("kept hit = %+v, want highest-ranked first hit", hits[0])
	}
}

func TestKnowledgeStatsAndList(t *testing.T) {
	db := openKnowledgeFixture(t)
	addKnowledgeDoc(t, db, "maldev/stomp", "maldev", "Module stomping", "https://example/stomp", "summary", "")
	addKnowledgeDoc(t, db, "redteam/apc", "redteam", "APC injection", "https://example/apc", "summary", "content")
	stats, err := db.Stats(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if stats.Documents != 2 || stats.Summaries != 2 || stats.Contents != 1 {
		t.Fatalf("stats = %+v", stats)
	}
	if len(stats.Notebooks) != 2 {
		t.Fatalf("notebooks = %+v", stats.Notebooks)
	}
	docs, err := db.List(context.Background(), "maldev", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(docs) != 1 || docs[0].DocRef != "maldev/stomp" || !docs[0].Summary || docs[0].Content {
		t.Fatalf("documents = %+v", docs)
	}
}

func TestKnowledgeReindexStemmingSynonymsAndRecommend(t *testing.T) {
	ctx := context.Background()
	db := openKnowledgeFixture(t)
	addKnowledgeDoc(t, db, "evasion/ekko-sleep", "evasion", "Ekko Sleep Obfuscation", "https://example/ekko",
		"Title: Ekko Sleep Obfuscation\nShort summary: Uses CreateTimerQueueTimer and NtContinue with SystemFunction032 to encrypt unbacked shellcode against Hunt-Sleeping-Beacons and Moneta.",
		"Detailed implementation using CreateTimerQueueTimer, NtContinue, VirtualProtect, and PAGE_NOACCESS to evade PE-Sieve implanted_shc and Moneta abnormal private executable memory.")
	addKnowledgeDoc(t, db, "evasion/module-stomp", "evasion", "Module Stomping Guide", "https://example/stomp",
		"Title: Module Stomping\nShort summary: Loads a signed DLL with LoadLibraryEx and overwrites .text to remove private executable memory.",
		"Watch out for Moneta modified code and PE-Sieve hooked module detection when stomping a legitimate DLL.")
	addKnowledgeDoc(t, db, "linux/memfd-loader", "linux", "Linux memfd_create In-Memory ELF Loader", "https://example/memfd",
		"Title: Linux memfd\nShort summary: Uses memfd_create and fexecve on Linux.",
		"Linux ELF execution without touching disk; triggers Falco and Tracee rules.")

	stats, err := db.Reindex(ctx)
	if err != nil {
		t.Fatalf("Reindex failed: %v", err)
	}
	if stats.Documents != 3 || stats.Indexed != 3 {
		t.Fatalf("Reindex stats = %+v, want 3/3", stats)
	}

	// Porter stemming: "stomp" matches "Stomping".
	hits, err := db.Search(ctx, "stomp", "", 5)
	if err != nil || len(hits) == 0 || hits[0].DocRef != "evasion/module-stomp" {
		t.Fatalf("porter stem search = (%+v, %v), want evasion/module-stomp", hits, err)
	}
	// Synonym expansion: "pe_sieve" matches "PE-Sieve" in content and extracts snippet.
	synHits, err := db.Search(ctx, "pe_sieve implanted_shc", "", 5)
	if err != nil || len(synHits) == 0 || synHits[0].DocRef != "evasion/ekko-sleep" {
		t.Fatalf("synonym search = (%+v, %v), want evasion/ekko-sleep", synHits, err)
	}

	// Structured finding recommendation: filters out Linux doc on windows and
	// deprioritizes already-tried module-stomp family.
	rec, err := db.RecommendForFindings(ctx, []string{
		"high moneta/abnormal-private-executable-memory 0x1f8e7000000:0x100000",
		"high pe_sieve/implanted-shc 0x1f8e7000000",
		"high hsb/suspicious-timer NtContinue",
	}, "sleep-obfuscation", "windows", []string{"module-stomp"}, 5)
	if err != nil || len(rec) == 0 {
		t.Fatalf("RecommendForFindings = (%+v, %v)", rec, err)
	}
	if rec[0].DocRef != "evasion/ekko-sleep" {
		t.Fatalf("top recommendation = %q, want evasion/ekko-sleep", rec[0].DocRef)
	}
	for _, h := range rec {
		if h.DocRef == "linux/memfd-loader" {
			t.Fatalf("windows recommendation leaked linux doc: %+v", h)
		}
	}
}

func TestLoopMemoryFindingsDeltasAndCrossTierVisibility(t *testing.T) {
	ctx := context.Background()
	const loopID, module = "loop-v2-memory", "loader_windows"
	store, db := newMemoryTestStore(t, loopID, module)

	for _, trait := range []model.Trait{
		{LoopID: loopID, Name: "stomp-shift", Kind: "source-patch", Module: module, Files: []string{"loader.c"}, Status: "committed", Round: 1, CommitSHA: strings.Repeat("a", 40)},
		{LoopID: loopID, Name: "slack-staging", Kind: "source-patch", Module: module, Files: []string{"loader.c"}, Status: "rejected", Round: 2, CommitSHA: strings.Repeat("b", 40)},
	} {
		if _, err := db.SaveTrait(ctx, trait); err != nil {
			t.Fatal(err)
		}
	}

	base := model.ChampionState{
		LoopID: loopID, CommitSHA: "base", Measured: true, Score: 0.798,
		ScoreModel: "findings/memory", Execution: "verified",
		Findings: []string{
			"high moneta/abnormal-private-executable-memory 0x1f8e7000000:0x40000",
			"high pe_sieve/implanted-shc 0x1f8e7000000",
		},
	}
	if err := db.SetChampion(ctx, base); err != nil {
		t.Fatal(err)
	}

	// Candidate 1 removes moneta/abnormal-private-executable-memory under findings/memory.
	// Candidate 2 fails under findings/hygiene.
	store.RecordTraitOutcomes(ctx, model.RoundResult{
		Round: 1, Mechanism: "module-stomp", Champion: base,
		Candidates: []model.CandidateResult{
			{
				Candidate:  model.Candidate{LoopID: loopID, Round: 1, Name: "stomp-shift", TraitNames: []string{"stomp-shift"}, State: "evaluated"},
				Verdict:    model.CandidateVerdictAccepted,
				Execution:  "verified",
				Verified:   true,
				ScoreModel: "findings/memory",
				Summary:    model.ReplicateSummary{Median: 0.550, N: 1},
				Findings:   []string{"high pe_sieve/implanted-shc 0x2a9b1000000"},
			},
			{
				Candidate:  model.Candidate{LoopID: loopID, Round: 2, Name: "slack-staging", TraitNames: []string{"slack-staging"}, State: "evaluated"},
				Verdict:    model.CandidateVerdictRejected,
				Execution:  "verified",
				Verified:   true,
				ScoreModel: "findings/hygiene",
				Summary:    model.ReplicateSummary{Median: 0.650, N: 1},
				Findings:   []string{"medium pe/sections high entropy"},
			},
		},
	})

	// 1. Verify "removed" direction is recorded and ASLR hex addresses are stripped.
	techs, err := store.MemorySearch(ctx, "moneta/abnormal-private-executable-memory", "", "", 5)
	if err != nil || len(techs) == 0 {
		t.Fatalf("MemorySearch removed rule = (%+v, %v)", techs, err)
	}
	if techs[0].Name != "trait|stomp-shift" || techs[0].Direction != "removed" {
		t.Fatalf("got technique %+v, want trait|stomp-shift direction=removed", techs[0])
	}
	if outcome := MemoryOutcome(techs[0]); !strings.Contains(outcome, "0.550") {
		t.Fatalf("MemoryOutcome = %q, want non-ML score 0.550", outcome)
	}

	// 2. Verify findings/hygiene dead-end trait stays visible under findings/memory
	// with its real score shown in KnownBadTraitBrief.
	brief := store.KnownBadTraitBrief(ctx, 10)
	if !strings.Contains(brief, "slack-staging") || !strings.Contains(brief, "0.650") {
		t.Fatalf("KnownBadTraitBrief = %q, want slack-staging with findings/hygiene score 0.650", brief)
	}
}

func TestCustomTaxonomyOverrideAndPlatformMethodologyFiltering(t *testing.T) {
	// Custom taxonomy YAML override via EMP3R0R_KNOWLEDGE_TAXONOMY.
	tmp := t.TempDir()
	taxPath := filepath.Join(tmp, "custom_taxonomy.yaml")
	customTax := "version: 1\nboosted_notebooks:\n  custom_lab: 2.5\nsynonyms:\n  custom_syn: [custom_target]\n"
	if err := os.WriteFile(taxPath, []byte(customTax), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("EMP3R0R_KNOWLEDGE_TAXONOMY", taxPath)
	tax := ActiveTaxonomy("")
	if tax.BoostedNotebooks["custom_lab"] != 2.5 {
		t.Fatalf("custom taxonomy boost = %v, want 2.5", tax.BoostedNotebooks["custom_lab"])
	}
	if len(tax.Synonyms["custom_syn"]) != 1 || tax.Synonyms["custom_syn"][0] != "custom_target" {
		t.Fatalf("custom taxonomy synonyms = %+v", tax.Synonyms)
	}

	// Platform-filtered methodology search excludes Windows-only PE playbooks on Linux.
	winHits := MethodologySearchFor("pe-checksum", 5, "windows")
	if len(winHits) == 0 {
		t.Fatal("expected pe-checksum methodology hit on windows")
	}
	linuxHits := MethodologySearchFor("pe-checksum", 5, "linux")
	for _, h := range linuxHits {
		if h.DocRef == "methodology/pe-checksum" {
			t.Fatalf("linux methodology search leaked windows-only playbook: %+v", h)
		}
	}
}

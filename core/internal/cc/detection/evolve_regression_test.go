package detection

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestMechanismCatalogIsGeneral(t *testing.T) {
	brief := mechanismCatalogBrief()
	for _, mechanism := range []string{"self-load", "section-map", "producer", "producer-swap", "static-hygiene"} {
		if !strings.Contains(brief, mechanism) {
			t.Errorf("mechanism catalog is missing %s", mechanism)
		}
	}
	e := &evolver{}
	if got := e.mechanismBrief("producer"); !strings.Contains(got, "Selected mechanism: producer") {
		t.Fatalf("mechanismBrief = %q", got)
	}
}

func TestMechanismCatalogFiltersByPlatform(t *testing.T) {
	linux := mechanismCatalogBriefFor(platformLinux)
	for _, want := range []string{"stager", "agent", "producer", "build-flags", "static-hygiene"} {
		if !strings.Contains(linux, want) {
			t.Errorf("Linux mechanism catalog missing %s: %s", want, linux)
		}
	}
	for _, unwanted := range []string{"self-load", "module-stomp", "remote-apc"} {
		if strings.Contains(linux, unwanted) {
			t.Errorf("Linux mechanism catalog contains Windows mechanism %s", unwanted)
		}
	}
	windows := mechanismCatalogBriefFor(platformWindows)
	if strings.Contains(windows, "stager") || !strings.Contains(windows, "self-load") {
		t.Errorf("Windows mechanism catalog = %s", windows)
	}
}

func TestKnowledgeQueryUsesChampionFindings(t *testing.T) {
	db, err := OpenTelemetryDB(filepath.Join(t.TempDir(), "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	if err := db.SetChampion(ctx, ChampionState{
		LoopID: "loop", CommitSHA: "abc",
		Findings: []string{"high .rdata", "medium analyzer/dynamic/hsb", "medium callstack private memory"},
	}); err != nil {
		t.Fatal(err)
	}
	e := &evolver{cfg: EvolveConfig{LoopID: "loop"}, db: db}
	got := e.knowledgeQuery("section-map")
	if !strings.Contains(got, ".rdata") || !strings.Contains(got, "section-map") {
		t.Fatalf("knowledgeQuery = %q", got)
	}
	if strings.Contains(got, "analyzer/") {
		t.Fatalf("knowledgeQuery kept an analyzer rule: %q", got)
	}
}

func TestMethodologySearch(t *testing.T) {
	cases := map[string]string{
		"offline baseline execution":         "methodology/offline-after-baseline",
		"rededr hook instrumentation":        "methodology/instrumentation-changed",
		"rdata entropy packed":               "methodology/packed-payload-entropy",
		"agent dll producer":                 "methodology/producer-agent-compatibility",
		"rededr loadlibrary deadlock":        "methodology/sandbox-rededr-hook-deadlock",
		"module stomp":                       "methodology/mechanism-module-stomp",
		"glibc dynload compatibility":        "methodology/linux-glibc-dynload",
		"host.containers.internal podman c2": "methodology/container-host-dns",
	}
	for query, want := range cases {
		hits := methodologySearch(query, 5)
		found := false
		for _, hit := range hits {
			if hit.DocRef == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("methodologySearch(%q) did not return %s: %+v", query, want, hits)
		}
	}
}

func TestMethodologyFiltersMechanismsByPlatform(t *testing.T) {
	for _, hit := range methodologySearchFor("section-map NtCreateSection file section", 10, platformLinux) {
		if hit.DocRef == "methodology/mechanism-section-map" {
			t.Fatalf("Linux search returned a Windows mechanism: %+v", hit)
		}
	}
	if _, ok := methodologyDocFor("methodology/mechanism-section-map", platformLinux); ok {
		t.Fatal("Linux read returned a Windows mechanism")
	}
	if _, ok := methodologyDocFor("methodology/mechanism-section-map", platformWindows); !ok {
		t.Fatal("Windows read lost its section-map mechanism")
	}
	if _, ok := methodologyDocFor("methodology/mechanism-stager", platformLinux); !ok {
		t.Fatal("Linux read lost its stager mechanism")
	}
	if _, ok := methodologyDocFor("methodology/mechanism-stager", platformWindows); ok {
		t.Fatal("Windows read returned a Linux-only mechanism")
	}
}

func TestMethodologyReadAndSearchWithoutCache(t *testing.T) {
	e := &evolver{}
	result, err := e.knowledgeSearchTool().Call(context.Background(), []byte(`{"query":"offline baseline"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError || !strings.Contains(result.Flatten(), "methodology/offline-after-baseline") {
		t.Fatalf("KnowledgeSearch without an external cache = %s", result.Flatten())
	}
	result, err = e.knowledgeReadTool().Call(context.Background(), []byte(`{"document_ref":"methodology/offline-after-baseline"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError || !strings.Contains(result.Flatten(), "loader-start") {
		t.Fatalf("KnowledgeRead methodology = %s", result.Flatten())
	}
}

func TestFinalPayloadVerifiedTreatsLiveCheckInAsHealthy(t *testing.T) {
	cases := []struct {
		output      string
		err         error
		payloadSeen bool
		want        bool
	}{
		{"whoami output", nil, false, true},
		{"", nil, true, true},
		{"", errors.New("verification BOF killed by the sandbox"), true, true},
		{"", errors.New("agent did not come online"), false, false},
		{"", nil, false, false},
	}
	for _, tc := range cases {
		if got := finalPayloadVerified(tc.output, tc.err, tc.payloadSeen); got != tc.want {
			t.Errorf("finalPayloadVerified(%q, %v, %v) = %v, want %v", tc.output, tc.err, tc.payloadSeen, got, tc.want)
		}
	}
}

func TestFindingRegressionPrefersMediumReduction(t *testing.T) {
	base := findingCounts{
		High: 1, Medium: 16, Static: 0, Total: 39,
		DetectionHigh: 1, DetectionMedium: 16, StableTotal: 39,
	}
	cases := []struct {
		name    string
		current findingCounts
		want    bool
	}{
		{"medium reduction with more low findings", findingCounts{High: 1, Medium: 15, Static: 0, Total: 60, DetectionHigh: 1, DetectionMedium: 15, StableTotal: 60}, false},
		// One design produced 12, 12, 15, and 17 detection mediums across four
		// verified runs, so a one- or two-finding move is drift, not an effect.
		{"one medium more is inside the noise band", findingCounts{High: 1, Medium: 17, Static: 0, Total: 39, DetectionHigh: 1, DetectionMedium: 17, StableTotal: 39}, false},
		{"two mediums more is inside the noise band", findingCounts{High: 1, Medium: 18, Static: 0, Total: 41, DetectionHigh: 1, DetectionMedium: 18, StableTotal: 41}, false},
		{"six mediums more exceeds the noise band", findingCounts{High: 1, Medium: 22, Static: 0, Total: 45, DetectionHigh: 1, DetectionMedium: 22, StableTotal: 45}, true},
		{"equal medium and more total is inside the band", findingCounts{High: 1, Medium: 16, Static: 0, Total: 40, DetectionHigh: 1, DetectionMedium: 16, StableTotal: 40}, false},
		{"equal medium and equal total", findingCounts{High: 1, Medium: 16, Static: 0, Total: 39, DetectionHigh: 1, DetectionMedium: 16, StableTotal: 39}, false},
		{"context medium increase is not progress", findingCounts{High: 1, Medium: 20, Static: 0, Total: 45, DetectionHigh: 1, DetectionMedium: 16, StableTotal: 39}, false},
		{"new static high signature", findingCounts{High: 2, Medium: 0, Static: 1, Total: 0, DetectionHigh: 1, HygieneHigh: 1, HygieneStatic: 1, StableTotal: 2}, true},
		// A removed high outranks a medium increase, as it did in the run this
		// band was calibrated from: hygiene high 1 -> 0 with two new mediums.
		{"removed high outweighs two new mediums", findingCounts{High: 0, Medium: 18, Static: 0, Total: 27, DetectionHigh: 0, DetectionMedium: 18, StableTotal: 18}, false},
		{"new high is a regression even with fewer mediums", findingCounts{High: 2, Medium: 10, Static: 0, Total: 20, DetectionHigh: 2, DetectionMedium: 10, StableTotal: 20}, true},
		{"new static signature is a regression", findingCounts{High: 1, Medium: 16, Static: 1, Total: 40, DetectionHigh: 1, DetectionMedium: 16, StableTotal: 40}, true},
	}
	for _, tc := range cases {
		if got := findingRegression(base, tc.current); got != tc.want {
			t.Errorf("%s: findingRegression = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestVerdictChangeDecidesRegression(t *testing.T) {
	// The real loop-20261122-124851 shape: cycle 20 carried one Defender
	// verdict (also counted as a detection high) with fewer mediums; cycle 21
	// removed the verdict and gained six detection mediums.
	withVerdict := findingCounts{
		High: 1, Medium: 9, Static: 0, Total: 12,
		DetectionHigh: 1, DetectionMedium: 6, HygieneMedium: 3, StableTotal: 11,
		Verdicts: 1,
	}
	withoutVerdict := findingCounts{
		High: 0, Medium: 16, Static: 0, Total: 18,
		DetectionHigh: 0, DetectionMedium: 12, HygieneMedium: 3, StableTotal: 16,
	}
	if findingRegression(withVerdict, withoutVerdict) {
		t.Fatal("removing a verdict was treated as a regression because the medium count rose")
	}
	if !findingRegression(withoutVerdict, withVerdict) {
		t.Fatal("gaining a verdict was not a regression")
	}
	// A new detection high still wins over a removed verdict.
	newHigh := withoutVerdict
	newHigh.High = 2
	newHigh.DetectionHigh = 2
	if !findingRegression(withVerdict, newHigh) {
		t.Fatal("a new detection high was accepted because the verdict count fell")
	}
}

func TestRegionFindingKeyIgnoresBaseAddress(t *testing.T) {
	previous := Finding{
		Rule: "moneta/abnormal-private-executable-memory", Severity: "medium",
		Indicator:  "0x00000223b9db0000:0x62000 Abnormal private executable memory",
		Owner:      "loader outer PICO",
		RegionBase: "223b9db0000", RegionSize: 0x62000,
	}
	current := previous
	current.Indicator = "0x000002bbb11f0000:0x62000 Abnormal private executable memory"
	current.RegionBase = "2bbb11f0000"

	if findingKey(previous) != findingKey(current) {
		t.Fatalf("same region at a new base changed identity:\n previous=%q\n current =%q",
			findingKey(previous), findingKey(current))
	}
	// A different owner or size class is a different region.
	other := current
	other.Owner = "producer inner PICO"
	if findingKey(previous) == findingKey(other) {
		t.Fatal("a region with a different owner kept the same identity")
	}
	other = current
	other.RegionSize = 0x46000
	if findingKey(previous) == findingKey(other) {
		t.Fatal("a region with a different size class kept the same identity")
	}
	// An unattributed finding keeps its literal identity, so a static rule
	// still compares by indicator.
	static := Finding{Rule: "pe/entropy", Indicator: ".rdata"}
	if findingKey(static) != "pe/entropy|.rdata" {
		t.Fatalf("static key = %q", findingKey(static))
	}
}

// TestRegionSizeClassRoundsToPages keeps an unaligned committed size from
// splitting one region into two identities.
func TestRegionSizeClassRoundsToPages(t *testing.T) {
	if got := regionSizeClass(0x62000); got != 0x62000 {
		t.Fatalf("aligned size changed: 0x%x", got)
	}
	if got := regionSizeClass(0x62001); got != 0x63000 {
		t.Fatalf("unaligned size = 0x%x, want 0x63000", got)
	}
	if got := regionSizeClass(0); got != 0 {
		t.Fatalf("zero size = 0x%x", got)
	}
}

// TestGateKeepsRelabelledRegion pins the cycle 26/27 shape: the same producer
// region was reported by one analyzer as modified code and the medium count
// moved by one inside the band. A relabelled region is not a regression.
func TestGateKeepsRelabelledRegion(t *testing.T) {
	previous := findingCounts{
		High: 1, Medium: 7, Static: 2, Total: 16,
		DetectionHigh: 1, DetectionMedium: 7, HygieneMedium: 3, HygieneStatic: 2,
		StableTotal: 16,
		Keys:        keySet([]string{"moneta/modified-code|producer inner PICO|0x66000"}),
	}
	current := findingCounts{
		High: 1, Medium: 8, Static: 2, Total: 17,
		DetectionHigh: 1, DetectionMedium: 8, HygieneMedium: 3, HygieneStatic: 2,
		StableTotal: 17,
		Keys:        keySet([]string{"moneta/modified-code|loader outer PICO|0x65000"}),
	}
	if findingRegression(previous, current) {
		t.Fatal("a relabelled and resized region was judged on the count drift it caused")
	}
}

// TestGateTreatsNewRegionAsRegression keeps the identity check from making the
// gate blind: a region the baseline never had is a regression even when the
// weighted score moved by less than the noise band.
func TestGateTreatsNewRegionAsRegression(t *testing.T) {
	previous := findingCounts{
		High: 1, Medium: 7, Static: 2, Total: 16,
		DetectionHigh: 1, DetectionMedium: 7, HygieneMedium: 3, HygieneStatic: 2,
		StableTotal: 16,
		Keys:        keySet([]string{"moneta/abnormal-mapped-executable-memory|loader outer PICO|0x64000"}),
	}
	current := findingCounts{
		High: 1, Medium: 8, Static: 2, Total: 17,
		DetectionHigh: 1, DetectionMedium: 8, HygieneMedium: 3, HygieneStatic: 2,
		StableTotal: 17,
		Keys: keySet([]string{
			"moneta/abnormal-mapped-executable-memory|loader outer PICO|0x64000",
			"moneta/modified-code|producer inner PICO|0x66000",
		}),
	}
	if !findingRegression(previous, current) {
		t.Fatal("a new attributed region was accepted as drift")
	}
}

// TestGateSwappedRegionFallsBackToCounts keeps a swap from being decided by
// identity alone: replacing two regions with one is left to the weighted score.
func TestGateSwappedRegionFallsBackToCounts(t *testing.T) {
	previous := findingCounts{
		DetectionMedium: 7, HygieneMedium: 3, StableTotal: 12,
		Keys: keySet([]string{
			"moneta/abnormal-mapped-executable-memory|loader outer PICO|0x64000",
			"patriot/private-executable-memory|loader outer PICO|0x64000",
		}),
	}
	current := findingCounts{
		DetectionMedium: 13, HygieneMedium: 3, StableTotal: 16,
		Keys: keySet([]string{
			"moneta/abnormal-mapped-executable-memory|loader outer PICO|0x65000",
		}),
	}
	if !findingRegression(previous, current) {
		t.Fatal("a swap with six more mediums exceeded the band and must regress")
	}
	// The same swap with two fewer mediums is progress, not a regression.
	better := current
	better.DetectionMedium = 5
	if findingRegression(previous, better) {
		t.Fatal("a swap with fewer mediums was a regression")
	}
}

// TestGateWithoutIdentitiesKeepsCountBehaviour keeps a resumed loop from an
// older summary working: no persisted identities means the counts decide.
func TestGateWithoutIdentitiesKeepsCountBehaviour(t *testing.T) {
	previous := findingCounts{DetectionMedium: 7, StableTotal: 10}
	current := findingCounts{DetectionMedium: 8, StableTotal: 11}
	if findingRegression(previous, current) {
		t.Fatal("a one-medium drift without identities was a regression")
	}
	current.DetectionMedium = 13
	if !findingRegression(previous, current) {
		t.Fatal("a six-medium drift without identities was not a regression")
	}
}

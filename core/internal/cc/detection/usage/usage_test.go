package usage

import (
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestUsageTrackerSnapshot(t *testing.T) {
	var tracker Tracker
	tracker.Add("planner", llm.Usage{InputTokens: 1_000_000, OutputTokens: 100_000, CacheReadTokens: 200_000, CacheWriteTokens: 50_000})
	tracker.Add("editor", llm.Usage{InputTokens: 2_000_000, OutputTokens: 200_000})
	tracker.Add("debugger", llm.Usage{InputTokens: 500_000, OutputTokens: 50_000})
	pricing := Pricing{
		InputPerMillion: 3, OutputPerMillion: 15,
		CacheReadPerMillion: 0.3, CacheWritePerMillion: 3.75,
	}
	snap := tracker.Snapshot(pricing)
	if snap.Input != 3_500_000 || snap.Output != 350_000 {
		t.Fatalf("totals = %d/%d, want 3500000/350000", snap.Input, snap.Output)
	}
	if snap.CacheRead != 200_000 || snap.CacheWrite != 50_000 {
		t.Fatalf("cache totals = %d/%d", snap.CacheRead, snap.CacheWrite)
	}
	want := 3*3.5 + 15*0.35 + 0.3*0.2 + 3.75*0.05
	if diff := snap.CostUSD - want; diff > 1e-9 || diff < -1e-9 {
		t.Fatalf("cost = %f, want %f", snap.CostUSD, want)
	}
	if !snap.PricingConfigured || len(snap.Roles) != 3 {
		t.Fatalf("configured=%v roles=%d", snap.PricingConfigured, len(snap.Roles))
	}
	if snap.Roles[0].Role != "planner" || snap.Roles[0].Input != 1_000_000 {
		t.Fatalf("planner role = %+v", snap.Roles[0])
	}
}

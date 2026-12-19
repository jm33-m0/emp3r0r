package report

import (
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
)

func TestParseEvolveStagesAcceptsEDR(t *testing.T) {
	static, dynamic, edr, err := evolvecore.ParseEvolveStages([]string{"static", "dynamic", "edr"})
	if err != nil {
		t.Fatal(err)
	}
	if !static || !dynamic || !edr {
		t.Fatalf("static=%v dynamic=%v edr=%v", static, dynamic, edr)
	}
	if _, _, _, err := evolvecore.ParseEvolveStages([]string{"http"}); err == nil {
		t.Fatal("unknown stage was accepted")
	}
}

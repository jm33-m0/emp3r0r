package report

import (
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

func TestParseEvolveStagesAcceptsEDR(t *testing.T) {
	static, dynamic, edr, err := model.ParseEvolveStages([]string{"static", "dynamic", "edr"})
	if err != nil {
		t.Fatal(err)
	}
	if !static || !dynamic || !edr {
		t.Fatalf("static=%v dynamic=%v edr=%v", static, dynamic, edr)
	}
	if _, _, _, err := model.ParseEvolveStages([]string{"http"}); err == nil {
		t.Fatal("unknown stage was accepted")
	}
}

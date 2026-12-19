package model

import "testing"

func TestBaselineComparableChecksCommitSHA(t *testing.T) {
	oldCommit := "1111111111111111111111111111111111111111"
	fixCommit := "2222222222222222222222222222222222222222"

	// Same commit with unmeasured champion is comparable.
	if !BaselineComparable(
		ChampionState{CommitSHA: oldCommit, Measured: false},
		Candidate{BaseCommit: oldCommit},
	) {
		t.Fatal("same commit unmeasured champion should be comparable")
	}

	// Unmeasured champion after AdoptDebugFix must NOT accept a baseline from C_old.
	if BaselineComparable(
		ChampionState{CommitSHA: fixCommit, Measured: false},
		Candidate{BaseCommit: oldCommit},
	) {
		t.Fatal("baseline from C_old must not be comparable to unmeasured C_fix")
	}

	// Measured champion with different commit is also not comparable.
	if BaselineComparable(
		ChampionState{CommitSHA: fixCommit, Measured: true},
		Candidate{BaseCommit: oldCommit},
	) {
		t.Fatal("baseline from C_old must not be comparable to measured C_fix")
	}
}

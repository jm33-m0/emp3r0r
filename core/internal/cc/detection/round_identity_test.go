package detection

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Every detonation must build under a new agent identity. The C2 pins the
// first key per UUID, so a second process with a fresh runtime key would be
// rejected and the candidate scored offline.
func TestEachDetonationBuildsUnderAFreshIdentity(t *testing.T) {
	ctx := context.Background()
	const loopID = "loop-fresh-identity"
	prepared := 0
	built := 0
	var artifacts []string
	engine, db, _, _ := newRoundTestEngine(t, loopID,
		func(_ context.Context, candidate Candidate, dir string) (string, error) {
			built++
			if strings.TrimSpace(candidate.AgentUUID) == "" {
				t.Fatalf("build %d ran without an agent identity", built)
			}
			path := filepath.Join(dir, "artifact-"+candidate.AgentUUID+".bin")
			return path, os.WriteFile(path, []byte(candidate.AgentUUID), 0o600)
		},
		func(_ context.Context, _ Candidate, artifact string) (CandidateEvaluation, error) {
			artifacts = append(artifacts, artifact)
			return CandidateEvaluation{Model: "endpointpe-v4-model", Score: 0.4, Execution: executionBlocked}, nil
		})
	defer db.Close()
	engine.replicates = 2
	engine.prepare = func(context.Context) (CandidateIdentity, error) {
		prepared++
		return CandidateIdentity{AgentUUID: fmt.Sprintf("agent-%d", prepared), ShellcodeSHA: fmt.Sprintf("sha256:%d", prepared)}, nil
	}
	if _, err := engine.Run(ctx, ChampionState{LoopID: loopID}, []plannedCandidate{
		{Name: "alpha", Traits: []string{"alpha"}},
	}); err != nil {
		t.Fatal(err)
	}
	// One baseline candidate and one trait candidate, two runs each.
	if prepared != 4 || built != 4 {
		t.Fatalf("prepare=%d build=%d, want four of each", prepared, built)
	}
	seen := map[string]bool{}
	for _, artifact := range artifacts {
		if seen[artifact] {
			t.Fatalf("artifact %s was detonated twice", artifact)
		}
		seen[artifact] = true
	}
}

func TestEnsureFreshAgentRefusesReuseWithoutBuilder(t *testing.T) {
	e := &evolver{shellcode: "agent.bin", expectedAgentUUID: "uuid-1"}
	e.testedShellcodes.Store("agent.bin", struct{}{})
	e.testedAgentUUIDs.Store("uuid-1", struct{}{})
	err := e.ensureFreshAgent(context.Background())
	if err == nil || !strings.Contains(err.Error(), "no agent builder") {
		t.Fatalf("ensureFreshAgent error = %v, want a refusal to reuse the identity", err)
	}
	fresh := &evolver{shellcode: "fresh.bin", expectedAgentUUID: "uuid-2"}
	if err := fresh.ensureFreshAgent(context.Background()); err != nil {
		t.Fatalf("fresh identity was rejected: %v", err)
	}
}

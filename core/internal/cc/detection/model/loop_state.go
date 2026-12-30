package model

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

const (
	TraitKindSourcePatch        = "source-patch"
	TraitStatusProposed         = "proposed"
	TraitStatusCommitted        = "committed"
	TraitStatusAccepted         = "accepted"
	TraitStatusNeutral          = "neutral"
	TraitStatusDropped          = "dropped"
	CandidateStateInvalid       = "invalid"
	CandidateStateBuilt         = "built"
	CandidateStateEvaluated     = "evaluated"
	BaselineCandidateName       = "champion"
	BuildOptionsCandidateName   = "build-options"
	ExternalSourceCandidateName = "external-source"
	RoundVerdictEvaluated       = "evaluated"
	RoundVerdictUnchanged       = "unchanged"
	RoundVerdictBaseline        = "baseline"
	TraitEffectDetection        = "detection"
	TraitEffectHygiene          = "hygiene"
	EditKindModel               = "model"
	EditKindRestore             = "restore"
)

type Trait struct {
	ID          int64    `json:"id"`
	LoopID      string   `json:"loop_id"`
	Name        string   `json:"name"`
	Kind        string   `json:"kind"`
	Module      string   `json:"module,omitempty"`
	Files       []string `json:"files,omitempty"`
	EffectClass string   `json:"effect_class,omitempty"`
	Status      string   `json:"status"`
	Note        string   `json:"note,omitempty"`
	Round       int      `json:"round,omitempty"`
	BaseCommit  string   `json:"base_commit,omitempty"`
	CommitSHA   string   `json:"commit_sha,omitempty"`
	Branch      string   `json:"branch,omitempty"`
}

type Candidate struct {
	ID                 int64             `json:"id"`
	LoopID             string            `json:"loop_id"`
	Name               string            `json:"name,omitempty"`
	Round              int               `json:"round"`
	BaseCommit         string            `json:"base_commit"`
	TraitNames         []string          `json:"trait_names"`
	TraitIDs           []int64           `json:"trait_ids,omitempty"`
	CompositionCommits []string          `json:"composition_commits"`
	TreeSHA            string            `json:"tree_sha"`
	BuildOptions       map[string]string `json:"build_options,omitempty"`
	ProducerOptions    map[string]string `json:"producer_options,omitempty"`
	AgentUUID          string            `json:"agent_uuid,omitempty"`
	AgentType          string            `json:"agent_type,omitempty"`
	ShellcodeSHA       string            `json:"shellcode_sha,omitempty"`
	PackKey            string            `json:"pack_key,omitempty"`
	DesignKey          string            `json:"design_key"`
	State              string            `json:"state"`
	Verdict            string            `json:"verdict,omitempty"`
	Reason             string            `json:"reason,omitempty"`
}

type CandidateEvaluation struct {
	CandidateID     int64                `json:"candidate_id"`
	Replicate       int                  `json:"replicate"`
	ArtifactSHA     string               `json:"artifact_sha,omitempty"`
	Artifact        string               `json:"artifact,omitempty"`
	TracePK         int64                `json:"trace_pk,omitempty"`
	PayloadKey      string               `json:"payload_key,omitempty"`
	Model           string               `json:"model,omitempty"`
	Score           float64              `json:"score"`
	MemoryScore     float64              `json:"memory_score,omitempty"`
	Threshold       float64              `json:"threshold"`
	Blocked         bool                 `json:"blocked"`
	Execution       string               `json:"execution,omitempty"`
	DetectionHigh   bool                 `json:"detection_high,omitempty"`
	Verified        bool                 `json:"verified,omitempty"`
	RuntimeDeferred bool                 `json:"-"`
	Runtime         *RuntimeVerification `json:"runtime,omitempty"`
	RuntimeSummary  string               `json:"runtime_summary,omitempty"`
	Findings        []string             `json:"findings,omitempty"`
	Coverage        *TelemetryCoverage   `json:"coverage,omitempty"`
	CreatedAt       int64                `json:"created_at,omitempty"`
}

type ChampionState struct {
	LoopID          string            `json:"loop_id"`
	Module          string            `json:"module,omitempty"`
	CommitSHA       string            `json:"commit_sha"`
	Candidate       int64             `json:"candidate,omitempty"`
	Traits          []string          `json:"traits,omitempty"`
	Carry           []string          `json:"carry,omitempty"`
	Requires        []string          `json:"requires,omitempty"`
	Measured        bool              `json:"measured,omitempty"`
	Score           float64           `json:"score,omitempty"`
	ScoreModel      string            `json:"score_model,omitempty"`
	Findings        []string          `json:"findings,omitempty"`
	Execution       string            `json:"execution,omitempty"`
	High            bool              `json:"detection_high,omitempty"`
	BuildOptions    map[string]string `json:"build_options,omitempty"`
	ProducerOptions map[string]string `json:"producer_options,omitempty"`
}

type CandidateVerdict string

const (
	CandidateVerdictAccepted CandidateVerdict = "accepted"
	CandidateVerdictNeutral  CandidateVerdict = "neutral"
	CandidateVerdictRejected CandidateVerdict = "rejected"
)

type ReplicateSummary struct {
	N       int     `json:"n"`
	NoScore int     `json:"no_score,omitempty"`
	Median  float64 `json:"median"`
	Mean    float64 `json:"mean"`
	Min     float64 `json:"min"`
	Max     float64 `json:"max"`
}

type TraitConflict struct {
	Path   string
	Traits []string
}

func (c TraitConflict) String() string {
	return fmt.Sprintf("%s changed by %s", c.Path, strings.Join(c.Traits, " and "))
}

type RoundRecord struct {
	LoopID            string  `json:"loop_id"`
	Round             int     `json:"round"`
	Plan              string  `json:"plan,omitempty"`
	Decision          string  `json:"decision,omitempty"`
	ChampionBefore    string  `json:"champion_before,omitempty"`
	ChampionAfter     string  `json:"champion_after,omitempty"`
	ChampionCandidate int64   `json:"champion_candidate,omitempty"`
	Verdict           string  `json:"verdict,omitempty"`
	Note              string  `json:"note,omitempty"`
	Mechanism         string  `json:"mechanism,omitempty"`
	Sigma             float64 `json:"sigma,omitempty"`
	Band              float64 `json:"band,omitempty"`
}

type CandidateReplicate struct {
	Execution     string
	Artifact      string
	ArtifactSHA   string
	TracePK       int64
	PayloadKey    string
	Model         string
	Score         float64
	DetectionHigh bool
}

type CandidateResult struct {
	Candidate        Candidate
	Summary          ReplicateSummary
	ScoreModel       string
	MemoryScore      float64
	RuntimeSummary   string
	Coverage         *TelemetryCoverage
	Verdict          CandidateVerdict
	Verified         bool
	DetectionHigh    bool
	NewDetectionHigh bool
	Execution        string
	Findings         []string
	Conflicts        []TraitConflict
	Artifact         string
	ArtifactSHA      string
	TracePK          int64
	PayloadKey       string
	Replicates       []CandidateReplicate
}

func (c CandidateResult) Blocked() bool { return c.Execution == "blocked" }

type RoundResult struct {
	Round      int
	Sigma      float64
	Band       float64
	Champion   ChampionState
	Mechanism  string
	Candidates []CandidateResult
}

type WorkerRun struct {
	LoopID    string `json:"loop_id"`
	Iteration int    `json:"iteration"`
	Role      string `json:"role"`
	Model     string `json:"model,omitempty"`
	Prompt    string `json:"prompt,omitempty"`
	Output    string `json:"output,omitempty"`
	Status    string `json:"status,omitempty"`
	Error     string `json:"error,omitempty"`
	Reason    string `json:"reason,omitempty"`
	Turns     int    `json:"turns,omitempty"`
	TokensIn  int    `json:"tokens_in,omitempty"`
	TokensOut int    `json:"tokens_out,omitempty"`
	CreatedAt int64  `json:"created_at,omitempty"`
}

type Cycle struct {
	ID              int64     `json:"id,omitempty"`
	LoopID          string    `json:"loop_id"`
	Iteration       int       `json:"iteration"`
	Attempt         int       `json:"attempt,omitempty"`
	GlobalIteration int       `json:"global_iteration,omitempty"`
	PayloadID       int64     `json:"payload_id"`
	PayloadKey      string    `json:"payload_key,omitempty"`
	RunID           string    `json:"run_id"`
	Score           float64   `json:"score"`
	Level           string    `json:"level,omitempty"`
	Findings        int       `json:"findings"`
	Verdicts        int       `json:"verdicts"`
	TraceID         int64     `json:"trace_id,omitempty"`
	PayloadTable    string    `json:"payload_table,omitempty"`
	Executed        bool      `json:"executed"`
	Execution       string    `json:"execution,omitempty"`
	AgentOnline     *bool     `json:"agent_online,omitempty"`
	NetworkEvents   int       `json:"network_events,omitempty"`
	Summary         string    `json:"summary,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
}

type FeedbackRecord struct {
	LoopID    string
	Iteration int
	PayloadID int64
	RunID     string
	Body      json.RawMessage
}

type BuildRecord struct {
	LoopID    string
	Iteration int
	PayloadID int64
	Artifact  string
	SHA256    string
	Log       string
}

type EditRecord struct {
	LoopID    string    `json:"loop_id"`
	Iteration int       `json:"iteration"`
	PayloadID int64     `json:"payload_id"`
	Module    string    `json:"module,omitempty"`
	File      string    `json:"file"`
	Old       string    `json:"old"`
	New       string    `json:"new"`
	Created   bool      `json:"created,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	Kind      string    `json:"kind,omitempty"`
	Reverted  bool      `json:"reverted,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

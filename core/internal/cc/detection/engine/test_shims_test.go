package engine

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/norma/tool"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/knowledge"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/workspace"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/report"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/rounds"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/sandbox"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/telemetry"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

// Test-only type, constant, and function aliases for domain packages used across engine/*_test.go.
type (
	AgentBuildOptions     = model.AgentBuildOptions
	AgentBuildResult      = model.AgentBuildResult
	Artifact              = model.Artifact
	Candidate             = model.Candidate
	CandidateEvaluation   = model.CandidateEvaluation
	CandidateReplicate    = model.CandidateReplicate
	CandidateIdentity     = model.CandidateIdentity
	CandidateResult       = model.CandidateResult
	CandidateVerdict      = model.CandidateVerdict
	ChampionState         = model.ChampionState
	Cycle                 = model.Cycle
	EditRecord            = model.EditRecord
	Feedback              = analysis.Feedback
	FeedbackRecord        = model.FeedbackRecord
	Finding               = model.Finding
	GuestDebugRun         = sandbox.GuestDebugRun
	GuestExclusionStatus  = model.GuestExclusionStatus
	GuestExecResult       = model.GuestExecResult
	GuestFileTransfer     = model.GuestFileTransfer
	GuestRunner           = model.GuestRunner
	GuestSSHConfig        = model.GuestSSHConfig
	Health                = sandbox.Health
	ImportOptions         = telemetry.ImportOptions
	KnowledgeStats        = knowledge.KnowledgeStats
	PEValidation          = analysis.PEValidation
	PEValidationPolicy    = analysis.PEValidationPolicy
	Plan                  = model.Plan
	Request               = sandbox.Request
	Risk                  = model.Risk
	RoundDecision         = model.RoundDecision
	RoundRecord           = model.RoundRecord
	RoundResult           = model.RoundResult
	Run                   = model.Run
	RunOptions            = model.RunOptions
	SandboxHTTPError      = sandbox.SandboxHTTPError
	SandboxResults        = sandbox.SandboxResults
	Scanner               = sandbox.Scanner
	SourceLocation        = model.SourceLocation
	Stage                 = model.Stage
	StageKind             = model.StageKind
	StageResult           = model.StageResult
	TelemetryCoverage     = model.TelemetryCoverage
	TelemetryDB           = telemetry.TelemetryDB
	TelemetryRun          = model.TelemetryRun
	TelemetryStats        = model.TelemetryStats
	Trait                 = model.Trait
	candidateBuildFunc    = rounds.CandidateBuildFunc
	candidateDetonateFunc = rounds.CandidateDetonateFunc
	debugTarget           = model.DebugTarget
	elasticBlock          = analysis.ElasticBlock
	gitRecorder           = workspace.Recorder
	memoryTechnique       = model.MemoryTechnique
	plannedCandidate      = model.PlannedCandidate
	replicateSummary      = model.ReplicateSummary
	roundEngine           = rounds.Engine
	roundStore            = rounds.Store
	sourceRoot            = model.SourceRoot
	sourceRoots           = workspace.SourceRoots
	telemetryEvent        = model.TelemetryEvent
	traitExtraction       = rounds.TraitExtraction
	traitSpec             = rounds.TraitSpec
)

const (
	CandidateStateEvaluated     = model.CandidateStateEvaluated
	CandidateStateInvalid       = model.CandidateStateInvalid
	CandidateVerdictAccepted    = model.CandidateVerdictAccepted
	CandidateVerdictBaseline    = model.CandidateVerdictBaseline
	CandidateVerdictInvalid     = model.CandidateVerdictInvalid
	CandidateVerdictNeutral     = model.CandidateVerdictNeutral
	CandidateVerdictRejected    = model.CandidateVerdictRejected
	DefaultLinuxSandboxURL      = sandbox.DefaultLinuxSandboxURL
	DefaultSandboxURL           = sandbox.DefaultSandboxURL
	EditKindModel               = model.EditKindModel
	RoundVerdictEvaluated       = model.RoundVerdictEvaluated
	RoundVerdictUnchanged       = model.RoundVerdictUnchanged
	StageDynamic                = model.StageDynamic
	StageEDR                    = model.StageEDR
	StageStatic                 = model.StageStatic
	StageTelemetry              = model.StageTelemetry
	TelemetrySchemaVersion      = telemetry.TelemetrySchemaVersion
	TraitEffectHygiene          = model.TraitEffectHygiene
	TraitKindSourcePatch        = model.TraitKindSourcePatch
	TraitStatusAccepted         = model.TraitStatusAccepted
	TraitStatusCommitted        = model.TraitStatusCommitted
	TraitStatusDropped          = model.TraitStatusDropped
	baselineCandidateName       = model.BaselineCandidateName
	buildOptionsCandidateName   = model.BuildOptionsCandidateName
	defaultEvolveIterations     = model.DefaultEvolveIterations
	defaultEvolveTurns          = model.DefaultEvolveTurns
	editorReadBudget            = model.EditorReadBudget
	findingContext              = analysis.FindingContext
	findingDetection            = analysis.FindingDetection
	findingHygiene              = analysis.FindingHygiene
	findingMemory               = analysis.FindingMemory
	findingsBandFloor           = analysis.FindingsBandFloor
	generatedPayloadMarker      = model.GeneratedPayloadMarker
	guestStageDir               = model.DefaultStageDir
	maxDefenderSummaryEvents    = telemetry.MaxDefenderSummaryEvents
	maxFetchedEDRProfiles       = sandbox.MaxFetchedEDRProfiles
	maxSourceFileBytes          = workspace.MaxSourceFileBytes
	maxTelemetryEvents          = telemetry.MaxTelemetryEvents
	scoreModelFindingsDetection = model.ScoreModelFindingsDetection
	scoreModelFindingsHygiene   = model.ScoreModelFindingsHygiene
	toolAgent                   = model.ToolAgent
	toolBuildPayload            = model.ToolBuildPayload
	toolDebugRun                = model.ToolDebugRun
	toolGuestSFTP               = model.ToolGuestSFTP
	toolGuestSSH                = model.ToolGuestSSH
	toolRoundEvaluate           = model.ToolRoundEvaluate
	toolSourceWrite             = model.ToolSourceWrite
)

var (
	AgentSpoofProvider               = workspace.AgentSpoofProvider
	BuildFeedback                    = analysis.BuildFeedback
	BuildPlan                        = sandbox.BuildPlan
	DefaultSandboxURLForPlatform     = sandbox.DefaultSandboxURLForPlatform
	ErrSandboxUnreachable            = sandbox.ErrSandboxUnreachable
	FetchTelemetry                   = telemetry.FetchTelemetry
	InspectArtifact                  = model.InspectArtifact
	LinuxProducerDir                 = workspace.LinuxProducerDir
	NewClient                        = sandbox.NewClient
	NewOperatorPromptQueue           = model.NewOperatorPromptQueue
	NewStore                         = sandbox.NewStore
	OpenTelemetryDB                  = telemetry.OpenTelemetryDB
	ParseGeneratedPayloads           = workspace.ParseGeneratedPayloads
	ParseProducerDirs                = workspace.ParseProducerDirs
	RenderLoopReport                 = report.RenderLoopReport
	RenderLoopSummary                = report.RenderLoopSummary
	SanitizeTelemetryTrace           = analysis.SanitizeTelemetryTrace
	answerString                     = report.AnswerString
	attributeFindingOwners           = model.AttributeFindingOwners
	buildTelemetryCoverage           = telemetry.BuildTelemetryCoverage
	checkPlzThreat                   = analysis.CheckPlzThreat
	classifyFinding                  = analysis.ClassifyFinding
	combinationOutcomeLabel          = knowledge.CombinationOutcomeLabel
	containsFold                     = telemetry.ContainsFold
	countFindings                    = analysis.CountFindings
	dedupeFindings                   = analysis.DedupeFindings
	defenderSummaryIsThreat          = telemetry.DefenderSummaryIsThreat
	edrMalwareVerdict                = analysis.EDRMalwareVerdict
	elasticExecStatusFinding         = analysis.ElasticExecStatusFinding
	ensurePayloadPreserved           = model.EnsurePayloadPreserved
	errBuildFailed                   = model.ErrBuildFailed
	executionRequires                = rounds.ExecutionRequires
	falcoCategory                    = telemetry.FalcoCategory
	findingKey                       = model.FindingKey
	findingPriority                  = analysis.FindingPriority
	guardModuleConfig                = workspace.GuardModuleConfig
	isAmbientImage                   = telemetry.IsAmbientImage
	isSandboxInfrastructureError     = sandbox.IsSandboxInfrastructureError
	isSystemImage                    = telemetry.IsSystemImage
	keySet                           = model.KeySet
	looksLikeScanner                 = telemetry.LooksLikeScanner
	loopWorkDir                      = rounds.LoopWorkDir
	mechanismCatalogBrief            = model.CatalogBrief
	mechanismCatalogBriefFor         = model.CatalogBriefFor
	mechanismCatalogBriefForPipeline = model.CatalogBriefForPipeline
	mechanismPromptListFor           = model.PromptListFor
	memoryOutcome                    = knowledge.MemoryOutcome
	methodologyDocFor                = knowledge.MethodologyDocFor
	methodologyDocInfos              = knowledge.MethodologyDocInfos
	methodologySearch                = knowledge.MethodologySearch
	methodologySearchFor             = knowledge.MethodologySearchFor
	moduleReadTool                   = workspace.ModuleReadTool
	moduleSearchTool                 = workspace.ModuleSearchTool
	newGuestSSHUnchecked             = sandbox.NewGuestSSHUnchecked
	newLocator                       = analysis.NewLocator
	newResilientProvider             = NewResilientProvider
	newSingleRoot                    = workspace.NewSingleRoot
	newSourceIndex                   = analysis.NewSourceIndex
	newSourceRoots                   = workspace.NewSourceRoots
	normalizeEvolveConfig            = NormalizeEvolveConfig
	normalizeTraceeEvent             = telemetry.NormalizeTraceeEvent
	offlineDebugTargets              = rounds.OfflineDebugTargets
	parseDynamicResults              = analysis.ParseDynamicResults
	parseEDRResults                  = analysis.ParseEDRResults
	parseGeneric                     = analysis.ParseGeneric
	parseHexRegion                   = analysis.ParseHexRegion
	parseInfo                        = analysis.ParseInfo
	parsePenguinBoxDynamic           = telemetry.ParsePenguinBoxDynamic
	parseStatic                      = analysis.ParseStatic
	parseTelemetry                   = telemetry.ParseTelemetry
	penguinBoxHostPIDMap             = telemetry.PenguinBoxHostPIDMap
	penguinBoxPayloadIdentity        = telemetry.PenguinBoxPayloadIdentity
	planRoundCandidates              = rounds.PlanRoundCandidates
	pruneRequires                    = model.PruneRequires
	readBoundedSource                = analysis.ReadBoundedSource
	regionSizeClass                  = model.RegionSizeClass
	restoreSourceFile                = workspace.RestoreSourceFile
	sortFindings                     = analysis.SortFindings
	sourceTreeTool                   = workspace.SourceTreeTool
	telemetrySourceHint              = analysis.TelemetrySourceHint
	traceeArgInt                     = telemetry.TraceeArgInt
	traitCommitMessage               = workspace.TraitCommitMessage
	trimRaw                          = model.TrimRaw
	validateTraitSpecs               = rounds.ValidateTraitSpecs
	writeSourceFile                  = workspace.WriteSourceFile
)

func openKnowledgeFixture(t *testing.T) *knowledge.KnowledgeDB {
	t.Helper()
	db, err := knowledge.OpenKnowledgeDB(filepath.Join(t.TempDir(), "knowledge.db"), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func addKnowledgeDoc(t *testing.T, db *knowledge.KnowledgeDB, ref, notebook, title, url, summary, content string) {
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

func testPEImage(variant byte) []byte {
	data := make([]byte, 0x10400)
	copy(data[0:], "MZ")
	binary.LittleEndian.PutUint32(data[0x3c:], 0x40)
	copy(data[0x40:], "PE\x00\x00")
	coff := 0x44
	binary.LittleEndian.PutUint16(data[coff:], 0x8664)
	binary.LittleEndian.PutUint16(data[coff+2:], 1)
	binary.LittleEndian.PutUint16(data[coff+16:], 0xf0)
	binary.LittleEndian.PutUint16(data[coff+18:], 0x22)
	opt := 0x58
	binary.LittleEndian.PutUint16(data[opt:], 0x20b)
	binary.LittleEndian.PutUint32(data[opt+16:], 0x1000)
	binary.LittleEndian.PutUint64(data[opt+24:], 0x140000000)
	binary.LittleEndian.PutUint32(data[opt+32:], 0x1000)
	binary.LittleEndian.PutUint32(data[opt+36:], 0x200)
	binary.LittleEndian.PutUint16(data[opt+40:], 6)
	binary.LittleEndian.PutUint16(data[opt+48:], 6)
	binary.LittleEndian.PutUint32(data[opt+56:], 0x11000)
	binary.LittleEndian.PutUint32(data[opt+60:], 0x400)
	binary.LittleEndian.PutUint16(data[opt+68:], 3)
	binary.LittleEndian.PutUint64(data[opt+72:], 0x100000)
	binary.LittleEndian.PutUint64(data[opt+80:], 0x1000)
	binary.LittleEndian.PutUint64(data[opt+88:], 0x100000)
	binary.LittleEndian.PutUint64(data[opt+96:], 0x1000)
	binary.LittleEndian.PutUint32(data[opt+108:], 16)
	sec := opt + 0xf0
	copy(data[sec:], ".text")
	binary.LittleEndian.PutUint32(data[sec+8:], 0x100)
	binary.LittleEndian.PutUint32(data[sec+12:], 0x1000)
	binary.LittleEndian.PutUint32(data[sec+16:], 0x200)
	binary.LittleEndian.PutUint32(data[sec+20:], 0x400)
	binary.LittleEndian.PutUint32(data[sec+36:], 0x60000020)
	data[len(data)-1] = variant
	return data
}

func newGitTestRecorder(t *testing.T) (*workspace.Recorder, model.SourceRoot, string) {
	t.Helper()
	moduleDir := t.TempDir()
	for name, body := range map[string]string{
		"a.c":      "int a(void){return 0;}\n",
		"build.sh": "#!/bin/sh\nexit 0\n",
	} {
		if err := os.WriteFile(filepath.Join(moduleDir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	roots := []model.SourceRoot{{Name: "loader_windows", Dir: moduleDir, Writable: true}}
	recorder, err := workspace.NewRecorder(t.TempDir(), "loop", roots, func(logging.Class, string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	root, err := recorder.RootByName("loader_windows")
	if err != nil {
		t.Fatal(err)
	}
	return recorder, root, moduleDir
}

func newTraitTestRecorder(t *testing.T) (*workspace.Recorder, model.SourceRoot) {
	t.Helper()
	store := t.TempDir()
	src := t.TempDir()
	for name, body := range map[string]string{"a.c": "a0\n", "b.c": "b0\n"} {
		if err := os.WriteFile(filepath.Join(src, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	root := model.SourceRoot{Name: "mod", Dir: src, Writable: true}
	rec, err := workspace.NewRecorder(store, "loop-test", []model.SourceRoot{root}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	return rec, root
}

func writeTraitFile(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (e *evolver) filterKnownBadCandidates(ctx context.Context, planned []model.PlannedCandidate, generated bool) ([]model.PlannedCandidate, error) {
	return e.memory().FilterKnownBadCandidates(ctx, planned, generated)
}

func (e *evolver) recordTraitOutcomes(ctx context.Context, result model.RoundResult) {
	e.memory().RecordTraitOutcomes(ctx, result)
}

func (e *evolver) memorySearch(ctx context.Context, rule, mechanism, query string, limit int) ([]model.MemoryTechnique, error) {
	return e.memory().MemorySearch(ctx, rule, mechanism, query, limit)
}

func (e *evolver) memorySearchWithOptions(ctx context.Context, rule, mechanism, query string, limit int, allModels bool) ([]model.MemoryTechnique, error) {
	return e.memory().MemorySearchWithOptions(ctx, rule, mechanism, query, limit, allModels)
}

func (e *evolver) memoryCombinationSearch(ctx context.Context, rule, mechanism, query string, limit int) ([]knowledge.MemoryCombination, error) {
	return e.memory().MemoryCombinationSearch(ctx, rule, mechanism, query, limit)
}

func (e *evolver) knownBadCombinations(ctx context.Context) (map[string]string, error) {
	return e.memory().KnownBadCombinations(ctx)
}

func (e *evolver) loopMemoryBrief() string {
	return e.memory().LoopMemoryBrief()
}

func (e *evolver) loopMemoryTool() tool.CoreTool {
	return e.memory().LoopMemoryTool()
}

func (e *evolver) traitOutcomeBrief() string {
	return e.memory().TraitOutcomeBrief()
}

func (e *evolver) gitHistoryTool() tool.CoreTool {
	return workspace.GitHistoryTool(e.git, e.cfg.Module)
}

func (e *evolver) agentSpoofProvider() string {
	return e.evolverAgentSpoofProvider()
}

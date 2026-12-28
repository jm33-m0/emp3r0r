// Package detection exposes the detection loop, telemetry, and verification
// API. The implementation lives in the engine and domain subpackages.
package detection

import (
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/artifacts"
	buildkit "github.com/jm33-m0/emp3r0r/core/internal/cc/detection/buildkit"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/elastic"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/engine"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/evolvecore"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/knowledge"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/loopmem"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/pathutil"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/promptqueue"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/report"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/sandbox"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/sourcetree"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/telemetry"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/usage"
)

type (
	AgentBuildOptions       = buildkit.AgentBuildOptions
	AgentBuildResult        = buildkit.AgentBuildResult
	Analyst                 = report.Analyst
	Artifact                = model.Artifact
	BeaconPlan              = buildkit.BeaconPlan
	ElasticRuleHit          = elastic.RuleHit
	ElasticRulesDB          = elastic.DB
	ElasticRulesSyncOptions = elastic.SyncOptions
	ElasticRulesSyncStats   = elastic.SyncStats
	EvolveConfig            = evolvecore.EvolveConfig
	EvolveResult            = evolvecore.EvolveResult
	Feedback                = analysis.Feedback
	Finding                 = model.Finding
	GeneratedPayload        = artifacts.GeneratedPayload
	GuestExecResult         = sandbox.GuestExecResult
	GuestExclusionStatus    = sandbox.GuestExclusionStatus
	GuestRunner             = sandbox.GuestRunner
	GuestSSHConfig          = sandbox.GuestSSHConfig
	Health                  = sandbox.Health
	ImportOptions           = telemetry.ImportOptions
	KnowledgeDB             = knowledge.KnowledgeDB
	KnowledgeDoc            = knowledge.KnowledgeDoc
	KnowledgeDocInfo        = knowledge.KnowledgeDocInfo
	KnowledgeHit            = knowledge.KnowledgeHit
	KnowledgeNotebook       = knowledge.KnowledgeNotebook
	KnowledgeStats          = knowledge.KnowledgeStats
	KnowledgeSyncOptions    = knowledge.KnowledgeSyncOptions
	KnowledgeSyncStats      = knowledge.KnowledgeSyncStats
	LabConfig               = sandbox.LabConfig
	LabsConfig              = sandbox.LabsConfig
	Loop                    = engine.Loop
	LoopConfig              = engine.LoopConfig
	LoopMemoryBackfillStats = loopmem.LoopMemoryBackfillStats
	OperatorPromptQueue     = promptqueue.OperatorPromptQueue
	Payload                 = telemetry.Payload
	PayloadDiff             = telemetry.PayloadDiff
	PendingStage            = analysis.PendingStage
	Plan                    = model.Plan
	ProducerConfig          = buildkit.ProducerConfig
	ProtectionsSyncOptions  = elastic.ProtectionsOptions
	QueryResult             = model.QueryResult
	Request                 = sandbox.Request
	Risk                    = model.Risk
	RoleUsage               = usage.RoleBreakdown
	Run                     = model.Run
	RunOptions              = evolvecore.RunOptions
	RunSummary              = model.RunSummary
	SandboxHTTPError        = sandbox.SandboxHTTPError
	SandboxPlan             = model.SandboxPlan
	SandboxResults          = sandbox.SandboxResults
	Scanner                 = sandbox.Scanner
	SourceEdit              = analysis.SourceEdit
	SourceLocation          = model.SourceLocation
	Stage                   = model.Stage
	StageKind               = model.StageKind
	StageResult             = model.StageResult
	TelemetryCoverage       = model.TelemetryCoverage
	TelemetryDB             = telemetry.TelemetryDB
	TelemetryRun            = model.TelemetryRun
	TelemetryStats          = model.TelemetryStats
	TelemetryTrace          = model.TelemetryTrace
	TokenPricing            = usage.Pricing
	TokenUsage              = usage.Usage
	Upload                  = model.Upload
	VerifyAgentStatus       = evolvecore.VerifyAgentStatus
	VerifyCommand           = evolvecore.VerifyCommand
	VerifyOps               = evolvecore.VerifyOps
	VerifyResult            = evolvecore.VerifyResult
)

const (
	DefaultAnalysisExecTimeout = sandbox.DefaultAnalysisExecTimeout
	MaxAnalysisExecTimeout     = sandbox.MaxAnalysisExecTimeout
	DefaultVerifyModule        = engine.DefaultVerifyModule
	PayloadVerifyTimeout       = engine.PayloadVerifyTimeout
	RuntimeProbeTimeout        = engine.RuntimeProbeTimeout
	VerifyKindBuiltin          = evolvecore.VerifyKindBuiltin
	VerifyKindModule           = evolvecore.VerifyKindModule
	StageDynamic               = model.StageDynamic
	StageEDR                   = model.StageEDR
	StageStatic                = model.StageStatic
	StageTelemetry             = model.StageTelemetry
)

var (
	AgentSpoofProvider       = buildkit.AgentSpoofProvider
	EffectiveAgentResolver   = buildkit.EffectiveAgentResolver
	ValidateAgentResolver    = buildkit.ValidateAgentResolver
	AgentSummary             = engine.AgentSummary
	BackfillLoopMemory       = loopmem.BackfillLoopMemory
	BeaconKindFromType       = buildkit.BeaconKindFromType
	BuildBeaconArtifact      = buildkit.BuildBeaconArtifact
	BuildFeedback            = analysis.BuildFeedback
	ConfiguredAnalyst        = report.ConfiguredAnalyst
	Covered                  = sandbox.Covered
	DefaultAgentSourceDir    = pathutil.DefaultAgentSourceDir
	DefaultProducerDirs      = buildkit.DefaultProducerDirs
	DefaultReadRoots         = sourcetree.DefaultReadRoots
	MergeReadRoots           = sourcetree.MergeReadRoots
	DefaultRunOptions        = engine.DefaultRunOptions
	DetectionModules         = engine.DetectionModules
	ElasticRulesPath         = elastic.ElasticRulesPath
	ErrRoundBudgetExhausted  = engine.ErrRoundBudgetExhausted
	ExpandHomePath           = pathutil.ExpandHomePath
	FetchTelemetry           = telemetry.FetchTelemetry
	FindAgentByUUID          = engine.FindAgentByUUID
	InspectArtifact          = artifacts.InspectArtifact
	KnowledgePath            = knowledge.KnowledgePath
	LoadLabs                 = sandbox.LoadLabs
	LoadProducer             = buildkit.LoadProducer
	LoopReport               = report.LoopReport
	ModelConfigured          = report.ModelConfigured
	ModuleCovered            = engine.ModuleCovered
	ModuleRequiresShellcode  = engine.ModuleRequiresShellcode
	ModuleNameForDir         = evolvecore.ModuleNameForDir
	NewLoop                  = engine.NewLoop
	NewOperatorPromptQueue   = promptqueue.NewOperatorPromptQueue
	OpenElasticRulesDB       = elastic.OpenElasticRulesDB
	OpenKnowledgeDB          = knowledge.OpenKnowledgeDB
	OpenTelemetryDB          = telemetry.OpenTelemetryDB
	ParseGeneratedPayloads   = artifacts.ParseGeneratedPayloads
	ParseGuestSSHEndpoint    = sandbox.ParseGuestSSHEndpoint
	ParseProducerDirs        = buildkit.ParseProducerDirs
	PlatformForModule        = model.PlatformForModule
	PlatformForModuleDir     = evolvecore.PlatformForModuleDir
	ProducerAccepts          = buildkit.ProducerAccepts
	ProducerAvailable        = buildkit.ProducerAvailable
	ProducerNames            = buildkit.ProducerNames
	ProducerShellcodeExt     = buildkit.ProducerShellcodeExt
	RedactAnalysis           = engine.RedactAnalysis
	ResolveBeacon            = buildkit.ResolveBeacon
	ResolveLoopBeacon        = buildkit.ResolveLoopBeacon
	RunEvolve                = engine.RunEvolve
	SanitizeFeedback         = analysis.SanitizeFeedback
	SanitizeRisk             = analysis.SanitizeRisk
	SanitizeTelemetryTrace   = analysis.SanitizeTelemetryTrace
	SoleProducer             = buildkit.SoleProducer
	SyncElasticRules         = elastic.SyncElasticRules
	SyncKnowledge            = knowledge.SyncKnowledge
	SyncProtectionsArtifacts = elastic.SyncProtectionsArtifacts
	ValidateModuleOptions    = evolvecore.ValidateModuleOptions
	ValidateProducerInput    = engine.ValidateProducerInput
	ValidateStages           = evolvecore.ValidateStages
	WrapWithProducer         = buildkit.WrapWithProducer
)

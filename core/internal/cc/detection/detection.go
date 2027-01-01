// Package detection exposes the detection loop, telemetry, and verification
// API. The implementation lives in the engine and domain subpackages.
package detection

import (
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/engine"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/knowledge"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/report"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/sandbox"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/telemetry"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/workspace"
)

type (
	AgentBuildOptions       = model.AgentBuildOptions
	AgentBuildResult        = model.AgentBuildResult
	Analyst                 = report.Analyst
	Artifact                = model.Artifact
	BeaconPlan              = model.BeaconPlan
	Client                  = sandbox.Client
	ElasticRulesSyncOptions = knowledge.SyncOptions
	EvolveConfig            = model.EvolveConfig
	EvolveResult            = model.EvolveResult
	Feedback                = analysis.Feedback
	Finding                 = model.Finding
	GuestSSHConfig          = model.GuestSSHConfig
	ImportOptions           = telemetry.ImportOptions
	KnowledgeSyncOptions    = knowledge.KnowledgeSyncOptions
	LabConfig               = sandbox.LabConfig
	Loop                    = engine.Loop
	LoopConfig              = engine.LoopConfig
	OperatorPromptQueue     = model.OperatorPromptQueue
	Payload                 = telemetry.Payload
	PayloadDiff             = telemetry.PayloadDiff
	ProtectionsSyncOptions  = knowledge.ProtectionsOptions
	QueryResult             = model.QueryResult
	Request                 = sandbox.Request
	Run                     = model.Run
	RunOptions              = model.RunOptions
	TelemetryDB             = telemetry.TelemetryDB
	TelemetryRuleSet        = model.TelemetryRuleSet
	TelemetryRun            = model.TelemetryRun
	TelemetryTrace          = model.TelemetryTrace
	TokenPricing            = model.Pricing
	VerifyAgentStatus       = model.VerifyAgentStatus
	VerifyCommand           = model.VerifyCommand
	VerifyOps               = model.VerifyOps
	VerifyResult            = model.VerifyResult
)

const (
	DefaultAnalysisExecTimeout = sandbox.DefaultAnalysisExecTimeout
	DefaultSandboxURL          = sandbox.DefaultSandboxURL
	MaxAnalysisExecTimeout     = sandbox.MaxAnalysisExecTimeout
	DefaultVerifyModule        = engine.DefaultVerifyModule
	PayloadVerifyTimeout       = engine.PayloadVerifyTimeout
	RuntimeProbeTimeout        = engine.RuntimeProbeTimeout
	VerifyKindBuiltin          = model.VerifyKindBuiltin
	VerifyKindModule           = model.VerifyKindModule
	StageStatic                = model.StageStatic
)

var (
	AgentSpoofProvider       = workspace.AgentSpoofProvider
	ValidateAgentResolver    = workspace.ValidateAgentResolver
	AgentSummary             = engine.AgentSummary
	BeaconKindFromType       = workspace.BeaconKindFromType
	BuildBeaconArtifact      = workspace.BuildBeaconArtifact
	BuildFeedback            = analysis.BuildFeedback
	ConfiguredAnalyst        = report.ConfiguredAnalyst
	Covered                  = sandbox.Covered
	DefaultAgentSourceDir    = model.DefaultAgentSourceDir
	DefaultProducerDirs      = workspace.DefaultProducerDirs
	DefaultReadRoots         = workspace.DefaultReadRoots
	MergeReadRoots           = workspace.MergeReadRoots
	DefaultRunOptions        = engine.DefaultRunOptions
	DetectionModules         = engine.DetectionModules
	ElasticRulesPath         = knowledge.ElasticRulesPath
	ErrRoundBudgetExhausted  = engine.ErrRoundBudgetExhausted
	ExpandHomePath           = model.ExpandHomePath
	FetchTelemetry           = telemetry.FetchTelemetry
	FindAgentByUUID          = engine.FindAgentByUUID
	InspectArtifact          = model.InspectArtifact
	KnowledgePath            = knowledge.KnowledgePath
	LoadLabs                 = sandbox.LoadLabs
	LoadProducer             = workspace.LoadProducer
	LoopReport               = report.LoopReport
	ModelConfigured          = report.ModelConfigured
	ModuleCovered            = engine.ModuleCovered
	ModuleRequiresShellcode  = engine.ModuleRequiresShellcode
	ModuleNameForDir         = model.ModuleNameForDir
	NewClient                = sandbox.NewClient
	NewLoop                  = engine.NewLoop
	NewOperatorPromptQueue   = model.NewOperatorPromptQueue
	OpenElasticRulesDB       = knowledge.OpenElasticRulesDB
	OpenKnowledgeDB          = knowledge.OpenKnowledgeDB
	OpenTelemetryDB          = telemetry.OpenTelemetryDB
	ActiveRuleSet            = model.ActiveRuleSet
	DefaultRulesYAML         = model.DefaultRulesYAML
	LoadAndActivateRules     = model.LoadAndActivateRules
	LoadRuleSetFromFile      = model.LoadRuleSetFromFile
	ParseGeneratedPayloads   = model.ParseGeneratedPayloads
	ParseGuestSSHEndpoint    = model.ParseGuestSSHEndpoint
	ParseProducerDirs        = workspace.ParseProducerDirs
	ParseRuleSet             = model.ParseRuleSet
	PlatformForModule        = model.PlatformForModule
	PlatformForModuleDir     = model.PlatformForModuleDir
	ProducerAccepts          = workspace.ProducerAccepts
	ProducerAvailable        = workspace.ProducerAvailable
	ProducerNames            = workspace.ProducerNames
	ProducerShellcodeExt     = workspace.ProducerShellcodeExt
	RedactAnalysis           = engine.RedactAnalysis
	ReloadActiveRuleSet      = model.ReloadActiveRuleSet
	ResetActiveRuleSet       = model.ResetActiveRuleSet
	ResolveLoopBeacon        = workspace.ResolveLoopBeacon
	RunEvolve                = engine.RunEvolve
	SanitizeFeedback         = analysis.SanitizeFeedback
	SanitizeRisk             = analysis.SanitizeRisk
	SanitizeTelemetryTrace   = analysis.SanitizeTelemetryTrace
	SetActiveRuleSet         = model.SetActiveRuleSet
	SoleProducer             = workspace.SoleProducer
	SyncElasticRules         = knowledge.SyncElasticRules
	SyncKnowledge            = knowledge.SyncKnowledge
	SyncProtectionsArtifacts = knowledge.SyncProtectionsArtifacts
	ValidateModuleOptions    = model.ValidateModuleOptions
	ValidateProducerInput    = engine.ValidateProducerInput
	ValidateStages           = model.ValidateStages
	WatchRulesFile           = model.WatchRulesFile
	WrapWithProducer         = workspace.WrapWithProducer
)

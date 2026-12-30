package analysis

import "github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"

type (
	StageKind         = model.StageKind
	SourceLocation    = model.SourceLocation
	Finding           = model.Finding
	Artifact          = model.Artifact
	Stage             = model.Stage
	SandboxPlan       = model.SandboxPlan
	Plan              = model.Plan
	Upload            = model.Upload
	Risk              = model.Risk
	TelemetryCoverage = model.TelemetryCoverage
	TelemetryStats    = model.TelemetryStats
	TelemetryTrace    = model.TelemetryTrace
	TelemetryRun      = model.TelemetryRun
	StageResult       = model.StageResult
	Run               = model.Run
	PayloadChange     = model.PayloadChange
)

const (
	StageStatic    = model.StageStatic
	StageDynamic   = model.StageDynamic
	StageEDR       = model.StageEDR
	StageTelemetry = model.StageTelemetry
)

// FindingClass is exported for the loop's feedback adapters.
type FindingClass = findingClass

type (
	ElasticBlock                 = elasticBlock
	ElasticText                  = elasticText
	ElasticInt                   = elasticInt
	ElasticAlert                 = elasticAlert
	ElasticAlertDetails          = elasticAlertDetails
	ElasticAlertFile             = elasticAlertFile
	ElasticAlertProcess          = elasticAlertProcess
	ElasticAlertParent           = elasticAlertParent
	ElasticAlertUser             = elasticAlertUser
	ElasticMalwareClassification = elasticMalwareClassification
)

const (
	ElasticHarnessCleanupRule    = elasticHarnessCleanupRule
	ElasticHarnessCleanupFinding = elasticHarnessCleanupFinding
	FindingDetection             = findingDetection
	FindingHygiene               = findingHygiene
	FindingMemory                = findingMemory
	FindingContext               = findingContext
)

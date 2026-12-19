package telemetry

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/sandbox"
)

const (
	platformWindows = model.PlatformWindows
	platformLinux   = model.PlatformLinux
)

var (
	firstNonEmpty             = analysis.FirstNonEmpty
	forEachAnalyzer           = analysis.ForEachAnalyzer
	analyzerReport            = analysis.AnalyzerReport
	jsonString                = analysis.JSONString
	clip                      = analysis.Clip
	sanitizeLine              = analysis.SanitizeLine
	sanitizeTelemetryCoverage = analysis.SanitizeTelemetryCoverage
	normalizeSeverity         = analysis.NormalizeSeverity
	blockProfile              = analysis.BlockProfile
	elasticSeverity           = analysis.ElasticSeverity
	slugRule                  = analysis.SlugRule
	severityRank              = analysis.SeverityRank
	clipUTF8                  = model.ClipUTF8
	sanitizeMultiline         = analysis.SanitizeMultiline
	parsedAnalyzer            = analysis.ParsedAnalyzer
	analyzerDetailFindings    = analysis.AnalyzerDetailFindings
	analyzerRule              = analysis.AnalyzerRule
	numberValue               = analysis.NumberValue
	elasticRiskScore          = analysis.ElasticRiskScore
	stringField               = analysis.StringField
	sanitizeFindingText       = analysis.SanitizeFindingText
	sanitizePayloadChange     = analysis.SanitizePayloadChange
	appendUnique              = analysis.AppendUnique
)

func decodeJSON(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, err
	}
	return value, nil
}

func intFrom(object map[string]any, key string) int64 {
	value := object[key]
	switch typed := value.(type) {
	case json.Number:
		parsed, _ := typed.Int64()
		return parsed
	case float64:
		return int64(typed)
	case int64:
		return typed
	case string:
		parsed, _ := strconv.ParseInt(strings.TrimSpace(typed), 10, 64)
		return parsed
	}
	return 0
}

func encodeObject(object map[string]any) string {
	data, err := json.Marshal(object)
	if err != nil {
		return "{}"
	}
	return string(data)
}

func firstString(object map[string]any, keys ...string) string {
	for _, key := range keys {
		if value := jsonString(object[key]); value != "" {
			return value
		}
	}
	return ""
}

func telemetryTime(object map[string]any) time.Time {
	for _, key := range []string{"event_time", "etw_time", "time", "createtime"} {
		if value := telemetryTimeKey(object, key); !value.IsZero() {
			return value
		}
	}
	return time.Time{}
}

func telemetryTimeKey(object map[string]any, key string) time.Time {
	raw, ok := object[key]
	if !ok {
		return time.Time{}
	}
	value := intFrom(map[string]any{"v": raw}, "v")
	if value <= 0 {
		return time.Time{}
	}
	switch {
	case value > 116444736000000000:
		return time.Unix(0, (value-116444736000000000)*100).UTC()
	case value > 1_000_000_000_000_000_000:
		return time.Unix(0, value).UTC()
	case value > 1_000_000_000_000:
		return time.UnixMilli(value).UTC()
	case value > 1_000_000_000:
		return time.Unix(value, 0).UTC()
	}
	return time.Time{}
}

func firstInt(object map[string]any, keys ...string) int64 {
	for _, key := range keys {
		if value := intFrom(object, key); value != 0 {
			return value
		}
	}
	return 0
}

type (
	StageKind                    = model.StageKind
	Finding                      = model.Finding
	TelemetryCoverage            = model.TelemetryCoverage
	TelemetryStats               = model.TelemetryStats
	TelemetryTrace               = model.TelemetryTrace
	TelemetryRun                 = model.TelemetryRun
	telemetryEvent               = model.TelemetryEvent
	parsedTelemetry              = model.ParsedTelemetry
	ImportOptions                = model.ImportOptions
	QueryResult                  = model.QueryResult
	PayloadChange                = model.PayloadChange
	SandboxResults               = sandbox.SandboxResults
	elasticBlock                 = analysis.ElasticBlock
	elasticText                  = analysis.ElasticText
	elasticInt                   = analysis.ElasticInt
	elasticAlert                 = analysis.ElasticAlert
	elasticAlertDetails          = analysis.ElasticAlertDetails
	elasticAlertFile             = analysis.ElasticAlertFile
	elasticAlertProcess          = analysis.ElasticAlertProcess
	elasticAlertParent           = analysis.ElasticAlertParent
	elasticAlertUser             = analysis.ElasticAlertUser
	elasticMalwareClassification = analysis.ElasticMalwareClassification
	Trait                        = model.Trait
	Candidate                    = model.Candidate
	CandidateEvaluation          = model.CandidateEvaluation
	ChampionState                = model.ChampionState
	CandidateVerdict             = model.CandidateVerdict
	CandidateResult              = model.CandidateResult
	RoundResult                  = model.RoundResult
	RoundRecord                  = model.RoundRecord
	WorkerRun                    = model.WorkerRun
	Cycle                        = model.Cycle
	EditRecord                   = model.EditRecord
	FeedbackRecord               = model.FeedbackRecord
	BuildRecord                  = model.BuildRecord
	TraitConflict                = model.TraitConflict
	ReplicateSummary             = model.ReplicateSummary
)

const (
	baselineCandidateName     = model.BaselineCandidateName
	buildOptionsCandidateName = model.BuildOptionsCandidateName
	TraitKindSourcePatch      = model.TraitKindSourcePatch
	TraitStatusProposed       = model.TraitStatusProposed
	TraitStatusCommitted      = model.TraitStatusCommitted
	TraitStatusAccepted       = model.TraitStatusAccepted
	TraitStatusNeutral        = model.TraitStatusNeutral
	TraitStatusDropped        = model.TraitStatusDropped
	CandidateStateInvalid     = model.CandidateStateInvalid
	CandidateStateBuilt       = model.CandidateStateBuilt
	CandidateStateEvaluated   = model.CandidateStateEvaluated
	RoundVerdictEvaluated     = model.RoundVerdictEvaluated
	RoundVerdictUnchanged     = model.RoundVerdictUnchanged
	RoundVerdictBaseline      = model.RoundVerdictBaseline
	EditKindModel             = model.EditKindModel
	EditKindRestore           = model.EditKindRestore
)

const (
	executionVerified      = model.ExecutionVerified
	executionBlocked       = model.ExecutionBlocked
	executionStatic        = model.ExecutionStatic
	executionOffline       = model.ExecutionOffline
	executionUnverified    = model.ExecutionUnverified
	maxTelemetryFindings   = 200
	StageStatic            = model.StageStatic
	StageDynamic           = model.StageDynamic
	StageEDR               = model.StageEDR
	StageTelemetry         = model.StageTelemetry
	TelemetrySchemaVersion = 4
	maxTelemetryEvents     = 200000
)

func DecodeStored[T any](raw string) T { return decodeStored[T](raw) }

func EncodeStored(value any) string { return encodeStored(value) }

func PayloadIDByKey(ctx context.Context, db *sql.DB, key string) (int64, error) {
	return payloadIDByKey(ctx, db, key)
}

func EditKind(kind string) string { return editKind(kind) }

func (t *TelemetryDB) ExecutionEnablerTraitsFor(ctx context.Context, loopID string, championTraits []string) ([]string, error) {
	return t.executionEnablerTraitsFor(ctx, loopID, championTraits)
}

type Row = telemetryRow

func ParseTelemetry(data []byte, sourceHint string) (parsedTelemetry, error) {
	return parseTelemetry(data, sourceHint)
}

const (
	MaxTelemetryEvents       = maxTelemetryEvents
	MaxDefenderSummaryEvents = maxDefenderSummaryEvents
)

func DefenderSummaryIsThreat(event map[string]any) bool { return defenderSummaryIsThreat(event) }

package analysis

// Actionable helpers exported for the loop engine facade.
var (
	ActionableSeverity        = actionableSeverity
	AnalyzerRule              = analyzerRule
	BlockProfile              = blockProfile
	AppendUnique              = appendUnique
	CheckPlzThreat            = checkPlzThreat
	ClassifyFinding           = classifyFinding
	Clip                      = clip
	DedupeFindings            = dedupeFindings
	EDRBlockedExecution       = edrBlockedExecution
	EDRDetection              = edrDetection
	EDRMalwareVerdict         = edrMalwareVerdict
	ElasticExecStatusFinding  = elasticExecStatusFinding
	ElasticRiskScore          = elasticRiskScore
	ElasticSeverity           = elasticSeverity
	FindingPriority           = findingPriority
	IsEDRDetection            = isEDRDetection
	NewLocator                = newLocator
	NewSourceIndex            = newSourceIndex
	NormalizeSeverity         = normalizeSeverity
	NumberValue               = numberValue
	ParseCheckPlz             = parseCheckPlz
	ParseDynamicResults       = parseDynamicResults
	ParseEDRResults           = parseEDRResults
	ParseGeneric              = parseGeneric
	ParseHexRegion            = parseHexRegion
	ParseInfo                 = parseInfo
	ParseStatic               = parseStatic
	PriorityBrief             = priorityBrief
	SanitizeFindingText       = sanitizeFindingText
	SanitizeLine              = sanitizeLine
	SanitizeMultiline         = sanitizeMultiline
	SanitizePayloadChange     = sanitizePayloadChange
	SanitizeStrings           = sanitizeStrings
	SanitizeTelemetryCoverage = sanitizeTelemetryCoverage
	SeverityRank              = severityRank
	SlugRule                  = slugRule
	SortFindings              = sortFindings
	StringField               = stringField
	TelemetrySourceHint       = telemetrySourceHint
)

func (l *locator) Locate(indicator string) []SourceLocation {
	return l.locate(indicator)
}

const MaxSourceFileBytes = maxSourceFileBytes

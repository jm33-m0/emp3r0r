package telemetry

var (
	PrepareTelemetry            = prepareTelemetry
	MigrateTelemetrySchema      = migrateTelemetrySchema
	IsSystemImage               = isSystemImage
	ParseLabTelemetryV1         = parseLabTelemetryV1
	ParsePenguinBoxDynamic      = parsePenguinBoxDynamic
	IsFalcoEvent                = isFalcoEvent
	IsTraceeEvent               = isTraceeEvent
	IsAmbientImage              = isAmbientImage
	IsSystemExecutable          = isSystemExecutable
	NormalizeFalcoEvent         = normalizeFalcoEvent
	NormalizeTelemetryObject    = normalizeTelemetryObject
	NormalizeTraceeEvent        = normalizeTraceeEvent
	PenguinBoxGuestPID          = penguinBoxGuestPID
	PenguinBoxHostPIDMapObjects = penguinBoxHostPIDMapObjects
	TelemetryObjectKey          = telemetryObjectKey
	BuildTelemetryCoverage      = buildTelemetryCoverage
	ContainsFold                = containsFold
	PenguinBoxPayloadIdentity   = penguinBoxPayloadIdentity
	PenguinBoxHostPIDMap        = penguinBoxHostPIDMap
	TraceeArgInt                = traceeArgInt
	FalcoCategory               = falcoCategory
	LooksLikeScanner            = looksLikeScanner
)

package sandbox

import (
	"errors"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/artifacts"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

var ErrSandboxUnreachable = errors.New("sandbox unreachable")

const MaxFetchedEDRProfiles = maxFetchedEDRProfiles

type (
	StageKind   = model.StageKind
	Risk        = model.Risk
	Upload      = model.Upload
	Artifact    = model.Artifact
	Stage       = model.Stage
	SandboxPlan = model.SandboxPlan
	Plan        = model.Plan
)

func InspectArtifact(path string) (Artifact, error) {
	return artifacts.InspectArtifact(path)
}

const (
	StageStatic    = model.StageStatic
	StageDynamic   = model.StageDynamic
	StageEDR       = model.StageEDR
	StageTelemetry = model.StageTelemetry
)

func IsSandboxInfrastructureError(err error) bool {
	return isSandboxInfrastructureError(err)
}

func BoolInt(value bool) int { return boolInt(value) }

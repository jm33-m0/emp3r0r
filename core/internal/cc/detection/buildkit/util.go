package build

import (
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/artifacts"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/pathutil"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
)

const (
	platformWindows = model.PlatformWindows
	platformLinux   = model.PlatformLinux
)

var (
	ExpandHomePath          = pathutil.ExpandHomePath
	DefaultAgentSourceDir   = pathutil.DefaultAgentSourceDir
	DefaultGoAgentSourceDir = pathutil.DefaultGoAgentSourceDir
)

type GeneratedPayload = artifacts.GeneratedPayload

const (
	LabPollInterval    = labPollInterval
	LabPollJitter      = labPollJitter
	LabMaxInitialDelay = labMaxInitialDelay
)

func LabBeaconTiming(opts AgentBuildOptions) (int, int, error) {
	return labBeaconTiming(opts)
}

func InspectArtifact(path string) (model.Artifact, error) {
	return artifacts.InspectArtifact(path)
}

func ParseGeneratedPayloads(log string) []GeneratedPayload {
	return artifacts.ParseGeneratedPayloads(log)
}

func producerInputName(producer string, declared def.ModOptions) (string, error) {
	return ProducerInputName(producer, declared)
}

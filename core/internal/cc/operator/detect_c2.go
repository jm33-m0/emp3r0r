package operator

import (
	"context"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/api/client"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection"
)

// liveDetectC2Backend executes the loop's scoped builder and verification
// actions.
type liveDetectC2Backend struct{}

func (liveDetectC2Backend) GenerateAgent(ccAddress string, opts detection.AgentBuildOptions) (*detection.AgentBuildResult, error) {
	return generateDetectionAgentWithCC(ccAddress, opts)
}

func (liveDetectC2Backend) AgentStatus(ctx context.Context, uuid string) (*detection.VerifyAgentStatus, error) {
	return (detection.C2VerifyOps{}).AgentStatus(ctx, uuid)
}

func (liveDetectC2Backend) RunVerifyCommand(ctx context.Context, uuid string, command detection.VerifyCommand) (*detection.VerifyResult, error) {
	return (detection.C2VerifyOps{}).RunVerifyCommand(ctx, uuid, command)
}

func (liveDetectC2Backend) FinalVerify(ctx context.Context, uuid, _ string) (string, error) {
	return detection.WaitForAgentOnline(ctx, uuid, detection.PayloadVerifyTimeout)
}

func (liveDetectC2Backend) ForgetAgent(ctx context.Context, uuid string) error {
	return (detection.C2VerifyOps{}).ForgetAgent(ctx, uuid)
}

func (liveDetectC2Backend) Audit(action, target, detail string) {
	auditDetectionAction(action, target, detail)
}

// generateDetectionAgentWithCC builds one beacon from the resolved stage. The
// runtime, kind, and source tree decide the compiler pipeline; the platform
// never does.
func generateDetectionAgentWithCC(ccAddress string, opts detection.AgentBuildOptions) (*detection.AgentBuildResult, error) {
	// Serialize builder mutations across concurrent console requests.
	generationMu.Lock()
	defer generationMu.Unlock()
	return detection.BuildBeaconArtifact(ccAddress, opts, client.SignAgent)
}

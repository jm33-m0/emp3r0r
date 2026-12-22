package operator

import (
	"context"
	"fmt"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/api/client"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/runtimeprobe"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/internal/transport"
)

// liveDetectC2Backend executes the loop's scoped builder and verification
// actions.
type liveDetectC2Backend struct{}

func (liveDetectC2Backend) GenerateAgent(ccAddress string, opts detection.AgentBuildOptions) (*detection.AgentBuildResult, error) {
	return generateDetectionAgentWithCC(ccAddress, opts)
}

// liveAgentByUUID resolves one agent from the live C2 registry.
func liveAgentByUUID(uuid string) (*def.Emp3r0rAgent, error) {
	agents, err := client.GetAgentList()
	if err != nil {
		return nil, err
	}
	return detection.FindAgentByUUID(agents, uuid), nil
}

func (liveDetectC2Backend) AgentStatus(_ context.Context, uuid string) (*detection.VerifyAgentStatus, error) {
	agent, err := liveAgentByUUID(uuid)
	if err != nil {
		return nil, err
	}
	return &detection.VerifyAgentStatus{
		ExpectedAgent: uuid,
		Online:        agent != nil,
		Agent:         detection.AgentSummary(agent),
	}, nil
}

func (liveDetectC2Backend) RunVerifyCommand(ctx context.Context, uuid string, command detection.VerifyCommand) (*detection.VerifyResult, error) {
	agent, err := liveAgentByUUID(uuid)
	if err != nil {
		return nil, err
	}
	if agent == nil {
		return nil, fmt.Errorf("agent %s is not online; payload is not running", uuid)
	}
	output, jobID, runErr := runtimeprobe.Run(ctx, agent, command.Kind, command.Name, command.Flags, detection.RuntimeProbeTimeout)
	res := &detection.VerifyResult{
		Agent: detection.AgentSummary(agent), Kind: command.Kind, Name: command.Name,
		Flags: command.Flags, JobID: jobID, Output: output,
	}
	if runErr != nil {
		res.Message = runErr.Error()
		return res, runErr
	}
	return res, nil
}

func (liveDetectC2Backend) FinalVerify(ctx context.Context, uuid, _ string) (string, error) {
	deadline := time.Now().Add(detection.PayloadVerifyTimeout)
	agents, err := waitForAgentOnC2(ctx, uuid, deadline)
	if err != nil {
		return "", err
	}
	agent := detection.FindAgentByUUID(agents, uuid)
	if agent == nil {
		return "", fmt.Errorf("agent %s did not come online within %s", uuid, detection.PayloadVerifyTimeout)
	}
	// The sandbox terminates the beacon at the end of the capture window, so a
	// BOF started after the check-in is not a reliable health signal. A live
	// C2 entry is sufficient proof that the payload executed.
	return fmt.Sprintf("agent %s is online", uuid), nil
}

func (liveDetectC2Backend) ForgetAgent(_ context.Context, uuid string) error {
	_, err := client.SendCBORRequest(transport.OperatorForgetAgent, def.Operation{
		AgentTag: uuid,
		Action:   "forget_agent",
	})
	return err
}

func (liveDetectC2Backend) Audit(action, target, detail string) {
	auditDetectionAction(action, target, detail)
}

func waitForAgentOnC2(ctx context.Context, want string, deadline time.Time) ([]*def.Emp3r0rAgent, error) {
	for {
		agents, err := client.GetAgentList()
		if err != nil {
			return nil, err
		}
		if want == "" || detection.FindAgentByUUID(agents, want) != nil || time.Now().After(deadline) {
			return agents, nil
		}
		select {
		case <-ctx.Done():
			return agents, ctx.Err()
		case <-time.After(time.Second):
		}
	}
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

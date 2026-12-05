package modules

import (
	"github.com/jm33-m0/emp3r0r/core/internal/cc/base/ftp"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/internal/live"
)

// statViaBOF asks a C agent for util.FileStat CBOR through the fs stat BOF.
func statViaBOF(path string, target *def.Emp3r0rAgent) (string, error) {
	jobID, err := DispatchFs(target, "stat", map[string]string{"path": path})
	if err != nil {
		return "", err
	}
	res, err := live.WaitCmdResult(jobID, live.AgentReplyTimeout())
	live.CmdResults.Delete(jobID)
	return res, err
}

func init() {
	ftp.StatFileViaBOF = statViaBOF
}

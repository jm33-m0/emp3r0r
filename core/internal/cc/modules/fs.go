package modules

import (
	"fmt"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/lib/util"
)

// fsCommandModules maps the Go agent filesystem command surface to the BOF in
// the fs collection that implements it for the C agent. !ls_dir is the
// completion API: the Go agent answers it from the same LsPath code as `ls`.
var fsCommandModules = map[string]string{
	"ls":     "ls",
	"ls_dir": "ls",
	"cat":    "cat",
	"cd":     "cd",
	"pwd":    "pwd",
	"rm":     "rm",
	"mkdir":  "mkdir",
	"cp":     "cp",
	"mv":     "mv",
	"stat":   "stat",
}

// CanRunFsBOF reports whether target implements the filesystem commands with
// the fs BOF collection. The Go agent keeps its native handlers.
func CanRunFsBOF(target *def.Emp3r0rAgent) bool {
	return target != nil && strings.EqualFold(target.AgentImpl, "c")
}

// FsModuleName returns the fs collection module that implements command on the
// target's platform.
func FsModuleName(command, goos string) (string, error) {
	base, ok := fsCommandModules[strings.ToLower(strings.TrimSpace(command))]
	if !ok {
		return "", fmt.Errorf("no fs module for command %q", command)
	}
	switch goos = strings.ToLower(strings.TrimSpace(goos)); goos {
	case "":
		goos = "linux"
	case "linux", "windows":
	default:
		return "", fmt.Errorf("no fs module for platform %q", goos)
	}
	return "fs_" + base + "_" + goos, nil
}

// DispatchFs runs a filesystem command on a C agent through the fs BOF
// collection. It is the C-agent half of the command surface the Go agent
// implements natively; callers choose between the two with CanRunFsBOF.
func DispatchFs(target *def.Emp3r0rAgent, command string, flags map[string]string) (string, error) {
	if target == nil {
		return "", fmt.Errorf("no active target")
	}
	if !CanRunFsBOF(target) {
		return "", fmt.Errorf("agent %s does not run the fs BOF collection",
			util.AgentRef(target.UUID))
	}
	command = strings.ToLower(strings.TrimSpace(command))
	module, err := FsModuleName(command, target.GOOS)
	if err != nil {
		return "", err
	}
	if _, ok := def.GetModule(module); !ok {
		return "", fmt.Errorf("module %s is not installed", module)
	}

	arch := target.GOArch
	if arch == "" {
		arch = target.Arch
	}
	if arch == "" {
		arch = "amd64"
	}
	arch = normalizeAgentArch(arch)

	windows := strings.EqualFold(target.GOOS, "windows")
	if windows && !isX86Arch(arch) {
		return "", fmt.Errorf("no fs BOF for Windows %s", arch)
	}
	// The native objects ship for x86-64 and i386; every other Linux
	// architecture runs the same source as an RV32 guest.
	riscv := !windows && !isX86Arch(arch)
	return dispatchModuleJob(target, module, command, flags, riscv)
}

func isX86Arch(arch string) bool {
	return arch == "amd64" || arch == "386"
}

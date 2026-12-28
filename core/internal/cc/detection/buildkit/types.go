package build

// AgentBuildOptions describes one agent rebuild.
type AgentBuildOptions struct {
	Type         string
	Runtime      string
	Kind         string
	Arch         string
	Platform     string
	SourceDir    string
	BuildTags    []string
	Glibc        string
	Dynload      string
	Libc         string
	Resolver     string
	Spoof        string
	PollInterval int
	Jitter       int
}

// AgentBuildResult is the generated agent artifact and shellcode path.
type AgentBuildResult struct {
	ArtifactPath  string
	ShellcodePath string
	Type          string
	Runtime       string
	Kind          string
	Arch          string
	Platform      string
	AgentUUID     string
	SHA256        string
	Size          int64
}

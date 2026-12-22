package model

const (
	RuntimeCheckBuiltin   = "builtin"
	RuntimeCheckModule    = "module"
	RuntimeCheckReconnect = "reconnect"
)

// RuntimeCheckResult is one built-in command or module probe run on the
// payload agent after it checks in.
type RuntimeCheckResult struct {
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	JobID  string `json:"job_id,omitempty"`
	Output string `json:"output,omitempty"`
	Error  string `json:"error,omitempty"`
}

// RuntimeVerification is the post-check-in runtime validation gate. Every
// check must return a result for Verified to be true.
type RuntimeVerification struct {
	Verified bool                 `json:"verified"`
	Checks   []RuntimeCheckResult `json:"checks"`
	Message  string               `json:"message,omitempty"`
}

// PassedChecks counts the checks that returned a usable result.
func (v *RuntimeVerification) PassedChecks() int {
	if v == nil {
		return 0
	}
	passed := 0
	for _, check := range v.Checks {
		if check.OK {
			passed++
		}
	}
	return passed
}

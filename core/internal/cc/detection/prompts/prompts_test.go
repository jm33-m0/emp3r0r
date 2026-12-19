package prompts

import (
	"strings"
	"testing"
)

func TestDebuggerPromptsHaveParagraphSeparators(t *testing.T) {
	if strings.Contains(LinuxDebugger, ".You are the debugger") {
		t.Fatal("LinuxDebugger concatenates HostLimits and intro with no separator")
	}
	for name, prompt := range map[string]string{
		"LinuxDebugger": LinuxDebugger,
		"Debugger":      Debugger,
		"DebugEditor":   DebugEditor,
	} {
		if !strings.HasPrefix(prompt, HostLimits+"\n\n") {
			t.Fatalf("%s does not separate HostLimits with a blank line", name)
		}
	}
}

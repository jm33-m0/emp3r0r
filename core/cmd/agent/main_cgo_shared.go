//go:build cgo && emp3r0r_so

// This build tag selects the shared-object entrypoint (Linux .so / Windows
// DLL), where the loader resolves the exported symbol instead of a process
// entrypoint.
package main

import "C"

//export main
func main() {
	agent_main()
}

// Run is the standard exported entrypoint used by DLL hosts such as
// rundll32 and in-memory loaders.
//
//export Run
func Run() {
	agent_main()
}

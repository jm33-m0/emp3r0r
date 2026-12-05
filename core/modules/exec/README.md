# exec

Runs one command on an x86-64 Linux C agent through the BOF loader and prints
its combined stdout/stderr. The BOF owns process creation; the beacon exposes no
`ExecCmd` host primitive. The `mode` parameter selects `/bin/sh -c` (`shell`, the
default) or a direct exec of the tokenized command line (`exec`).

Process spawning is not opsec: the command runs in a child process with a
readable command line and leaves process-table and audit artefacts.

Implementation and constraints: [docs/exec_bof.md](../../../docs/exec_bof.md).

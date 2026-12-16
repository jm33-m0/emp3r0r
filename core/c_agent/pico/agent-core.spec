# Reusable agent-core COFF assembled from the compiled agent objects.
#
# The Makefile stages this spec in build/pico and supplies:
#   %agent_main         entry object loaded first with `make coff`
#   %agent_objects      comma-separated agent objects to merge
#   %mbedtls_objects    comma-separated mbedTLS crypto objects to merge
#
# The `after` hook matches the staged filename "agent-core.spec"; update it if
# the staged spec is renamed.
x64:
    load %agent_main
        make coff
    after "load" "bytes" "agent-core.spec": merge
    foreach %agent_objects: load %_
    foreach %mbedtls_objects: load %_
    export

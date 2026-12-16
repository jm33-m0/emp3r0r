# Transport package fragment for pico/agent.spec.
#
# The Makefile stages this spec in build/pico and supplies
# %transport_objects, a comma-separated list of object paths relative to that
# directory. The objects merge into the agent COFF already on the spec stack.
# The `after` hook matches the staged filename "transport.spec"; update it if
# the staged spec is renamed.
x64:
    after "load" "bytes" "transport.spec": merge
    foreach %transport_objects: load %_

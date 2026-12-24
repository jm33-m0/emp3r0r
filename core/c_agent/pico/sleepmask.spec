# Sleep-mask package fragment for pico/agent.spec.
#
# The Makefile stages this spec in build/pico and supplies %sleepmask_objects,
# a comma-separated list of object paths relative to that directory. The
# objects merge into the agent COFF already on the spec stack.
# The `after` hook matches the staged filename "sleepmask.spec"; update it if
# the staged spec is renamed.
x64:
    after "load" "bytes" "sleepmask.spec": merge
    foreach %sleepmask_objects: load %_

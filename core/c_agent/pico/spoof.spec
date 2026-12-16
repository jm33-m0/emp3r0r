# Stack-spoofing package fragment for SPOOF=none and C-only providers.
#
# The Makefile stages this spec in build/pico and supplies %spoof_objects, a
# comma-separated list of object paths relative to that directory. The objects
# merge into the agent COFF already on the spec stack.
# The `after` hook matches the staged filename "spoof.spec"; update it if
# the staged spec is renamed.
x64:
    after "load" "bytes" "spoof.spec": merge
    foreach %spoof_objects: load %_

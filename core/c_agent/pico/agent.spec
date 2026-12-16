# Crystal Palace PICO payload specification.
#
# Staged into build/pico with:
#   agent.pico.o   reusable relinkable agent core COFF
#   config.o       per-payload encrypted config object
#   %transport     selected transport package fragment (transport.spec)
#   %spoof         selected stack-spoofing package fragment (spoof.spec)
#
# The staged fragments expect object lists from the linker command line:
# %transport_objects, plus either %spoof_objects (SPOOF=none or C-only
# providers) or %spoof_obj1..%spoof_obj3 and %spoof_bin (SPOOF=smw). When
# invoking crystalpalace.jar directly against build/pico/agent.spec, pass
# %transport, %spoof, and those object variables.
#
# Copy this file, edit it, and pass the copy to generate_c:
#   generate_c --type windows_gnu --format pico --spec /path/to/custom.spec ...
#
# Relative paths resolve against the generated build/pico directory.
x64:
    load "agent.pico.o"
        make object
    load "config.o"
        merge
    run %transport
    run %spoof
    export

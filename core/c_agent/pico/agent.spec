# Crystal Palace PICO payload specification.
#
# Staged into build/pico with:
#   agent.pico.o   reusable relinkable agent core COFF
#   config.o       per-payload encrypted config object
#   %transport     selected transport package fragment
#   %spoof         selected stack-spoofing package fragment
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

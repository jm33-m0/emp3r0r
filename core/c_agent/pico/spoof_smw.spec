# SilentMoonwalk stack-spoofing package fragment for SPOOF=smw.
#
# The Makefile stages this spec in build/pico and supplies three C object paths
# plus the raw DesyncSpoofer blob. The blob binds to call_frame_entry after the
# C objects merge into the agent COFF already on the spec stack.
x64:
    load %spoof_obj1
        merge
    load %spoof_obj2
        merge
    load %spoof_obj3
        merge
    load %spoof_bin
        linkfunc "call_frame_entry"

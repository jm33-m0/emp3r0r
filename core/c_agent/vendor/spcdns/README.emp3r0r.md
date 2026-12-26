# SPCDNS (vendored DNS wire codec)

Source: https://github.com/spc476/SPCDNS.git, commit `e05bdf86e834ab1971132f7af09f2acbc33136a2` (2026-12-14), files `src/dns.h` and `src/codec.c`. License: GNU Lesser General Public License v3.0 or later (see `LICENSE`).

Used by `src/resolver/` to encode DNS queries and decode DNS responses against the encrypted DNS-over-HTTPS response bytes, and by the C2 `!dns_query` response builder. The agent compiles only `codec.c`; the upstream network, Lua and test code is not included.

Local changes are confined to `codec.c`: Windows uses local byte-swap helpers instead of winsock imports, the GPOS and LOC record codecs are stubbed out because the agent never needs them, NSID hex encoding/decoding uses local helpers instead of stdio/ctype, and integer shifts use unsigned arithmetic for UBSan-clean malformed-packet handling. The decoder still accepts unknown RR types as raw records.

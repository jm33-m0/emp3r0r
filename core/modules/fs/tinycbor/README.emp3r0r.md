# TinyCBOR

Encoder subset used by the filesystem BOFs: `cborencoder.c` plus the headers it
needs, copied from `core/c_agent/vendor/tinycbor` (TinyCBOR 7.0, MIT).

A module directory is copied to the operator workspace on its own, so it cannot
reach the C agent's vendor tree. The `fs` Makefile force-includes
`cborencoder.c` into the `ls` and `stat` objects; a COFF build cannot merge a
second relocatable object with `-r`. The other commands do not use CBOR and do
not compile it.

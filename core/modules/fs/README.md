# Filesystem BOF collection

One relocatable object per command and platform, used by the C agent for the
filesystem commands the Go agent implements natively. `ls` and `stat` compile
the vendored TinyCBOR encoder in `tinycbor/` into their object. See
[`docs/fs_bof.md`](../../../docs/fs_bof.md).

Build the collection with:

```sh
make -C core/modules/fs            # Linux, RV32 and Windows objects
make -C core/modules/fs rv         # RV32 objects only
```

The objects are build artifacts and are not checked in. The C2 builds missing
payloads on first use through `make_all.sh`.

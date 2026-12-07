#ifndef C2_RVVM_H
#define C2_RVVM_H

/*
 * rvvm.h — run an RV32IMA guest through the rvvm_linux dependency.
 *
 * The interpreter is the `rvvm_linux` dependency (rvvm_linux.so), the RISC-V
 * counterpart of coffloader_linux: c2_rv_run maps it from memory, calls its
 * `Run` export with the guest image and argument block, and unmaps it.
 *
 * The guest is a static RV32 musl executable starting at musl's _start, whose
 * only host boundary is the syscall gate. Linux agents only.
 */

#include "bof.h"
#include "common.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Run an RV32 guest executable. `bof_args`/`bof_len` is the packed COFF
 * argument buffer passed to the guest entry shim as (char *args, int len).
 *
 * On C2_OK *out is a NUL-terminated malloc'd string (possibly empty) that the
 * caller frees with free(); it is never NULL on C2_OK. On failure *out is set
 * to a malloc'd copy of the interpreter's error message when one is available
 * (otherwise NULL), and the caller should still free it.
 */
c2_status c2_rv_run(const uint8_t *loader_so, size_t loader_len,
                    const uint8_t *image, size_t image_len,
                    const uint8_t *bof_args, size_t bof_len,
                    const c2_bof_host *host, char **out);

#ifdef __cplusplus
}
#endif

#endif /* C2_RVVM_H */

#ifndef C2_RVVM_H
#define C2_RVVM_H

/*
 * rvvm.h — RV32IMA guest execution inside the C agent.
 *
 * The interpreter is compiled into the agent; nothing is loaded or mapped at
 * run time. The portable VM core lives in src/rvvm and calls a platform gate
 * (src/platform/<name>/rvvm.c) for guest Linux syscalls and host identities.
 * Linux agents have a gate today; other platforms can add one without touching
 * the core.
 *
 * rvvm_run() is the low-level entry used by tests, the fuzzer and rvvmrun.
 * c2_rv_run() is the agent-facing wrapper: it installs the host bridge, copies
 * the agent environment into the guest and converts failures to c2_status.
 */

#include "bof_host.h"
#include "common.h"

#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

struct rv_bof_args;

/*
 * Run a static RV32 musl executable in the interpreter. `image` is the ELF
 * image, `args` carries the packed BOF arguments and the guest environment.
 *
 * On success returns a malloc'd NUL-terminated output string (possibly empty)
 * that must be released with rvvm_free(). On failure returns NULL and
 * rvvm_last_error() describes the trap or rejection.
 */
char *rvvm_run(const uint8_t *image, size_t len,
               const struct rv_bof_args *args);

const char *rvvm_last_error(void);
int rvvm_exit_code(void);
void rvvm_free(char *out);

/* Install the host bridge the guest reaches through its private syscalls.
 * Passing all NULL callbacks disables the bridge. */
void rvvm_set_host_bridge(void *ctx, c2_bof_read_fn read, c2_bof_write_fn write,
                          c2_bof_upload_fn upload, c2_bof_sha256_fn sha256,
                          c2_bof_relay_fn relay, c2_bof_list_fn list);

#ifdef RV_TRACE
void rvvm_set_trace(FILE *out);
#endif

/*
 * Run an RV32 guest executable for the C agent. `bof_args`/`bof_len` is the
 * packed COFF argument buffer passed to the guest entry shim as
 * (char *args, int len).
 *
 * On C2_OK *out is a NUL-terminated malloc'd string (possibly empty) that the
 * caller frees with free(); it is never NULL on C2_OK. On failure *out is set
 * to a malloc'd copy of the interpreter's error message when one is available
 * (otherwise NULL), and the caller should still free it.
 */
c2_status c2_rv_run(const uint8_t *image, size_t image_len,
                    const uint8_t *bof_args, size_t bof_len,
                    const c2_bof_host *host, char **out);

#ifdef __cplusplus
}
#endif

#endif /* C2_RVVM_H */

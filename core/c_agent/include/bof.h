#ifndef C2_BOF_H
#define C2_BOF_H

/*
 * bof.h — native Beacon Object File execution.
 *
 * The loader is a platform dependency, not a link: coffloader_linux on Linux
 * (when built with BOF=1), the COFFLoader DLL on Windows. Argument packing and
 * host-bridge types live in bof_host.h and are shared with RVVM.
 */

#include "bof_host.h"
#include "common.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Run a relocatable BOF. `loader_image` is the platform loader dependency
 * (`coffloader_linux` shared object or the COFFLoader DLL), `bof` the
 * relocatable object, `export_name` the entry (NULL/"" means "go"),
 * `args`/`args_len` the packed argument blob (may be NULL/0), and `host` the
 * optional host bridge installed before the entry runs.
 *
 * On C2_OK *out is a NUL-terminated malloc'd string (possibly empty) that the
 * caller frees with free(); it is never NULL on C2_OK. On failure *out is set
 * to a malloc'd copy of the loader's error message when one is available
 * (otherwise NULL), and the caller should still free it.
 */
c2_status c2_bof_run(const uint8_t *loader_image, size_t loader_len,
                     const uint8_t *bof, size_t bof_len,
                     const char *export_name, const uint8_t *args,
                     size_t args_len, const c2_bof_host *host, char **out);

/*
 * c2_bof_run_len is c2_bof_run with the exact byte length of the captured
 * output. BOF output is a byte stream (CBOR, file contents), so callers that
 * forward it must not use strlen: an embedded NUL truncates the result.
 */
c2_status c2_bof_run_len(const uint8_t *loader_image, size_t loader_len,
                         const uint8_t *bof, size_t bof_len,
                         const char *export_name, const uint8_t *args,
                         size_t args_len, const c2_bof_host *host, char **out,
                         size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* C2_BOF_H */

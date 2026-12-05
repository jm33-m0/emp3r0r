#ifndef C2_MODULE_CACHE_H
#define C2_MODULE_CACHE_H

/*
 * module_cache.h — content-addressed cache for module payloads.
 *
 * The C2 sends the SHA-256 of the compressed module archive. The agent keeps
 * the decompressed object in memfs under that digest, so a second run of the
 * same module skips the www download and gunzip entirely.
 */

#include "fetch.h"
#include "memfile.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef c2_status (*c2_module_fetch_fn)(c2_agent_session *s, c2_str name,
                                        const char *checksum,
                                        int checksum_on_image, size_t gz_cap,
                                        size_t obj_cap, uint8_t **out,
                                        size_t *out_len, char *err,
                                        int err_cap);

/* Build the memfs key for a SHA-256 digest. Returns 1 for a valid 64-hex
 * digest, 0 otherwise. */
int c2_module_cache_key(const char *checksum, char *key, size_t cap);

/* Fetch a module object through fetch, unless its digest is already cached.
 * A cache write failure does not fail the run. */
c2_status c2_module_cache_fetch(c2_agent_session *s, c2_memfile *mem,
                                const char *file, const char *checksum,
                                c2_module_fetch_fn fetch, uint8_t **obj,
                                size_t *obj_len, char *err, int err_cap);

#ifdef __cplusplus
}
#endif

#endif

#ifndef C2_WINDOWS_HEAP_H
#define C2_WINDOWS_HEAP_H

/*
 * Windows CRT heap tracking.
 *
 * Every malloc/calloc/realloc allocation made through the agent CRT is linked
 * into a list so the sleep mask can encrypt live heap data before sleep and
 * free() can zero a block before returning it to the process heap.
 */

#include <stddef.h>

typedef int (*c2_heap_crypt_fn)(void *ptr, size_t size, void *ctx);

/* The callback runs with the heap list locked and must not call the agent's
 * malloc/calloc/realloc/free. */

/* Encrypt every tracked allocation. Newly encrypted blocks are marked; on a
 * callback failure the blocks already encrypted stay marked so the caller can
 * restore them with c2_win_heap_decrypt_all(). Returns 0 on success, -1 when
 * a callback fails or no callback was supplied. */
int c2_win_heap_encrypt_all(c2_heap_crypt_fn fn, void *ctx);

/* Decrypt every marked allocation and clear its mark. A block whose callback
 * fails stays marked so the caller can retry or report the failure. Returns 0
 * when every marked block was restored, -1 when the callback is missing or a
 * block failed. */
int c2_win_heap_decrypt_all(c2_heap_crypt_fn fn, void *ctx);

#endif /* C2_WINDOWS_HEAP_H */

#ifndef C2_BOF_HOST_H
#define C2_BOF_HOST_H

/*
 * bof_host.h — shared argument packing and host primitives reached by in-memory
 * modules (RVVM guests and native BOFs).
 *
 * The callbacks back `ReadFile`, `WriteFile`, `UploadFile`, `Sha256Hex`,
 * `RelaySocket`, `ListDir`, and `Free` with the agent's memfs, disk and C2
 * session. Modules never see a raw agent socket or key.
 */

#include "common.h"
#include "memfile.h"
#include "transport.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Pack module arguments into the Beacon wire format consumed by RVVM guests
 * and native BOF loaders:
 *
 *   uint32(body_len) || value...
 *
 * Each `args[i]` is a prefixed token:
 *   i<int32>   s<int16>   z<string>   Z<wide string>   b<hex bytes>
 *
 * Returns C2_OK and sets *out_len, or C2_ERR_ARG/C2_ERR_NOMEM.
 */
c2_status c2_bof_pack_args(const c2_str *args, size_t argc, uint8_t *out,
                           size_t out_cap, size_t *out_len);

/*
 * Host primitives reached through the RVVM syscall gate or a native BOF
 * loader. Each returns 0 on success and a negative status on failure.
 */
typedef int (*c2_bof_read_fn)(void *ctx, const char *path, uint8_t **out,
                              size_t *len, char *err, int err_cap);
typedef int (*c2_bof_write_fn)(void *ctx, const char *path, const uint8_t *data,
                               size_t len, char *err, int err_cap);
typedef int (*c2_bof_upload_fn)(void *ctx, const char *token, const char *path,
                                unsigned long offset, char *err, int err_cap);
typedef int (*c2_bof_sha256_fn)(void *ctx, const uint8_t *data, size_t len,
                                char *hex, size_t hex_cap, char *err,
                                int err_cap);
typedef int (*c2_bof_relay_fn)(void *ctx, const char *token, int fd,
                               int idle_seconds, char *err, int err_cap);
typedef int (*c2_bof_list_cb)(void *cbctx, const char *name, uint64_t size,
                              int is_dir);
typedef int (*c2_bof_list_fn)(void *ctx, const char *path, c2_bof_list_cb cb,
                              void *cbctx, char *err, int err_cap);
typedef void (*c2_bof_release_fn)(void *ctx, void *ptr);

typedef struct {
  void *ctx;
  c2_bof_read_fn read;
  c2_bof_write_fn write;
  c2_bof_upload_fn upload;
  c2_bof_sha256_fn sha256;
  c2_bof_relay_fn relay;
  c2_bof_list_fn list;
  c2_bof_release_fn release;
} c2_bof_host;

typedef struct {
  c2_agent_session *s;
  c2_memfile *mem;
} c2_bof_host_ctx;

int c2_bof_host_read(void *vctx, const char *path, uint8_t **out, size_t *len,
                     char *err, int err_cap);
int c2_bof_host_write(void *vctx, const char *path, const uint8_t *data,
                      size_t len, char *err, int err_cap);
int c2_bof_host_upload(void *vctx, const char *token, const char *path,
                       unsigned long offset, char *err, int err_cap);
int c2_bof_host_sha256(void *vctx, const uint8_t *data, size_t len, char *hex,
                       size_t hex_cap, char *err, int err_cap);
int c2_bof_host_relay(void *vctx, const char *token, int fd, int idle_seconds,
                      char *err, int err_cap);
int c2_bof_host_list(void *vctx, const char *path, c2_bof_list_cb cb,
                     void *cbctx, char *err, int err_cap);
void c2_bof_host_release(void *vctx, void *ptr);

/* Reap finished relay managers and report whether any module work is still
 * running. Returns 1 when a relay manager or a synchronous host call is live,
 * 0 when the agent owns no other thread and no host call is in flight. */
int c2_bof_work_quiesce(void);

#ifdef __cplusplus
}
#endif

#endif /* C2_BOF_HOST_H */

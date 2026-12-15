#ifndef C2_HOST_BRIDGE_H
#define C2_HOST_BRIDGE_H

/*
 * host_bridge.h — ABI shared by the Windows COFFLoader and the agent's
 * Windows BOF host adapters. Lengths use unsigned long because BOFs pass
 * Beacon compatibility types; the agent adapters convert to size_t.
 */

#include <stdint.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN32)
#define C2_HOST_CDECL __cdecl
#else
#define C2_HOST_CDECL
#endif

#if defined(_WIN32) && defined(BUILD_DLL)
#define C2_HOST_BRIDGE_EXPORT __declspec(dllexport)
#else
#define C2_HOST_BRIDGE_EXPORT
#endif

typedef int (*host_read_fn)(void *ctx, const char *path, unsigned char **out,
                            unsigned long *len, char *err, int err_cap);
typedef int (*host_write_fn)(void *ctx, const char *path,
                             const unsigned char *data, unsigned long len,
                             char *err, int err_cap);
typedef int (*host_upload_fn)(void *ctx, const char *token, const char *path,
                              unsigned long offset, char *err, int err_cap);
typedef int (*host_sha256_fn)(void *ctx, const unsigned char *data,
                              unsigned long len, char *hex,
                              unsigned long hex_cap, char *err, int err_cap);
typedef int (*host_relay_fn)(void *ctx, const char *token, int fd,
                             int idle_seconds, char *err, int err_cap);
typedef int (*host_list_cb)(void *cbctx, const char *name, uint64_t size,
                            int is_dir);
typedef int (*host_list_fn)(void *ctx, const char *path, host_list_cb cb,
                            void *cbctx, char *err, int err_cap);
typedef void (*host_free_fn)(void *ctx, void *ptr);
typedef void(C2_HOST_CDECL *host_set_bridge_fn)(
    void *ctx, host_read_fn read, host_write_fn write, host_upload_fn upload,
    host_sha256_fn sha256, host_relay_fn relay, host_list_fn list,
    host_free_fn free_fn);

static inline void host_bridge_set_error(char *err, int err_cap,
                                         const char *msg) {
  if (err == NULL || err_cap <= 0)
    return;
  snprintf(err, (size_t)err_cap, "%s", msg != NULL ? msg : "unavailable");
}

C2_HOST_BRIDGE_EXPORT void C2_HOST_CDECL
SetHostBridge(void *ctx, host_read_fn read, host_write_fn write,
              host_upload_fn upload, host_sha256_fn sha256, host_relay_fn relay,
              host_list_fn list, host_free_fn free_fn);

int HostReadFile(const char *path, unsigned char **out, unsigned long *len,
                 char *err, int err_cap);
int HostWriteFile(const char *path, const unsigned char *data,
                  unsigned long len, char *err, int err_cap);
int HostUploadFile(const char *token, const char *path, unsigned long offset,
                   char *err, int err_cap);
int HostSha256Hex(const unsigned char *data, unsigned long len, char *hex,
                  unsigned long hex_cap, char *err, int err_cap);
int HostRelaySocket(const char *token, int fd, int idle_seconds, char *err,
                    int err_cap);
int HostListDir(const char *path, host_list_cb cb, void *cbctx, char *err,
                int err_cap);
void HostFree(void *ptr);

#ifdef __cplusplus
}
#endif

#endif /* C2_HOST_BRIDGE_H */

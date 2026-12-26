#ifndef C2_PLATFORM_H
#define C2_PLATFORM_H

/*
 * platform.h — the only OS boundary of the C agent.
 *
 * Everything under src/core speaks the wire protocol and this contract. An OS
 * backend under src/platform/<name> implements it with native primitives; the
 * protocol never includes a system header directly. The dependency resolver is
 * part of this boundary: ELF plus libc dl* on Linux, PE plus the COFFLoader
 * DLL on Windows.
 *
 * This header is hosted-only. Freestanding payloads (the stager and its
 * unpackers) use the smaller util/ headers and never link a platform backend.
 */

#include "common.h"
#include "secureconn.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#define C2_PLATFORM_WINDOWS 1
#define C2_PLATFORM_NAME "windows"
#elif defined(__linux__)
#define C2_PLATFORM_LINUX 1
#define C2_PLATFORM_NAME "linux"
#else
#error "unsupported platform: the C agent has backends for Linux and Windows"
#endif

#ifdef __cplusplus
extern "C" {
#endif

#ifdef C2_PLATFORM_WINDOWS
/* Resolve identity/network/adapter/RNG APIs from the PEB and PE exports. */
int c2_win_api_init(void);

/* Resolve an invocation's --token/--user/--ticket context and impersonate the
 * selected token on the calling thread. Must run and end on the module worker
 * thread. Returns 0, or -1 with an error in err. */
int c2_win_token_context_begin(const char *token, const char *user,
                               const char *ticket, char *err, int err_cap);
void c2_win_token_context_end(void);
#endif

#define C2_PATH_MAX 4096

/* ------------------------------------------------------------------------- */
/* Identity and build facts                                                   */
/* ------------------------------------------------------------------------- */

/* runtime.GOOS / runtime.GOARCH of this binary, matching the Go agent. */
const char *c2_platform_goos(void);
const char *c2_platform_goarch(void);

/* Module image extension and BOF loader dependency name. The dependency name
 * is decoded into `out` so the literal does not ship in the artifact. Returns
 * the name length, or 0 when `cap` is too small. */
const char *c2_platform_module_ext(void);
size_t c2_platform_bof_dependency(char *out, size_t cap);

/* NUL-terminated current user name. Returns 0, or -1 when unavailable. */
int c2_platform_username(char *out, size_t cap);

/*
 * Initial check-in facts. Every query is local and cheap: no process table
 * walk, no name service, no external I/O, no host file is written.
 */
typedef struct {
  int has_pid;
  int64_t pid;
  int has_ppid;
  int64_t ppid;
  char cmdline[512]; /* NUL-terminated; empty when unavailable */
} c2_process_facts;

/* Current process identity and command line. */
void c2_platform_process_facts(c2_process_facts *out);

/* Primary non-loopback IPv4 address. Returns 0 on success, -1 when none. */
int c2_platform_primary_ip(char *out, size_t cap);

/* Kernel release and OS version strings. Return 0 on success. */
int c2_platform_kernel(char *out, size_t cap);
int c2_platform_os_version(char *out, size_t cap);

/* 1 when the process runs with administrative/root rights. */
int c2_platform_is_elevated(void);

/* ------------------------------------------------------------------------- */
/* Name resolution and trust roots                                            */
/* ------------------------------------------------------------------------- */

#define C2_HOST_FAMILY_V4 4
#define C2_HOST_FAMILY_V6 6
#define C2_HOST_ADDR_MAX 16

typedef struct c2_host_addr {
  uint8_t family; /* C2_HOST_FAMILY_V4 or C2_HOST_FAMILY_V6 */
  uint8_t addr[16];
  uint32_t scope_id; /* IPv6 scope id, usually 0 */
} c2_host_addr;

/* Parse a numeric IPv4/IPv6 literal. Returns 0 and fills out, else -1. */
int c2_platform_parse_ip(const char *host, c2_host_addr *out);

/* Resolve host with the OS resolver, including numeric addresses. Returns 0
 * and sets count when at least one address was found. */
int c2_platform_resolve_host(const char *host, c2_host_addr *out, size_t max,
                             size_t *count);

/* Send one UDP datagram to host:port and wait for one reply. Returns 0 and
 * sets reply_len on success. Used by `!dns_query --server` forwarding. */
int c2_platform_udp_exchange(const char *host, const char *port,
                             const uint8_t *query, size_t query_len,
                             uint8_t *reply, size_t reply_cap,
                             size_t *reply_len, uint32_t timeout_ms);

/* Load the OS trust store as a NUL-terminated PEM bundle. On success returns
 * 0 and hands a malloc'd buffer to the caller. */
int c2_platform_system_roots_pem(uint8_t **out, size_t *out_len);

/* ------------------------------------------------------------------------- */
/* Time, sleep and randomness                                                 */
/* ------------------------------------------------------------------------- */

void c2_platform_sleep_ms(uint32_t ms);

/* Run fn(arg) on a tracked worker thread. Returns 0 on success, -1 when the
 * platform cannot provide one; the caller then runs inline. The platform keeps
 * it joinable until c2_platform_threads_reap/idle observes its exit, so a
 * sleep mask never encrypts an image while a worker is still returning. */
int c2_platform_thread_start(void *(*fn)(void *), void *arg);

/* 1 when every tracked worker has exited (finished workers are joined). */
int c2_platform_threads_idle(void);

/* Wait up to timeout_ms for tracked workers to exit; 1 when idle, 0 on
 * timeout. */
int c2_platform_threads_wait_idle(uint32_t timeout_ms);

/* Time the agent allows tracked workers to finish before a mask attempt. */
#define C2_PLATFORM_WORKER_QUIESCE_MS 100u

/* Monotonic milliseconds since an unspecified epoch. */
uint64_t c2_platform_monotonic_ms(void);

/* Cryptographically secure random bytes. Returns 0, or -1 on failure. */
int c2_platform_random(uint8_t *buf, size_t len);

/* ------------------------------------------------------------------------- */
/* Dynamic libraries                                                         */
/* ------------------------------------------------------------------------- */

/*
 * A library already present on the host, opened without a link-time
 * dependency. `state` is owned by the backend; a zero-initialised instance is
 * ready to use. The agent opens libraries from its single main thread, so no
 * locking is implied.
 */
typedef struct c2_lib {
  void *handle;
  void *state;
} c2_lib;

/* Open the first usable name; returns 0 on success. */
int c2_lib_open(c2_lib *lib, const char *name);

void *c2_lib_sym(const c2_lib *lib, const char *name);
void c2_lib_close(c2_lib *lib);

/* ------------------------------------------------------------------------- */
/* In-memory module images                                                   */
/* ------------------------------------------------------------------------- */

/*
 * Map and relocate a shared library or DLL image from memory. The backend owns
 * the image format (ELF on Linux, PE on Windows); callers only resolve an
 * export and release the mapping. A failed map writes a short reason to `err`.
 */
typedef struct c2_module c2_module;

c2_module *c2_module_map(const uint8_t *image, size_t len, char *err,
                         size_t err_cap);
void *c2_module_sym(const c2_module *m, const char *name);

/* Drop map-time metadata once every export has been resolved: the image
 * header, import names and export names. The mapped code stays executable and
 * runnable, but no further c2_module_sym lookup can succeed. Call it after the
 * last lookup and before running the module. */
void c2_module_hide(c2_module *m);

void c2_module_free(c2_module *m);

/* ------------------------------------------------------------------------- */
/* Filesystem                                                                */
/* ------------------------------------------------------------------------- */

/*
 * Every backend reports POSIX permission bits so core code has one mode
 * vocabulary. Windows derives them from the file attributes and read-only bit.
 */
#define C2_S_IFMT 0170000
#define C2_S_IFSOCK 0140000
#define C2_S_IFLNK 0120000
#define C2_S_IFREG 0100000
#define C2_S_IFBLK 0060000
#define C2_S_IFDIR 0040000
#define C2_S_IFCHR 0020000
#define C2_S_IFIFO 0010000
#define C2_S_ISUID 04000
#define C2_S_ISGID 02000
#define C2_S_ISVTX 01000
#define C2_S_IRWXU 00700
#define C2_S_IRWXG 00070
#define C2_S_IRWXO 00007

typedef struct c2_fs_stat {
  uint64_t size;
  int64_t mtime; /* Unix seconds */
  uint32_t mode; /* C2_S_IF* and permission bits */
  int is_dir;
  int is_regular;
  int is_symlink;
} c2_fs_stat;

/* stat(2) equivalent; follows a symlink like stat, not lstat. */
c2_status c2_fs_stat_path(const char *path, c2_fs_stat *out);

/* Directory entries, excluding "." and "..". `cb` returns 0 to continue and
 * non-zero to stop; the stop value is not an error. */
typedef int (*c2_dir_cb)(void *ctx, const char *name, const c2_fs_stat *st);
c2_status c2_fs_list_dir(const char *path, c2_dir_cb cb, void *ctx);

c2_status c2_fs_cwd(char *out, size_t cap);
c2_status c2_fs_chdir(const char *path);

/* Create every missing component of `path` as a directory. */
c2_status c2_fs_mkdir_p(const char *path);

/* Create the parent directories of a destination path. */
c2_status c2_fs_mkdir_parents(const char *path);

/* `ls -l` style mode string ("drwxr-xr-x"), NUL terminated. */
void c2_fs_mode_string(uint32_t mode, char out[11]);

/* Local "YYYY-MM-DD HH:MM:SS" for a Unix timestamp. */
c2_status c2_fs_format_time(int64_t mtime, char *out, size_t cap);

/* Drop a read-only build-time blob (config, magic string) from memory. */
void c2_platform_wipe_rodata(void *ptr, size_t len);

/* ------------------------------------------------------------------------- */
/* Host primitives used by bof_host.c                                        */
/* ------------------------------------------------------------------------- */

/* Pump an already-connected socket through `sc`. On C2_OK the backend owns
 * both `sc` and `fd` and runs them on worker threads; on failure the caller
 * still owns both. */
int c2_platform_relay_start(c2_secureconn *sc, int fd, int idle_seconds,
                            char *err, int err_cap);

/* Close a socket descriptor without pulling a socket header into core. */
void c2_platform_close_socket(int fd);

/* 1 while any relay manager is alive, 0 otherwise. */
int c2_platform_relay_live(void);

/* Reap finished relay managers. Called from the quiesce path. */
void c2_platform_relay_reap(void);

/* ------------------------------------------------------------------------- */
/* Small shared helpers                                                      */
/* ------------------------------------------------------------------------- */

static inline void c2_err_set(char *err, int cap, const char *msg) {
  if (err != NULL && cap > 0)
    snprintf(err, (size_t)cap, "%s", msg != NULL ? msg : "");
}

static inline char *c2_strdup(const char *s) {
  if (s == NULL)
    return NULL;
  size_t n = strlen(s) + 1;
  char *p = (char *)malloc(n);
  if (p != NULL)
    memcpy(p, s, n);
  return p;
}

#ifdef __cplusplus
}
#endif

#endif /* C2_PLATFORM_H */

/*
 * fs_bof.h — shared helpers for the filesystem BOF collection.
 *
 * Every object in this collection is freestanding: the loader resolves libc
 * (Linux) or Kernel32 (Windows) imports on the target, and the argument block
 * uses the same packed wire format as any other BOF. The CBOR-using objects
 * (ls, stat) compile the vendored TinyCBOR encoder into the same translation
 * unit, so they stay self-contained; its output matches the Go agent's
 * util.Dentry and util.FileStat shapes.
 */

#ifndef FS_BOF_H
#define FS_BOF_H

/* glibc declares stat64 on 32-bit targets only with this feature macro. The
 * Linux stat helpers below need it to name the kernel's fstatat64 layout. */
#if !defined(_WIN32) && !defined(_LARGEFILE64_SOURCE)
#define _LARGEFILE64_SOURCE 1
#endif

#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "tinycbor/cbor.h"

#define FS_CALLBACK_OUTPUT 0
#define FS_CALLBACK_ERROR 0x0d

#define FS_PATH_MAX 4096

#ifdef _WIN32
#include "../../c_agent/include/host_bridge.h"
#include <windows.h>
__declspec(dllimport) void BeaconOutput(int type, const char *data, int len);
#else
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

/* glibc moved the stat family from __xstat/__lxstat to real stat/lstat
 * symbols in 2.33. A BOF built for x86_64-linux-gnu.2.17 must run on both, so
 * enter the kernel directly with the arch's native stat layout instead of
 * binding either libc symbol. */
#if defined(__x86_64__)
typedef struct stat fs_stat_t;
#define FS_STAT_SYSCALL SYS_newfstatat
#elif defined(__i386__)
typedef struct stat64 fs_stat_t;
#define FS_STAT_SYSCALL SYS_fstatat64
#endif

#ifdef FS_STAT_SYSCALL
static inline int fs_stat_path(const char *path, fs_stat_t *st) {
  return (int)syscall(FS_STAT_SYSCALL, AT_FDCWD, path, st, 0);
}
static inline int fs_lstat_path(const char *path, fs_stat_t *st) {
  return (int)syscall(FS_STAT_SYSCALL, AT_FDCWD, path, st, AT_SYMLINK_NOFOLLOW);
}
#else
/* Non-glibc targets (the RV32 musl guest) keep the libc wrapper. */
typedef struct stat fs_stat_t;
static inline int fs_stat_path(const char *path, fs_stat_t *st) {
  return stat(path, st);
}
static inline int fs_lstat_path(const char *path, fs_stat_t *st) {
  return lstat(path, st);
}
#endif

extern void BeaconOutput(int type, const char *data, int len);
/* Host primitives from the agent's BOF bridge. */
typedef int (*host_list_cb)(void *cbctx, const char *name, uint64_t size,
                            int is_dir);
extern int ReadFile(const char *path, unsigned char **out, unsigned long *len,
                    char *err, int err_cap);
extern int HostListDir(const char *path, host_list_cb cb, void *cbctx,
                       char *err, int err_cap);
#endif

typedef struct {
  char *buffer;
  int length;
  int size;
} fs_datap;

/* The packed argument block is a 4-byte body length followed by
 * length-prefixed values, exactly as exec.c and the COFFLoader expect. */
static inline void fs_data_parse(fs_datap *parser, char *buffer, int size) {
  if (parser == NULL)
    return;
  parser->buffer = NULL;
  parser->length = 0;
  parser->size = 0;
  if (buffer == NULL || size < 4)
    return;
  int body = 0;
  memcpy(&body, buffer, 4);
  int available = size - 4;
  if (body < 0 || body > available)
    body = available;
  parser->buffer = buffer + 4;
  parser->length = body;
  parser->size = body;
}

static inline char *fs_data_extract(fs_datap *parser, int *size) {
  if (size != NULL)
    *size = 0;
  if (parser == NULL || parser->buffer == NULL || parser->length < 4)
    return NULL;
  int n = 0;
  memcpy(&n, parser->buffer, 4);
  parser->buffer += 4;
  parser->length -= 4;
  if (n < 0 || n > parser->length)
    return NULL;
  char *out = parser->buffer;
  parser->buffer += n;
  parser->length -= n;
  if (size != NULL)
    *size = n;
  return out;
}

static inline void fs_beacon_output(int type, const void *data, size_t len) {
  if (data == NULL || len == 0)
    return;
  const unsigned char *p = (const unsigned char *)data;
  while (len > 0) {
    size_t n = len > (size_t)INT_MAX ? (size_t)INT_MAX : len;
    BeaconOutput(type, (const char *)p, (int)n);
    p += n;
    len -= n;
  }
}

static inline void fs_out(const void *data, size_t len) {
  fs_beacon_output(FS_CALLBACK_OUTPUT, data, len);
}

static inline void fs_error(const char *msg) {
  if (msg != NULL)
    fs_beacon_output(FS_CALLBACK_ERROR, msg, strlen(msg));
}

static inline void fs_reply(const char *fmt, ...) {
  char buf[1024];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);
  fs_out(buf, strlen(buf));
}

/* ---- CBOR ---------------------------------------------------------------- */

/* TinyCBOR's encoder is compiled into each CBOR-using object (see the
 * Makefile), so the BOF owns the encoder and needs no host symbol. These
 * wrappers only cover the shapes the collection emits. */

typedef struct {
  CborEncoder root;
  CborEncoder array;
  CborError err;
} fs_cbor;

static inline void fs_cbor_init(fs_cbor *w, uint8_t *buf, size_t cap) {
  cbor_encoder_init(&w->root, buf, cap, 0);
  w->err = CborNoError;
}

static inline void fs_cbor_array(fs_cbor *w) {
  w->err = cbor_encoder_create_array(&w->root, &w->array, CborIndefiniteLength);
}

static inline void fs_cbor_close_array(fs_cbor *w) {
  if (w->err == CborNoError)
    w->err = cbor_encoder_close_container(&w->root, &w->array);
}

static inline size_t fs_cbor_size(const fs_cbor *w, const uint8_t *buf) {
  return cbor_encoder_get_buffer_size(&w->root, buf);
}

static inline CborError fs_cbor_put_text(CborEncoder *map, int64_t key,
                                         const char *value) {
  CborError err = cbor_encode_int(map, key);
  if (err == CborNoError)
    err = cbor_encode_text_stringz(map, value != NULL ? value : "");
  return err;
}

/* One util.Dentry: {1:name, 2:ftype, 3:size, 4:date, 5:owner, 6:perm}. */
static inline CborError fs_cbor_dentry(CborEncoder *parent, const char *name,
                                       const char *ftype, const char *size,
                                       const char *date, const char *perm) {
  CborEncoder map;
  CborError err = cbor_encoder_create_map(parent, &map, 6);
  if (err == CborNoError)
    err = fs_cbor_put_text(&map, 1, name);
  if (err == CborNoError)
    err = fs_cbor_put_text(&map, 2, ftype);
  if (err == CborNoError)
    err = fs_cbor_put_text(&map, 3, size);
  if (err == CborNoError)
    err = fs_cbor_put_text(&map, 4, date);
  if (err == CborNoError)
    err = fs_cbor_put_text(&map, 5, "");
  if (err == CborNoError)
    err = fs_cbor_put_text(&map, 6, perm);
  if (err == CborNoError)
    err = cbor_encoder_close_container(parent, &map);
  return err;
}

/* One util.FileStat: {1:name, 2:permission, 3:checksum, 4:size}. */
static inline CborError fs_cbor_filestat(CborEncoder *parent, const char *name,
                                         const char *perm, const char *checksum,
                                         int64_t size) {
  CborEncoder map;
  CborError err = cbor_encoder_create_map(parent, &map, 4);
  if (err == CborNoError)
    err = fs_cbor_put_text(&map, 1, name);
  if (err == CborNoError)
    err = fs_cbor_put_text(&map, 2, perm);
  if (err == CborNoError)
    err = fs_cbor_put_text(&map, 3, checksum);
  if (err == CborNoError)
    err = cbor_encode_int(&map, 4);
  if (err == CborNoError)
    err = cbor_encode_int(&map, size);
  if (err == CborNoError)
    err = cbor_encoder_close_container(parent, &map);
  return err;
}

/* ---- Filesystem helpers -------------------------------------------------- */

/* Go's FileMode.String(): special bits are a prefix, then rwx triples. */
static inline void fs_mode_string(uint32_t mode, char *out, size_t cap) {
  static const char specials[12] = {'d', 'a', 'l', 'T', 'L', 'D',
                                    'p', 'S', 'u', 'g', 'c', 't'};
  static const char rwx[9] = {'r', 'w', 'x', 'r', 'w', 'x', 'r', 'w', 'x'};
  if (out == NULL || cap == 0)
    return;
  size_t w = 0;
  for (int i = 0; i < 12; i++) {
    if ((mode & (1u << (31 - i))) != 0 && w + 1 < cap)
      out[w++] = specials[i];
  }
  if (w == 0 && w + 1 < cap)
    out[w++] = '-';
  for (int i = 0; i < 9; i++) {
    if (w + 1 < cap)
      out[w++] = (mode & (1u << (8 - i))) != 0 ? rwx[i] : '-';
  }
  out[w] = '\0';
}

/* Go reports the directory type in the permission string; this is the mode
 * value the Go agent would have produced for the same entry. */
#define FS_GO_MODE_DIR (1u << 31)
#define FS_GO_MODE_SYMLINK (1u << 27)
#define FS_GO_MODE_DEVICE (1u << 26)
#define FS_GO_MODE_NAMEDPIPE (1u << 25)
#define FS_GO_MODE_SOCKET (1u << 24)
#define FS_GO_MODE_SETUID (1u << 23)
#define FS_GO_MODE_SETGID (1u << 22)
#define FS_GO_MODE_CHARDEV (1u << 21)
#define FS_GO_MODE_STICKY (1u << 20)

#ifndef _WIN32
static inline uint32_t fs_go_mode_from_stat(const fs_stat_t *st) {
  uint32_t mode = (uint32_t)(st->st_mode & 0777);
  if (S_ISDIR(st->st_mode))
    mode |= FS_GO_MODE_DIR;
  else if (S_ISLNK(st->st_mode))
    mode |= FS_GO_MODE_SYMLINK;
  else if (S_ISCHR(st->st_mode))
    mode |= FS_GO_MODE_DEVICE | FS_GO_MODE_CHARDEV;
  else if (S_ISBLK(st->st_mode))
    mode |= FS_GO_MODE_DEVICE;
  else if (S_ISFIFO(st->st_mode))
    mode |= FS_GO_MODE_NAMEDPIPE;
  else if (S_ISSOCK(st->st_mode))
    mode |= FS_GO_MODE_SOCKET;
  if (st->st_mode & S_ISUID)
    mode |= FS_GO_MODE_SETUID;
  if (st->st_mode & S_ISGID)
    mode |= FS_GO_MODE_SETGID;
  if (st->st_mode & S_ISVTX)
    mode |= FS_GO_MODE_STICKY;
  return mode;
}
#endif

/* Go's Time.String() is "2006-01-02 15:04:05.999999999 -0700 MST"; the
 * nanosecond part is only present when non-zero and trailing zeros are
 * trimmed. Local time is used. */
static inline void fs_date_string(int64_t seconds, long nanos, char *out,
                                  size_t cap) {
  if (out == NULL || cap == 0)
    return;
  time_t t = (time_t)seconds;
  struct tm tm;
#ifdef _WIN32
  if (localtime_s(&tm, &t) != 0)
    goto fallback;
#else
  if (localtime_r(&t, &tm) == NULL)
    goto fallback;
#endif
  char base[32], zone[32];
  if (strftime(base, sizeof(base), "%Y-%m-%d %H:%M:%S", &tm) == 0)
    goto fallback;
  zone[0] = '\0';
  (void)strftime(zone, sizeof(zone), " %z %Z", &tm);
  if (nanos < 0)
    nanos = 0;
  if (nanos > 999999999L)
    nanos = 999999999L;
  if (nanos == 0) {
    snprintf(out, cap, "%s%s", base, zone);
    return;
  }
  char frac[10];
  snprintf(frac, sizeof(frac), "%09u", (unsigned int)nanos);
  size_t n = strlen(frac);
  while (n > 0 && frac[n - 1] == '0')
    frac[--n] = '\0';
  snprintf(out, cap, "%s.%s%s", base, frac, zone);
  return;
fallback:
  snprintf(out, cap, "N/A");
}

static inline const char *fs_base_name(const char *path) {
  const char *base = path;
  if (path == NULL)
    return "";
  for (const char *p = path; *p != '\0'; p++) {
    if (*p == '/' || *p == '\\')
      base = p + 1;
  }
  return base;
}

static inline int fs_is_mem_path(const char *path) {
  return path != NULL && strncmp(path, "memfs://", 8) == 0;
}

/* HostReadFile allocates from the agent heap; buffers read from disk come from
 * the BOF's own CRT. Release each with its matching allocator. */
static inline void fs_release_file(const char *path, void *ptr) {
  if (ptr == NULL)
    return;
#ifdef _WIN32
  if (fs_is_mem_path(path)) {
    HostFree(ptr);
    return;
  }
#else
  (void)path;
#endif
  free(ptr);
}

#ifdef _WIN32
static inline void fs_filetime_to_unix_time(FILETIME ft, int64_t *seconds,
                                            long *nanos) {
  if (seconds != NULL)
    *seconds = 0;
  if (nanos != NULL)
    *nanos = 0;
  uint64_t t = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
  if (t < 116444736000000000ull)
    return;
  t -= 116444736000000000ull;
  if (seconds != NULL)
    *seconds = (int64_t)(t / 10000000ull);
  if (nanos != NULL)
    *nanos = (long)((t % 10000000ull) * 100ull);
}
#endif

/* Read a whole file. Both platforms use the agent bridge for memfs paths and
 * read disk paths directly. Returns 0 on success. */
static inline int fs_read_file(const char *path, unsigned char **out,
                               size_t *len) {
  if (out == NULL || len == NULL)
    return -1;
  *out = NULL;
  *len = 0;
  if (path == NULL || path[0] == '\0')
    return -1;
  if (fs_is_mem_path(path)) {
    unsigned long n = 0;
    char err[160] = {0};
    unsigned char *data = NULL;
#ifdef _WIN32
    int st = HostReadFile(path, &data, &n, err, (int)sizeof(err));
#else
    int st = ReadFile(path, &data, &n, err, (int)sizeof(err));
#endif
    if (st != 0 || data == NULL) {
      if (data != NULL)
        fs_release_file(path, data);
      return -1;
    }
    *out = data;
    *len = (size_t)n;
    return 0;
  }
  FILE *f = fopen(path, "rb");
  if (f == NULL)
    return -1;
  size_t cap = 4096, used = 0;
  unsigned char *buf = (unsigned char *)malloc(cap);
  if (buf == NULL) {
    fclose(f);
    return -1;
  }
  for (;;) {
    if (used == cap) {
      if (cap > SIZE_MAX / 2) {
        free(buf);
        fclose(f);
        return -1;
      }
      size_t next = cap * 2;
      unsigned char *p = (unsigned char *)realloc(buf, next);
      if (p == NULL) {
        free(buf);
        fclose(f);
        return -1;
      }
      buf = p;
      cap = next;
    }
    size_t n = fread(buf + used, 1, cap - used, f);
    used += n;
    if (n == 0) {
      if (ferror(f)) {
        free(buf);
        fclose(f);
        return -1;
      }
      break;
    }
  }
  fclose(f);
  *out = buf;
  *len = used;
  return 0;
}

/* Create one directory; an existing directory is success, an existing
 * non-directory is an error. */
static inline int fs_mkdir_one(const char *path) {
#ifdef _WIN32
  if (CreateDirectoryA(path, NULL))
    return 0;
  if (GetLastError() != ERROR_ALREADY_EXISTS)
    return -1;
  DWORD attr = GetFileAttributesA(path);
  return (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY))
             ? 0
             : -1;
#else
  if (mkdir(path, 0700) == 0)
    return 0;
  if (errno != EEXIST)
    return -1;
  fs_stat_t st;
  return (fs_stat_path(path, &st) == 0 && S_ISDIR(st.st_mode)) ? 0 : -1;
#endif
}

/* Create every missing component. Existing directories are success. */
static inline int fs_mkdir_p(const char *path) {
  if (path == NULL || path[0] == '\0')
    return -1;
  char tmp[FS_PATH_MAX];
  size_t n = strlen(path);
  if (n >= sizeof(tmp))
    return -1;
  memcpy(tmp, path, n + 1);
  for (size_t i = 1; i < n; i++) {
    if (tmp[i] != '/' && tmp[i] != '\\')
      continue;
    char saved = tmp[i];
    tmp[i] = '\0';
#ifdef _WIN32
    if (tmp[0] != '\0' && fs_mkdir_one(tmp) != 0 && tmp[1] != ':')
      return -1;
#else
    if (fs_mkdir_one(tmp) != 0)
      return -1;
#endif
    tmp[i] = saved;
  }
  return fs_mkdir_one(tmp);
}

#ifndef _WIN32
static inline int fs_rm_rf(const char *path) {
  fs_stat_t st;
  if (fs_lstat_path(path, &st) != 0)
    return errno == ENOENT ? 0 : -1;
  if (!S_ISDIR(st.st_mode) || S_ISLNK(st.st_mode))
    return unlink(path) == 0 ? 0 : -1;
  DIR *d = opendir(path);
  if (d == NULL)
    return -1;
  int rc = 0;
  struct dirent *e;
  while ((e = readdir(d)) != NULL) {
    if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
      continue;
    char child[FS_PATH_MAX];
    if (snprintf(child, sizeof(child), "%s/%s", path, e->d_name) >=
        (int)sizeof(child)) {
      rc = -1;
      continue;
    }
    if (fs_rm_rf(child) != 0)
      rc = -1;
  }
  closedir(d);
  if (rmdir(path) != 0)
    rc = -1;
  return rc;
}

static inline int fs_same_path(const char *a, const char *b) {
  if (a == NULL || b == NULL)
    return 0;
  if (strcmp(a, b) == 0)
    return 1;
  fs_stat_t ast, bst;
  return fs_stat_path(a, &ast) == 0 && fs_stat_path(b, &bst) == 0 &&
         ast.st_dev == bst.st_dev && ast.st_ino == bst.st_ino;
}

static inline int fs_copy_file(const char *src, const char *dst) {
  if (src == NULL || dst == NULL)
    return -1;
  /* Copying a path onto itself must not truncate the source before reading it.
   */
  if (fs_same_path(src, dst))
    return 0;
  unsigned char *data = NULL;
  size_t len = 0;
  if (fs_read_file(src, &data, &len) != 0)
    return -1;
  FILE *f = fopen(dst, "wb");
  if (f == NULL) {
    fs_release_file(src, data);
    return -1;
  }
  int rc = 0;
  if (len != 0 && fwrite(data, 1, len, f) != len)
    rc = -1;
  if (fclose(f) != 0)
    rc = -1;
#ifndef _WIN32
  if (rc == 0)
    chmod(dst, 0755);
#endif
  fs_release_file(src, data);
  return rc;
}

static inline int fs_resolve_copy_dst(const char *src, const char *dst,
                                      char *out, size_t cap) {
  if (src == NULL || dst == NULL || out == NULL || cap == 0)
    return -1;
  fs_stat_t st, dstat;
  if (fs_stat_path(src, &st) == 0 && !S_ISDIR(st.st_mode) &&
      fs_stat_path(dst, &dstat) == 0 && S_ISDIR(dstat.st_mode)) {
    int n = snprintf(out, cap, "%s/%s", dst, fs_base_name(src));
    return (n < 0 || (size_t)n >= cap) ? -1 : 0;
  }
  int n = snprintf(out, cap, "%s", dst);
  return (n < 0 || (size_t)n >= cap) ? -1 : 0;
}

static inline int fs_copy_path(const char *src, const char *dst) {
  fs_stat_t st;
  if (fs_stat_path(src, &st) != 0)
    return -1;
  if (fs_same_path(src, dst))
    return 0;
  if (!S_ISDIR(st.st_mode)) {
    char target[FS_PATH_MAX];
    if (fs_resolve_copy_dst(src, dst, target, sizeof(target)) != 0)
      return -1;
    dst = target;
    /* A move copies then removes the source. When the destination already
     * names the same inode (for example a case-only rename on a case-folding
     * filesystem), copying onto it truncates the source before the read. */
    if (fs_same_path(src, dst))
      return 0;
    return fs_copy_file(src, dst);
  }

  if (fs_mkdir_p(dst) != 0)
    return -1;
  chmod(dst, st.st_mode & 0777);
  DIR *d = opendir(src);
  if (d == NULL)
    return -1;
  int rc = 0;
  struct dirent *e;
  while ((e = readdir(d)) != NULL) {
    if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
      continue;
    char from[FS_PATH_MAX], to[FS_PATH_MAX];
    if (snprintf(from, sizeof(from), "%s/%s", src, e->d_name) >=
            (int)sizeof(from) ||
        snprintf(to, sizeof(to), "%s/%s", dst, e->d_name) >= (int)sizeof(to)) {
      rc = -1;
      continue;
    }
    if (fs_copy_path(from, to) != 0)
      rc = -1;
  }
  closedir(d);
  return rc;
}
#else /* _WIN32 */
static inline int fs_rm_rf(const char *path) {
  DWORD attr = GetFileAttributesA(path);
  if (attr == INVALID_FILE_ATTRIBUTES) {
    DWORD err = GetLastError();
    return (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) ? 0
                                                                        : -1;
  }
  if (!(attr & FILE_ATTRIBUTE_DIRECTORY))
    return DeleteFileA(path) ? 0 : -1;

  char pattern[FS_PATH_MAX];
  if (snprintf(pattern, sizeof(pattern), "%s\\*", path) >= (int)sizeof(pattern))
    return -1;
  WIN32_FIND_DATAA fd;
  HANDLE h = FindFirstFileA(pattern, &fd);
  if (h != INVALID_HANDLE_VALUE) {
    do {
      if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0)
        continue;
      char child[FS_PATH_MAX];
      if (snprintf(child, sizeof(child), "%s\\%s", path, fd.cFileName) >=
          (int)sizeof(child))
        continue;
      fs_rm_rf(child);
    } while (FindNextFileA(h, &fd));
    FindClose(h);
  }
  return RemoveDirectoryA(path) ? 0 : -1;
}

static inline int fs_same_path(const char *a, const char *b) {
  if (a == NULL || b == NULL)
    return 0;
  DWORD aa = GetFileAttributesA(a);
  DWORD ab = GetFileAttributesA(b);
  if (aa == INVALID_FILE_ATTRIBUTES || ab == INVALID_FILE_ATTRIBUTES)
    return 0;
  HANDLE ha =
      CreateFileA(a, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                  NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
  HANDLE hb =
      CreateFileA(b, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                  NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
  if (ha != INVALID_HANDLE_VALUE && hb != INVALID_HANDLE_VALUE) {
    BY_HANDLE_FILE_INFORMATION ia, ib;
    BOOL oka = GetFileInformationByHandle(ha, &ia);
    BOOL okb = GetFileInformationByHandle(hb, &ib);
    CloseHandle(ha);
    CloseHandle(hb);
    if (oka && okb) {
      return ia.dwVolumeSerialNumber == ib.dwVolumeSerialNumber &&
             ia.nFileIndexHigh == ib.nFileIndexHigh &&
             ia.nFileIndexLow == ib.nFileIndexLow;
    }
  } else {
    if (ha != INVALID_HANDLE_VALUE)
      CloseHandle(ha);
    if (hb != INVALID_HANDLE_VALUE)
      CloseHandle(hb);
  }
  char fa[FS_PATH_MAX], fb[FS_PATH_MAX];
  DWORD na = GetFullPathNameA(a, sizeof(fa), fa, NULL);
  DWORD nb = GetFullPathNameA(b, sizeof(fb), fb, NULL);
  if (na > 0 && na < sizeof(fa) && nb > 0 && nb < sizeof(fb))
    return _stricmp(fa, fb) == 0;
  return _stricmp(a, b) == 0;
}

static inline int fs_resolve_copy_dst(const char *src, const char *dst,
                                      char *out, size_t cap) {
  if (src == NULL || dst == NULL || out == NULL || cap == 0)
    return -1;
  DWORD attr = GetFileAttributesA(src);
  DWORD dattr = GetFileAttributesA(dst);
  if (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY) &&
      dattr != INVALID_FILE_ATTRIBUTES && (dattr & FILE_ATTRIBUTE_DIRECTORY)) {
    int n = snprintf(out, cap, "%s\\%s", dst, fs_base_name(src));
    return (n < 0 || (size_t)n >= cap) ? -1 : 0;
  }
  int n = snprintf(out, cap, "%s", dst);
  return (n < 0 || (size_t)n >= cap) ? -1 : 0;
}

static inline int fs_copy_path(const char *src, const char *dst) {
  DWORD attr = GetFileAttributesA(src);
  if (attr == INVALID_FILE_ATTRIBUTES)
    return -1;
  if (fs_same_path(src, dst))
    return 0;
  if (!(attr & FILE_ATTRIBUTE_DIRECTORY)) {
    char target[FS_PATH_MAX];
    if (fs_resolve_copy_dst(src, dst, target, sizeof(target)) != 0)
      return -1;
    dst = target;
    if (fs_same_path(src, dst))
      return 0;
    return CopyFileA(src, dst, FALSE) ? 0 : -1;
  }

  if (fs_mkdir_p(dst) != 0)
    return -1;
  char pattern[FS_PATH_MAX];
  if (snprintf(pattern, sizeof(pattern), "%s\\*", src) >= (int)sizeof(pattern))
    return -1;
  WIN32_FIND_DATAA fd;
  HANDLE h = FindFirstFileA(pattern, &fd);
  if (h == INVALID_HANDLE_VALUE)
    return -1;
  int rc = 0;
  do {
    if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0)
      continue;
    char from[FS_PATH_MAX], to[FS_PATH_MAX];
    if (snprintf(from, sizeof(from), "%s\\%s", src, fd.cFileName) >=
            (int)sizeof(from) ||
        snprintf(to, sizeof(to), "%s\\%s", dst, fd.cFileName) >=
            (int)sizeof(to)) {
      rc = -1;
      continue;
    }
    if (fs_copy_path(from, to) != 0)
      rc = -1;
  } while (FindNextFileA(h, &fd));
  FindClose(h);
  return rc;
}
#endif

#endif /* FS_BOF_H */

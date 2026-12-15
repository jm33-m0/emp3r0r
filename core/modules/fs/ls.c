/*
 * ls.c — list a directory as a BOF.
 *
 * Output is the same CBOR []util.Dentry the Go agent produces, so the C2's
 * ParseLSOutput needs no special case for the C agent.
 */

#include "fs_bof.h"

#define LS_BUF_CAP (1u << 20)

typedef struct {
  char *name;
  int is_dir;
  int is_mem;
  int64_t size;
  int64_t mtime;
  long nsec;
  uint32_t mode;
} ls_entry;

static void ls_entry_free(ls_entry *e) {
  if (e != NULL) {
    free(e->name);
    e->name = NULL;
  }
}

static void ls_clear(ls_entry *entries, size_t count) {
  for (size_t i = 0; i < count; i++)
    ls_entry_free(&entries[i]);
  free(entries);
}

static char *ls_name_dup(const char *name) {
  size_t n = strlen(name);
  char *out = (char *)malloc(n + 1);
  if (out != NULL)
    memcpy(out, name, n + 1);
  return out;
}

static int ls_cmp_entry(const void *a, const void *b) {
  const ls_entry *ea = (const ls_entry *)a;
  const ls_entry *eb = (const ls_entry *)b;
  return strcmp(ea->name != NULL ? ea->name : "",
                eb->name != NULL ? eb->name : "");
}

#ifndef _WIN32
static int ls_append(ls_entry **entries, size_t *count, size_t *cap,
                     const char *name, const fs_stat_t *st) {
  if (name == NULL)
    return -1;
  if (*count == *cap) {
    size_t next = *cap == 0 ? 32 : *cap * 2;
    if (next < *cap || next > SIZE_MAX / sizeof(**entries))
      return -1;
    ls_entry *p = (ls_entry *)realloc(*entries, next * sizeof(**entries));
    if (p == NULL)
      return -1;
    *entries = p;
    *cap = next;
  }
  ls_entry *e = &(*entries)[*count];
  memset(e, 0, sizeof(*e));
  e->name = ls_name_dup(name);
  if (e->name == NULL)
    return -1;
  e->is_dir = S_ISDIR(st->st_mode) ? 1 : 0;
  e->size = (int64_t)st->st_size;
  e->mtime = (int64_t)st->st_mtim.tv_sec;
  e->nsec = (long)st->st_mtim.tv_nsec;
  e->mode = fs_go_mode_from_stat(st);
  (*count)++;
  return 0;
}

static int ls_collect(const char *dir, ls_entry **entries, size_t *count) {
  *entries = NULL;
  *count = 0;
  if (dir == NULL)
    return -1;
  fs_stat_t st;
  if (fs_stat_path(dir, &st) != 0)
    return -1;
  if (!S_ISDIR(st.st_mode)) {
    size_t cap = 0;
    return ls_append(entries, count, &cap, fs_base_name(dir), &st);
  }

  DIR *d = opendir(dir);
  if (d == NULL)
    return -1;
  size_t cap = 0;
  int rc = 0;
  struct dirent *e;
  while ((e = readdir(d)) != NULL) {
    if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
      continue;
    char full[FS_PATH_MAX];
    if (snprintf(full, sizeof(full), "%s/%s", dir, e->d_name) >=
        (int)sizeof(full)) {
      rc = -1;
      continue;
    }
    fs_stat_t es;
    if (fs_lstat_path(full, &es) != 0) {
      rc = -1;
      continue;
    }
    if (ls_append(entries, count, &cap, e->d_name, &es) != 0) {
      rc = -1;
      break;
    }
  }
  closedir(d);
  if (rc != 0) {
    ls_clear(*entries, *count);
    *entries = NULL;
    *count = 0;
    return -1;
  }
  return 0;
}
#else
static int ls_append(ls_entry **entries, size_t *count, size_t *cap,
                     const char *name, int is_dir, int is_mem, int64_t size,
                     int64_t mtime, long nsec, uint32_t mode) {
  if (name == NULL)
    return -1;
  if (*count == *cap) {
    size_t next = *cap == 0 ? 32 : *cap * 2;
    if (next < *cap || next > SIZE_MAX / sizeof(**entries))
      return -1;
    ls_entry *p = (ls_entry *)realloc(*entries, next * sizeof(**entries));
    if (p == NULL)
      return -1;
    *entries = p;
    *cap = next;
  }
  ls_entry *e = &(*entries)[*count];
  memset(e, 0, sizeof(*e));
  e->name = ls_name_dup(name);
  if (e->name == NULL)
    return -1;
  e->is_dir = is_dir;
  e->is_mem = is_mem;
  e->size = size;
  e->mtime = mtime;
  e->nsec = nsec;
  e->mode = mode;
  (*count)++;
  return 0;
}

typedef struct {
  ls_entry *entries;
  size_t count;
  size_t cap;
  int failed;
} ls_mem_ctx;

static int ls_mem_cb(void *vctx, const char *name, uint64_t size, int is_dir) {
  ls_mem_ctx *ctx = (ls_mem_ctx *)vctx;
  int64_t plain_size = size > (uint64_t)INT64_MAX ? INT64_MAX : (int64_t)size;
  if (ls_append(&ctx->entries, &ctx->count, &ctx->cap, name, is_dir, 1,
                plain_size, 0, 0, 0600) != 0) {
    ctx->failed = 1;
    return 1;
  }
  return 0;
}

static int ls_collect_mem(const char *dir, ls_entry **entries, size_t *count) {
  ls_mem_ctx ctx = {0};
  char err[160] = {0};
  if (HostListDir(dir, ls_mem_cb, &ctx, err, (int)sizeof(err)) != 0 ||
      ctx.failed) {
    ls_clear(ctx.entries, ctx.count);
    return -1;
  }
  *entries = ctx.entries;
  *count = ctx.count;
  return 0;
}

static int ls_collect(const char *dir, ls_entry **entries, size_t *count) {
  *entries = NULL;
  *count = 0;
  if (dir == NULL)
    return -1;
  if (fs_is_mem_path(dir))
    return ls_collect_mem(dir, entries, count);

  WIN32_FILE_ATTRIBUTE_DATA data;
  if (!GetFileAttributesExA(dir, GetFileExInfoStandard, &data))
    return -1;
  DWORD attr = data.dwFileAttributes;

  if (!(attr & FILE_ATTRIBUTE_DIRECTORY)) {
    size_t cap = 0;
    int64_t size = ((int64_t)data.nFileSizeHigh << 32) | data.nFileSizeLow;
    int64_t mtime = 0;
    long nsec = 0;
    fs_filetime_to_unix_time(data.ftLastWriteTime, &mtime, &nsec);
    uint32_t mode = (attr & FILE_ATTRIBUTE_READONLY) ? 0444u : 0666u;
    return ls_append(entries, count, &cap, fs_base_name(dir), 0, 0, size, mtime,
                     nsec, mode);
  }

  char pattern[FS_PATH_MAX];
  if (snprintf(pattern, sizeof(pattern), "%s\\*", dir) >= (int)sizeof(pattern))
    return -1;
  WIN32_FIND_DATAA fd;
  HANDLE h = FindFirstFileA(pattern, &fd);
  if (h == INVALID_HANDLE_VALUE)
    return -1;

  size_t cap = 0;
  int rc = 0;
  do {
    if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0)
      continue;
    int is_dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    uint32_t mode =
        is_dir
            ? 0777u
            : ((fd.dwFileAttributes & FILE_ATTRIBUTE_READONLY) ? 0444u : 0666u);
    if (is_dir)
      mode |= FS_GO_MODE_DIR;
    int64_t size = ((int64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
    int64_t mtime = 0;
    long nsec = 0;
    fs_filetime_to_unix_time(fd.ftLastWriteTime, &mtime, &nsec);
    if (ls_append(entries, count, &cap, fd.cFileName, is_dir, 0, size, mtime,
                  nsec, mode) != 0) {
      rc = -1;
      break;
    }
  } while (FindNextFileA(h, &fd));
  FindClose(h);
  if (rc != 0) {
    ls_clear(*entries, *count);
    *entries = NULL;
    *count = 0;
    return -1;
  }
  return 0;
}
#endif

void go(char *args, int len) {
  fs_datap parser;
  fs_data_parse(&parser, args, len);
  int path_len = 0;
  char *path = fs_data_extract(&parser, &path_len);
  char dir[FS_PATH_MAX];
  if (path == NULL || path_len <= 0) {
    dir[0] = '.';
    dir[1] = '\0';
  } else {
    if (path_len >= (int)sizeof(dir)) {
      fs_error("ls: path too long\n");
      return;
    }
    memcpy(dir, path, (size_t)path_len);
    dir[path_len] = '\0';
  }

  ls_entry *entries = NULL;
  size_t count = 0;
  if (ls_collect(dir, &entries, &count) != 0) {
    fs_reply("Failed to ls %s\n", dir);
    return;
  }
  if (count > 1)
    qsort(entries, count, sizeof(*entries), ls_cmp_entry);

  uint8_t *buf = (uint8_t *)malloc(LS_BUF_CAP);
  if (buf == NULL) {
    ls_clear(entries, count);
    fs_error("ls failed\n");
    return;
  }
  CborEncoder root, array;
  cbor_encoder_init(&root, buf, LS_BUF_CAP, 0);
  CborError err = cbor_encoder_create_array(&root, &array, count);
  for (size_t i = 0; i < count && err == CborNoError; i++) {
    if (entries[i].name == NULL) {
      err = CborErrorInternalError;
      break;
    }
    char sizebuf[48], date[80], perm[32];
    snprintf(sizebuf, sizeof(sizebuf), "%lld bytes",
             (long long)entries[i].size);
    if (entries[i].is_mem) {
      err = fs_cbor_dentry(&array, entries[i].name, "file (mem)", sizebuf,
                           "N/A", "-rw-------");
    } else {
      fs_date_string(entries[i].mtime, entries[i].nsec, date, sizeof(date));
      fs_mode_string(entries[i].mode, perm, sizeof(perm));
      err = fs_cbor_dentry(&array, entries[i].name,
                           entries[i].is_dir ? "dir" : "file", sizebuf, date,
                           perm);
    }
  }
  if (err == CborNoError)
    err = cbor_encoder_close_container(&root, &array);
  if (err == CborNoError)
    fs_out(buf, cbor_encoder_get_buffer_size(&root, buf));
  else
    fs_error("ls failed\n");

  ls_clear(entries, count);
  free(buf);
}

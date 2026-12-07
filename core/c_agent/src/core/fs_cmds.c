#define _POSIX_C_SOURCE 200809L

/*
 * fs_cmds.c — native CBOR for `!ls_dir` and `!stat`.
 *
 * These are internal operator APIs, not user-facing filesystem commands. They
 * stay in the agent so completion and file-transfer sizing do not download and
 * run a BOF for every request.
 */

#include "fs_cmds.h"

#include "platform.h"

#include "cbor.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define C2_FS_LS_CBOR_CAP (1u << 20)
#define C2_FS_STAT_CBOR_CAP 1024u

/* Go's FileMode.String(): type/special prefix, then rwx triples. The Go agent
 * reports this string in util.Dentry.Permission. Up to 12 type characters can
 * precede the nine permission characters, so the buffer needs 22 bytes. */
#define C2_FS_PERM_MAX 22

static void go_mode_string(uint32_t mode, char out[C2_FS_PERM_MAX]) {
  static const char specials[12] = {'d', 'a', 'l', 'T', 'L', 'D',
                                    'p', 'S', 'u', 'g', 'c', 't'};
  static const char rwx[9] = {'r', 'w', 'x', 'r', 'w', 'x', 'r', 'w', 'x'};
  int w = 0;
  for (int i = 0; i < 12; i++) {
    if (mode & (1u << (31 - i)))
      out[w++] = specials[i];
  }
  if (w == 0)
    out[w++] = '-';
  for (int i = 0; i < 9; i++)
    out[w++] = (mode & (1u << (8 - i))) ? rwx[i] : '-';
  out[w] = '\0';
}

/* Convert the platform stat mode to the bits Go's FileMode.String reads. */
static uint32_t go_mode_from_stat(const c2_fs_stat *st) {
#ifdef _WIN32
  uint32_t mode = st->is_dir ? 0777u : ((st->mode & 0444u) ? 0444u : 0666u);
  if (st->is_dir)
    mode |= 1u << 31; /* ModeDir */
  return mode;
#else
  uint32_t mode = st->mode & 0777u;
  if (st->is_dir)
    mode |= 1u << 31; /* ModeDir */
  else if (st->is_symlink)
    mode |= 1u << 27; /* ModeSymlink */
  else if ((st->mode & C2_S_IFMT) == C2_S_IFCHR)
    mode |= (1u << 26) | (1u << 21); /* ModeDevice | ModeCharDevice */
  else if ((st->mode & C2_S_IFMT) == C2_S_IFBLK)
    mode |= 1u << 26; /* ModeDevice */
  else if ((st->mode & C2_S_IFMT) == C2_S_IFIFO)
    mode |= 1u << 25; /* ModeNamedPipe */
  else if ((st->mode & C2_S_IFMT) == C2_S_IFSOCK)
    mode |= 1u << 24; /* ModeSocket */
  if (st->mode & C2_S_ISUID)
    mode |= 1u << 23;
  if (st->mode & C2_S_ISGID)
    mode |= 1u << 22;
  if (st->mode & C2_S_ISVTX)
    mode |= 1u << 20;
  return mode;
#endif
}

/* Go's Time.String() with the local zone; the BOF uses the same format. */
static void go_date_string(int64_t seconds, char *out, size_t cap) {
  time_t t = (time_t)seconds;
  struct tm tm;
#ifdef _WIN32
  int ok = localtime_s(&tm, &t) == 0;
#else
  int ok = localtime_r(&t, &tm) != NULL;
#endif
  if (ok && strftime(out, cap, "%Y-%m-%d %H:%M:%S %z %Z", &tm) != 0)
    return;
  snprintf(out, cap, "N/A");
}

static const char *base_name(const char *path) {
  const char *base = path;
  if (path == NULL)
    return "";
  for (const char *p = path; *p != '\0'; p++) {
    if (*p == '/' || *p == '\\')
      base = p + 1;
  }
  return base;
}

static CborError put_text(CborEncoder *map, int64_t key, const char *value) {
  CborError err = cbor_encode_int(map, key);
  if (err == CborNoError)
    err = cbor_encode_text_stringz(map, value != NULL ? value : "");
  return err;
}

typedef struct {
  CborEncoder *array;
  CborError err;
} dentry_ctx;

static int emit_dentry(void *vctx, const char *name, const c2_fs_stat *st) {
  dentry_ctx *ctx = (dentry_ctx *)vctx;
  if (ctx->err != CborNoError)
    return 1;

  char sizebuf[48], date[80], perm[C2_FS_PERM_MAX];
  snprintf(sizebuf, sizeof(sizebuf), "%llu bytes",
           (unsigned long long)st->size);
  go_date_string(st->mtime, date, sizeof(date));
  go_mode_string(go_mode_from_stat(st), perm);

  CborEncoder map;
  CborError err = cbor_encoder_create_map(ctx->array, &map, 6);
  if (err == CborNoError)
    err = put_text(&map, 1, name);
  if (err == CborNoError)
    err = put_text(&map, 2, st->is_dir ? "dir" : "file");
  if (err == CborNoError)
    err = put_text(&map, 3, sizebuf);
  if (err == CborNoError)
    err = put_text(&map, 4, date);
  if (err == CborNoError)
    err = put_text(&map, 5, "");
  if (err == CborNoError)
    err = put_text(&map, 6, perm);
  if (err == CborNoError)
    err = cbor_encoder_close_container(ctx->array, &map);
  if (err != CborNoError)
    ctx->err = err;
  return err != CborNoError;
}

c2_status c2_fs_ls_dir_cbor(const char *path, uint8_t **out, size_t *out_len) {
  if (path == NULL || out == NULL)
    return C2_ERR_ARG;
  *out = NULL;
  if (out_len != NULL)
    *out_len = 0;

  c2_fs_stat st;
  c2_status status = c2_fs_stat_path(path, &st);
  if (status != C2_OK)
    return status;

  uint8_t *buf = (uint8_t *)malloc(C2_FS_LS_CBOR_CAP);
  if (buf == NULL)
    return C2_ERR_NOMEM;

  CborEncoder root, array;
  cbor_encoder_init(&root, buf, C2_FS_LS_CBOR_CAP, 0);
  dentry_ctx ctx = {&array, CborNoError};
  CborError err =
      cbor_encoder_create_array(&root, &array, CborIndefiniteLength);
  if (err == CborNoError && st.is_dir) {
    if (c2_fs_list_dir(path, emit_dentry, &ctx) != C2_OK)
      err = CborUnknownError;
    if (ctx.err != CborNoError)
      err = ctx.err;
  } else if (err == CborNoError) {
    (void)emit_dentry(&ctx, base_name(path), &st);
    if (ctx.err != CborNoError)
      err = ctx.err;
  }
  if (err == CborNoError)
    err = cbor_encoder_close_container(&root, &array);
  if (err != CborNoError) {
    free(buf);
    return err == CborErrorOutOfMemory ? C2_ERR_OVERFLOW : C2_ERR_IO;
  }

  size_t used = cbor_encoder_get_buffer_size(&root, buf);
  if (used == 0) {
    free(buf);
    return C2_ERR_IO;
  }
  *out = buf;
  if (out_len != NULL)
    *out_len = used;
  return C2_OK;
}

c2_status c2_fs_stat_cbor(const char *path, uint8_t **out, size_t *out_len) {
  if (path == NULL || out == NULL)
    return C2_ERR_ARG;
  *out = NULL;
  if (out_len != NULL)
    *out_len = 0;

  c2_fs_stat st;
  c2_status status = c2_fs_stat_path(path, &st);
  if (status != C2_OK)
    return status;

  uint8_t *buf = (uint8_t *)malloc(C2_FS_STAT_CBOR_CAP);
  if (buf == NULL)
    return C2_ERR_NOMEM;

  char perm[C2_FS_PERM_MAX];
  go_mode_string(go_mode_from_stat(&st), perm);

  CborEncoder root, map;
  cbor_encoder_init(&root, buf, C2_FS_STAT_CBOR_CAP, 0);
  CborError err = cbor_encoder_create_map(&root, &map, 4);
  if (err == CborNoError)
    err = put_text(&map, 1, base_name(path));
  if (err == CborNoError)
    err = put_text(&map, 2, perm);
  if (err == CborNoError)
    err = put_text(&map, 3, "N/A");
  if (err == CborNoError) {
    err = cbor_encode_int(&map, 4);
    if (err == CborNoError)
      err = cbor_encode_int(&map, (int64_t)st.size);
  }
  if (err == CborNoError)
    err = cbor_encoder_close_container(&root, &map);
  if (err != CborNoError) {
    free(buf);
    return err == CborErrorOutOfMemory ? C2_ERR_OVERFLOW : C2_ERR_IO;
  }

  size_t used = cbor_encoder_get_buffer_size(&root, buf);
  if (used == 0) {
    free(buf);
    return C2_ERR_IO;
  }
  *out = buf;
  if (out_len != NULL)
    *out_len = used;
  return C2_OK;
}

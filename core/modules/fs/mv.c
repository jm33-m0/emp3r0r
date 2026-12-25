/*
 * mv.c — move a file or directory as a BOF.
 *
 * The move is a copy followed by a recursive delete, the same sequence the Go
 * agent's mv uses.
 */

#include "fs_bof.h"

static int extract_pair(fs_datap *parser, char *src, char *dst, size_t cap) {
  int src_len = 0, dst_len = 0;
  char *s = fs_data_extract(parser, &src_len);
  char *d = fs_data_extract(parser, &dst_len);
  if (s == NULL || d == NULL || src_len <= 0 || dst_len <= 0)
    return -1;
  if ((size_t)src_len >= cap || (size_t)dst_len >= cap)
    return -1;
  memcpy(src, s, (size_t)src_len);
  src[src_len] = '\0';
  memcpy(dst, d, (size_t)dst_len);
  dst[dst_len] = '\0';
  return 0;
}

void go(char *args, int len) {
  fs_datap parser;
  fs_data_parse(&parser, args, len);
  char src[FS_PATH_MAX], dst[FS_PATH_MAX];
  if (extract_pair(&parser, src, dst, sizeof(src)) != 0) {
    fs_error("mv: missing src or dst\n");
    return;
  }
  if (fs_is_mem_path(src) || fs_is_mem_path(dst)) {
    fs_error("mv: memfs paths are managed by the agent\n");
    return;
  }
  char resolved[FS_PATH_MAX];
  const char *effective_dst =
      fs_resolve_copy_dst(src, dst, resolved, sizeof(resolved)) == 0 ? resolved
                                                                     : dst;
  if (fs_same_path(src, effective_dst)) {
    fs_reply("%s has been moved to %s\n", src, dst);
    return;
  }
  if (fs_copy_path(src, dst) != 0) {
    fs_reply("Failed to move (copy) %s to %s\n", src, dst);
    return;
  }
  if (fs_rm_rf(src) != 0) {
    fs_reply("Failed to move (rm) %s\n", src);
    return;
  }
  fs_reply("%s has been moved to %s\n", src, dst);
}

/*
 * rm.c — remove a file or directory recursively as a BOF.
 */

#include "fs_bof.h"

void go(char *args, int len) {
  fs_datap parser;
  fs_data_parse(&parser, args, len);
  int path_len = 0;
  char *path = fs_data_extract(&parser, &path_len);
  if (path == NULL || path_len == 0) {
    fs_error("rm: missing path\n");
    return;
  }
  char dst[FS_PATH_MAX];
  if (path_len >= (int)sizeof(dst)) {
    fs_error("rm: path too long\n");
    return;
  }
  memcpy(dst, path, (size_t)path_len);
  dst[path_len] = '\0';

  if (fs_is_mem_path(dst)) {
    fs_error("rm: memfs paths are managed by the agent\n");
    return;
  }
  if (fs_rm_rf(dst) != 0) {
    fs_reply("Failed to delete %s\n", dst);
    return;
  }
  fs_reply("Deleted %s\n", dst);
}

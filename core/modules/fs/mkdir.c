/*
 * mkdir.c — create a directory and its missing parents as a BOF.
 */

#include "fs_bof.h"

void go(char *args, int len) {
  fs_datap parser;
  fs_data_parse(&parser, args, len);
  int path_len = 0;
  char *path = fs_data_extract(&parser, &path_len);
  if (path == NULL || path_len == 0) {
    fs_error("mkdir: missing path\n");
    return;
  }
  char dst[FS_PATH_MAX];
  if (path_len >= (int)sizeof(dst)) {
    fs_error("mkdir: path too long\n");
    return;
  }
  memcpy(dst, path, (size_t)path_len);
  dst[path_len] = '\0';

  if (fs_is_mem_path(dst)) {
    fs_error("mkdir: memfs has no directories\n");
    return;
  }
  if (fs_mkdir_p(dst) != 0) {
    fs_reply("Failed to mkdir %s\n", dst);
    return;
  }
  fs_reply("Mkdir %s\n", dst);
}

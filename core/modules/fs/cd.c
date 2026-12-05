/*
 * cd.c — change the agent working directory as a BOF.
 *
 * On success the new absolute working directory is printed, matching the Go
 * agent's cd output.
 */

#include "fs_bof.h"

void go(char *args, int len) {
  fs_datap parser;
  fs_data_parse(&parser, args, len);
  int path_len = 0;
  char *path = fs_data_extract(&parser, &path_len);
  if (path == NULL || path_len == 0) {
    fs_error("cd: missing path\n");
    return;
  }
  char dir[FS_PATH_MAX];
  if (path_len >= (int)sizeof(dir)) {
    fs_error("cd: path too long\n");
    return;
  }
  memcpy(dir, path, (size_t)path_len);
  dir[path_len] = '\0';

#ifdef _WIN32
  if (!SetCurrentDirectoryA(dir)) {
    fs_error("cd error\n");
    return;
  }
#else
  if (chdir(dir) != 0) {
    fs_error("cd error\n");
    return;
  }
#endif

  char cwd[FS_PATH_MAX];
#ifdef _WIN32
  if (GetCurrentDirectoryA((DWORD)sizeof(cwd), cwd) == 0)
    return;
#else
  if (getcwd(cwd, sizeof(cwd)) == NULL)
    return;
#endif
  fs_out(cwd, strlen(cwd));
  fs_out("\n", 1);
}

/*
 * pwd.c — print the agent working directory as a BOF.
 */

#include "fs_bof.h"

void go(char *args, int len) {
  (void)args;
  (void)len;
  char cwd[FS_PATH_MAX];
#ifdef _WIN32
  if (GetCurrentDirectoryA((DWORD)sizeof(cwd), cwd) == 0)
    return;
#else
  if (getcwd(cwd, sizeof(cwd)) == NULL)
    return;
#endif
  fs_out("current working directory: ", 27);
  fs_out(cwd, strlen(cwd));
  fs_out("\n", 1);
}

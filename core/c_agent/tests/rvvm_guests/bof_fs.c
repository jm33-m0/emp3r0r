/* Test BOF: the syscall gate implements the directory-mutation and cwd calls
 * the fs BOF collection relies on. mkdir -p, cd, and rm all run through it. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int go(char *args, int len) {
  (void)args;
  (void)len;

  char base[256], level[300], nested[300], file[300];
  if (snprintf(base, sizeof base, "/tmp/rv_bof_fs_%d", (int)getpid()) >=
          (int)sizeof base ||
      snprintf(level, sizeof level, "%s/a", base) >= (int)sizeof level ||
      snprintf(nested, sizeof nested, "%s/a/b", base) >= (int)sizeof nested ||
      snprintf(file, sizeof file, "%s/x", base) >= (int)sizeof file)
    return 1;

  /* mkdirat, one level at a time, exactly what fs_mkdir_p does. */
  if (mkdir(base, 0700) != 0)
    return 2;
  if (mkdir(level, 0700) != 0)
    return 3;
  if (mkdir(nested, 0700) != 0)
    return 4;

  /* chdir and getcwd must agree, and the original directory must be
   * restorable: the guest changes the agent's own working directory. */
  char saved[1024];
  if (getcwd(saved, sizeof saved) == NULL)
    return 5;
  if (chdir(nested) != 0)
    return 6;
  char now[1024];
  if (getcwd(now, sizeof now) == NULL)
    return 7;
  if (strcmp(now, nested) != 0)
    return 8;
  if (chdir(saved) != 0)
    return 9;

  /* unlinkat: a regular file and, with AT_REMOVEDIR, the empty tree. */
  int fd = open(file, O_CREAT | O_WRONLY, 0600);
  if (fd < 0)
    return 10;
  close(fd);
  if (unlink(file) != 0)
    return 11;
  if (rmdir(nested) != 0)
    return 12;
  if (rmdir(level) != 0)
    return 13;
  if (rmdir(base) != 0)
    return 14;
  return 0;
}

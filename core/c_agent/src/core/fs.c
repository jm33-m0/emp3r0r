#include "platform.h"

void c2_fs_mode_string(uint32_t mode, char out[11]) {
  char type = '-';
  switch (mode & C2_S_IFMT) {
  case C2_S_IFDIR:
    type = 'd';
    break;
  case C2_S_IFLNK:
    type = 'L';
    break;
  case C2_S_IFCHR:
    type = 'c';
    break;
  case C2_S_IFBLK:
    type = 'b';
    break;
  case C2_S_IFIFO:
    type = 'p';
    break;
  case C2_S_IFSOCK:
    type = 'S';
    break;
  default:
    break;
  }
  out[0] = type;

  static const uint32_t bits[9] = {0400, 0200, 0100, 0040, 0020,
                                   0010, 0004, 0002, 0001};
  static const char rwx[9] = {'r', 'w', 'x', 'r', 'w', 'x', 'r', 'w', 'x'};
  for (int i = 0; i < 9; i++)
    out[1 + i] = (mode & bits[i]) ? rwx[i] : '-';

  if (mode & C2_S_ISUID)
    out[3] = (mode & 0100) ? 's' : 'S';
  if (mode & C2_S_ISGID)
    out[6] = (mode & 0010) ? 's' : 'S';
  if (mode & C2_S_ISVTX)
    out[9] = (mode & 0001) ? 't' : 'T';
  out[10] = '\0';
}

c2_status c2_fs_mkdir_parents(const char *path) {
  if (path == NULL || path[0] == '\0')
    return C2_ERR_ARG;
  char tmp[C2_PATH_MAX];
  size_t len = strlen(path);
  if (len >= sizeof(tmp))
    return C2_ERR_ARG;
  memcpy(tmp, path, len + 1);

  char *slash = NULL;
  for (char *p = tmp; *p != '\0'; p++)
    if (*p == '/' || *p == '\\')
      slash = p;
  if (slash == NULL)
    return C2_OK;
  if (slash == tmp || (slash == tmp + 2 && tmp[1] == ':'))
    return C2_OK; /* root or drive root already exists */
  *slash = '\0';
  return c2_fs_mkdir_p(tmp);
}

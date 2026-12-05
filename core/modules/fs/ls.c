/*
 * ls.c — `ls` and the !ls_dir completion helper as a BOF.
 *
 * Output is the same CBOR []util.Dentry the Go agent produces, so the C2's
 * ParseLSOutput and the completion decoder need no special case for the C
 * agent.
 */

#include "fs_bof.h"

#define LS_BUF_CAP (1u << 20)

static void dentry_out(fs_cbor *w, const char *name, const char *ftype,
                       int64_t size, int64_t mtime, const char *perm) {
  if (w->err != CborNoError)
    return;
  char sizebuf[48], date[80];
  snprintf(sizebuf, sizeof(sizebuf), "%lld bytes", (long long)size);
  fs_date_string(mtime, date, sizeof(date));
  w->err = fs_cbor_dentry(&w->array, name, ftype, sizebuf, date, perm);
}

void go(char *args, int len) {
  fs_datap parser;
  fs_data_parse(&parser, args, len);
  int path_len = 0;
  char *path = fs_data_extract(&parser, &path_len);
  if (path == NULL || path_len == 0) {
    fs_error("ls: missing path\n");
    return;
  }
  char dir[FS_PATH_MAX];
  if (path_len >= (int)sizeof(dir)) {
    fs_error("ls: path too long\n");
    return;
  }
  memcpy(dir, path, (size_t)path_len);
  dir[path_len] = '\0';

  uint8_t *buf = (uint8_t *)malloc(LS_BUF_CAP);
  if (buf == NULL) {
    fs_error("ls failed\n");
    return;
  }
  fs_cbor w;
  fs_cbor_init(&w, buf, LS_BUF_CAP);
  fs_cbor_array(&w);

#ifdef _WIN32
  DWORD attr = GetFileAttributesA(dir);
  if (attr == INVALID_FILE_ATTRIBUTES) {
    free(buf);
    fs_error("ls failed\n");
    return;
  }
  if (!(attr & FILE_ATTRIBUTE_DIRECTORY)) {
    WIN32_FILE_ATTRIBUTE_DATA data;
    if (!GetFileAttributesExA(dir, GetFileExInfoStandard, &data)) {
      free(buf);
      fs_error("ls failed\n");
      return;
    }
    uint32_t mode = (attr & FILE_ATTRIBUTE_READONLY) ? 0444 : 0666;
    char perm[12];
    fs_mode_string(mode, perm);
    int64_t size = ((int64_t)data.nFileSizeHigh << 32) | data.nFileSizeLow;
    dentry_out(&w, fs_base_name(dir), "file", size,
               fs_filetime_to_unix(data.ftLastWriteTime), perm);
  } else {
    char pattern[FS_PATH_MAX];
    if (snprintf(pattern, sizeof(pattern), "%s\\*", dir) >=
        (int)sizeof(pattern)) {
      free(buf);
      fs_error("ls failed\n");
      return;
    }
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) {
      free(buf);
      fs_error("cannot open directory\n");
      return;
    }
    do {
      if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0)
        continue;
      int is_dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
      uint32_t mode =
          is_dir
              ? 0777
              : ((fd.dwFileAttributes & FILE_ATTRIBUTE_READONLY) ? 0444 : 0666);
      char perm[12];
      fs_mode_string((is_dir ? FS_GO_MODE_DIR : 0) | mode, perm);
      int64_t size = ((int64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
      dentry_out(&w, fd.cFileName, is_dir ? "dir" : "file", size,
                 fs_filetime_to_unix(fd.ftLastWriteTime), perm);
    } while (FindNextFileA(h, &fd));
    FindClose(h);
  }
#else
  struct stat st;
  if (stat(dir, &st) != 0) {
    free(buf);
    fs_error("ls failed\n");
    return;
  }
  if (!S_ISDIR(st.st_mode)) {
    char perm[12];
    fs_mode_string(fs_go_mode_from_stat(&st), perm);
    dentry_out(&w, fs_base_name(dir), "file", (int64_t)st.st_size,
               (int64_t)st.st_mtime, perm);
  } else {
    DIR *d = opendir(dir);
    if (d == NULL) {
      free(buf);
      fs_error("cannot open directory\n");
      return;
    }
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
      if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
        continue;
      char full[FS_PATH_MAX];
      if (snprintf(full, sizeof(full), "%s/%s", dir, e->d_name) >=
          (int)sizeof(full))
        continue;
      struct stat es;
      if (stat(full, &es) != 0)
        continue;
      char perm[12];
      fs_mode_string(fs_go_mode_from_stat(&es), perm);
      dentry_out(&w, e->d_name, S_ISDIR(es.st_mode) ? "dir" : "file",
                 (int64_t)es.st_size, (int64_t)es.st_mtime, perm);
    }
    closedir(d);
  }
#endif

  fs_cbor_close_array(&w);
  if (w.err != CborNoError)
    fs_error("ls failed\n");
  else
    fs_out(buf, fs_cbor_size(&w, buf));
  free(buf);
}

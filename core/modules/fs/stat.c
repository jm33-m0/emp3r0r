/*
 * stat.c — report util.FileStat CBOR for a path as a BOF.
 *
 * The C2 file-transfer path sizes a file through this object. The checksum is
 * left as the "N/A" placeholder the transfer code already accepts; the size
 * and permission are enough to allocate and verify the stream.
 */

#include "fs_bof.h"

void go(char *args, int len) {
  fs_datap parser;
  fs_data_parse(&parser, args, len);
  int path_len = 0;
  char *path = fs_data_extract(&parser, &path_len);
  if (path == NULL || path_len == 0) {
    fs_error("stat: missing path\n");
    return;
  }
  char name[FS_PATH_MAX];
  if (path_len >= (int)sizeof(name)) {
    fs_error("stat: path too long\n");
    return;
  }
  memcpy(name, path, (size_t)path_len);
  name[path_len] = '\0';

  uint8_t buf[1024];
  fs_cbor w;
  fs_cbor_init(&w, buf, sizeof(buf));
  char perm[32];

#ifdef _WIN32
  WIN32_FILE_ATTRIBUTE_DATA data;
  if (!GetFileAttributesExA(name, GetFileExInfoStandard, &data)) {
    fs_error("stat failed\n");
    return;
  }
  int is_dir = (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
  uint32_t mode =
      is_dir
          ? 0777
          : ((data.dwFileAttributes & FILE_ATTRIBUTE_READONLY) ? 0444 : 0666);
  fs_mode_string((is_dir ? FS_GO_MODE_DIR : 0) | mode, perm, sizeof(perm));
  int64_t size = ((int64_t)data.nFileSizeHigh << 32) | data.nFileSizeLow;
  w.err = fs_cbor_filestat(&w.root, fs_base_name(name), perm, "N/A", size);
#else
  fs_stat_t st;
  if (fs_stat_path(name, &st) != 0) {
    fs_error("stat failed\n");
    return;
  }
  fs_mode_string(fs_go_mode_from_stat(&st), perm, sizeof(perm));
  w.err = fs_cbor_filestat(&w.root, fs_base_name(name), perm, "N/A",
                           (int64_t)st.st_size);
#endif

  if (w.err != CborNoError)
    fs_error("stat failed\n");
  else
    fs_out(buf, fs_cbor_size(&w, buf));
}

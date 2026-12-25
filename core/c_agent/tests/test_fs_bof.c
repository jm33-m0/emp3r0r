/*
 * test_fs_bof.c — regression tests for fs_bof.h and mv.c self-copy/self-move
 * guards, including moving a file into its own parent directory.
 */

#define _GNU_SOURCE

#include "../../modules/fs/mv.c"

#include "test.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static char g_last_out[512];

void BeaconOutput(int type, const char *data, int len) {
  (void)type;
  if (data == NULL || len <= 0)
    return;
  size_t n = (size_t)len;
  if (n >= sizeof(g_last_out))
    n = sizeof(g_last_out) - 1;
  memcpy(g_last_out, data, n);
  g_last_out[n] = '\0';
}

int ReadFile(const char *path, unsigned char **out, unsigned long *len,
             char *err, int err_cap) {
  (void)path;
  (void)out;
  (void)len;
  (void)err;
  (void)err_cap;
  return -1;
}

static size_t pack_pair(uint8_t *buf, size_t cap, const char *a,
                        const char *b) {
  size_t al = strlen(a);
  size_t bl = strlen(b);
  size_t total = 4 + 4 + al + 4 + bl;
  if (total > cap)
    return 0;
  uint32_t body = (uint32_t)(total - 4);
  uint32_t la = (uint32_t)al;
  uint32_t lb = (uint32_t)bl;
  memcpy(buf, &body, 4);
  memcpy(buf + 4, &la, 4);
  memcpy(buf + 8, a, al);
  memcpy(buf + 8 + al, &lb, 4);
  memcpy(buf + 12 + al, b, bl);
  return total;
}

static int file_equals(const char *path, const char *want) {
  FILE *f = fopen(path, "rb");
  if (f == NULL)
    return 0;
  char got[128] = {0};
  size_t n = fread(got, 1, sizeof(got) - 1, f);
  fclose(f);
  return n == strlen(want) && memcmp(got, want, n) == 0;
}

int main(void) {
  char dir_tmpl[] = "/tmp/fs_bof_test_XXXXXX";
  char *dir = mkdtemp(dir_tmpl);
  CHECK(dir != NULL);
  if (dir == NULL)
    TEST_DONE();

  char file[512];
  snprintf(file, sizeof(file), "%s/sample.txt", dir);
  FILE *f = fopen(file, "wb");
  CHECK(f != NULL);
  if (f != NULL) {
    CHECK(fwrite("keep-me", 1, 7, f) == 7);
    fclose(f);
  }

  /* Moving a file onto itself or into its own parent directory must preserve
   * the file instead of truncating or deleting it. */
  uint8_t packed[1024];
  size_t n = pack_pair(packed, sizeof(packed), file, dir);
  CHECK(n > 0);
  g_last_out[0] = '\0';
  go((char *)packed, (int)n);
  CHECK(file_equals(file, "keep-me"));

  n = pack_pair(packed, sizeof(packed), file, file);
  CHECK(n > 0);
  go((char *)packed, (int)n);
  CHECK(file_equals(file, "keep-me"));

  /* Hard link pointing at the same inode must also be treated as same path. */
  char hlink[512];
  snprintf(hlink, sizeof(hlink), "%s/alias.txt", dir);
  CHECK(link(file, hlink) == 0);
  CHECK(fs_same_path(file, hlink) == 1);
  CHECK(fs_copy_path(file, hlink) == 0);
  CHECK(file_equals(file, "keep-me"));

  /* Self-copy of a directory is a safe no-op. */
  CHECK(fs_copy_path(dir, dir) == 0);
  CHECK(file_equals(file, "keep-me"));

  /* Real move to a new filename still moves and removes the source. */
  char moved[512];
  snprintf(moved, sizeof(moved), "%s/moved.txt", dir);
  CHECK(unlink(hlink) == 0);
  n = pack_pair(packed, sizeof(packed), file, moved);
  CHECK(n > 0);
  go((char *)packed, (int)n);
  CHECK(file_equals(moved, "keep-me"));
  CHECK(access(file, F_OK) != 0);

  CHECK(fs_rm_rf(dir) == 0);
  TEST_DONE();
}

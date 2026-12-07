/*
 * test_fs_cmds.c — native !ls_dir and !stat CBOR must be exact.
 *
 * The C2 decodes these outputs with fxamacker/cbor and rejects any trailing
 * bytes. Completion was previously served by a BOF; these tests keep the
 * native path honest and catch a duplicate/extra encoder item.
 */

#define _GNU_SOURCE

#include "fs_cmds.h"
#include "test.h"

#include "cbor.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void check_no_trailing(const uint8_t *buf, size_t len) {
  CborParser parser;
  CborValue root;
  CHECK_EQ_LONG(cbor_parser_init(buf, len, 0, &parser, &root), CborNoError);
  CHECK(cbor_value_validate_basic(&root) == CborNoError);
  CHECK_EQ_LONG(cbor_value_advance(&root), CborNoError);
  CHECK(cbor_value_get_next_byte(&root) == buf + len);
}

static void test_ls_dir(void) {
  char tmpl[] = "/tmp/c2_fs_cmds_XXXXXX";
  char *dir = mkdtemp(tmpl);
  CHECK(dir != NULL);
  if (dir == NULL)
    return;

  char file[512], sub[512];
  snprintf(file, sizeof(file), "%s/one.txt", dir);
  snprintf(sub, sizeof(sub), "%s/sub", dir);
  int fd = open(file, O_CREAT | O_WRONLY, 0600);
  CHECK(fd >= 0);
  if (fd >= 0) {
    CHECK_EQ_LONG(write(fd, "x", 1), 1);
    close(fd);
  }
  CHECK_EQ_LONG(mkdir(sub, 0700), 0);

  uint8_t *buf = NULL;
  size_t len = 0;
  CHECK_EQ_LONG(c2_fs_ls_dir_cbor(dir, &buf, &len), C2_OK);
  CHECK(buf != NULL && len > 0);
  if (buf != NULL) {
    CborParser parser;
    CborValue root, arr;
    CHECK_EQ_LONG(cbor_parser_init(buf, len, 0, &parser, &root), CborNoError);
    CHECK(cbor_value_is_array(&root));
    CHECK_EQ_LONG(cbor_value_enter_container(&root, &arr), CborNoError);
    int n = 0;
    while (!cbor_value_at_end(&arr)) {
      CHECK(cbor_value_is_map(&arr));
      CHECK_EQ_LONG(cbor_value_advance(&arr), CborNoError);
      n++;
    }
    CHECK(cbor_value_leave_container(&root, &arr) == CborNoError);
    CHECK(n >= 2);
    check_no_trailing(buf, len);
    free(buf);
  }

  unlink(file);
  rmdir(sub);
  rmdir(dir);
}

static void test_stat(void) {
  char tmpl[] = "/tmp/c2_fs_stat_XXXXXX";
  int fd = mkstemp(tmpl);
  CHECK(fd >= 0);
  if (fd < 0)
    return;
  CHECK_EQ_LONG(write(fd, "abc", 3), 3);
  close(fd);

  uint8_t *buf = NULL;
  size_t len = 0;
  CHECK_EQ_LONG(c2_fs_stat_cbor(tmpl, &buf, &len), C2_OK);
  CHECK(buf != NULL && len > 0);
  if (buf != NULL) {
    CborParser parser;
    CborValue root;
    CHECK_EQ_LONG(cbor_parser_init(buf, len, 0, &parser, &root), CborNoError);
    CHECK(cbor_value_is_map(&root));
    check_no_trailing(buf, len);
    free(buf);
  }
  unlink(tmpl);
}

/* Regression: Go's FileMode.String() can emit twelve type characters before
 * the nine permission characters. A setuid+setgid+sticky directory exercises
 * the widest prefix, which used to overflow a 12-byte buffer. */
static void test_perm_prefix(void) {
  char tmpl[] = "/tmp/c2_fs_perm_XXXXXX";
  char *dir = mkdtemp(tmpl);
  CHECK(dir != NULL);
  if (dir == NULL)
    return;
  /* ModeDir | ModeSetuid | ModeSetgid | ModeSticky | 0755: the widest type
   * prefix Go can print, which is what overflows a 12-byte buffer. chmod on a
   * path, so the owner may be non-root. */
  CHECK_EQ_LONG(chmod(dir, 07755), 0);

  uint8_t *buf = NULL;
  size_t len = 0;
  CHECK_EQ_LONG(c2_fs_stat_cbor(dir, &buf, &len), C2_OK);
  CHECK(buf != NULL && len > 0);
  if (buf != NULL) {
    CborParser parser;
    CborValue root, map;
    CHECK_EQ_LONG(cbor_parser_init(buf, len, 0, &parser, &root), CborNoError);
    CHECK_EQ_LONG(cbor_value_enter_container(&root, &map), CborNoError);

    c2_str perm = c2_str_of(NULL, 0);
    while (!cbor_value_at_end(&map)) {
      int64_t key = 0;
      CHECK_EQ_LONG(cbor_value_get_int64(&map, &key), CborNoError);
      CHECK_EQ_LONG(cbor_value_advance(&map), CborNoError);
      if (key == 2) {
        CHECK(cbor_value_is_text_string(&map));
        CborValue cur = map;
        CHECK_EQ_LONG(cbor_value_dup_text_string(&cur, (char **)&perm.ptr,
                                                 &perm.len, NULL),
                      CborNoError);
      }
      CHECK_EQ_LONG(cbor_value_advance(&map), CborNoError);
    }
    CHECK(cbor_value_leave_container(&root, &map) == CborNoError);
    /* Nine permission characters always follow the type prefix. */
    CHECK(perm.len >= 9);
    CHECK(perm.ptr != NULL && perm.ptr[perm.len - 9] == 'r');
    check_no_trailing(buf, len);
    free((void *)perm.ptr);
    free(buf);
  }
  rmdir(dir);
}

int main(void) {
  test_ls_dir();
  test_stat();
  test_perm_prefix();
  TEST_DONE();
}

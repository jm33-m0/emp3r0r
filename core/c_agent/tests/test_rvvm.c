/*
 * test_rvvm.c — RV32 guest execution through the built-in interpreter.
 *
 * The Makefile builds the interpreter core and RV32 static musl executables
 * with the shipped zig, and passes the guest paths in, so this exercises the
 * runtime path: segment loading, the guest entry shim, the syscall gate, and
 * the run limits.
 */

#include "test.h"

#include "rvvm.h"
#include "rvvm_abi.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef RVVM_BOF_EXEC_PATH
#define RVVM_BOF_EXEC_PATH ""
#endif
#ifndef RVVM_BOF_SPAM_EXEC_PATH
#define RVVM_BOF_SPAM_EXEC_PATH ""
#endif
#ifndef RVVM_BOF_TIME_EXEC_PATH
#define RVVM_BOF_TIME_EXEC_PATH ""
#endif
#ifndef RVVM_BOF_NET_EXEC_PATH
#define RVVM_BOF_NET_EXEC_PATH ""
#endif
#ifndef RVVM_BOF_LOCK_EXEC_PATH
#define RVVM_BOF_LOCK_EXEC_PATH ""
#endif
#ifndef RVVM_BOF_IOV_EXEC_PATH
#define RVVM_BOF_IOV_EXEC_PATH ""
#endif
#ifndef RVVM_BOF_BOUNDS_EXEC_PATH
#define RVVM_BOF_BOUNDS_EXEC_PATH ""
#endif
#ifndef RVVM_BOF_RANDOM_EXEC_PATH
#define RVVM_BOF_RANDOM_EXEC_PATH ""
#endif
#ifndef RVVM_BOF_FS_EXEC_PATH
#define RVVM_BOF_FS_EXEC_PATH ""
#endif
#ifndef RVVM_BOF_LIST_EXEC_PATH
#define RVVM_BOF_LIST_EXEC_PATH ""
#endif

static uint8_t *slurp(const char *path, size_t *len) {
  FILE *f = fopen(path, "rb");
  if (f == NULL)
    return NULL;
  if (fseek(f, 0, SEEK_END) != 0) {
    fclose(f);
    return NULL;
  }
  long n = ftell(f);
  if (n < 0 || fseek(f, 0, SEEK_SET) != 0) {
    fclose(f);
    return NULL;
  }
  uint8_t *b = (uint8_t *)malloc(n > 0 ? (size_t)n : 1);
  if (b == NULL) {
    fclose(f);
    return NULL;
  }
  if (n > 0 && fread(b, 1, (size_t)n, f) != (size_t)n) {
    free(b);
    fclose(f);
    return NULL;
  }
  fclose(f);
  *len = (size_t)n;
  return b;
}

static uint32_t rd32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}

static void wr32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)v;
  p[1] = (uint8_t)(v >> 8);
  p[2] = (uint8_t)(v >> 16);
  p[3] = (uint8_t)(v >> 24);
}

static char *bof_run(const uint8_t *img, size_t len, const uint8_t *args,
                     size_t args_len) {
  static const uint8_t env[] = "PATH=/usr/bin:/bin";
  struct rv_bof_args a;
  a.buf = args;
  a.len = args_len;
  a.env = env;
  a.env_len = sizeof(env);
  return rvvm_run(img, len, &a);
}

typedef struct {
  const char *name;
  uint64_t size;
  int is_dir;
} list_fixture;

static int fake_list(void *vctx, const char *path, c2_bof_list_cb cb,
                     void *cbctx, char *err, int err_cap) {
  (void)vctx;
  (void)err;
  (void)err_cap;
  if (strcmp(path, "memfs:///") != 0)
    return -1;
  static const list_fixture entries[] = {{"memfs:///a.txt", 5, 0},
                                         {"memfs:///b.bin", 1234, 0}};
  for (size_t i = 0; i < sizeof(entries) / sizeof(entries[0]); i++) {
    if (cb(cbctx, entries[i].name, entries[i].size, entries[i].is_dir) != 0)
      break;
  }
  return 0;
}

static char *bof_run_list(const uint8_t *img, size_t len) {
  static const uint8_t env[] = "PATH=/usr/bin:/bin";
  struct rv_bof_args a;
  a.buf = NULL;
  a.len = 0;
  a.env = env;
  a.env_len = sizeof(env);
  rvvm_set_host_bridge(NULL, NULL, NULL, NULL, NULL, NULL, fake_list);
  char *out = rvvm_run(img, len, &a);
  rvvm_set_host_bridge(NULL, NULL, NULL, NULL, NULL, NULL, NULL);
  return out;
}

int main(void) {
  /* Packed arguments: u32 body length | u32 string length | "alpha\0". */
  static const uint8_t packed[] = {0x0a, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00,
                                   0x00, 'a',  'l',  'p',  'h',  'a',  0x00};
  size_t exec_len = 0;
  uint8_t *exec_img = slurp(RVVM_BOF_EXEC_PATH, &exec_len);
  CHECK(exec_img != NULL);
  if (exec_img == NULL)
    return 1;

  char *out = bof_run(exec_img, exec_len, packed, sizeof(packed));
  CHECK(out != NULL);
  CHECK(out != NULL && strcmp(out, "bof alpha (6)\n") == 0);
  CHECK_EQ_LONG(rvvm_exit_code(), 0);
  rvvm_free(out);

  /* No arguments: the guest still runs and sees an empty parser. */
  out = bof_run(exec_img, exec_len, NULL, 0);
  CHECK(out != NULL);
  CHECK(out != NULL && strcmp(out, "bof none\n") == 0);
  rvvm_free(out);

  /* Unterminated environment blocks must not read past env_len. */
  {
    uint8_t *one = (uint8_t *)malloc(1);
    CHECK(one != NULL);
    if (one != NULL) {
      one[0] = '\n';
      struct rv_bof_args a = {NULL, 0, one, 1};
      out = rvvm_run(exec_img, exec_len, &a);
      CHECK(out != NULL);
      CHECK(out != NULL && strcmp(out, "bof none\n") == 0);
      CHECK_EQ_LONG(rvvm_exit_code(), 0);
      rvvm_free(out);
      free(one);
    }

    static const char multi_src[] = "FOO=1\0BAR=2";
    size_t multi_len = sizeof(multi_src) - 1;
    uint8_t *multi = (uint8_t *)malloc(multi_len);
    CHECK(multi != NULL);
    if (multi != NULL) {
      memcpy(multi, multi_src, multi_len);
      struct rv_bof_args a = {NULL, 0, multi, multi_len};
      out = rvvm_run(exec_img, exec_len, &a);
      CHECK(out != NULL);
      CHECK(out != NULL && strcmp(out, "bof none\n") == 0);
      CHECK_EQ_LONG(rvvm_exit_code(), 0);
      rvvm_free(out);
      free(multi);
    }
  }

  /* Malformed executables are rejected before any guest instruction runs. */
  uint8_t *bad = (uint8_t *)malloc(exec_len);
  CHECK(bad != NULL);
  if (bad != NULL) {
#define BAD_COPY()                                                             \
  do {                                                                         \
    memcpy(bad, exec_img, exec_len);                                           \
  } while (0)
#define EXPECT_ERR(buf, n, needle)                                             \
  do {                                                                         \
    out = bof_run((buf), (n), NULL, 0);                                        \
    CHECK(out == NULL);                                                        \
    CHECK(strstr(rvvm_last_error(), (needle)) != NULL);                        \
  } while (0)

    out = bof_run(NULL, 0, NULL, 0);
    CHECK(out == NULL);
    CHECK(strstr(rvvm_last_error(), "empty image") != NULL);

    BAD_COPY();
    EXPECT_ERR(bad, 8, "image too small");
    BAD_COPY();
    bad[0] = 0; /* not ELF */
    EXPECT_ERR(bad, exec_len, "not an ELF image");
    BAD_COPY();
    bad[4] = 2; /* ELFCLASS64 */
    EXPECT_ERR(bad, exec_len, "ELF32");
    BAD_COPY();
    bad[16] = 1; /* ET_REL */
    bad[17] = 0;
    EXPECT_ERR(bad, exec_len, "not an executable image");
    BAD_COPY();
    bad[18] = 0; /* e_machine = 0 */
    bad[19] = 0;
    EXPECT_ERR(bad, exec_len, "unsupported guest image");
    BAD_COPY();
    wr32(bad + 24, 0); /* e_entry */
    EXPECT_ERR(bad, exec_len, "bad executable entry point");
    BAD_COPY();
    bad[44] = 0; /* e_phnum */
    bad[45] = 0;
    EXPECT_ERR(bad, exec_len, "bad program headers");
    BAD_COPY();
    wr32(bad + 28, 0x7fffffffu); /* e_phoff */
    EXPECT_ERR(bad, exec_len, "bad program headers");

    BAD_COPY();
    uint32_t phoff = rd32(bad + 28);
    uint16_t phent = (uint16_t)(bad[42] | (bad[43] << 8));
    uint16_t phnum = (uint16_t)(bad[44] | (bad[45] << 8));
    int patched = 0;
    for (uint16_t i = 0; i < phnum && !patched; i++) {
      uint8_t *ph = bad + phoff + (size_t)i * phent;
      if (rd32(ph) == 1) {        /* PT_LOAD */
        wr32(ph + 8, 0x90000000); /* p_vaddr outside guest RAM */
        patched = 1;
      }
    }
    CHECK(patched == 1);
    EXPECT_ERR(bad, exec_len, "bad executable segment");
    free(bad);
  }

  /* Argument blocks larger than the module limit are rejected. */
  {
    size_t big_len = (2u << 20) + 1;
    uint8_t *big = (uint8_t *)malloc(big_len);
    CHECK(big != NULL);
    if (big != NULL) {
      memset(big, 0, big_len);
      out = bof_run(exec_img, exec_len, big, big_len);
      CHECK(out == NULL);
      CHECK(strstr(rvvm_last_error(), "bad argument block") != NULL);
      free(big);
    }
  }

  /* HostListDir is reachable from the guest and carries name/size/is_dir. */
  {
    size_t list_len = 0;
    uint8_t *list_img = slurp(RVVM_BOF_LIST_EXEC_PATH, &list_len);
    CHECK(list_img != NULL);
    if (list_img != NULL) {
      out = bof_run_list(list_img, list_len);
      CHECK(out != NULL);
      CHECK(out != NULL && strcmp(out, "memfs:///a.txt|5|0\n"
                                       "memfs:///b.bin|1234|0\n") == 0);
      CHECK_EQ_LONG(rvvm_exit_code(), 0);
      rvvm_free(out);
      free(list_img);
    }
  }

  /* The guest clock reaches the host through the syscall gate. */
  {
    size_t time_len = 0;
    uint8_t *time_img = slurp(RVVM_BOF_TIME_EXEC_PATH, &time_len);
    CHECK(time_img != NULL);
    if (time_img != NULL) {
      out = bof_run(time_img, time_len, NULL, 0);
      CHECK(out != NULL);
      CHECK_EQ_LONG(rvvm_exit_code(), 0);
      rvvm_free(out);
      free(time_img);
    }
  }

  /* Socket syscalls, including recvfrom's in/out address length. */
  {
    size_t net_len = 0;
    uint8_t *net_img = slurp(RVVM_BOF_NET_EXEC_PATH, &net_len);
    CHECK(net_img != NULL);
    if (net_img != NULL) {
      out = bof_run(net_img, net_len, NULL, 0);
      CHECK(out != NULL);
      CHECK_EQ_LONG(rvvm_exit_code(), 0);
      rvvm_free(out);
      free(net_img);
    }
  }

  /* fcntl lock commands translate a guest struct flock. */
  {
    size_t lock_len = 0;
    uint8_t *lock_img = slurp(RVVM_BOF_LOCK_EXEC_PATH, &lock_len);
    CHECK(lock_img != NULL);
    if (lock_img != NULL) {
      out = bof_run(lock_img, lock_len, NULL, 0);
      CHECK(out != NULL);
      CHECK_EQ_LONG(rvvm_exit_code(), 0);
      rvvm_free(out);
      free(lock_img);
    }
  }

  /* Zero-length iovecs carry no address and must not fail readv or writev;
   * libc passes one with a NULL base on buffered stdio calls. */
  {
    size_t iov_len = 0;
    uint8_t *iov_img = slurp(RVVM_BOF_IOV_EXEC_PATH, &iov_len);
    CHECK(iov_img != NULL);
    if (iov_img != NULL) {
      out = bof_run(iov_img, iov_len, NULL, 0);
      CHECK(out != NULL);
      CHECK(out != NULL && strcmp(out, "iov") == 0);
      CHECK_EQ_LONG(rvvm_exit_code(), 0);
      rvvm_free(out);
      free(iov_img);
    }
  }

  /* The gate rejects untranslatable pointers and marks guest descriptors
   * close-on-exec. */
  {
    size_t bounds_len = 0;
    uint8_t *bounds_img = slurp(RVVM_BOF_BOUNDS_EXEC_PATH, &bounds_len);
    CHECK(bounds_img != NULL);
    if (bounds_img != NULL) {
      out = bof_run(bounds_img, bounds_len, NULL, 0);
      CHECK(out != NULL);
      CHECK_EQ_LONG(rvvm_exit_code(), 0);
      rvvm_free(out);
      free(bounds_img);
    }
  }

  /* Directory mutation and cwd: the fs BOF collection's mkdir, cd and rm run
   * through these calls, so a missing gate case surfaces as a failed command
   * on the agent instead of a trace. */
  {
    size_t fs_len = 0;
    uint8_t *fs_img = slurp(RVVM_BOF_FS_EXEC_PATH, &fs_len);
    CHECK(fs_img != NULL);
    if (fs_img != NULL) {
      out = bof_run(fs_img, fs_len, NULL, 0);
      CHECK(out != NULL);
      CHECK_EQ_LONG(rvvm_exit_code(), 0);
      rvvm_free(out);
      free(fs_img);
    }
  }

  /* AT_RANDOM must be fresh for every run, not a build-time pattern. */
  {
    size_t random_len = 0;
    uint8_t *random_img = slurp(RVVM_BOF_RANDOM_EXEC_PATH, &random_len);
    CHECK(random_img != NULL);
    if (random_img != NULL) {
      char *first = bof_run(random_img, random_len, NULL, 0);
      CHECK(first != NULL);
      if (first != NULL) {
        size_t n = strlen(first);
        char *saved = (char *)malloc(n + 1);
        CHECK(saved != NULL);
        if (saved != NULL)
          memcpy(saved, first, n + 1);
        rvvm_free(first);
        out = bof_run(random_img, random_len, NULL, 0);
        CHECK(out != NULL);
        CHECK(saved != NULL && out != NULL && strcmp(saved, out) != 0);
        CHECK_EQ_LONG(rvvm_exit_code(), 0);
        free(saved);
        rvvm_free(out);
      }
      free(random_img);
    }
  }

  /* Output is capped so a BOF cannot grow the result buffer without bound. */
  {
    size_t spam_len = 0;
    uint8_t *spam = slurp(RVVM_BOF_SPAM_EXEC_PATH, &spam_len);
    CHECK(spam != NULL);
    if (spam != NULL) {
      out = bof_run(spam, spam_len, NULL, 0);
      CHECK(out == NULL);
      CHECK(strstr(rvvm_last_error(), "output limit reached") != NULL);
      free(spam);
    }
  }

  free(exec_img);
  TEST_DONE();
}

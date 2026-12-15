/*
 * test_memfile.c — transparent memfs read/write tests.
 *
 * The store must round-trip arbitrary bytes while holding only a
 * gzip-compressed, AES-GCM-encrypted blob in memory: the plaintext must not
 * appear in the stored bytes, a tampered blob must fail authentication, and the
 * byte budget must be enforced. The crypto backend is the system libcrypto
 * (linked directly), so this also exercises the same primitives the agent uses.
 */

#include "memfile.h"

#include "crypto.h"

#include "test.h"

#include <stdlib.h>
#include <string.h>

static void fill_pattern(uint8_t *p, size_t n) {
  for (size_t i = 0; i < n; i++)
    p[i] = (uint8_t)('a' + (i % 26)); /* highly compressible */
}

static int contains(const uint8_t *hay, size_t hlen, const char *needle) {
  size_t nlen = strlen(needle);
  if (nlen == 0 || hlen < nlen)
    return 0;
  for (size_t i = 0; i + nlen <= hlen; i++)
    if (memcmp(hay + i, needle, nlen) == 0)
      return 1;
  return 0;
}

static void test_roundtrip_with_encryption(c2_crypto_backend *be) {
  c2_memfile m;
  c2_memfile_init(&m, be, c2_str_lit("file-key-1"), 0);

  size_t n = 40000;
  uint8_t *data = malloc(n);
  fill_pattern(data, n);

  CHECK_EQ_LONG(c2_memfile_write(&m, c2_str_lit("memfs:///mod.bin"), data, n),
                0);
  CHECK(c2_memfile_has(&m, c2_str_lit("memfs:///mod.bin")));
  CHECK_EQ_LONG(c2_memfile_count(&m), 1);

  /* Compression is effective: the stored blob is far smaller than the input. */
  CHECK(c2_memfile_bytes(&m) < n);
  /* The blob is encrypted: the plaintext pattern is not present. */
  CHECK(!contains(m.entries[0].blob, m.entries[0].blob_len, "abcdefgh"));

  uint8_t *back = NULL;
  size_t back_len = 0;
  CHECK_EQ_LONG(c2_memfile_read_alloc(&m, c2_str_lit("memfs:///mod.bin"), &back,
                                      &back_len),
                0);
  CHECK_EQ_LONG(back_len, n);
  CHECK(back != NULL && memcmp(back, data, n) == 0);
  free(back);

  /* A tampered blob must fail GCM authentication, not return garbage. */
  m.entries[0].blob[m.entries[0].blob_len - 1] ^= 0x01;
  uint8_t out[64];
  size_t out_len = 0;
  CHECK(c2_memfile_read(&m, c2_str_lit("memfs:///mod.bin"), out, sizeof(out),
                        &out_len) != 0);

  CHECK_EQ_LONG(c2_memfile_remove(&m, c2_str_lit("memfs:///mod.bin")), 0);
  CHECK(!c2_memfile_has(&m, c2_str_lit("memfs:///mod.bin")));
  CHECK_EQ_LONG(c2_memfile_count(&m), 0);
  CHECK_EQ_LONG(c2_memfile_bytes(&m), 0);

  free(data);
  c2_memfile_free(&m);
}

static void test_roundtrip_without_encryption(c2_crypto_backend *be) {
  c2_memfile m;
  /* ptr == NULL disables encryption (compression still applies). */
  c2_memfile_init(&m, be, c2_str_of(NULL, 0), 0);
  const uint8_t msg[] = "plain-but-still-compressed";
  CHECK_EQ_LONG(
      c2_memfile_write(&m, c2_str_lit("memfs:///t"), msg, sizeof(msg) - 1), 0);
  uint8_t *back = NULL;
  size_t back_len = 0;
  CHECK_EQ_LONG(
      c2_memfile_read_alloc(&m, c2_str_lit("memfs:///t"), &back, &back_len), 0);
  CHECK_EQ_LONG(back_len, sizeof(msg) - 1);
  CHECK(back != NULL && memcmp(back, msg, sizeof(msg) - 1) == 0);
  free(back);
  c2_memfile_free(&m);
}

static void test_budget(c2_crypto_backend *be) {
  c2_memfile m;
  c2_memfile_init(&m, be, c2_str_lit("k"), 256); /* tiny budget */
  uint8_t data[4096];
  fill_pattern(data, sizeof(data));
  /* Incompressible random-ish data would exceed; compressible data may fit, so
   * assert the invariant instead: whatever is stored never exceeds the cap. */
  (void)c2_memfile_write(&m, c2_str_lit("memfs:///big"), data, sizeof(data));
  CHECK(c2_memfile_bytes(&m) <= 256);
  c2_memfile_free(&m);
}

static void test_key_normalization(void) {
  char key[64];
  size_t n = c2_memfile_key("/tmp/foo/bar.bin", strlen("/tmp/foo/bar.bin"), key,
                            sizeof(key));
  CHECK(n > 0 && strcmp(key, "memfs:///bar.bin") == 0);
  n = c2_memfile_key("memfs:///x", strlen("memfs:///x"), key, sizeof(key));
  CHECK(n > 0 && strcmp(key, "memfs:///x") == 0);

  /* A user-supplied memfs path keeps its subpath, unlike the basename key the
   * module cache uses. */
  n = c2_memfile_path_key("memfs:///a/b.bin", key, sizeof(key));
  CHECK(n == strlen("memfs:///a/b.bin"));
  CHECK(strcmp(key, "memfs:///a/b.bin") == 0);
  n = c2_memfile_path_key("memfs://b.bin", key, sizeof(key));
  CHECK(n > 0 && strcmp(key, "memfs:///b.bin") == 0);
  n = c2_memfile_path_key("memfs://///b.bin", key, sizeof(key));
  CHECK(n > 0 && strcmp(key, "memfs:///b.bin") == 0);

  /* Not a memfs path, empty key, or too small a buffer: rejected. */
  CHECK_EQ_LONG(c2_memfile_path_key("/tmp/b.bin", key, sizeof(key)), 0);
  CHECK_EQ_LONG(c2_memfile_path_key("memfs:///", key, sizeof(key)), 0);
  char tiny[12];
  CHECK_EQ_LONG(c2_memfile_path_key("memfs:///b.bin", tiny, sizeof(tiny)), 0);

  CHECK(c2_memfile_is_path("memfs:///x"));
  CHECK(!c2_memfile_is_path("/tmp/x"));
  CHECK(!c2_memfile_is_path(NULL));
}

typedef struct {
  int count;
  int saw_mod;
  int saw_group_a;
  int saw_group_b;
  size_t mod_len;
} list_state;

static int list_visit(void *vctx, const char *key, size_t plain_len) {
  list_state *s = (list_state *)vctx;
  s->count++;
  if (strcmp(key, "memfs:///mod.bin") == 0) {
    s->saw_mod = 1;
    s->mod_len = plain_len;
  } else if (strcmp(key, "memfs:///group/a.txt") == 0) {
    s->saw_group_a = 1;
  } else if (strcmp(key, "memfs:///group/b.txt") == 0) {
    s->saw_group_b = 1;
  }
  return 0;
}

static void test_list(c2_crypto_backend *be) {
  c2_memfile m;
  c2_memfile_init(&m, be, c2_str_lit("list-key"), 0);
  const uint8_t body[] = "hello memfs";
  CHECK_EQ_LONG(c2_memfile_write(&m, c2_str_lit("memfs:///mod.bin"), body,
                                 sizeof(body) - 1),
                0);
  CHECK_EQ_LONG(
      c2_memfile_write(&m, c2_str_lit("memfs:///group/a.txt"), body, 3), 0);
  CHECK_EQ_LONG(
      c2_memfile_write(&m, c2_str_lit("memfs:///group/b.txt"), body, 4), 0);

  list_state all = {0};
  CHECK_EQ_LONG(c2_memfile_list(&m, "memfs:///", list_visit, &all), 0);
  CHECK_EQ_LONG(all.count, 3);
  CHECK(all.saw_mod && all.saw_group_a && all.saw_group_b);
  CHECK_EQ_LONG(all.mod_len, sizeof(body) - 1);

  list_state group = {0};
  CHECK_EQ_LONG(c2_memfile_list(&m, "memfs:///group", list_visit, &group), 0);
  CHECK_EQ_LONG(group.count, 2);
  CHECK(group.saw_group_a && group.saw_group_b && !group.saw_mod);

  list_state none = {0};
  CHECK_EQ_LONG(c2_memfile_list(&m, "memfs:///missing", list_visit, &none), 0);
  CHECK_EQ_LONG(none.count, 0);
  CHECK(c2_memfile_list(&m, "/tmp/not-memfs", list_visit, &none) != 0);
  c2_memfile_free(&m);
}

int main(void) {
  /* Key normalization needs no crypto backend. */
  test_key_normalization();

  c2_crypto_backend *be = c2_crypto_open();
  if (be == NULL) {
    printf("%s: crypto backend unavailable, skipped\n", __FILE__);
    TEST_DONE();
    return 0;
  }
  test_roundtrip_with_encryption(be);
  test_roundtrip_without_encryption(be);
  test_budget(be);
  test_list(be);
  c2_crypto_close(be);
  TEST_DONE();
}

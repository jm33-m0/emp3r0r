#include "memfile.h"

#include "fuzz_common.h"
#include "stub_crypto.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
  int count;
  int calls;
  int stop_after;
  int saw_mod;
  int saw_group_a;
  int saw_group_b;
  size_t mod_len;
} list_state;

static int list_visit(void *vctx, const char *key, size_t plain_len) {
  list_state *s = (list_state *)vctx;
  if (key == NULL)
    c2_fuzz_fail("memfile list returned a NULL key");
  s->calls++;
  s->count++;
  if (strcmp(key, "memfs:///mod.bin") == 0) {
    s->saw_mod = 1;
    s->mod_len = plain_len;
  } else if (strcmp(key, "memfs:///group/a.txt") == 0) {
    s->saw_group_a = 1;
  } else if (strcmp(key, "memfs:///group/b.txt") == 0) {
    s->saw_group_b = 1;
  }
  return (s->stop_after > 0 && s->calls >= s->stop_after) ? 1 : 0;
}

/* The memfs container combines gzip with optional password-based AES-GCM. The
 * unencrypted half only needs gzip; the encrypted half uses the deterministic
 * stub KDF/AEAD so it runs at fuzzing speed instead of paying 100k PBKDF2
 * rounds per input. Both halves cover a transparent write/read round-trip and
 * the hostile-blob read path. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  uint32_t rng = 0x13579bdfu ^ (uint32_t)size;
  c2_crypto_backend be;
  stub_crypto_init(&be, &rng);

  uint8_t out[4096];
  size_t out_len = 0;

  /* 1. Arbitrary bytes as a stored unencrypted entry. */
  c2_memfile_entry e;
  memset(&e, 0, sizeof(e));
  e.key = (char *)"memfs:///f";
  e.blob = (uint8_t *)data;
  e.blob_len = size;
  c2_memfile raw;
  memset(&raw, 0, sizeof(raw));
  raw.password = c2_str_of(NULL, 0);
  raw.entries = &e;
  raw.count = 1;
  raw.cap = 1;
  raw.max_bytes = C2_MEMFILE_DEFAULT_MAX_BYTES;
  (void)c2_memfile_read(&raw, c2_str_lit("memfs:///f"), out, sizeof(out),
                        &out_len);

  /* 2. Unencrypted transparent round-trip and path filtering. */
  c2_memfile store;
  c2_memfile_init(&store, NULL, c2_str_of(NULL, 0), 8u * 1024u * 1024u);
  if (c2_memfile_write(&store, c2_str_lit("memfs:///k"), data, size) == C2_OK) {
    uint8_t *back = NULL;
    size_t back_len = 0;
    if (c2_memfile_read_alloc(&store, c2_str_lit("memfs:///k"), &back,
                              &back_len) == C2_OK) {
      if (back_len != size || (size && memcmp(back, data, size) != 0))
        c2_fuzz_fail("memfile round trip mismatch");
      free(back);
    }
    if (c2_memfile_write(&store, c2_str_lit("memfs:///group/a.txt"), data,
                         size > 32 ? 32 : size) == C2_OK) {
      list_state all = {0};
      if (c2_memfile_list(&store, "memfs:///", list_visit, &all) != C2_OK ||
          all.count < 2 || !all.saw_group_a)
        c2_fuzz_fail("memfile list all failed");
      list_state group = {0};
      if (c2_memfile_list(&store, "memfs:///group", list_visit, &group) !=
              C2_OK ||
          group.count != 1 || !group.saw_group_a)
        c2_fuzz_fail("memfile list group failed");
      list_state stop = {.stop_after = 1};
      if (c2_memfile_list(&store, "memfs:///", list_visit, &stop) !=
              C2_ERR_PROTO ||
          stop.calls != 1)
        c2_fuzz_fail("memfile list stop contract violated");
    }
  }
  c2_memfile_free(&store);

  /* 3. Encrypted transparent round-trip. */
  c2_str password = c2_str_lit("fuzz-memfile-password");
  c2_memfile enc_store;
  c2_memfile_init(&enc_store, &be, password, 8u * 1024u * 1024u);
  if (c2_memfile_write(&enc_store, c2_str_lit("memfs:///e"), data, size) ==
      C2_OK) {
    uint8_t *back = NULL;
    size_t back_len = 0;
    if (c2_memfile_read_alloc(&enc_store, c2_str_lit("memfs:///e"), &back,
                              &back_len) == C2_OK) {
      if (back_len != size || (size && memcmp(back, data, size) != 0))
        c2_fuzz_fail("encrypted memfile round trip mismatch");
      free(back);
    }
  }
  c2_memfile_free(&enc_store);

  /* 4. Arbitrary bytes as an encrypted stored entry: container bounds,
   * authentication failure, and the post-decrypt gzip path. */
  c2_memfile_entry e2;
  memset(&e2, 0, sizeof(e2));
  e2.key = (char *)"memfs:///g";
  e2.blob = (uint8_t *)data;
  e2.blob_len = size;
  c2_memfile raw_enc;
  memset(&raw_enc, 0, sizeof(raw_enc));
  raw_enc.be = &be;
  raw_enc.password = password;
  raw_enc.entries = &e2;
  raw_enc.count = 1;
  raw_enc.cap = 1;
  raw_enc.max_bytes = C2_MEMFILE_DEFAULT_MAX_BYTES;
  (void)c2_memfile_read(&raw_enc, c2_str_lit("memfs:///g"), out, sizeof(out),
                        &out_len);

  /* 5. Key normalization: arbitrary path-like bytes into a fixed buffer. */
  char key[64] = {0};
  size_t key_len = c2_memfile_key((const char *)data, size, key, sizeof(key));
  if (key_len >= sizeof(key) || (key_len > 0 && key[key_len] != '\0'))
    c2_fuzz_fail("memfile key was not NUL-terminated within its buffer");
  char tiny[9];
  size_t tiny_cap = 1 + (size ? size % sizeof(tiny) : 0);
  size_t tiny_len = c2_memfile_key((const char *)data, size, tiny, tiny_cap);
  if (tiny_len >= tiny_cap)
    c2_fuzz_fail("memfile key exceeded the destination capacity");

  /* 6. memfs path normalization for BOF/put destinations: whatever comes
   * back is a NUL-terminated memfs:/// key that fits, or zero. */
  char path[128];
  size_t plen = size < sizeof(path) - 1 ? size : sizeof(path) - 1;
  if (plen)
    memcpy(path, data, plen);
  path[plen] = '\0';
  size_t path_cap = sizeof(key);
  size_t path_len = c2_memfile_path_key(path, key, path_cap);
  if (path_len >= path_cap || (path_len > 0 && key[path_len] != '\0'))
    c2_fuzz_fail("memfile path key was not NUL-terminated within its buffer");
  if (path_len > 0 && strncmp(key, "memfs:///", 9) != 0)
    c2_fuzz_fail("memfile path key lost its scheme");
  size_t tiny_path_len = c2_memfile_path_key(path, tiny, tiny_cap);
  if (tiny_path_len >= tiny_cap)
    c2_fuzz_fail("memfile path key exceeded the destination capacity");

  /* 7. Directory filtering must never overrun its fixed prefix buffer. */
  c2_memfile list_store;
  c2_memfile_init(&list_store, NULL, c2_str_of(NULL, 0), 8u * 1024u * 1024u);
  if (c2_memfile_write(&list_store, c2_str_lit("memfs:///a"), data,
                       size > 64 ? 64 : size) == C2_OK) {
    list_state ls = {0};
    (void)c2_memfile_list(&list_store, path, list_visit, &ls);
    (void)c2_memfile_list(&list_store, "memfs:///", list_visit, &ls);
    char long_path[160] = "memfs:///";
    size_t copy_len = size < 140 ? size : 140;
    if (copy_len > 0)
      memcpy(long_path + 9, data, copy_len);
    long_path[9 + copy_len] = '\0';
    list_state long_ls = {0};
    (void)c2_memfile_list(&list_store, long_path, list_visit, &long_ls);
  }
  c2_memfile_free(&list_store);

  return 0;
}

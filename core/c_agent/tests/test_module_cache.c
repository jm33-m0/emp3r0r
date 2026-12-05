/*
 * test_module_cache.c — the module cache must avoid a second fetch.
 */

#include "module_cache.h"
#include "test.h"

#include <stdlib.h>
#include <string.h>

static int fetch_calls;

static c2_status fake_fetch(c2_agent_session *s, c2_str name,
                            const char *checksum, int checksum_on_image,
                            size_t gz_cap, size_t obj_cap, uint8_t **out,
                            size_t *out_len, char *err, int err_cap) {
  (void)s;
  (void)name;
  (void)checksum;
  (void)checksum_on_image;
  (void)gz_cap;
  (void)obj_cap;
  (void)err;
  (void)err_cap;
  fetch_calls++;
  uint8_t *p = (uint8_t *)malloc(5);
  if (p == NULL)
    return C2_ERR_NOMEM;
  memcpy(p, "hello", 5);
  *out = p;
  *out_len = 5;
  return C2_OK;
}

int main(void) {
  char checksum[65];
  memset(checksum, 'a', 64);
  checksum[64] = '\0';

  char key[128];
  CHECK_EQ_LONG(c2_module_cache_key(checksum, key, sizeof(key)), 1);
  CHECK(strstr(key, checksum) != NULL);
  CHECK_EQ_LONG(c2_module_cache_key("short", key, sizeof(key)), 0);
  CHECK_EQ_LONG(
      c2_module_cache_key(
          "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
          key, sizeof(key)),
      0);

  c2_crypto_backend be;
  memset(&be, 0, sizeof(be));
  c2_memfile mem;
  c2_memfile_init(&mem, &be, c2_str_of(NULL, 0), 1u << 20);

  uint8_t *obj = NULL;
  size_t obj_len = 0;
  CHECK_EQ_LONG(c2_module_cache_fetch(NULL, &mem, "unused", checksum,
                                      fake_fetch, &obj, &obj_len, NULL, 0),
                C2_OK);
  CHECK_EQ_LONG(fetch_calls, 1);
  CHECK(obj != NULL && obj_len == 5 && memcmp(obj, "hello", 5) == 0);
  free(obj);

  obj = NULL;
  obj_len = 0;
  CHECK_EQ_LONG(c2_module_cache_fetch(NULL, &mem, "unused", checksum,
                                      fake_fetch, &obj, &obj_len, NULL, 0),
                C2_OK);
  CHECK_EQ_LONG(fetch_calls, 1);
  CHECK(obj != NULL && obj_len == 5 && memcmp(obj, "hello", 5) == 0);
  free(obj);

  c2_memfile_free(&mem);
  TEST_DONE();
}

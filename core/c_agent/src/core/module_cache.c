/*
 * module_cache.c — content-addressed module cache in memfs.
 */

#include "module_cache.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int c2_module_cache_key(const char *checksum, char *key, size_t cap) {
  if (checksum == NULL || key == NULL || cap == 0 ||
      strlen(checksum) != C2_SHA256_BYTES * 2)
    return 0;
  for (const char *p = checksum; *p != '\0'; p++) {
    if (!((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f') ||
          (*p >= 'A' && *p <= 'F')))
      return 0;
  }
  char prefix[16];
  if (c2_memfile_prefix(prefix, sizeof(prefix)) == 0)
    return 0;
  int n = snprintf(key, cap, "%smodules/%s.bin", prefix, checksum);
  return n > 0 && (size_t)n < cap;
}

c2_status c2_module_cache_fetch(c2_agent_session *s, c2_memfile *mem,
                                const char *file, const char *checksum,
                                c2_module_fetch_fn fetch, uint8_t **obj,
                                size_t *obj_len, char *err, int err_cap) {
  if (file == NULL || checksum == NULL || fetch == NULL || obj == NULL ||
      obj_len == NULL)
    return C2_ERR_ARG;
  *obj = NULL;
  *obj_len = 0;

  char key[128];
  int cacheable = c2_module_cache_key(checksum, key, sizeof(key));
  if (cacheable) {
    uint8_t *cached = NULL;
    size_t cached_len = 0;
    c2_status hit = c2_memfile_read_alloc(mem, c2_str_of(key, strlen(key)),
                                          &cached, &cached_len);
    if (hit == C2_OK && cached != NULL && cached_len != 0) {
      *obj = cached;
      *obj_len = cached_len;
      return C2_OK;
    }
    free(cached);
  }

  c2_status st =
      fetch(s, c2_str_of(file, strlen(file)), checksum, 0, 32u * 1024u * 1024u,
            64u * 1024u * 1024u, obj, obj_len, err, err_cap);
  if (st == C2_OK && cacheable) {
    (void)c2_memfile_write(mem, c2_str_of(key, strlen(key)), *obj, *obj_len);
  }
  return st;
}

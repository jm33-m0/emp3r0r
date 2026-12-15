/*
 * memfile.c — in-memory file store with transparent gzip + AES-GCM.
 * See memfile.h. Not thread-safe; the agent's job loop is the owner.
 */

#include "memfile.h"

#include "gzip.h"
#include "obf.h"

#include <stdlib.h>
#include <string.h>

/* "memfs://" and "memfs:///", XORed with C2_OBF_KEY. */
static const uint8_t memfs_scheme[] = {0x37, 0x3f, 0x37, 0x3c,
                                       0x29, 0x60, 0x75, 0x75};
static const uint8_t memfs_prefix[] = {0x37, 0x3f, 0x37, 0x3c, 0x29,
                                       0x60, 0x75, 0x75, 0x75};

static int key_eq(const char *stored, c2_str key) {
  if (stored == NULL)
    return 0;
  size_t n = strlen(stored);
  if (n != key.len)
    return 0;
  if (n == 0)
    return 1;
  return key.ptr != NULL && memcmp(stored, key.ptr, n) == 0;
}

static c2_memfile_entry *entry_find(c2_memfile *m, c2_str key) {
  for (size_t i = 0; i < m->count; i++)
    if (key_eq(m->entries[i].key, key))
      return &m->entries[i];
  return NULL;
}

static const c2_memfile_entry *entry_find_const(const c2_memfile *m,
                                                c2_str key) {
  for (size_t i = 0; i < m->count; i++)
    if (key_eq(m->entries[i].key, key))
      return &m->entries[i];
  return NULL;
}

void c2_memfile_init(c2_memfile *m, const c2_crypto_backend *be,
                     c2_str password, size_t max_bytes) {
  if (m == NULL)
    return;
  memset(m, 0, sizeof(*m));
  m->be = be;
  m->password = password;
  m->max_bytes = max_bytes ? max_bytes : C2_MEMFILE_DEFAULT_MAX_BYTES;
}

void c2_memfile_free(c2_memfile *m) {
  if (m == NULL)
    return;
  for (size_t i = 0; i < m->count; i++) {
    if (m->entries[i].blob != NULL) {
      c2_secure_zero(m->entries[i].blob, m->entries[i].blob_len);
      free(m->entries[i].blob);
    }
    free(m->entries[i].key);
  }
  free(m->entries);
  memset(m, 0, sizeof(*m));
}

size_t c2_memfile_prefix(char *out, size_t cap) {
  return c2_obf_decode(memfs_prefix, sizeof(memfs_prefix), out, cap);
}

int c2_memfile_is_path(const char *path) {
  char scheme[16];
  size_t n =
      c2_obf_decode(memfs_scheme, sizeof(memfs_scheme), scheme, sizeof(scheme));
  if (n == 0 || path == NULL)
    return 0;
  return strncmp(path, scheme, n) == 0;
}

size_t c2_memfile_key(const char *name, size_t name_len, char *out,
                      size_t cap) {
  if (name == NULL || out == NULL || cap == 0)
    return 0;
  const char *base = name;
  size_t base_len = name_len;
  for (size_t i = name_len; i > 0; i--) {
    if (name[i - 1] == '/') {
      base = name + i;
      base_len = name_len - i;
      break;
    }
  }
  char prefix[16];
  size_t prefix_len = c2_memfile_prefix(prefix, sizeof(prefix));
  if (prefix_len == 0 || cap <= prefix_len || base_len >= cap - prefix_len)
    return 0;
  memcpy(out, prefix, prefix_len);
  memcpy(out + prefix_len, base, base_len);
  out[prefix_len + base_len] = '\0';
  return prefix_len + base_len;
}

size_t c2_memfile_path_key(const char *path, char *out, size_t cap) {
  char scheme[16];
  size_t scheme_len =
      c2_obf_decode(memfs_scheme, sizeof(memfs_scheme), scheme, sizeof(scheme));
  if (path == NULL || out == NULL || cap == 0 || scheme_len == 0)
    return 0;
  if (strncmp(path, scheme, scheme_len) != 0)
    return 0;
  const char *rest = path + scheme_len;
  while (*rest == '/')
    rest++;
  size_t rest_len = strlen(rest);
  char prefix[16];
  size_t prefix_len = c2_memfile_prefix(prefix, sizeof(prefix));
  if (prefix_len == 0 || rest_len == 0 || cap <= prefix_len ||
      rest_len >= cap - prefix_len)
    return 0;
  memcpy(out, prefix, prefix_len);
  memcpy(out + prefix_len, rest, rest_len);
  out[prefix_len + rest_len] = '\0';
  return prefix_len + rest_len;
}

c2_status c2_memfile_write(c2_memfile *m, c2_str key, const uint8_t *data,
                           size_t len) {
  if (m == NULL || m->be == NULL)
    return C2_ERR_ARG;
  if (key.len == 0 || key.ptr == NULL || key.len == SIZE_MAX)
    return C2_ERR_ARG;
  if (len > 0 && data == NULL)
    return C2_ERR_ARG;

  /* Compress first: ciphertext of compressed plaintext is the storage form. */
  size_t gz_cap = c2_gzip_bound(len);
  if (gz_cap == 0)
    return C2_ERR_UNSUPPORTED;
  uint8_t *gz = (uint8_t *)malloc(gz_cap);
  if (gz == NULL)
    return C2_ERR_NOMEM;
  size_t gz_len = 0;
  c2_status st = c2_gzip_compress(data, len, gz, gz_cap, &gz_len);
  if (st != C2_OK) {
    free(gz);
    return st;
  }

  uint8_t *blob = gz;
  size_t blob_len = gz_len;
  if (m->password.ptr != NULL) {
    size_t enc_cap = gz_len + 16 + 12 + 16;
    blob = (uint8_t *)malloc(enc_cap);
    if (blob == NULL) {
      free(gz);
      return C2_ERR_NOMEM;
    }
    st = c2_aes_gcm_encrypt_password(m->be, m->password, gz, gz_len, blob,
                                     enc_cap, &blob_len);
    c2_secure_zero(gz, gz_len);
    free(gz);
    if (st != C2_OK) {
      free(blob);
      return st;
    }
  }

  c2_memfile_entry *e = entry_find(m, key);
  size_t old_len = e ? e->blob_len : 0;
  if (old_len > m->bytes)
    old_len = m->bytes;
  size_t base = m->bytes - old_len;
  if (base > m->max_bytes || blob_len > m->max_bytes - base) {
    free(blob);
    return C2_ERR_NOMEM; /* over budget: never grow past the cap */
  }

  if (e != NULL) {
    c2_secure_zero(e->blob, e->blob_len);
    free(e->blob);
    e->blob = blob;
    e->blob_len = blob_len;
    e->plain_len = len;
    m->bytes = m->bytes - old_len + blob_len;
    return C2_OK;
  }

  if (m->count == m->cap) {
    size_t cap = m->cap ? m->cap * 2 : 8;
    if (cap < m->cap || cap > SIZE_MAX / sizeof(*m->entries)) {
      free(blob);
      return C2_ERR_NOMEM;
    }
    c2_memfile_entry *ne =
        (c2_memfile_entry *)realloc(m->entries, cap * sizeof(*ne));
    if (ne == NULL) {
      free(blob);
      return C2_ERR_NOMEM;
    }
    m->entries = ne;
    m->cap = cap;
  }
  char *k = (char *)malloc(key.len + 1);
  if (k == NULL) {
    free(blob);
    return C2_ERR_NOMEM;
  }
  memcpy(k, key.ptr, key.len);
  k[key.len] = '\0';
  m->entries[m->count].key = k;
  m->entries[m->count].blob = blob;
  m->entries[m->count].blob_len = blob_len;
  m->entries[m->count].plain_len = len;
  m->count++;
  m->bytes += blob_len;
  return C2_OK;
}

c2_status c2_memfile_read(const c2_memfile *m, c2_str key, uint8_t *out,
                          size_t out_cap, size_t *out_len) {
  if (m == NULL || out == NULL || out_len == NULL)
    return C2_ERR_ARG;
  const c2_memfile_entry *e = entry_find_const(m, key);
  if (e == NULL || e->blob == NULL || e->blob_len == 0)
    return C2_ERR_PROTO; /* not found */

  const uint8_t *gz = e->blob;
  size_t gz_len = e->blob_len;
  uint8_t *dec = NULL;
  if (m->password.ptr != NULL) {
    if (m->be == NULL || m->be->aes256_gcm_open == NULL)
      return C2_ERR_UNSUPPORTED;
    dec = (uint8_t *)malloc(e->blob_len);
    if (dec == NULL)
      return C2_ERR_NOMEM;
    c2_status st = c2_aes_gcm_decrypt_password(
        m->be, m->password, e->blob, e->blob_len, dec, e->blob_len, &gz_len);
    if (st != C2_OK) {
      c2_secure_zero(dec, e->blob_len);
      free(dec);
      return st;
    }
    gz = dec;
  }

  c2_status st = c2_gzip_decompress(gz, gz_len, out, out_cap, out_len);
  if (dec != NULL) {
    c2_secure_zero(dec, e->blob_len);
    free(dec);
  }
  return st;
}

c2_status c2_memfile_read_alloc(const c2_memfile *m, c2_str key, uint8_t **out,
                                size_t *out_len) {
  if (m == NULL || out == NULL || out_len == NULL)
    return C2_ERR_ARG;
  *out = NULL;
  *out_len = 0;
  const c2_memfile_entry *e = entry_find_const(m, key);
  if (e == NULL)
    return C2_ERR_PROTO;

  /* The stored plaintext size is the first useful bound; grow for corrupt or
   * older entries. We wrote the entry ourselves, so a failure before the cap
   * is a size mismatch, not corruption. */
  size_t cap = e->plain_len;
  if (cap < 4096)
    cap = 4096;
  if (cap > C2_MEMFILE_DEFAULT_MAX_BYTES)
    cap = C2_MEMFILE_DEFAULT_MAX_BYTES;
  for (;;) {
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (buf == NULL)
      return C2_ERR_NOMEM;
    size_t n = 0;
    c2_status st = c2_memfile_read(m, key, buf, cap, &n);
    if (st == C2_OK) {
      *out = buf;
      *out_len = n;
      return C2_OK;
    }
    free(buf);
    /* Only a too-small destination is retried; a crypto/format error would
     * otherwise spin allocating up to the ceiling before failing. */
    if (st != C2_ERR_NOMEM || cap >= C2_MEMFILE_DEFAULT_MAX_BYTES)
      return st;
    if (cap > C2_MEMFILE_DEFAULT_MAX_BYTES / 2)
      cap = C2_MEMFILE_DEFAULT_MAX_BYTES;
    else
      cap *= 2;
  }
}

int c2_memfile_has(const c2_memfile *m, c2_str key) {
  return m != NULL && entry_find_const(m, key) != NULL;
}

c2_status c2_memfile_remove(c2_memfile *m, c2_str key) {
  if (m == NULL)
    return C2_ERR_ARG;
  for (size_t i = 0; i < m->count; i++) {
    if (!key_eq(m->entries[i].key, key))
      continue;
    if (m->entries[i].blob != NULL)
      c2_secure_zero(m->entries[i].blob, m->entries[i].blob_len);
    if (m->entries[i].blob_len <= m->bytes)
      m->bytes -= m->entries[i].blob_len;
    else
      m->bytes = 0;
    free(m->entries[i].blob);
    free(m->entries[i].key);
    for (size_t j = i + 1; j < m->count; j++)
      m->entries[j - 1] = m->entries[j];
    m->count--;
    return C2_OK;
  }
  return C2_ERR_PROTO; /* not found */
}

size_t c2_memfile_count(const c2_memfile *m) {
  return m ? m->count : 0;
}

const char *c2_memfile_key_at(const c2_memfile *m, size_t i) {
  if (m == NULL || i >= m->count)
    return NULL;
  return m->entries[i].key;
}

size_t c2_memfile_plain_len_at(const c2_memfile *m, size_t i) {
  if (m == NULL || i >= m->count)
    return 0;
  return m->entries[i].plain_len;
}

c2_status c2_memfile_list(const c2_memfile *m, const char *path,
                          c2_memfile_list_fn fn, void *ctx) {
  if (m == NULL || path == NULL || fn == NULL || !c2_memfile_is_path(path))
    return C2_ERR_ARG;
  char root[16];
  size_t root_len = c2_memfile_prefix(root, sizeof(root));
  if (root_len <= 1)
    return C2_ERR_UNSUPPORTED;

  /* Skip the scheme ("memfs://") and any leading slashes. The canonical
   * prefix in root ends with '/', so a non-root query matches "<root><sub>/". */
  const char *after = path + (root_len - 1);
  while (*after == '/')
    after++;
  size_t rest_len = strlen(after);
  while (rest_len > 0 && after[rest_len - 1] == '/')
    rest_len--;

  char filter[4096];
  size_t filter_len = 0;
  if (rest_len > 0) {
    if (root_len >= sizeof(filter) || rest_len > sizeof(filter) - root_len - 1)
      return C2_ERR_ARG;
    memcpy(filter, root, root_len);
    memcpy(filter + root_len, after, rest_len);
    filter[root_len + rest_len] = '/';
    filter_len = root_len + rest_len + 1;
  }

  for (size_t i = 0; i < m->count; i++) {
    const char *key = m->entries[i].key;
    if (key == NULL)
      continue;
    if (filter_len > 0 && strncmp(key, filter, filter_len) != 0)
      continue;
    if (fn(ctx, key, m->entries[i].plain_len) != 0)
      return C2_ERR_PROTO;
  }
  return C2_OK;
}

size_t c2_memfile_bytes(const c2_memfile *m) {
  return m ? m->bytes : 0;
}

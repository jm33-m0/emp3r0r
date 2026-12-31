#ifndef LOADER_WINDOWS_OVERLAY_PARSE_H
#define LOADER_WINDOWS_OVERLAY_PARSE_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define OVL_MAX_BLOBS 8u
#define OVL_MAX_REGION_LEN (64u * 1024u * 1024u)

static inline uint32_t ovl_rd32le(const unsigned char *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}

static inline uint64_t ovl_rd64le(const unsigned char *p) {
  uint64_t v = 0;
  for (int k = 7; k >= 0; k--) {
    v = (v << 8) | (uint64_t)p[k];
  }
  return v;
}

static inline int ovl_b64_val(unsigned char c) {
  if (c >= 'A' && c <= 'Z') {
    return c - 'A';
  }
  if (c >= 'a' && c <= 'z') {
    return c - 'a' + 26;
  }
  if (c >= '0' && c <= '9') {
    return c - '0' + 52;
  }
  if (c == '+') {
    return 62;
  }
  if (c == '/') {
    return 63;
  }
  return -1;
}

/* ovl_b64_decode decodes base64 in place, skipping whitespace/NUL separators,
 * and returns the decoded length or -1 on an invalid character. */
static inline long ovl_b64_decode(unsigned char *buf, size_t len) {
  size_t o = 0;
  unsigned acc = 0;
  int bits = 0;

  for (size_t i = 0; i < len; i++) {
    unsigned char c = buf[i];
    if (c == '\r' || c == '\n' || c == ' ' || c == '\t' || c == '\0') {
      continue;
    }
    if (c == '=') {
      break;
    }
    int v = ovl_b64_val(c);
    if (v < 0) {
      return -1;
    }
    acc = (acc << 6) | (unsigned)v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      buf[o++] = (unsigned char)((acc >> bits) & 0xffu);
    }
  }
  return (long)o;
}

/* ovl_parse_trailer validates an OVL2 or legacy OVL1 trailer in a complete
 * file buffer and returns the selected blob's (offset, encoded_len). index -1
 * selects the last blob (payload); index 0 selects the first (stage DLL). */
static inline int ovl_parse_trailer(const unsigned char *buf, size_t file_size,
                                    int index, uint64_t *off_out,
                                    uint64_t *len_out) {
  if (buf == NULL || off_out == NULL || len_out == NULL || file_size < 20u) {
    return -1;
  }
  const unsigned char *tail = buf + (file_size - 20u);

  if (memcmp(tail + 12, "OVL2", 4) == 0) {
    uint32_t count = ovl_rd32le(tail + 16);
    if (count == 0 || count > OVL_MAX_BLOBS || index >= (int)count) {
      return -1;
    }
    if (index < 0) {
      index = (int)count - 1;
    }
    uint64_t index_len = (uint64_t)count * 16u;
    if ((uint64_t)file_size < 8u + index_len) {
      return -1;
    }
    uint64_t index_off = (uint64_t)file_size - 8u - index_len;
    const unsigned char *entry = buf + index_off + (uint64_t)index * 16u;
    uint64_t off = ovl_rd64le(entry);
    uint64_t elen = ovl_rd64le(entry + 8);
    if (elen == 0 || elen > OVL_MAX_REGION_LEN || off > (uint64_t)file_size ||
        elen > (uint64_t)file_size - off) {
      return -1;
    }
    *off_out = off;
    *len_out = elen;
    return 0;
  }

  if (memcmp(tail, "OVL1", 4) == 0) {
    if (index > 0) {
      return -1;
    }
    uint64_t off = ovl_rd64le(tail + 4);
    uint64_t elen = ovl_rd64le(tail + 12);
    if (elen == 0 || elen > OVL_MAX_REGION_LEN || off > (uint64_t)file_size ||
        elen > (uint64_t)file_size - off) {
      return -1;
    }
    *off_out = off;
    *len_out = elen;
    return 0;
  }

  return -1;
}

#endif /* LOADER_WINDOWS_OVERLAY_PARSE_H */

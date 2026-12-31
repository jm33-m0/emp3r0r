/*
 * Unit tests for loader_windows/overlay_parse.h (OVL2 multi-blob index, legacy
 * OVL1 trailer, base64 decoding, and overflow/bounds rejection).
 */
#include <stdint.h>
#include <string.h>

#include "overlay_parse.h"
#include "test.h"

static void wr32le(unsigned char *p, uint32_t v) {
  p[0] = (unsigned char)(v & 0xffu);
  p[1] = (unsigned char)((v >> 8) & 0xffu);
  p[2] = (unsigned char)((v >> 16) & 0xffu);
  p[3] = (unsigned char)((v >> 24) & 0xffu);
}

static void wr64le(unsigned char *p, uint64_t v) {
  for (int i = 0; i < 8; i++) {
    p[i] = (unsigned char)((v >> (i * 8)) & 0xffu);
  }
}

int main(void) {
  /* 1. Base64 decode with line wraps and invalid character rejection. */
  unsigned char b64[] = "SGVs\r\nbG8g\nV29y bGQ=";
  long n = ovl_b64_decode(b64, sizeof(b64) - 1);
  CHECK_EQ_LONG(n, 11);
  CHECK_BYTES(b64, "Hello World", 11);

  unsigned char bad_b64[] = "SGVs$G8=";
  CHECK_EQ_LONG(ovl_b64_decode(bad_b64, sizeof(bad_b64) - 1), -1);

  /* 2. Valid OVL2 two-blob container (index 0 = stage, index -1 = payload). */
  unsigned char file[256];
  memset(file, 0x41, sizeof(file));
  const char *blob0 = "c3RhZ2U=";   /* "stage" */
  const char *blob1 = "cGF5bG9hZA=="; /* "payload" */
  size_t off0 = 32, len0 = strlen(blob0);
  size_t off1 = 64, len1 = strlen(blob1);
  memcpy(file + off0, blob0, len0);
  memcpy(file + off1, blob1, len1);

  size_t idx_off = sizeof(file) - 8u - 2u * 16u;
  wr64le(file + idx_off, off0);
  wr64le(file + idx_off + 8, len0);
  wr64le(file + idx_off + 16, off1);
  wr64le(file + idx_off + 24, len1);
  memcpy(file + sizeof(file) - 8u, "OVL2", 4);
  wr32le(file + sizeof(file) - 4u, 2);

  uint64_t got_off = 0, got_len = 0;
  CHECK(ovl_parse_trailer(file, sizeof(file), 0, &got_off, &got_len) == 0);
  CHECK_EQ_LONG((long)got_off, (long)off0);
  CHECK_EQ_LONG((long)got_len, (long)len0);

  CHECK(ovl_parse_trailer(file, sizeof(file), -1, &got_off, &got_len) == 0);
  CHECK_EQ_LONG((long)got_off, (long)off1);
  CHECK_EQ_LONG((long)got_len, (long)len1);

  /* Out-of-range index rejected. */
  CHECK(ovl_parse_trailer(file, sizeof(file), 2, &got_off, &got_len) != 0);

  /* Integer-overflow offset+len rejected. */
  wr64le(file + idx_off, UINT64_MAX - 4u);
  wr64le(file + idx_off + 8, 16u);
  CHECK(ovl_parse_trailer(file, sizeof(file), 0, &got_off, &got_len) != 0);

  /* Excessive blob count (>8) rejected. */
  wr32le(file + sizeof(file) - 4u, 9);
  CHECK(ovl_parse_trailer(file, sizeof(file), -1, &got_off, &got_len) != 0);

  /* 3. Legacy OVL1 single-blob trailer. */
  unsigned char ovl1[128];
  memset(ovl1, 0, sizeof(ovl1));
  memcpy(ovl1 + 16, blob1, len1);
  memcpy(ovl1 + sizeof(ovl1) - 20u, "OVL1", 4);
  wr64le(ovl1 + sizeof(ovl1) - 16u, 16);
  wr64le(ovl1 + sizeof(ovl1) - 8u, len1);
  CHECK(ovl_parse_trailer(ovl1, sizeof(ovl1), -1, &got_off, &got_len) == 0);
  CHECK_EQ_LONG((long)got_off, 16);
  CHECK_EQ_LONG((long)got_len, (long)len1);
  CHECK(ovl_parse_trailer(ovl1, sizeof(ovl1), 1, &got_off, &got_len) != 0);

  /* Truncated buffer rejected. */
  CHECK(ovl_parse_trailer(ovl1, 19, -1, &got_off, &got_len) != 0);

  TEST_DONE();
}

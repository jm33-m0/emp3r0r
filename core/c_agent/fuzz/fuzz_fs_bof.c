#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "../../modules/fs/cat.c"
#include "../../modules/fs/fs_bof.h"

#include "fuzz_common.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/*
 * fuzz_fs_bof.c — hostile argument, path and metadata inputs for the shared
 * filesystem BOF helpers. The host ReadFile callback is stubbed so the fuzzer
 * never touches disk, while the helper still exercises allocation, copying and
 * caller-owned release.
 */

static const uint8_t *g_payload;
static size_t g_payload_len;
static int g_read_fail;
static int g_output_calls;

void BeaconOutput(int type, const char *data, int len) {
  (void)type;
  if (len < 0 || (len > 0 && data == NULL))
    c2_fuzz_fail("BeaconOutput invalid buffer");
  g_output_calls++;
}

int ReadFile(const char *path, unsigned char **out, unsigned long *len,
             char *err, int err_cap) {
  if (path == NULL || out == NULL || len == NULL)
    return -1;
  *out = NULL;
  *len = 0;
  if (g_read_fail)
    return -1;
  size_t n = g_payload_len;
  if (n == 0)
    n = 1;
  uint8_t *buf = (uint8_t *)malloc(n);
  if (buf == NULL)
    return -1;
  if (g_payload_len > 0)
    memcpy(buf, g_payload, g_payload_len);
  *out = buf;
  *len = (unsigned long)g_payload_len;
  (void)err;
  (void)err_cap;
  return 0;
}

static uint64_t take_u64(const uint8_t *data, size_t size, size_t *off) {
  uint64_t v = 0;
  for (int i = 0; i < 8 && *off < size; i++)
    v = (v << 8) | data[(*off)++];
  return v;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  g_payload = data;
  g_payload_len = size;
  g_read_fail = size > 0 && (data[0] & 1u) != 0;
  g_output_calls = 0;

  fs_datap parser;
  fs_data_parse(&parser, (char *)data, (int)size);
  for (int i = 0; i < 8; i++) {
    int n = 0;
    char *value = fs_data_extract(&parser, &n);
    if (value == NULL) {
      if (n != 0)
        c2_fuzz_fail("extract reported size without a value");
      continue;
    }
    if (n < 0 || value < (char *)data ||
        (size_t)(value - (char *)data) + (size_t)n > size)
      c2_fuzz_fail("extract returned an out-of-bounds slice");
  }

  uint8_t *back = NULL;
  size_t back_len = 0;
  if (fs_read_file("memfs:///fuzz", &back, &back_len) == 0) {
    if (back == NULL || back_len != size ||
        (size && memcmp(back, data, size) != 0))
      c2_fuzz_fail("fs_read_file mismatch");
  }
  fs_release_file("memfs:///fuzz", back);
  fs_out(data, size);

  size_t off = 0;
  uint32_t mode = (uint32_t)take_u64(data, size, &off);
  for (size_t cap = 0; cap <= 32; cap++) {
    char out[40];
    memset(out, 0x7f, sizeof(out));
    fs_mode_string(mode, out, cap);
    if (cap > 0) {
      if (memchr(out, '\0', cap) == NULL)
        c2_fuzz_fail("fs_mode_string did not terminate");
    }
    if (cap < sizeof(out)) {
      for (size_t i = cap; i < sizeof(out); i++)
        if (out[i] != 0x7f)
          c2_fuzz_fail("fs_mode_string wrote past its cap");
    }
  }

  uint8_t packed[4 + 4 + 16];
  const char *cat_path = "memfs:///fuzz";
  size_t cat_path_len = strlen(cat_path);
  uint32_t body = (uint32_t)(4 + cat_path_len);
  packed[0] = (uint8_t)body;
  packed[1] = (uint8_t)(body >> 8);
  packed[2] = (uint8_t)(body >> 16);
  packed[3] = (uint8_t)(body >> 24);
  uint32_t plen32 = (uint32_t)cat_path_len;
  packed[4] = (uint8_t)plen32;
  packed[5] = (uint8_t)(plen32 >> 8);
  packed[6] = (uint8_t)(plen32 >> 16);
  packed[7] = (uint8_t)(plen32 >> 24);
  memcpy(packed + 8, cat_path, cat_path_len);
  go((char *)packed, (int)(8 + cat_path_len));

  int64_t seconds = (int64_t)take_u64(data, size, &off);
  long nanos = (long)(take_u64(data, size, &off) & 0xffffffffu);
  for (size_t cap = 0; cap <= 96; cap += 3) {
    char out[128];
    memset(out, 0x7f, sizeof(out));
    fs_date_string(seconds, nanos, out, cap);
    if (cap > 0) {
      if (memchr(out, '\0', cap) == NULL)
        c2_fuzz_fail("fs_date_string did not terminate");
    }
    if (cap < sizeof(out)) {
      for (size_t i = cap; i < sizeof(out); i++)
        if (out[i] != 0x7f)
          c2_fuzz_fail("fs_date_string wrote past its cap");
    }
  }

  return 0;
}

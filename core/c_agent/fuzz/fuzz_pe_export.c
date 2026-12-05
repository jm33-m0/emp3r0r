#include "pe_export.h"

#include "fuzz_common.h"

#include <stdint.h>
#include <string.h>

static const uint8_t *g_image;
static size_t g_size;
static unsigned g_forward_calls;

static void *forward(void *ctx, const char *module, const char *symbol,
                     unsigned ordinal) {
  (void)ctx;
  g_forward_calls++;
  if (module == NULL || module[0] == '\0')
    c2_fuzz_fail("forwarder module is empty");
  if (symbol != NULL && ordinal != 0)
    c2_fuzz_fail("forwarder supplied both symbol and ordinal");
  if (symbol != NULL && symbol[0] == '\0')
    c2_fuzz_fail("forwarder symbol is empty");
  if (g_forward_calls > 16)
    c2_fuzz_fail("forwarder recursion was not bounded");
  return NULL;
}

static void wr16(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)v;
  p[1] = (uint8_t)(v >> 8);
}

static void wr32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)v;
  p[1] = (uint8_t)(v >> 8);
  p[2] = (uint8_t)(v >> 16);
  p[3] = (uint8_t)(v >> 24);
}

static uint8_t take(const uint8_t *data, size_t size, size_t *off) {
  if (*off >= size)
    return 0;
  return data[(*off)++];
}

/* A valid PE skeleton whose export-directory fields are derived from the
 * input, so mutation explores the parser's bounds instead of just failing the
 * MZ signature check. */
static size_t build_image(const uint8_t *data, size_t size, uint8_t *img,
                          size_t cap) {
  if (cap < 1024)
    return 0;
  memset(img, 0, cap);
  wr16(img, 0x5a4d);
  wr32(img + 0x3c, 0x40);
  wr32(img + 0x40, 0x00004550);
  size_t opt = 0x58;
  wr16(img + opt, 0x20b);
  wr32(img + opt + 56, (uint32_t)cap);
  size_t dir = opt + 112;
  wr32(img + dir, 0x200);
  wr32(img + dir + 4, 0x400);

  size_t off = 0;
  uint32_t exp = 0x200;
  uint32_t base_ord = take(data, size, &off);
  uint32_t nfunc = take(data, size, &off) % 18;
  uint32_t nname = take(data, size, &off) % 18;
  uint32_t funcs = 0x240 + (take(data, size, &off) % 8) * 8;
  uint32_t names = 0x280 + (take(data, size, &off) % 8) * 8;
  uint32_t ords = 0x2c0 + (take(data, size, &off) % 8) * 8;
  wr32(img + exp + 16, base_ord);
  wr32(img + exp + 20, nfunc);
  wr32(img + exp + 24, nname);
  wr32(img + exp + 28, funcs);
  wr32(img + exp + 32, names);
  wr32(img + exp + 36, ords);

  for (uint32_t i = 0; i < nfunc; i++)
    wr32(img + funcs + i * 4,
         i == 0 ? 0x500 : 0x300 + (take(data, size, &off) % 64));
  for (uint32_t i = 0; i < nname; i++) {
    wr32(img + names + i * 4, 0x400 + (take(data, size, &off) % 64));
    wr16(img + ords + i * 2, (uint16_t)take(data, size, &off));
  }
  for (size_t i = 0; i < 64; i++)
    img[0x400 + i] = (uint8_t)('a' + (take(data, size, &off) % 26));
  for (size_t i = 0; i < 64; i++)
    img[0x300 + i] = (uint8_t)take(data, size, &off);
  memcpy(img + 0x500, "advapi32.Sleep", 15);
  return cap;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  uint8_t img[2048];
  g_image = img;
  g_size = build_image(data, size, img, sizeof(img));
  g_forward_calls = 0;
  if (g_size == 0)
    return 0;
  (void)c2_pe_export_lookup(img, g_size, 0, 1, forward, NULL);
  (void)c2_pe_export_lookup(img, g_size, 0xb2f5, 0, forward, NULL);
  (void)c2_pe_export_lookup(img, g_size, 0, 0xff, forward, NULL);
  (void)c2_pe_export_lookup(img, 0, 0, 1, forward, NULL);
  /* Also feed the raw bytes: the header checks must reject malformed and
   * truncated images without reading past the input. */
  (void)c2_pe_export_lookup(data, size, 0, 1, forward, NULL);
  (void)c2_pe_export_lookup(data, size, 0xb2f5, 0, forward, NULL);
  return 0;
}

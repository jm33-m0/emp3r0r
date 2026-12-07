#include "pe_export.h"

#include "test.h"

#include <stdint.h>
#include <string.h>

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

static void build(uint8_t *img, size_t cap) {
  memset(img, 0, cap);
  wr16(img, 0x5a4d);
  wr32(img + 0x3c, 0x40);
  wr32(img + 0x40, 0x00004550);
  size_t opt = 0x58;
  wr16(img + opt, 0x20b);
  wr32(img + opt + 56, (uint32_t)cap);
  wr32(img + opt + 112, 0x200);
  wr32(img + opt + 116, 0x100);

  wr32(img + 0x200 + 16, 1); /* Base */
  wr32(img + 0x200 + 20, 2); /* NumberOfFunctions */
  wr32(img + 0x200 + 24, 1); /* NumberOfNames */
  wr32(img + 0x200 + 28, 0x240);
  wr32(img + 0x200 + 32, 0x280);
  wr32(img + 0x200 + 36, 0x2c0);
  wr32(img + 0x240, 0x300);
  wr32(img + 0x244, 0x228); /* forwarded export inside the export directory */
  wr32(img + 0x280, 0x380);
  wr16(img + 0x2c0, 0);
  memcpy(img + 0x300, "payload", 8);
  memcpy(img + 0x380, "wanted", 7);
  memcpy(img + 0x200 + 40, "kernel32.Sleep\0", 16);
}

static unsigned forwards;
static void *forward(void *ctx, const char *module, const char *symbol,
                     unsigned ordinal) {
  (void)ctx;
  forwards++;
  CHECK(strcmp(module, "kernel32") == 0);
  CHECK(symbol != NULL && strcmp(symbol, "Sleep") == 0);
  CHECK(ordinal == 0);
  return (void *)0x1234;
}

int main(void) {
  uint8_t img[2048];
  build(img, sizeof(img));
  forwards = 0;

  CHECK(c2_pe_image_size(img) == sizeof(img));
  uint32_t hash = c2_pe_hash_ascii("wanted");
  CHECK(c2_pe_export_lookup(img, sizeof(img), hash, 0, forward, NULL) ==
        (void *)(img + 0x300));
  CHECK(forwards == 0);
  CHECK(c2_pe_export_lookup(img, sizeof(img), 0, 2, forward, NULL) ==
        (void *)0x1234);
  CHECK(forwards == 1);

  /* A malformed export directory must be rejected before any array read. */
  wr32(img + 0x200 + 20, 0x40000000);
  wr32(img + 0x200 + 28, 0x240);
  CHECK(c2_pe_export_lookup(img, sizeof(img), 0, 1, forward, NULL) == NULL);
  CHECK(c2_pe_export_lookup(img, sizeof(img) - 1, 0, 1, forward, NULL) == NULL);
  wr32(img + 0x200 + 20, 2);
  wr32(img + 0x200 + 32, 0x7fffffff);
  CHECK(c2_pe_export_lookup(img, sizeof(img), hash, 0, forward, NULL) == NULL);

  /* A forwarder string whose module part starts with NUL must not be handed to
   * the callback as an empty module name. */
  build(img, sizeof(img));
  memcpy(img + 0x200 + 40, "\0bad.Sleep", 10);
  forwards = 0;
  CHECK(c2_pe_export_lookup(img, sizeof(img), 0, 2, forward, NULL) == NULL);
  CHECK(forwards == 0);
  TEST_DONE();
}

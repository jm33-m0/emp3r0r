#include "pico_container.h"

#include "fuzz_common.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static uintptr_t fake_load_library(const char *name, void *ctx) {
  (void)name;
  (void)ctx;
  return 0x1000;
}

static uintptr_t fake_get_proc(uintptr_t module, const char *name, void *ctx) {
  (void)module;
  (void)name;
  (void)ctx;
  return 0x2000;
}

/* The PICO directive stream is fully attacker-controlled. Parse it, then apply
 * valid small containers into real buffers with import stubs so every bounds
 * check and pointer relocation is exercised under ASan/UBSan. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  pico_header hdr;
  if (!pico_container_parse(data, size, &hdr))
    return 0;
  if (!pico_container_looks_like(data, size))
    c2_fuzz_fail("parsed PICO header not recognized");

  size_t code_len = (size_t)hdr.code_length;
  size_t data_len = hdr.data_length > 0 ? (size_t)hdr.data_length : 1;
  /* Keep the mutational runner fast; the 128 MiB production cap is tested by
   * parser-only inputs without allocating them. */
  if (code_len > (1u << 20) || data_len > (1u << 20))
    return 0;
  if (code_len > SIZE_MAX - data_len)
    return 0;

  uint8_t *image = (uint8_t *)calloc(1, code_len + data_len);
  if (image == NULL)
    c2_fuzz_fail("pico allocation failed");

  uint8_t *code = image;
  uint8_t *mem = image + code_len;
  pico_import_ops ops = {fake_load_library, fake_get_proc, 0x3000, 0x4000,
                         NULL};
  (void)pico_container_apply(data, size, code, code_len, mem, data_len, &ops);
  free(image);
  return 0;
}

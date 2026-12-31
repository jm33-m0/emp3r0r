/*
 * ASan+UBSan fuzzer for pe_identity_apply() on arbitrary mutated bytes.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

#include "fuzz_common.h"
#include "pe_identity.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 128u * 1024u) {
    return 0;
  }
  char path[128];
  snprintf(path, sizeof(path), "/tmp/fuzz_pe_id_%d.bin", (int)getpid());
  FILE *f = fopen(path, "wb");
  if (f == NULL) {
    return 0;
  }
  if (size > 0) {
    (void)fwrite(data, 1, size, f);
  }
  fclose(f);

  (void)pe_identity_apply(path);
  unlink(path);
  return 0;
}

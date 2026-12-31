/*
 * ASan+UBSan fuzzer for loader_windows/overlay_parse.h (OVL1/OVL2 trailer
 * parsing + in-place base64 decoding).
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "fuzz_common.h"
#include "overlay_parse.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  uint64_t off = 0, elen = 0;
  for (int idx = -1; idx <= 2; idx++) {
    if (ovl_parse_trailer(data, size, idx, &off, &elen) == 0) {
      if (off > (uint64_t)size || elen > (uint64_t)size - off) {
        c2_fuzz_fail("ovl_parse_trailer returned out-of-bounds range");
      }
      unsigned char *tmp = (unsigned char *)malloc((size_t)elen);
      if (tmp != NULL) {
        memcpy(tmp, data + off, (size_t)elen);
        long n = ovl_b64_decode(tmp, (size_t)elen);
        if (n > (long)elen) {
          c2_fuzz_fail("ovl_b64_decode expanded beyond input buffer");
        }
        free(tmp);
      }
    }
  }
  return 0;
}

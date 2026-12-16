#include "coff_unique.h"

#include "fuzz_common.h"

#include <stdint.h>
#include <stdlib.h>

/* COFF objects are parsed from untrusted build inputs. The rewriter must reject
 * malformed headers, symbol records and string tables without reading or
 * writing out of bounds; ASan/UBSan enforce that on every mutation. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  unsigned char *out = NULL;
  size_t out_len = 0;
  if (coff_unique_rewrite(data, size, "fz", &out, &out_len) == 0) {
    if (out == NULL || out_len == 0)
      c2_fuzz_fail("coff_unique returned empty output");
    free(out);
  }
  return 0;
}

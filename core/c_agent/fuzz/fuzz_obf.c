#include "obf.h"

#include "fuzz_common.h"

#include <string.h>

/* Property: decoding an arbitrary blob never writes past the output buffer,
 * returns a bounded entry count, and every reported entry is NUL-terminated
 * inside the decoded buffer. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0 || size > 255)
    return 0;

  char out[256];
  const char *entries[16];
  size_t count = c2_obf_list(data, size, out, sizeof(out), entries, 16);
  if (count > 16)
    c2_fuzz_fail("entry count exceeded the caller's capacity");
  if (count > size)
    c2_fuzz_fail("entry count exceeds the blob length");
  for (size_t i = 0; i < count; i++) {
    if (entries[i] < out || entries[i] >= out + size + 1)
      c2_fuzz_fail("entry points outside the decoded buffer");
    if (memchr(entries[i], 0, (size_t)(out + size + 1 - entries[i])) == NULL)
      c2_fuzz_fail("entry is not NUL-terminated");
  }
  return 0;
}

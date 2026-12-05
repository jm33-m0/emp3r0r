#include "crt_format.h"

#include "fuzz_common.h"

#include <stdint.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;
  char fmt[257];
  size_t n = size < sizeof(fmt) - 1 ? size : sizeof(fmt) - 1;
  memcpy(fmt, data, n);
  fmt[n] = '\0';

  struct tm tm;
  memset(&tm, 0, sizeof(tm));
  tm.tm_year = (int)(data[0] % 300) - 100;
  tm.tm_mon = (int)((data[0] >> 2) % 12);
  tm.tm_mday = (int)((data[0] >> 4) % 32);
  tm.tm_hour = (int)(size > 1 ? data[1] % 24 : 0);
  tm.tm_min = (int)(size > 2 ? data[2] % 60 : 0);
  tm.tm_sec = (int)(size > 3 ? data[3] % 60 : 0);

  char out[256];
  size_t cap = (size > 4 ? data[4] : 0) % (sizeof(out) + 1);
  int offset = size > 5 ? (int)((int8_t)data[5]) * 60 : 0;
  size_t len = c2_crt_strftime(out, cap, fmt, &tm, offset);
  if (cap != 0 && len >= cap && out[cap - 1] != '\0')
    c2_fuzz_fail("strftime overflowed its capacity");
  if (cap != 0 && memchr(out, '\0', cap) == NULL)
    c2_fuzz_fail("strftime did not terminate");
  return 0;
}

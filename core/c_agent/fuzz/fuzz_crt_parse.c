#include "crt_format.h"

#include "fuzz_common.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;
  char text[4097];
  size_t n = size < sizeof(text) - 1 ? size : sizeof(text) - 1;
  memcpy(text, data, n);
  text[n] = '\0';

  static const int bases[] = {0, 2, 8, 10, 16, 36, 1, 37, -1};
  for (size_t i = 0; i < sizeof(bases) / sizeof(bases[0]); i++) {
    char *end = NULL;
    (void)c2_crt_strtoull(text, &end, bases[i]);
    if (end != NULL && (end < text || end > text + n))
      c2_fuzz_fail("strtoull end pointer escaped the input");
    end = NULL;
    (void)c2_crt_strtoll(text, &end, bases[i]);
    if (end != NULL && (end < text || end > text + n))
      c2_fuzz_fail("strtoll end pointer escaped the input");
  }

  /* A base taken directly from the input, including the invalid range. */
  int base = data[0] % 40;
  char *end = NULL;
  (void)c2_crt_strtoull(text, &end, base);
  (void)c2_crt_strtoll(text, &end, base);

  /* No digits must leave end at the start, as the C library does. */
  char *nodigit = NULL;
  (void)c2_crt_strtoull("xyz", &nodigit, 10);
  if (nodigit == NULL || *nodigit != 'x')
    c2_fuzz_fail("strtoull moved end without digits");
  nodigit = NULL;
  (void)c2_crt_strtoll("", &nodigit, 10);
  if (nodigit == NULL || *nodigit != '\0')
    c2_fuzz_fail("strtoll moved end on empty input");
  return 0;
}

#include "crt_format.h"

#include "fuzz_common.h"

#include <stdint.h>
#include <string.h>

static unsigned take(const uint8_t *data, size_t size, size_t *off) {
  if (*off >= size)
    return 0;
  return data[(*off)++];
}

static void append(char *out, size_t cap, size_t *len, const char *s) {
  while (*s != '\0' && *len + 1 < cap)
    out[(*len)++] = *s++;
  out[*len] = '\0';
}

static void append_char(char *out, size_t cap, size_t *len, char c) {
  if (*len + 1 < cap) {
    out[(*len)++] = c;
    out[*len] = '\0';
  }
}

/* Build a homogeneous conversion sequence so every va_arg has the exact type
 * the format expects. Modes: 0 signed, 1 unsigned, 2 string, 3 char. */
static size_t make_format(const uint8_t *data, size_t size, char *fmt,
                          size_t cap, unsigned mode) {
  size_t off = 1, len = 0;
  fmt[0] = '\0';
  unsigned count = take(data, size, &off) & 7;
  for (unsigned i = 0; i < count; i++) {
    append_char(fmt, cap, &len, ' ');
    unsigned flags = take(data, size, &off) & 7;
    append_char(fmt, cap, &len, '%');
    if (flags & 1)
      append_char(fmt, cap, &len, '-');
    if (flags & 2)
      append_char(fmt, cap, &len, '+');
    if (flags & 4)
      append_char(fmt, cap, &len, '#');
    unsigned width = take(data, size, &off) % 48;
    if (width != 0) {
      char digits[3];
      unsigned n = 0;
      do {
        digits[n++] = (char)('0' + width % 10);
        width /= 10;
      } while (width != 0);
      while (n > 0)
        append_char(fmt, cap, &len, digits[--n]);
    }
    unsigned precision = take(data, size, &off) % 24;
    if (precision != 0) {
      append_char(fmt, cap, &len, '.');
      char digits[3];
      unsigned n = 0;
      do {
        digits[n++] = (char)('0' + precision % 10);
        precision /= 10;
      } while (precision != 0);
      while (n > 0)
        append_char(fmt, cap, &len, digits[--n]);
    }
    if (mode == 0 || mode == 1)
      append(fmt, cap, &len, "ll");
    switch (mode) {
    case 0:
      append_char(fmt, cap, &len, (take(data, size, &off) & 1) ? 'd' : 'i');
      break;
    case 1:
      append_char(fmt, cap, &len, "uxXo"[take(data, size, &off) & 3]);
      break;
    case 2:
      append_char(fmt, cap, &len, 's');
      break;
    default:
      append_char(fmt, cap, &len, 'c');
      break;
    }
  }
  return len;
}

static int call_snprintf(char *out, size_t cap, const char *fmt,
                         unsigned mode) {
  static const char *strings[8] = {
      "",
      "a",
      "short",
      "a longer string used for width and precision",
      "0123456789",
      "wide-padding",
      "truncate-me",
      "last"};
  long long sv[8] = {0,       -1,       42, -9223372036854775807LL - 1,
                     1234567, -1234567, 7,  -7};
  unsigned long long uv[8] = {
      0, 1, 42, ~0ULL, 0x123456789abcdefULL, 7, 0x8000000000000000ULL, 99};
  int cv[8] = {0, 'A', '\n', 255, -1, 'z', '\t', 42};
  switch (mode) {
  case 0:
    return c2_crt_snprintf(out, cap, fmt, sv[0], sv[1], sv[2], sv[3], sv[4],
                           sv[5], sv[6], sv[7]);
  case 1:
    return c2_crt_snprintf(out, cap, fmt, uv[0], uv[1], uv[2], uv[3], uv[4],
                           uv[5], uv[6], uv[7]);
  case 2:
    return c2_crt_snprintf(out, cap, fmt, strings[0], strings[1], strings[2],
                           strings[3], strings[4], strings[5], strings[6],
                           strings[7]);
  default:
    return c2_crt_snprintf(out, cap, fmt, cv[0], cv[1], cv[2], cv[3], cv[4],
                           cv[5], cv[6], cv[7]);
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;
  unsigned mode = data[0] & 3;
  char fmt[512];
  size_t flen = make_format(data, size, fmt, sizeof(fmt), mode);
  if (flen == 0)
    return 0;

  char out[256];
  size_t cap = (size > 1 ? data[1] : 0) % (sizeof(out) + 1);
  int n = call_snprintf(out, cap, fmt, mode);
  if (n < 0)
    c2_fuzz_fail("snprintf returned negative");
  if (cap != 0 && memchr(out, '\0', cap) == NULL)
    c2_fuzz_fail("snprintf did not terminate");

  /* A second call with a size one smaller exercises truncation at every
   * boundary, including cap == 0 and cap == 1. */
  size_t cap2 = cap == 0 ? 0 : cap - 1;
  (void)call_snprintf(out, cap2, fmt, mode);
  if (cap2 != 0 && memchr(out, '\0', cap2) == NULL)
    c2_fuzz_fail("truncated snprintf did not terminate");
  return 0;
}

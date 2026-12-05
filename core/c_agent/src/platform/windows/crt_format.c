/*
 * crt_format.c — freestanding formatted output and integer parsing.
 *
 * The agent links with -nostdlib, so this file carries the printf subset and
 * the strto* subset its dependencies use. It depends only on the compiler's
 * integer helpers, which lets the host fuzz targets run the same code.
 */

#include "crt_format.h"

#include <limits.h>
#include <stdint.h>

/* ------------------------------------------------------------------------- */
/* Output sink                                                                */
/* ------------------------------------------------------------------------- */

static size_t add_len(size_t len, size_t n) {
  return n > SIZE_MAX - len ? SIZE_MAX : len + n;
}

void c2_fmt_putc(c2_fmt_out *o, char c) {
  if (o->out != NULL && o->cap != 0 && o->len < o->cap - 1)
    o->out[o->len] = c;
  o->len = add_len(o->len, 1);
}

static void out_repeat(c2_fmt_out *o, char c, int n) {
  if (n <= 0)
    return;
  size_t count = (size_t)n;
  if (o->out != NULL && o->cap != 0) {
    size_t used = o->len < o->cap - 1 ? o->len : o->cap - 1;
    size_t room = o->cap - 1 - used;
    size_t fill = count < room ? count : room;
    for (size_t i = 0; i < fill; i++)
      o->out[used + i] = c;
  }
  o->len = add_len(o->len, count);
}

void c2_fmt_puts(c2_fmt_out *o, const char *s, int precision) {
  if (s == NULL)
    s = "(null)";
  size_t n = 0;
  while (s[n] != '\0' && (precision < 0 || n < (size_t)precision))
    n++;
  for (size_t i = 0; i < n; i++)
    c2_fmt_putc(o, s[i]);
}

void c2_fmt_finish(c2_fmt_out *o) {
  if (o->cap != 0 && o->out != NULL) {
    size_t n = o->len < o->cap - 1 ? o->len : o->cap - 1;
    o->out[n] = '\0';
  }
}

/* ------------------------------------------------------------------------- */
/* Integer parsing                                                            */
/* ------------------------------------------------------------------------- */

static int ascii_space(unsigned char c) {
  return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' ||
         c == '\v';
}

static int digit_value(unsigned char c) {
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'z')
    return c - 'a' + 10;
  if (c >= 'A' && c <= 'Z')
    return c - 'A' + 10;
  return 99;
}

static unsigned long long parse_digits(const char *s, char **end, int base,
                                       int *negative) {
  const char *p = s;
  while (ascii_space((unsigned char)*p))
    p++;
  if (*p == '+' || *p == '-') {
    if (negative != NULL)
      *negative = *p == '-';
    p++;
  }
  if (base == 0) {
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
      base = 16;
      p += 2;
    } else if (p[0] == '0') {
      base = 8;
      p++;
    } else {
      base = 10;
    }
  } else if (base == 16 && p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
    p += 2;
  }

  unsigned long long value = 0;
  int any = 0;
  if (base >= 2 && base <= 36) {
    for (;; p++) {
      int digit = digit_value((unsigned char)*p);
      if (digit >= base)
        break;
      if (value > (ULLONG_MAX - (unsigned)digit) / (unsigned)base)
        value = ULLONG_MAX;
      else
        value = value * (unsigned)base + (unsigned)digit;
      any = 1;
    }
  }
  if (end != NULL)
    *end = (char *)(any ? p : s);
  return value;
}

unsigned long long c2_crt_strtoull(const char *s, char **end, int base) {
  if (s == NULL) {
    if (end != NULL)
      *end = NULL;
    return 0;
  }
  int negative = 0;
  unsigned long long value = parse_digits(s, end, base, &negative);
  return negative ? (unsigned long long)(0 - value) : value;
}

long long c2_crt_strtoll(const char *s, char **end, int base) {
  if (s == NULL) {
    if (end != NULL)
      *end = NULL;
    return 0;
  }
  int negative = 0;
  unsigned long long value = parse_digits(s, end, base, &negative);
  if (negative) {
    if (value > (unsigned long long)LLONG_MAX + 1)
      return LLONG_MIN;
    if (value == (unsigned long long)LLONG_MAX + 1)
      return LLONG_MIN;
    return -(long long)value;
  }
  if (value > (unsigned long long)LLONG_MAX)
    return LLONG_MAX;
  return (long long)value;
}

/* ------------------------------------------------------------------------- */
/* Formatted output                                                           */
/* ------------------------------------------------------------------------- */

static void out_unsigned(c2_fmt_out *o, unsigned long long v, unsigned base,
                         int upper, int width, int zero, int precision) {
  char tmp[72];
  int n = 0;
  if (v == 0 && precision != 0)
    tmp[n++] = '0';
  while (v != 0) {
    unsigned d = (unsigned)(v % base);
    tmp[n++] = (char)(d < 10 ? '0' + d : (upper ? 'A' : 'a') + d - 10);
    v /= base;
  }
  if (precision > n)
    out_repeat(o, '0', precision - n);
  if (width > n) {
    int pad = width - n;
    if (zero && precision < 0)
      out_repeat(o, '0', pad);
    else
      out_repeat(o, ' ', pad);
  }
  while (n > 0)
    c2_fmt_putc(o, tmp[--n]);
}

static int parse_number(const char **p, int *out) {
  int value = 0;
  while (**p >= '0' && **p <= '9') {
    int d = **p - '0';
    if (value > (INT_MAX - d) / 10)
      value = INT_MAX;
    else
      value = value * 10 + d;
    (*p)++;
  }
  *out = value;
  return 0;
}

static int vformat(c2_fmt_out *o, const char *fmt, va_list ap) {
  for (const char *p = fmt; *p != '\0'; p++) {
    if (*p != '%') {
      c2_fmt_putc(o, *p);
      continue;
    }
    p++;
    if (*p == '\0') {
      c2_fmt_putc(o, '%');
      break;
    }
    int left = 0, zero = 0, plus = 0, space = 0, hash = 0;
    for (;; p++) {
      if (*p == '-')
        left = 1;
      else if (*p == '0')
        zero = 1;
      else if (*p == '+')
        plus = 1;
      else if (*p == ' ')
        space = 1;
      else if (*p == '#')
        hash = 1;
      else
        break;
    }
    int width = 0;
    parse_number(&p, &width);
    int precision = -1;
    if (*p == '.') {
      p++;
      parse_number(&p, &precision);
    }
    int length = 0;
    if (*p == 'l' && p[1] == 'l') {
      length = 2;
      p += 2;
    } else if (*p == 'l') {
      length = 1;
      p++;
    } else if (*p == 'z') {
      length = 3;
      p++;
    } else if (*p == 'h' && p[1] == 'h') {
      length = 4;
      p += 2;
    } else if (*p == 'h') {
      length = 5;
      p++;
    }
    char spec = *p;
    if (left)
      zero = 0;
    if (spec == '%') {
      c2_fmt_putc(o, '%');
    } else if (spec == 's') {
      const char *s = va_arg(ap, const char *);
      size_t n = 0;
      if (s != NULL)
        while (s[n] != '\0' && (precision < 0 || n < (size_t)precision))
          n++;
      int pad = width > (int)n ? width - (int)n : 0;
      if (!left)
        out_repeat(o, ' ', pad);
      c2_fmt_puts(o, s, precision);
      if (left)
        out_repeat(o, ' ', pad);
    } else if (spec == 'c') {
      int c = va_arg(ap, int);
      int pad = width > 1 ? width - 1 : 0;
      if (!left)
        out_repeat(o, ' ', pad);
      c2_fmt_putc(o, (char)c);
      if (left)
        out_repeat(o, ' ', pad);
    } else if (spec == 'd' || spec == 'i') {
      long long v;
      if (length == 2)
        v = va_arg(ap, long long);
      else if (length == 1)
        v = va_arg(ap, long);
      else if (length == 3)
        v = (long long)va_arg(ap, size_t);
      else
        v = va_arg(ap, int);
      unsigned long long uv =
          v < 0 ? (unsigned long long)(-(v + 1)) + 1 : (unsigned long long)v;
      int digits = 1;
      for (unsigned long long t = uv; t >= 10; t /= 10)
        digits++;
      int sign = v < 0 ? '-' : (plus ? '+' : (space ? ' ' : 0));
      int total = digits + (sign != 0);
      int pad = width > total ? width - total : 0;
      if (!left && !zero)
        out_repeat(o, ' ', pad);
      if (sign != 0)
        c2_fmt_putc(o, (char)sign);
      if (!left && zero)
        out_repeat(o, '0', pad);
      out_unsigned(o, uv, 10, 0, 0, 0, precision);
      if (left)
        out_repeat(o, ' ', pad);
    } else if (spec == 'u' || spec == 'x' || spec == 'X' || spec == 'o') {
      unsigned long long v;
      if (length == 2)
        v = va_arg(ap, unsigned long long);
      else if (length == 1)
        v = va_arg(ap, unsigned long);
      else if (length == 3)
        v = va_arg(ap, size_t);
      else
        v = va_arg(ap, unsigned int);
      unsigned base = spec == 'o' ? 8 : (spec == 'u' ? 10 : 16);
      int digits = 0;
      for (unsigned long long t = v; t != 0; t /= base)
        digits++;
      if (digits == 0)
        digits = 1;
      int prefix = (hash && spec == 'x' && v != 0) ? 2 : 0;
      int total = digits + prefix;
      int pad = width > total ? width - total : 0;
      if (!left && !zero)
        out_repeat(o, ' ', pad);
      if (prefix)
        c2_fmt_puts(o, spec == 'X' ? "0X" : "0x", -1);
      if (!left && zero)
        out_repeat(o, '0', pad);
      out_unsigned(o, v, base, spec == 'X', 0, 0, precision);
      if (left)
        out_repeat(o, ' ', pad);
    } else if (spec == 'p') {
      void *ptr = va_arg(ap, void *);
      c2_fmt_puts(o, "0x", -1);
      out_unsigned(o, (uintptr_t)ptr, 16, 0, 0, 0, -1);
    } else {
      c2_fmt_putc(o, '%');
      c2_fmt_putc(o, spec);
    }
  }
  c2_fmt_finish(o);
  return o->len > INT_MAX ? INT_MAX : (int)o->len;
}

int c2_crt_vsnprintf(char *out, size_t cap, const char *fmt, va_list ap) {
  c2_fmt_out o = {out, cap, 0};
  return vformat(&o, fmt, ap);
}

int c2_crt_snprintf(char *out, size_t cap, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  int n = c2_crt_vsnprintf(out, cap, fmt, ap);
  va_end(ap);
  return n;
}

/* ------------------------------------------------------------------------- */
/* strftime subset                                                            */
/* ------------------------------------------------------------------------- */

size_t c2_crt_strftime(char *out, size_t cap, const char *fmt,
                       const struct tm *tm, int offset) {
  if (out == NULL || cap == 0 || fmt == NULL || tm == NULL)
    return 0;
  c2_fmt_out o = {out, cap, 0};
  for (const char *p = fmt; *p != '\0'; p++) {
    if (*p != '%') {
      c2_fmt_putc(&o, *p);
      continue;
    }
    p++;
    if (*p == '\0') {
      c2_fmt_putc(&o, '%');
      break;
    }
    char buf[16];
    switch (*p) {
    case 'Y':
      c2_crt_snprintf(buf, sizeof(buf), "%04d", tm->tm_year + 1900);
      c2_fmt_puts(&o, buf, -1);
      break;
    case 'm':
      c2_crt_snprintf(buf, sizeof(buf), "%02d", tm->tm_mon + 1);
      c2_fmt_puts(&o, buf, -1);
      break;
    case 'd':
      c2_crt_snprintf(buf, sizeof(buf), "%02d", tm->tm_mday);
      c2_fmt_puts(&o, buf, -1);
      break;
    case 'H':
      c2_crt_snprintf(buf, sizeof(buf), "%02d", tm->tm_hour);
      c2_fmt_puts(&o, buf, -1);
      break;
    case 'M':
      c2_crt_snprintf(buf, sizeof(buf), "%02d", tm->tm_min);
      c2_fmt_puts(&o, buf, -1);
      break;
    case 'S':
      c2_crt_snprintf(buf, sizeof(buf), "%02d", tm->tm_sec);
      c2_fmt_puts(&o, buf, -1);
      break;
    case 'z': {
      unsigned abs_off =
          offset < 0 ? (unsigned)(-(long long)offset) : (unsigned)offset;
      c2_crt_snprintf(buf, sizeof(buf), "%c%02d%02d", offset < 0 ? '-' : '+',
                      (int)(abs_off / 3600), (int)((abs_off % 3600) / 60));
      c2_fmt_puts(&o, buf, -1);
      break;
    }
    case 'Z':
      c2_fmt_puts(&o, "UTC", -1);
      break;
    case '%':
      c2_fmt_putc(&o, '%');
      break;
    default:
      c2_fmt_putc(&o, '%');
      c2_fmt_putc(&o, *p);
      break;
    }
  }
  c2_fmt_finish(&o);
  return o.len;
}

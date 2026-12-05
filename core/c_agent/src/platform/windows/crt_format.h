#ifndef C2_CRT_FORMAT_H
#define C2_CRT_FORMAT_H

#include <stdarg.h>
#include <stddef.h>
#include <time.h>

/*
 * freestanding formatted output and integer parsing used by the Windows CRT.
 * Kept free of Win32 dependencies so the host fuzz targets exercise exactly the
 * code the agent ships.
 */

typedef struct {
  char *out;
  size_t cap;
  size_t len;
} c2_fmt_out;

void c2_fmt_putc(c2_fmt_out *o, char c);
void c2_fmt_puts(c2_fmt_out *o, const char *s, int precision);
void c2_fmt_finish(c2_fmt_out *o);

int c2_crt_vsnprintf(char *out, size_t cap, const char *fmt, va_list ap);
int c2_crt_snprintf(char *out, size_t cap, const char *fmt, ...);

unsigned long long c2_crt_strtoull(const char *s, char **end, int base);
long long c2_crt_strtoll(const char *s, char **end, int base);

/* strftime with an explicit UTC offset so the host test does not need a
 * timezone database. offset is seconds east of UTC. */
size_t c2_crt_strftime(char *out, size_t cap, const char *fmt,
                       const struct tm *tm, int offset);

#endif

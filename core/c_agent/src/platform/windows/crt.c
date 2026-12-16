/*
 * crt.c — the small C runtime the Windows agent links against.
 *
 * Heap, file and timing primitives come from api.c. The libc surface used by
 * the protocol, compression, crypto and platform sources is implemented here.
 */

#define WIN32_LEAN_AND_MEAN

#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <windows.h>

#include "api.h"
#include "api_hash.h"
#include "crt_format.h"
#include "ndll.h"

#ifndef HEAP_ZERO_MEMORY
#define HEAP_ZERO_MEMORY 0x00000008
#endif

/* ------------------------------------------------------------------------- */
/* Heap                                                                       */
/* ------------------------------------------------------------------------- */

typedef void *(__attribute__((stdcall)) * rtl_alloc_fn)(HANDLE, ULONG, SIZE_T);
typedef unsigned char(__attribute__((stdcall)) * rtl_free_fn)(HANDLE, ULONG,
                                                              void *);
typedef void *(__attribute__((stdcall)) * rtl_realloc_fn)(HANDLE, ULONG, void *,
                                                          SIZE_T);

static rtl_alloc_fn g_rtl_alloc;
static rtl_free_fn g_rtl_free;
static rtl_realloc_fn g_rtl_realloc;
static HANDLE g_process_heap;
static atomic_flag g_heap_lock = ATOMIC_FLAG_INIT;
static atomic_int g_heap_ready;

static void crt_heap_init(void) {
  if (atomic_load_explicit(&g_heap_ready, memory_order_acquire))
    return;
  while (atomic_flag_test_and_set_explicit(&g_heap_lock, memory_order_acquire))
    ;
  if (atomic_load_explicit(&g_heap_ready, memory_order_relaxed)) {
    atomic_flag_clear_explicit(&g_heap_lock, memory_order_release);
    return;
  }

  void *ntdll = c2_win_module_find_hash(C2_HASH_MOD_NTDLL);
  if (ntdll != NULL) {
    g_rtl_alloc = (rtl_alloc_fn)c2_win_module_symbol_hash(
        ntdll, C2_HASH_RTLALLOCATEHEAP, 0);
    g_rtl_free =
        (rtl_free_fn)c2_win_module_symbol_hash(ntdll, C2_HASH_RTLFREEHEAP, 0);
    g_rtl_realloc = (rtl_realloc_fn)c2_win_module_symbol_hash(
        ntdll, C2_HASH_RTLREALLOCATEHEAP, 0);
    g_process_heap = c2_win_process_heap();
    if (g_rtl_alloc != NULL && g_rtl_free != NULL && g_process_heap != NULL)
      atomic_store_explicit(&g_heap_ready, 1, memory_order_release);
  }
  atomic_flag_clear_explicit(&g_heap_lock, memory_order_release);
}

void *malloc(size_t size) {
  crt_heap_init();
  if (g_rtl_alloc == NULL || g_process_heap == NULL)
    return NULL;
  if (size == 0)
    size = 1;
  return g_rtl_alloc(g_process_heap, 0, size);
}

void free(void *ptr) {
  if (ptr == NULL)
    return;
  crt_heap_init();
  if (g_rtl_free != NULL && g_process_heap != NULL)
    (void)g_rtl_free(g_process_heap, 0, ptr);
}

void *calloc(size_t count, size_t size) {
  if (count != 0 && size > SIZE_MAX / count)
    return NULL;
  crt_heap_init();
  if (g_rtl_alloc == NULL || g_process_heap == NULL)
    return NULL;
  size_t total = count * size;
  if (total == 0)
    total = 1;
  return g_rtl_alloc(g_process_heap, HEAP_ZERO_MEMORY, total);
}

void *realloc(void *ptr, size_t size) {
  crt_heap_init();
  if (g_rtl_alloc == NULL || g_process_heap == NULL)
    return NULL;
  if (ptr == NULL)
    return g_rtl_alloc(g_process_heap, 0, size == 0 ? 1 : size);
  if (size == 0) {
    (void)g_rtl_free(g_process_heap, 0, ptr);
    return NULL;
  }
  if (g_rtl_realloc == NULL)
    return NULL;
  return g_rtl_realloc(g_process_heap, 0, ptr, size);
}

/* ------------------------------------------------------------------------- */
/* String and memory primitives                                               */
/* ------------------------------------------------------------------------- */

void *memcpy(void *dst, const void *src, size_t n) {
  unsigned char *d = (unsigned char *)dst;
  const unsigned char *s = (const unsigned char *)src;
  while (n--)
    *d++ = *s++;
  return dst;
}

void *memmove(void *dst, const void *src, size_t n) {
  unsigned char *d = (unsigned char *)dst;
  const unsigned char *s = (const unsigned char *)src;
  if (d < s) {
    while (n--)
      *d++ = *s++;
  } else {
    d += n;
    s += n;
    while (n--)
      *--d = *--s;
  }
  return dst;
}

void *memset(void *dst, int value, size_t n) {
  unsigned char *d = (unsigned char *)dst;
  while (n--)
    *d++ = (unsigned char)value;
  return dst;
}

int memcmp(const void *a, const void *b, size_t n) {
  const unsigned char *x = (const unsigned char *)a;
  const unsigned char *y = (const unsigned char *)b;
  while (n--) {
    if (*x != *y)
      return (int)*x - (int)*y;
    x++;
    y++;
  }
  return 0;
}

void *memchr(const void *s, int c, size_t n) {
  const unsigned char *p = (const unsigned char *)s;
  while (n--) {
    if (*p == (unsigned char)c)
      return (void *)p;
    p++;
  }
  return NULL;
}

size_t strlen(const char *s) {
  const char *p = s;
  while (*p)
    p++;
  return (size_t)(p - s);
}

int strcmp(const char *a, const char *b) {
  while (*a && *a == *b) {
    a++;
    b++;
  }
  return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

int strncmp(const char *a, const char *b, size_t n) {
  while (n-- && *a && *a == *b) {
    a++;
    b++;
  }
  if (n == (size_t)-1)
    return 0;
  return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

char *strncpy(char *dst, const char *src, size_t n) {
  size_t i = 0;
  while (i < n && src[i] != '\0') {
    dst[i] = src[i];
    i++;
  }
  while (i < n) {
    dst[i] = '\0';
    i++;
  }
  return dst;
}

char *strchr(const char *s, int c) {
  for (;; s++) {
    if (*s == (char)c)
      return (char *)s;
    if (*s == '\0')
      return NULL;
  }
}

char *strrchr(const char *s, int c) {
  const char *last = NULL;
  for (;; s++) {
    if (*s == (char)c)
      last = s;
    if (*s == '\0')
      return (char *)last;
  }
}

char *strstr(const char *haystack, const char *needle) {
  if (*needle == '\0')
    return (char *)haystack;
  for (; *haystack; haystack++) {
    const char *a = haystack;
    const char *b = needle;
    while (*a && *b && *a == *b) {
      a++;
      b++;
    }
    if (*b == '\0')
      return (char *)haystack;
  }
  return NULL;
}

unsigned long long strtoull(const char *s, char **end, int base) {
  return c2_crt_strtoull(s, end, base);
}

unsigned long strtoul(const char *s, char **end, int base) {
  return (unsigned long)c2_crt_strtoull(s, end, base);
}

long long strtoll(const char *s, char **end, int base) {
  return c2_crt_strtoll(s, end, base);
}

long strtol(const char *s, char **end, int base) {
  return (long)c2_crt_strtoll(s, end, base);
}

/* ------------------------------------------------------------------------- */
/* Formatted output                                                           */
/* ------------------------------------------------------------------------- */

int vsnprintf(char *out, size_t cap, const char *fmt, va_list ap) {
  return c2_crt_vsnprintf(out, cap, fmt, ap);
}

int snprintf(char *out, size_t cap, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(out, cap, fmt, ap);
  va_end(ap);
  return n;
}

int __mingw_snprintf(char *out, size_t cap, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(out, cap, fmt, ap);
  va_end(ap);
  return n;
}

/* ------------------------------------------------------------------------- */
/* Files                                                                      */
/* ------------------------------------------------------------------------- */

typedef struct {
  HANDLE handle;
  int err;
} crt_file;

static crt_file *crt_file_ctx(FILE *f) {
  return f != NULL ? (crt_file *)f->_Placeholder : NULL;
}

static HANDLE crt_file_handle(FILE *f) {
  crt_file *ctx = crt_file_ctx(f);
  return ctx != NULL ? ctx->handle : INVALID_HANDLE_VALUE;
}

static void crt_file_set_err(FILE *f) {
  crt_file *ctx = crt_file_ctx(f);
  if (ctx != NULL)
    ctx->err = 1;
}

struct tm *localtime_r(const time_t *t, struct tm *out);
struct tm *gmtime_r(const time_t *t, struct tm *out);
int localtime_s(struct tm *out, const time_t *t);

FILE *fopen(const char *path, const char *mode) {
  if (path == NULL || mode == NULL)
    return NULL;
  DWORD access = GENERIC_READ;
  DWORD disposition = OPEN_EXISTING;
  int append = 0;
  if (strchr(mode, '+') != NULL)
    access |= GENERIC_WRITE;
  if (strchr(mode, 'w') != NULL) {
    access |= GENERIC_WRITE;
    disposition = CREATE_ALWAYS;
  } else if (strchr(mode, 'a') != NULL) {
    access |= GENERIC_WRITE;
    disposition = OPEN_ALWAYS;
    append = 1;
  }
  HANDLE h = CreateFileA(path, access, FILE_SHARE_READ, NULL, disposition,
                         FILE_ATTRIBUTE_NORMAL, NULL);
  if (h == INVALID_HANDLE_VALUE)
    return NULL;
  FILE *f = (FILE *)calloc(1, sizeof(*f));
  crt_file *ctx = (crt_file *)calloc(1, sizeof(*ctx));
  if (f == NULL || ctx == NULL) {
    free(f);
    free(ctx);
    CloseHandle(h);
    return NULL;
  }
  f->_Placeholder = ctx;
  ctx->handle = h;
  if (append) {
    LARGE_INTEGER zero = {0};
    (void)SetFilePointerEx(h, zero, NULL, FILE_END);
  }
  return f;
}

int fclose(FILE *f) {
  if (f == NULL)
    return -1;
  int rc = 0;
  HANDLE h = crt_file_handle(f);
  if (h != INVALID_HANDLE_VALUE && h != NULL)
    rc = CloseHandle(h) ? 0 : -1;
  free(crt_file_ctx(f));
  free(f);
  return rc;
}

size_t fread(void *ptr, size_t size, size_t count, FILE *f) {
  if (f == NULL || ptr == NULL || size == 0 || count == 0)
    return 0;
  size_t total = size * count;
  if (total / size != count) {
    crt_file_set_err(f);
    return 0;
  }
  size_t done = 0;
  while (done < total) {
    DWORD chunk =
        (DWORD)((total - done) > 0x7fffffffu ? 0x7fffffffu : (total - done));
    DWORD got = 0;
    if (!ReadFile(crt_file_handle(f), (unsigned char *)ptr + done, chunk, &got,
                  NULL)) {
      crt_file_set_err(f);
      break;
    }
    if (got == 0)
      break;
    done += got;
  }
  return done / size;
}

size_t fwrite(const void *ptr, size_t size, size_t count, FILE *f) {
  if (f == NULL || ptr == NULL || size == 0 || count == 0)
    return 0;
  size_t total = size * count;
  if (total / size != count) {
    crt_file_set_err(f);
    return 0;
  }
  size_t done = 0;
  while (done < total) {
    DWORD chunk =
        (DWORD)((total - done) > 0x7fffffffu ? 0x7fffffffu : (total - done));
    DWORD wrote = 0;
    if (!WriteFile(crt_file_handle(f), (const unsigned char *)ptr + done, chunk,
                   &wrote, NULL)) {
      crt_file_set_err(f);
      break;
    }
    if (wrote == 0)
      break;
    done += wrote;
  }
  return done / size;
}

int fseek(FILE *f, long offset, int origin) {
  if (f == NULL)
    return -1;
  LARGE_INTEGER distance;
  distance.QuadPart = offset;
  DWORD move = FILE_BEGIN;
  if (origin == SEEK_CUR)
    move = FILE_CURRENT;
  else if (origin == SEEK_END)
    move = FILE_END;
  if (!SetFilePointerEx(crt_file_handle(f), distance, NULL, move)) {
    crt_file_set_err(f);
    return -1;
  }
  return 0;
}

long ftell(FILE *f) {
  if (f == NULL)
    return -1;
  LARGE_INTEGER zero = {0};
  LARGE_INTEGER out;
  if (!SetFilePointerEx(crt_file_handle(f), zero, &out, FILE_CURRENT))
    return -1;
  return (long)out.QuadPart;
}

int ferror(FILE *f) {
  crt_file *ctx = crt_file_ctx(f);
  return ctx != NULL ? ctx->err : 1;
}

int fflush(FILE *f) {
  (void)f;
  return 0;
}

FILE *freopen(const char *path, const char *mode, FILE *f) {
  if (f != NULL)
    (void)fclose(f);
  return fopen(path, mode);
}

int remove(const char *path) {
  if (path == NULL)
    return -1;
  return DeleteFileA(path) ? 0 : -1;
}

int rename(const char *from, const char *to) {
  if (from == NULL || to == NULL)
    return -1;
  return MoveFileExA(from, to, MOVEFILE_REPLACE_EXISTING) ? 0 : -1;
}

int fgetc(FILE *f) {
  if (f == NULL)
    return EOF;
  unsigned char c;
  DWORD got = 0;
  if (!ReadFile(crt_file_handle(f), &c, 1, &got, NULL) || got == 0)
    return EOF;
  return c;
}

int fputc(int c, FILE *f) {
  if (f == NULL)
    return EOF;
  unsigned char ch = (unsigned char)c;
  DWORD wrote = 0;
  if (!WriteFile(crt_file_handle(f), &ch, 1, &wrote, NULL) || wrote != 1)
    return EOF;
  return ch;
}

char *fgets(char *s, int n, FILE *f) {
  if (s == NULL || n <= 0 || f == NULL)
    return NULL;
  int i = 0;
  while (i + 1 < n) {
    int c = fgetc(f);
    if (c == EOF)
      break;
    s[i++] = (char)c;
    if (c == '\n')
      break;
  }
  if (i == 0)
    return NULL;
  s[i] = '\0';
  return s;
}

/* ------------------------------------------------------------------------- */
/* Time                                                                       */
/* ------------------------------------------------------------------------- */

static int64_t crt_unix_seconds(void) {
  FILETIME ft;
  GetSystemTimeAsFileTime(&ft);
  uint64_t t = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
  if (t < 116444736000000000ull)
    return 0;
  return (int64_t)((t - 116444736000000000ull) / 10000000ull);
}

static void civil_from_days(int64_t z, int *year, int *month, int *day) {
  z += 719468;
  const int64_t era = (z >= 0 ? z : z - 146096) / 146097;
  const unsigned doe = (unsigned)(z - era * 146097);
  const unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
  const int y = (int)yoe + (int)era * 400;
  const unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  const unsigned mp = (5 * doy + 2) / 153;
  const unsigned d = doy - (153 * mp + 2) / 5 + 1;
  const unsigned m = mp < 10 ? mp + 3 : mp - 9;
  *year = y + (m <= 2);
  *month = (int)m;
  *day = (int)d;
}

static int64_t days_from_civil(int y, int m, int d) {
  y -= m <= 2;
  const int64_t era = (y >= 0 ? y : y - 399) / 400;
  const unsigned yoe = (unsigned)(y - era * 400);
  const unsigned doy =
      (unsigned)((153 * (m > 2 ? m - 3 : m + 9) + 2) / 5 + d - 1);
  const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  return era * 146097 + (int64_t)doe - 719468;
}

static int local_offset_seconds(void) {
  TIME_ZONE_INFORMATION tz;
  DWORD rc = GetTimeZoneInformation(&tz);
  if (rc == TIME_ZONE_ID_INVALID)
    return 0;
  long bias = tz.Bias;
  if (rc == TIME_ZONE_ID_DAYLIGHT)
    bias += tz.DaylightBias;
  return (int)(-bias * 60);
}

static struct tm *tm_from_unix(int64_t seconds, struct tm *out) {
  if (out == NULL)
    return NULL;
  memset(out, 0, sizeof(*out));
  int64_t days = seconds / 86400;
  int64_t rem = seconds % 86400;
  if (rem < 0) {
    rem += 86400;
    days--;
  }
  int year, month, day;
  civil_from_days(days, &year, &month, &day);
  out->tm_year = year - 1900;
  out->tm_mon = month - 1;
  out->tm_mday = day;
  out->tm_hour = (int)(rem / 3600);
  out->tm_min = (int)((rem % 3600) / 60);
  out->tm_sec = (int)(rem % 60);
  out->tm_wday = (int)((days + 4) % 7);
  if (out->tm_wday < 0)
    out->tm_wday += 7;
  out->tm_yday = (int)(days - days_from_civil(year, 1, 1));
  out->tm_isdst = 0;
  return out;
}

time_t time(time_t *out) {
  int64_t v = crt_unix_seconds();
  if (out != NULL)
    *out = (time_t)v;
  return (time_t)v;
}

struct tm *localtime(const time_t *t) {
  static struct tm tm;
  return localtime_r(t, &tm);
}

struct tm *localtime_r(const time_t *t, struct tm *out) {
  if (t == NULL)
    return NULL;
  return tm_from_unix((int64_t)*t + local_offset_seconds(), out);
}

struct tm *gmtime(const time_t *t) {
  static struct tm tm;
  return gmtime_r(t, &tm);
}

struct tm *gmtime_r(const time_t *t, struct tm *out) {
  if (t == NULL)
    return NULL;
  return tm_from_unix((int64_t)*t, out);
}

int localtime_s(struct tm *out, const time_t *t) {
  return localtime_r(t, out) != NULL ? 0 : 1;
}

time_t mktime(struct tm *tm) {
  if (tm == NULL)
    return (time_t)-1;
  int64_t days =
      days_from_civil(tm->tm_year + 1900, tm->tm_mon + 1, tm->tm_mday);
  int64_t secs =
      days * 86400 + tm->tm_hour * 3600 + tm->tm_min * 60 + tm->tm_sec;
  return (time_t)(secs - local_offset_seconds());
}

size_t strftime(char *out, size_t cap, const char *fmt, const struct tm *tm) {
  return c2_crt_strftime(out, cap, fmt, tm, local_offset_seconds());
}

/* ------------------------------------------------------------------------- */
/* Additional libc surface used by mbedTLS and compiler helpers               */
/* ------------------------------------------------------------------------- */

size_t strnlen(const char *s, size_t maxlen) {
  size_t n = 0;
  while (n < maxlen && s[n] != '\0')
    n++;
  return n;
}

int clock_gettime64(clockid_t clock_id, struct _timespec64 *tp) {
  (void)clock_id;
  if (tp == NULL)
    return -1;
  tp->tv_sec = (long long)crt_unix_seconds();
  tp->tv_nsec = 0;
  return 0;
}

int _gmtime64_s(struct tm *out, const long long *t) {
  if (out == NULL || t == NULL)
    return 1;
  if (tm_from_unix(*t, out) == NULL)
    return 1;
  return 0;
}

static unsigned long long crt_printf_options;

unsigned long long *__local_stdio_printf_options(void) {
  return &crt_printf_options;
}

int __stdio_common_vsnprintf_s(unsigned long long options, char *str,
                               size_t len, size_t count, const char *format,
                               _locale_t locale, va_list args) {
  (void)options;
  (void)locale;
  if (count < len)
    len = count;
  return vsnprintf(str, len, format, args);
}

static int crt_vprintf_sink(const char *format, va_list args) {
  char buf[2048];
  return vsnprintf(buf, sizeof(buf), format, args);
}

int printf(const char *format, ...) {
  va_list args;
  va_start(args, format);
  int n = crt_vprintf_sink(format, args);
  va_end(args);
  return n;
}

int __mingw_printf(const char *format, ...) {
  va_list args;
  va_start(args, format);
  int n = crt_vprintf_sink(format, args);
  va_end(args);
  return n;
}

int puts(const char *s) {
  (void)s;
  return 0;
}

int putchar(int c) {
  return c;
}

void setbuf(FILE *f, char *buf) {
  (void)f;
  (void)buf;
}

int setvbuf(FILE *f, char *buf, int mode, size_t size) {
  (void)f;
  (void)buf;
  (void)mode;
  (void)size;
  return 0;
}

static unsigned long crt_rand_state = 1;

void srand(unsigned int seed) {
  crt_rand_state = seed;
}

int rand(void) {
  crt_rand_state = crt_rand_state * 1103515245u + 12345u;
  return (int)((crt_rand_state >> 16) & 0x7fff);
}

#if defined(__SIZEOF_INT128__)
typedef unsigned __int128 crt_u128;

crt_u128 __udivti3(crt_u128 n, crt_u128 d) {
  if (d == 0)
    return 0;
  crt_u128 q = 0;
  crt_u128 r = 0;
  for (int i = 127; i >= 0; i--) {
    r = (r << 1) | ((n >> i) & 1);
    if (r >= d) {
      r -= d;
      q |= ((crt_u128)1 << i);
    }
  }
  return q;
}

crt_u128 __umodti3(crt_u128 n, crt_u128 d) {
  if (d == 0)
    return 0;
  crt_u128 r = 0;
  for (int i = 127; i >= 0; i--) {
    r = (r << 1) | ((n >> i) & 1);
    if (r >= d)
      r -= d;
  }
  return r;
}
#endif

#if !defined(__SIZEOF_INT128__)
unsigned long long __udivdi3(unsigned long long n, unsigned long long d) {
  if (d == 0)
    return 0;
  unsigned long long q = 0, r = 0;
  for (int i = 63; i >= 0; i--) {
    r = (r << 1) | ((n >> i) & 1);
    if (r >= d) {
      r -= d;
      q |= (1ULL << i);
    }
  }
  return q;
}

unsigned long long __umoddi3(unsigned long long n, unsigned long long d) {
  if (d == 0)
    return 0;
  unsigned long long r = 0;
  for (int i = 63; i >= 0; i--) {
    r = (r << 1) | ((n >> i) & 1);
    if (r >= d)
      r -= d;
  }
  return r;
}

long long __divdi3(long long n, long long d) {
  int neg = (n < 0) != (d < 0);
  unsigned long long un =
      n < 0 ? (unsigned long long)(-(n + 1)) + 1 : (unsigned long long)n;
  unsigned long long ud =
      d < 0 ? (unsigned long long)(-(d + 1)) + 1 : (unsigned long long)d;
  unsigned long long q = __udivdi3(un, ud);
  return neg ? -(long long)q : (long long)q;
}

long long __moddi3(long long n, long long d) {
  int neg = n < 0;
  unsigned long long un =
      n < 0 ? (unsigned long long)(-(n + 1)) + 1 : (unsigned long long)n;
  unsigned long long ud =
      d < 0 ? (unsigned long long)(-(d + 1)) + 1 : (unsigned long long)d;
  unsigned long long r = __umoddi3(un, ud);
  return neg ? -(long long)r : (long long)r;
}
#endif

#ifndef C2_AGENT_PICO
static BOOL WINAPI crt_write_file(HANDLE file, LPCVOID buffer, DWORD count,
                                  LPDWORD written, LPOVERLAPPED overlap) {
  return c2_wa.write_file(file, buffer, count, written, overlap);
}

static BOOL WINAPI crt_move_file(const char *from, const char *to,
                                 DWORD flags) {
  return c2_wa.move_file_ex_a(from, to, flags);
}

static void WINAPI crt_get_system_time(FILETIME *out) {
  c2_wa.get_system_time_as_file_time(out);
}

#ifdef _WIN64
__typeof__(&WriteFile) __imp_WriteFile = crt_write_file;
__typeof__(&MoveFileExA) __imp_MoveFileExA = crt_move_file;
__typeof__(&GetSystemTimeAsFileTime) __imp_GetSystemTimeAsFileTime =
    crt_get_system_time;
#else
__typeof__(&WriteFile) __imp__WriteFile = crt_write_file;
__typeof__(&MoveFileExA) __imp__MoveFileExA = crt_move_file;
__typeof__(&GetSystemTimeAsFileTime) __imp__GetSystemTimeAsFileTime =
    crt_get_system_time;
__asm__(".section .data\n"
        ".globl __imp__GetSystemTimeAsFileTime@4\n"
        "__imp__GetSystemTimeAsFileTime@4: .long _crt_get_system_time@4\n"
        ".globl __imp__MoveFileExA@12\n"
        "__imp__MoveFileExA@12: .long _crt_move_file@12\n");
#endif
#endif /* !C2_AGENT_PICO */

/* ------------------------------------------------------------------------- */
/* Compiler/runtime helpers                                                   */
/* ------------------------------------------------------------------------- */

int *crt_errno(void) {
  static int value;
  return &value;
}

void abort(void) {
  if (c2_wa.exit_process != NULL)
    c2_wa.exit_process(3);
  for (;;)
    ;
}

void exit(int status) {
  if (c2_wa.exit_process != NULL)
    c2_wa.exit_process((UINT)status);
  for (;;)
    ;
}

void __main(void) {
}

#if defined(_WIN64) && !defined(_M_ARM64) && !defined(__aarch64__)
__attribute__((naked)) void ___chkstk_ms(void) {
  __asm__("push %rcx\n"
          "push %rax\n"
          "cmp $0x1000, %rax\n"
          "lea 24(%rsp), %rcx\n"
          "jb 2f\n"
          "1:\n"
          "sub $0x1000, %rcx\n"
          "test %rcx, (%rcx)\n"
          "sub $0x1000, %rax\n"
          "cmp $0x1000, %rax\n"
          "ja 1b\n"
          "2:\n"
          "sub %rax, %rcx\n"
          "test %rcx, (%rcx)\n"
          "pop %rax\n"
          "pop %rcx\n"
          "ret\n");
}

__attribute__((naked)) void __chkstk(void) {
  __asm__("jmp ___chkstk_ms\n");
}

__attribute__((naked)) void _chkstk(void) {
  __asm__("jmp ___chkstk_ms\n");
}
#elif defined(_M_ARM64) || defined(__aarch64__)
void ___chkstk_ms(void) {
}
void __chkstk(void) {
}
void _chkstk(void) {
}
#else
__attribute__((naked)) void __chkstk_ms(void) {
  __asm__("push %ecx\n"
          "push %eax\n"
          "cmp $0x1000, %eax\n"
          "lea 12(%esp), %ecx\n"
          "jb 2f\n"
          "1:\n"
          "sub $0x1000, %ecx\n"
          "test %ecx, (%ecx)\n"
          "sub $0x1000, %eax\n"
          "cmp $0x1000, %eax\n"
          "ja 1b\n"
          "2:\n"
          "sub %eax, %ecx\n"
          "test %ecx, (%ecx)\n"
          "pop %eax\n"
          "pop %ecx\n"
          "ret\n");
}

__attribute__((naked)) void __chkstk(void) {
  __asm__("jmp ___chkstk_ms\n");
}

__attribute__((naked)) void _chkstk(void) {
  __asm__("jmp ___chkstk_ms\n");
}

#undef _alloca
__attribute__((naked)) void *_alloca(void) {
  __asm__("pop %edx\n"
          "push %edx\n"
          "call ___chkstk\n"
          "pop %edx\n"
          "add $3, %eax\n"
          "and $-4, %eax\n"
          "sub %eax, %esp\n"
          "mov %esp, %eax\n"
          "jmp *%edx\n");
}
#endif

/* DLL entry used by the shared-object build. */
BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved) {
  (void)instance;
  (void)reason;
  (void)reserved;
  return TRUE;
}

BOOL WINAPI DllMainCRTStartup(HINSTANCE instance, DWORD reason,
                              LPVOID reserved) {
  return DllMain(instance, reason, reserved);
}

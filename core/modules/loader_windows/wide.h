#ifndef STAGED_LOADER_WIDE_H
#define STAGED_LOADER_WIDE_H

#include <stddef.h>

static inline size_t wl_wcslen(const wchar_t *s) {
  size_t n = 0;
  if (s != NULL) {
    while (s[n] != L'\0')
      n++;
  }
  return n;
}

static inline int wl_wcscmp(const wchar_t *a, const wchar_t *b) {
  while (*a != L'\0' && *a == *b) {
    a++;
    b++;
  }
  return (int)(unsigned)*a - (int)(unsigned)*b;
}

static inline wchar_t *wl_wcscpy(wchar_t *dst, const wchar_t *src) {
  wchar_t *out = dst;
  while ((*dst++ = *src++) != L'\0')
    ;
  return out;
}

static inline const wchar_t *wl_wcsstr(const wchar_t *haystack,
                                       const wchar_t *needle) {
  if (*needle == L'\0')
    return haystack;
  for (; *haystack != L'\0'; haystack++) {
    const wchar_t *h = haystack;
    const wchar_t *n = needle;
    while (*h != L'\0' && *n != L'\0' && *h == *n) {
      h++;
      n++;
    }
    if (*n == L'\0')
      return haystack;
  }
  return NULL;
}

#endif

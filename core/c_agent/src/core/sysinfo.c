/*
 * sysinfo.c — platform-neutral storage and formatting for check-in facts.
 *
 * The OS backends differ in where host facts come from, but every string and
 * list is borrowed from one c2_sysinfo_store. This file owns that arena and the
 * transport label, so the backends contain only their native queries.
 */

#include "sysinfo.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

c2_str c2_sysinfo_put(c2_sysinfo_store *st, const char *s, size_t n) {
  if (st == NULL || st->buf_len >= sizeof(st->buf))
    return c2_str_of("", 0);
  size_t room = sizeof(st->buf) - st->buf_len;
  if (n > room)
    n = room;
  char *p = st->buf + st->buf_len;
  if (n != 0 && s != NULL)
    memcpy(p, s, n);
  st->buf_len += n;
  return c2_str_of(p, n);
}

c2_str c2_sysinfo_cstr(c2_sysinfo_store *st, const char *s) {
  return c2_sysinfo_put(st, s, s != NULL ? strlen(s) : 0);
}

c2_str c2_sysinfo_fmt(c2_sysinfo_store *st, const char *fmt, ...) {
  char tmp[512];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
  va_end(ap);
  if (n < 0)
    return c2_sysinfo_cstr(st, "");
  size_t len = (size_t)n;
  if (len >= sizeof(tmp))
    len = sizeof(tmp) - 1;
  return c2_sysinfo_put(st, tmp, len);
}

void c2_sysinfo_list_push(c2_sysinfo_store *st, const char *s) {
  if (st == NULL || st->items_len >= C2_SYSINFO_ITEMS_MAX)
    return;
  st->items[st->items_len++] = c2_sysinfo_cstr(st, s);
}

c2_str_list c2_sysinfo_list_since(c2_sysinfo_store *st, size_t start) {
  c2_str_list l = {0};
  if (st == NULL || start > st->items_len)
    return l;
  l.items = &st->items[start];
  l.count = st->items_len - start;
  l.cap = l.count;
  return l;
}

void c2_sysinfo_str_to_c(c2_str s, char *out, size_t cap) {
  if (out == NULL || cap == 0)
    return;
  size_t n = s.ptr != NULL ? s.len : 0;
  if (n >= cap)
    n = cap - 1;
  if (n != 0)
    memcpy(out, s.ptr, n);
  out[n] = '\0';
}

void c2_sysinfo_transport_label(const c2_agent_config *cfg, char *out,
                                size_t cap) {
  if (out == NULL || cap == 0)
    return;
  c2_str mode = cfg != NULL ? cfg->c2_channel_mode : c2_str_of(NULL, 0);
  const char *label = NULL;
  if (mode.ptr == NULL || mode.len == 0 ||
      (mode.len == strlen("http_poll") &&
       memcmp(mode.ptr, "http_poll", mode.len) == 0))
    label = "HTTP";
  else if (mode.len == strlen("h2conn") &&
           memcmp(mode.ptr, "h2conn", mode.len) == 0)
    label = "HTTP2";
  else if (mode.len == strlen("quic") &&
           memcmp(mode.ptr, "quic", mode.len) == 0)
    label = "QUIC";

  if (label != NULL) {
    snprintf(out, cap, "%s", label);
    return;
  }
  size_t n = mode.len < cap - 1 ? mode.len : cap - 1;
  memcpy(out, mode.ptr, n);
  out[n] = '\0';
}

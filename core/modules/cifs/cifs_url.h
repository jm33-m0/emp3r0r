/*
 * cifs_url.h — HTTP(S) URL parser shared by the cifs BOF and its host tests.
 */

#ifndef CIFS_URL_H
#define CIFS_URL_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct {
  int secure;
  char host[1025];
  uint16_t port;
  const char *path;
} cifs_http_url;

static int cifs_parse_http_url(const char *url, cifs_http_url *out, char *err,
                               int err_cap) {
  if (url == NULL || out == NULL) {
    if (err != NULL && err_cap > 0)
      snprintf(err, (size_t)err_cap, "not an http(s) URL");
    return -1;
  }
  int secure = 0;
  const char *p = NULL;
  if (strncmp(url, "http://", 7) == 0)
    p = url + 7;
  else if (strncmp(url, "https://", 8) == 0) {
    secure = 1;
    p = url + 8;
  } else {
    if (err != NULL && err_cap > 0)
      snprintf(err, (size_t)err_cap, "not an http(s) URL");
    return -1;
  }
  const char *slash = strchr(p, '/');
  const char *host_end = slash != NULL ? slash : p + strlen(p);
  const char *colon = NULL;
  for (const char *q = p; q < host_end; q++) {
    if (*q == ':') {
      colon = q;
      break;
    }
  }
  size_t host_len =
      colon != NULL ? (size_t)(colon - p) : (size_t)(host_end - p);
  if (host_len == 0 || host_len > sizeof(out->host) - 1) {
    if (err != NULL && err_cap > 0)
      snprintf(err, (size_t)err_cap, "invalid URL host");
    return -1;
  }
  memcpy(out->host, p, host_len);
  out->host[host_len] = '\0';
  uint16_t port = secure ? 443 : 80;
  if (colon != NULL) {
    const char *ps = colon + 1;
    size_t plen = (size_t)(host_end - ps);
    long parsed = 0;
    if (plen == 0 || plen > 5) {
      if (err != NULL && err_cap > 0)
        snprintf(err, (size_t)err_cap, "invalid URL port");
      return -1;
    }
    for (size_t i = 0; i < plen; i++) {
      if (ps[i] < '0' || ps[i] > '9') {
        if (err != NULL && err_cap > 0)
          snprintf(err, (size_t)err_cap, "invalid URL port");
        return -1;
      }
      parsed = parsed * 10 + (ps[i] - '0');
    }
    if (parsed < 1 || parsed > 65535) {
      if (err != NULL && err_cap > 0)
        snprintf(err, (size_t)err_cap, "invalid URL port");
      return -1;
    }
    port = (uint16_t)parsed;
  }
  out->secure = secure;
  out->port = port;
  out->path = slash != NULL ? slash : "/";
  return 0;
}

#endif /* CIFS_URL_H */

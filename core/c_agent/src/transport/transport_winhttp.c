/*
 * transport_winhttp.c — HTTP-poll transport over native Windows WinHTTP.
 *
 * WinHTTP owns the HTTP/1.1 exchange, TLS validation (the Windows certificate
 * store), redirects, and proxy selection. This keeps the Windows beacon free
 * of a runtime libcurl or libssl dependency. Select with TRANSPORT=winhttp.
 */

#define WIN32_LEAN_AND_MEAN

#include "http_poll.h"

#include <windows.h>
#include <winhttp.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define WINHTTP_TRACE(...)                                                     \
  do {                                                                         \
  } while (0)

static wchar_t *utf8_to_wide(const char *s) {
  if (s == NULL)
    return NULL;
  int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, NULL, 0);
  if (n <= 0)
    return NULL;
  wchar_t *out = (wchar_t *)calloc((size_t)n, sizeof(wchar_t));
  if (out == NULL)
    return NULL;
  if (MultiByteToWideChar(CP_UTF8, 0, s, -1, out, n) != n) {
    free(out);
    return NULL;
  }
  return out;
}

/* WinHTTP takes one header block, not an array. */
static wchar_t *build_headers(const char *const *headers, size_t count) {
  size_t len = 1;
  for (size_t i = 0; i < count; i++) {
    if (headers[i] == NULL)
      continue;
    len += strlen(headers[i]) + 2;
  }
  char *raw = (char *)malloc(len);
  if (raw == NULL)
    return NULL;
  size_t off = 0;
  for (size_t i = 0; i < count; i++) {
    if (headers[i] == NULL)
      continue;
    size_t n = strlen(headers[i]);
    memcpy(raw + off, headers[i], n);
    off += n;
    raw[off++] = '\r';
    raw[off++] = '\n';
  }
  raw[off] = '\0';
  wchar_t *wide = utf8_to_wide(raw);
  free(raw);
  return wide;
}

static c2_status crack_url(const wchar_t *url, wchar_t *host, size_t host_cap,
                           wchar_t *path, size_t path_cap, INTERNET_PORT *port,
                           int *secure) {
  URL_COMPONENTS probe;
  memset(&probe, 0, sizeof(probe));
  probe.dwStructSize = sizeof(probe);
  probe.dwHostNameLength = (DWORD)-1;
  probe.dwUrlPathLength = (DWORD)-1;
  probe.dwExtraInfoLength = (DWORD)-1;
  if (!WinHttpCrackUrl(url, 0, 0, &probe))
    return C2_ERR_UNSUPPORTED;

  DWORD host_len = probe.dwHostNameLength;
  DWORD path_len = probe.dwUrlPathLength + probe.dwExtraInfoLength;
  if (host_len == 0 || host_len >= host_cap || path_len >= path_cap)
    return C2_ERR_OVERFLOW;

  URL_COMPONENTS uc;
  memset(&uc, 0, sizeof(uc));
  uc.dwStructSize = sizeof(uc);
  uc.lpszHostName = host;
  uc.dwHostNameLength = (DWORD)host_cap;
  uc.lpszUrlPath = path;
  uc.dwUrlPathLength = (DWORD)path_cap;
  if (!WinHttpCrackUrl(url, 0, 0, &uc))
    return C2_ERR_UNSUPPORTED;

  if (uc.nScheme == INTERNET_SCHEME_HTTPS)
    *secure = 1;
  else if (uc.nScheme == INTERNET_SCHEME_HTTP)
    *secure = 0;
  else
    return C2_ERR_UNSUPPORTED;
  *port = uc.nPort;
  return C2_OK;
}

c2_status hp_http_perform(const hp_http_request *req) {
  if (req == NULL || req->url == NULL || req->method == NULL ||
      req->resp == NULL || req->resp_len == NULL || req->status == NULL)
    return C2_ERR_ARG;
  if (req->body_len > 0 && req->body == NULL)
    return C2_ERR_ARG;
  if (req->body_len > UINT32_MAX)
    return C2_ERR_OVERFLOW;
  *req->resp_len = 0;
  *req->status = 0;

  wchar_t *url = utf8_to_wide(req->url);
  wchar_t *method = utf8_to_wide(req->method);
  if (url == NULL || method == NULL) {
    free(url);
    free(method);
    return C2_ERR_NOMEM;
  }

  wchar_t host[256], path[4096];
  INTERNET_PORT port = 0;
  int secure = 0;
  c2_status st = crack_url(url, host, sizeof(host) / sizeof(host[0]), path,
                           sizeof(path) / sizeof(path[0]), &port, &secure);
  free(url);
  if (st != C2_OK) {
    free(method);
    return st;
  }

  HINTERNET session =
      WinHttpOpen(L"emp3r0r/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                  WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
  if (session == NULL) {
    free(method);
    return C2_ERR_IO;
  }
  int timeout_ms = req->timeout_s > 0 ? (int)(req->timeout_s * 1000) : 30000;
  if (timeout_ms < 1000)
    timeout_ms = 1000;
  (void)WinHttpSetTimeouts(session, timeout_ms, timeout_ms, timeout_ms,
                           timeout_ms);

  HINTERNET connect = WinHttpConnect(session, host, port, 0);
  if (connect == NULL) {
    WinHttpCloseHandle(session);
    free(method);
    return C2_ERR_IO;
  }

  DWORD flags = secure ? WINHTTP_FLAG_SECURE : 0;
  HINTERNET request =
      WinHttpOpenRequest(connect, method, path, NULL, WINHTTP_NO_REFERER,
                         WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
  if (request == NULL) {
    WinHttpCloseHandle(connect);
    WinHttpCloseHandle(session);
    free(method);
    return C2_ERR_IO;
  }
  free(method);

  wchar_t *headers = build_headers(req->headers, req->header_count);
  if (headers != NULL && headers[0] != L'\0') {
    (void)WinHttpAddRequestHeaders(request, headers, (DWORD)-1L,
                                   WINHTTP_ADDREQ_FLAG_ADD |
                                       WINHTTP_ADDREQ_FLAG_REPLACE);
  }
  free(headers);

  BOOL ok = WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                               req->body_len != 0 ? (LPVOID)req->body
                                                  : WINHTTP_NO_REQUEST_DATA,
                               (DWORD)req->body_len, (DWORD)req->body_len, 0);
  if (ok)
    ok = WinHttpReceiveResponse(request, NULL);
  if (!ok) {
    WinHttpCloseHandle(request);
    WinHttpCloseHandle(connect);
    WinHttpCloseHandle(session);
    return C2_ERR_IO;
  }

  DWORD status = 0;
  DWORD status_len = sizeof(status);
  if (!WinHttpQueryHeaders(
          request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
          WINHTTP_HEADER_NAME_BY_INDEX, &status, &status_len,
          WINHTTP_NO_HEADER_INDEX)) {
    WinHttpCloseHandle(request);
    WinHttpCloseHandle(connect);
    WinHttpCloseHandle(session);
    return C2_ERR_IO;
  }
  *req->status = (long)status;

  size_t used = 0;
  c2_status read_status = C2_OK;
  for (;;) {
    DWORD got = 0;
    if (!WinHttpReadData(request, req->resp + used,
                         (DWORD)(req->resp_cap - used), &got)) {
      read_status = C2_ERR_IO;
      break;
    }
    if (got == 0)
      break;
    if ((size_t)got > req->resp_cap - used) {
      read_status = C2_ERR_NOMEM;
      break;
    }
    used += got;
    if (used == req->resp_cap)
      break; /* a longer body does not fit the caller's buffer */
  }
  *req->resp_len = used;

  WinHttpCloseHandle(request);
  WinHttpCloseHandle(connect);
  WinHttpCloseHandle(session);
  return read_status;
}

const char *c2_transport_name(void) {
  return "winhttp";
}

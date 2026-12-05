/*
 * transport_winhttp.c — HTTP-poll transport over native Windows WinHTTP.
 *
 * WinHTTP owns the HTTP/1.1 exchange, TLS validation (the Windows certificate
 * store), redirects, and proxy selection. The DLL and every entry point are
 * resolved at runtime, so the agent has no static WINHTTP.dll import. Select
 * with TRANSPORT=winhttp.
 */

#define WIN32_LEAN_AND_MEAN

#include "http_poll.h"

#include <windows.h>
#include <winhttp.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef HINTERNET(WINAPI *winhttp_open_fn)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR,
                                           DWORD);
typedef HINTERNET(WINAPI *winhttp_connect_fn)(HINTERNET, LPCWSTR, INTERNET_PORT,
                                              DWORD);
typedef HINTERNET(WINAPI *winhttp_open_request_fn)(HINTERNET, LPCWSTR, LPCWSTR,
                                                   LPCWSTR, LPCWSTR, LPCWSTR *,
                                                   DWORD);
typedef BOOL(WINAPI *winhttp_add_request_headers_fn)(HINTERNET, LPCWSTR, DWORD,
                                                     DWORD);
typedef BOOL(WINAPI *winhttp_send_request_fn)(HINTERNET, LPCWSTR, DWORD, LPVOID,
                                              DWORD, DWORD, DWORD_PTR);
typedef BOOL(WINAPI *winhttp_receive_response_fn)(HINTERNET, LPVOID);
typedef BOOL(WINAPI *winhttp_query_headers_fn)(HINTERNET, DWORD, LPCWSTR,
                                               LPVOID, LPDWORD, LPDWORD);
typedef BOOL(WINAPI *winhttp_read_data_fn)(HINTERNET, LPVOID, DWORD, LPDWORD);
typedef BOOL(WINAPI *winhttp_set_timeouts_fn)(HINTERNET, int, int, int, int);
typedef BOOL(WINAPI *winhttp_close_handle_fn)(HINTERNET);
typedef BOOL(WINAPI *winhttp_crack_url_fn)(LPCWSTR, DWORD, DWORD,
                                           LPURL_COMPONENTS);

typedef struct {
  HMODULE module;
  winhttp_open_fn open;
  winhttp_connect_fn connect;
  winhttp_open_request_fn open_request;
  winhttp_add_request_headers_fn add_request_headers;
  winhttp_send_request_fn send_request;
  winhttp_receive_response_fn receive_response;
  winhttp_query_headers_fn query_headers;
  winhttp_read_data_fn read_data;
  winhttp_set_timeouts_fn set_timeouts;
  winhttp_close_handle_fn close_handle;
  winhttp_crack_url_fn crack_url;
} winhttp_api;

static int winhttp_load(winhttp_api *api) {
  if (api == NULL)
    return -1;
  memset(api, 0, sizeof(*api));
  api->module = LoadLibraryA("winhttp.dll");
  if (api->module == NULL)
    return -1;

#define LOAD_WINHTTP(field, name)                                              \
  do {                                                                         \
    api->field = (void *)GetProcAddress(api->module, name);                    \
    if (api->field == NULL)                                                    \
      goto fail;                                                               \
  } while (0)

  LOAD_WINHTTP(open, "WinHttpOpen");
  LOAD_WINHTTP(connect, "WinHttpConnect");
  LOAD_WINHTTP(open_request, "WinHttpOpenRequest");
  LOAD_WINHTTP(add_request_headers, "WinHttpAddRequestHeaders");
  LOAD_WINHTTP(send_request, "WinHttpSendRequest");
  LOAD_WINHTTP(receive_response, "WinHttpReceiveResponse");
  LOAD_WINHTTP(query_headers, "WinHttpQueryHeaders");
  LOAD_WINHTTP(read_data, "WinHttpReadData");
  LOAD_WINHTTP(set_timeouts, "WinHttpSetTimeouts");
  LOAD_WINHTTP(close_handle, "WinHttpCloseHandle");
  LOAD_WINHTTP(crack_url, "WinHttpCrackUrl");
  return 0;

fail:
  FreeLibrary(api->module);
  memset(api, 0, sizeof(*api));
  return -1;
}

static void winhttp_free(winhttp_api *api) {
  if (api->module != NULL)
    FreeLibrary(api->module);
  memset(api, 0, sizeof(*api));
}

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

static c2_status crack_url(const winhttp_api *api, const wchar_t *url,
                           wchar_t *host, size_t host_cap, wchar_t *path,
                           size_t path_cap, INTERNET_PORT *port, int *secure) {
  URL_COMPONENTS probe;
  memset(&probe, 0, sizeof(probe));
  probe.dwStructSize = sizeof(probe);
  probe.dwHostNameLength = (DWORD)-1;
  probe.dwUrlPathLength = (DWORD)-1;
  probe.dwExtraInfoLength = (DWORD)-1;
  if (!api->crack_url(url, 0, 0, &probe))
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
  if (!api->crack_url(url, 0, 0, &uc))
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

  winhttp_api api;
  if (winhttp_load(&api) != 0)
    return C2_ERR_UNSUPPORTED;

  wchar_t *url = utf8_to_wide(req->url);
  wchar_t *method = utf8_to_wide(req->method);
  if (url == NULL || method == NULL) {
    free(url);
    free(method);
    winhttp_free(&api);
    return C2_ERR_NOMEM;
  }

  wchar_t host[256], path[4096];
  INTERNET_PORT port = 0;
  int secure = 0;
  c2_status st =
      crack_url(&api, url, host, sizeof(host) / sizeof(host[0]), path,
                sizeof(path) / sizeof(path[0]), &port, &secure);
  free(url);
  if (st != C2_OK) {
    free(method);
    winhttp_free(&api);
    return st;
  }

  HINTERNET session =
      api.open(L"emp3r0r/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
               WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
  if (session == NULL) {
    free(method);
    winhttp_free(&api);
    return C2_ERR_IO;
  }
  int timeout_ms = req->timeout_s > 0 ? (int)(req->timeout_s * 1000) : 30000;
  if (timeout_ms < 1000)
    timeout_ms = 1000;
  (void)api.set_timeouts(session, timeout_ms, timeout_ms, timeout_ms,
                         timeout_ms);

  HINTERNET connect = api.connect(session, host, port, 0);
  if (connect == NULL) {
    api.close_handle(session);
    free(method);
    winhttp_free(&api);
    return C2_ERR_IO;
  }

  DWORD flags = secure ? WINHTTP_FLAG_SECURE : 0;
  HINTERNET request =
      api.open_request(connect, method, path, NULL, WINHTTP_NO_REFERER,
                       WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
  if (request == NULL) {
    api.close_handle(connect);
    api.close_handle(session);
    free(method);
    winhttp_free(&api);
    return C2_ERR_IO;
  }
  free(method);

  wchar_t *headers = build_headers(req->headers, req->header_count);
  if (headers != NULL && headers[0] != L'\0') {
    (void)api.add_request_headers(request, headers, (DWORD)-1L,
                                  WINHTTP_ADDREQ_FLAG_ADD |
                                      WINHTTP_ADDREQ_FLAG_REPLACE);
  }
  free(headers);

  BOOL ok = api.send_request(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                             req->body_len != 0 ? (LPVOID)req->body
                                                : WINHTTP_NO_REQUEST_DATA,
                             (DWORD)req->body_len, (DWORD)req->body_len, 0);
  if (ok)
    ok = api.receive_response(request, NULL);
  if (!ok) {
    api.close_handle(request);
    api.close_handle(connect);
    api.close_handle(session);
    winhttp_free(&api);
    return C2_ERR_IO;
  }

  DWORD status = 0;
  DWORD status_len = sizeof(status);
  if (!api.query_headers(request,
                         WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                         WINHTTP_HEADER_NAME_BY_INDEX, &status, &status_len,
                         WINHTTP_NO_HEADER_INDEX)) {
    api.close_handle(request);
    api.close_handle(connect);
    api.close_handle(session);
    winhttp_free(&api);
    return C2_ERR_IO;
  }
  *req->status = (long)status;

  size_t used = 0;
  c2_status read_status = C2_OK;
  for (;;) {
    DWORD got = 0;
    if (!api.read_data(request, req->resp + used, (DWORD)(req->resp_cap - used),
                       &got)) {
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

  api.close_handle(request);
  api.close_handle(connect);
  api.close_handle(session);
  winhttp_free(&api);
  return read_status;
}

const char *c2_transport_name(void) {
  return "winhttp";
}

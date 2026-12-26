/*
 * transport_http_raw.c — self-contained HTTP-poll transport over TCP.
 *
 * This transport implements the HTTP/1.1 request/response exchange on top of
 * libc TCP sockets on POSIX and AFD sockets on Windows. It is selected with
 * TRANSPORT=http_raw and supplies hp_http_perform() to the shared http_poll
 * state machine. HTTPS is provided by the libcurl/libssl transports; a TLS
 * frontend or CDN can also terminate TLS in front of a plain HTTP listener.
 */

#define _GNU_SOURCE

#include "http_wire.h"
#include "resolver.h"

#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include "../platform/windows/afd.h"
#else
#include "platform/linux/syscall.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#endif

#define RAW_HEADER_CAP (64u * 1024u)

#ifdef C2_AGENT_TRACE
#define RAW_TRACE(...)                                                         \
  do {                                                                         \
    fprintf(stderr, __VA_ARGS__);                                              \
    fflush(stderr);                                                            \
  } while (0)
#else
#define RAW_TRACE(...)                                                         \
  do {                                                                         \
  } while (0)
#endif

typedef struct {
  uint8_t *p;
  size_t len;
  size_t cap;
} bytebuf;

static int bb_reserve(bytebuf *b, size_t extra) {
  if (extra > b->cap - b->len)
    return -1;
  return 0;
}

static int bb_put(bytebuf *b, const void *data, size_t len) {
  if (len == 0)
    return 0;
  if (data == NULL || bb_reserve(b, len) != 0)
    return -1;
  memcpy(b->p + b->len, data, len);
  b->len += len;
  return 0;
}

static int bb_puts(bytebuf *b, const char *s) {
  return bb_put(b, s, strlen(s));
}

static int ci_eq_n(const char *a, size_t alen, const char *b) {
  size_t blen = strlen(b);
  if (alen != blen)
    return 0;
  for (size_t i = 0; i < alen; i++) {
    char x = a[i], y = b[i];
    if (x >= 'A' && x <= 'Z')
      x = (char)(x + 32);
    if (y >= 'A' && y <= 'Z')
      y = (char)(y + 32);
    if (x != y)
      return 0;
  }
  return 1;
}

static int is_reserved_header(const char *line) {
  const char *colon = strchr(line, ':');
  if (colon == NULL)
    return 0;
  size_t n = (size_t)(colon - line);
  return ci_eq_n(line, n, "host") || ci_eq_n(line, n, "connection") ||
         ci_eq_n(line, n, "content-length");
}

/* Parse http://host[:port][/path]. Returns 0 on success. */
int hp_http_parse_url(const char *url, char *host, size_t host_cap, char *port,
                      size_t port_cap, char *path, size_t path_cap,
                      char *authority, size_t auth_cap, int *tls) {
  if (url == NULL)
    return -1;
  int is_tls = 0;
  const char *a = NULL;
  if (strncmp(url, "http://", 7) == 0) {
    a = url + 7;
  } else if (strncmp(url, "https://", 8) == 0) {
    a = url + 8;
    is_tls = 1;
  } else {
    return -1;
  }
  if (tls != NULL)
    *tls = is_tls;
  const char *slash = strchr(a, '/');
  size_t alen = slash != NULL ? (size_t)(slash - a) : strlen(a);
  if (alen == 0 || alen >= auth_cap || alen >= host_cap + port_cap)
    return -1;
  memcpy(authority, a, alen);
  authority[alen] = '\0';

  const char *path_src = slash != NULL ? slash : "/";
  size_t plen = strlen(path_src);
  if (plen >= path_cap)
    return -1;
  memcpy(path, path_src, plen + 1);

  const char *h = a;
  size_t hlen = alen;
  const char *p = NULL;
  if (alen > 2 && a[0] == '[') {
    const char *close = memchr(a, ']', alen);
    if (close == NULL || close == a + 1)
      return -1;
    h = a + 1;
    hlen = (size_t)(close - h);
    if ((size_t)(close - a) + 1 < alen && close[1] == ':') {
      p = close + 2;
    }
  } else {
    const char *colon = memchr(a, ':', alen);
    if (colon != NULL) {
      h = a;
      hlen = (size_t)(colon - a);
      p = colon + 1;
    }
  }
  if (hlen == 0 || hlen >= host_cap)
    return -1;
  memcpy(host, h, hlen);
  host[hlen] = '\0';

  if (p != NULL) {
    size_t pl = (size_t)(a + alen - p);
    if (pl == 0 || pl >= port_cap)
      return -1;
    memcpy(port, p, pl);
    port[pl] = '\0';
  } else {
    const char *def = is_tls ? "443" : "80";
    size_t dl = strlen(def) + 1;
    if (port_cap < dl)
      return -1;
    memcpy(port, def, dl);
  }
  return 0;
}

#ifdef _WIN32
static int raw_send_all(void *ctx, const uint8_t *buf, size_t len) {
  int slot = *(int *)ctx;
  size_t off = 0;
  while (off < len) {
    int n = c2_win_afd_send(slot, buf + off, len - off);
    if (n <= 0)
      return -1;
    off += (size_t)n;
  }
  return 0;
}

static int raw_recv_some(void *ctx, uint8_t *buf, size_t cap) {
  return c2_win_afd_recv(*(int *)ctx, buf, cap);
}
#else
static int connect_with_timeout(int fd, const struct sockaddr *addr,
                                socklen_t addrlen, int timeout_s) {
  long flags = c2_linux_fcntl(fd, F_GETFL, 0);
  if (flags < 0)
    return -1;
  if (c2_linux_fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
    return -1;

  long rc = c2_linux_connect(fd, addr, (unsigned int)addrlen);
  if (rc < 0 && rc != -EINPROGRESS)
    return -1;
  if (rc < 0) {
    struct pollfd pfd = {.fd = fd, .events = POLLOUT};
    int wait_ms = timeout_s > 0 ? timeout_s * 1000 : 30000;
    do {
      rc = c2_linux_poll(&pfd, 1, wait_ms);
    } while (rc == -EINTR);
    if (rc <= 0)
      return -1;
    int err = 0;
    unsigned int elen = sizeof(err);
    if (c2_linux_getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) != 0 ||
        err != 0)
      return -1;
  }
  if (c2_linux_fcntl(fd, F_SETFL, flags) < 0)
    return -1;
  return 0;
}

static void set_io_timeout(int fd, int timeout_s) {
  if (timeout_s <= 0)
    timeout_s = 30;
  struct timeval tv;
  tv.tv_sec = timeout_s;
  tv.tv_usec = 0;
  (void)c2_linux_setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv,
                            (unsigned int)sizeof(tv));
  (void)c2_linux_setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv,
                            (unsigned int)sizeof(tv));
}

static int raw_send_all(void *ctx, const uint8_t *buf, size_t len) {
  int fd = *(int *)ctx;
  size_t off = 0;
  while (off < len) {
    long n = c2_linux_sendto(fd, buf + off, len - off, MSG_NOSIGNAL, NULL, 0);
    if (n == -EINTR)
      continue;
    if (n <= 0)
      return -1;
    off += (size_t)n;
  }
  return 0;
}

static int raw_recv_some(void *ctx, uint8_t *buf, size_t cap) {
  int fd = *(int *)ctx;
  for (;;) {
    long n = c2_linux_recvfrom(fd, buf, cap, 0, NULL, NULL);
    if (n == -EINTR)
      continue;
    return n < 0 ? -1 : (int)n;
  }
}
#endif

static void raw_close(int fd) {
#ifdef _WIN32
  c2_win_afd_close(fd);
#else
  (void)c2_linux_close(fd);
#endif
}

/* Locate the end of the response headers in a partially received response. */
static size_t response_header_end(const uint8_t *buf, size_t len) {
  if (buf == NULL || len < 4)
    return 0;
  for (size_t i = 0; i + 3 < len; i++) {
    if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' &&
        buf[i + 3] == '\n')
      return i + 4;
  }
  return 0;
}

/* Return 1 when a chunked body has its terminating zero-length chunk and
 * trailer terminator, 0 when more bytes are required, and -1 on malformed
 * framing. */
/* Parse a strict hexadecimal chunk-size token (optional BWS + `;ext`). */
static int parse_hex_size(const uint8_t *line, size_t len, unsigned long *out) {
  if (line == NULL || out == NULL)
    return -1;
  size_t end = 0;
  while (end < len && line[end] != ';')
    end++;
  while (end > 0 && (line[end - 1] == ' ' || line[end - 1] == '\t'))
    end--;
  if (end == 0)
    return -1;
  unsigned long val = 0;
  for (size_t i = 0; i < end; i++) {
    unsigned char c = line[i];
    unsigned digit = 0;
    if (c >= '0' && c <= '9')
      digit = (unsigned)(c - '0');
    else if (c >= 'a' && c <= 'f')
      digit = (unsigned)(c - 'a' + 10);
    else if (c >= 'A' && c <= 'F')
      digit = (unsigned)(c - 'A' + 10);
    else
      return -1;
    if (val > (ULONG_MAX - digit) / 16ul)
      return -1;
    val = val * 16ul + digit;
  }
  *out = val;
  return 0;
}

/* Parse a strict unsigned decimal integer with no sign or trailing characters. */
static int parse_dec_u64(const char *s, unsigned long long *out) {
  if (s == NULL || s[0] == '\0' || out == NULL)
    return -1;
  unsigned long long val = 0;
  for (const char *p = s; *p != '\0'; p++) {
    if (*p < '0' || *p > '9')
      return -1;
    unsigned digit = (unsigned)(*p - '0');
    if (val > (ULLONG_MAX - digit) / 10ull)
      return -1;
    val = val * 10ull + digit;
  }
  *out = val;
  return 0;
}

static int chunked_complete(const uint8_t *body, size_t len) {
  size_t pos = 0;
  for (;;) {
    size_t line_end = pos;
    while (line_end + 1 < len &&
           !(body[line_end] == '\r' && body[line_end + 1] == '\n'))
      line_end++;
    if (line_end + 1 >= len)
      return 0;
    unsigned long chunk = 0;
    if (parse_hex_size(body + pos, line_end - pos, &chunk) != 0)
      return -1;
    pos = line_end + 2;
    if (chunk == 0) {
      for (;;) {
        if (pos + 1 >= len)
          return 0;
        if (body[pos] == '\r' && body[pos + 1] == '\n')
          return 1;
        while (pos + 1 < len && !(body[pos] == '\r' && body[pos + 1] == '\n'))
          pos++;
        if (pos + 1 >= len)
          return 0;
        pos += 2;
      }
    }
    if (chunk > len - pos)
      return 0;
    pos += (size_t)chunk;
    if (pos + 1 >= len)
      return 0;
    if (body[pos] != '\r' || body[pos + 1] != '\n')
      return -1;
    pos += 2;
  }
}

static int header_value(const char *headers, size_t headers_len,
                        const char *name, char *out, size_t out_cap) {
  size_t nlen = strlen(name);
  size_t pos = 0;
  while (pos < headers_len) {
    const char *line = headers + pos;
    const char *nl = memchr(line, '\n', headers_len - pos);
    if (nl == NULL)
      return 0;
    size_t line_len = (size_t)(nl - line);
    if (line_len > 0 && line[line_len - 1] == '\r')
      line_len--;
    const char *colon = memchr(line, ':', line_len);
    if (colon != NULL) {
      size_t name_len = (size_t)(colon - line);
      if (name_len != nlen || !ci_eq_n(line, name_len, name)) {
        pos = (size_t)(nl - headers) + 1;
        continue;
      }
      const char *v = colon + 1;
      size_t vlen = line_len - name_len - 1;
      while (vlen > 0 && (*v == ' ' || *v == '\t')) {
        v++;
        vlen--;
      }
      while (vlen > 0 && (v[vlen - 1] == ' ' || v[vlen - 1] == '\t'))
        vlen--;
      if (vlen >= out_cap)
        return -1;
      memcpy(out, v, vlen);
      out[vlen] = '\0';
      return 1;
    }
    pos = (size_t)(nl - headers) + 1;
  }
  return 0;
}

/* Decode a chunked response body into req->resp. */
static int decode_chunked(const uint8_t *body, size_t body_len,
                          hp_http_request *req, size_t *out_len) {
  size_t pos = 0;
  size_t out = 0;
  while (pos < body_len) {
    size_t line_end = pos;
    while (line_end + 1 < body_len &&
           !(body[line_end] == '\r' && body[line_end + 1] == '\n'))
      line_end++;
    if (line_end + 1 >= body_len)
      return -1;
    unsigned long chunk = 0;
    if (parse_hex_size(body + pos, line_end - pos, &chunk) != 0)
      return -1;
    pos = line_end + 2;
    if (chunk == 0) {
      *out_len = out;
      return 0;
    }
    if (chunk > body_len - pos)
      return -1;
    if (chunk > req->resp_cap - out)
      return -1;
    memcpy(req->resp + out, body + pos, (size_t)chunk);
    out += (size_t)chunk;
    pos += (size_t)chunk;
    if (pos + 1 >= body_len || body[pos] != '\r' || body[pos + 1] != '\n')
      return -1;
    pos += 2;
  }
  return -1;
}

/* Return 1 once raw holds a complete HTTP response, 0 when more bytes are
 * needed, and -1 for invalid framing. A response with Content-Length or
 * chunked framing is complete before the connection closes; waiting for EOF
 * would hang against keep-alive servers. */
static int response_complete(const uint8_t *raw, size_t raw_len,
                             size_t resp_cap) {
  size_t header_end = response_header_end(raw, raw_len);
  if (header_end == 0)
    return 0;
  const char *text = (const char *)raw;
  if (header_end < 16 || strncmp(text, "HTTP/", 5) != 0)
    return -1;
  char *st_end = NULL;
  long status = strtol(text + 8, &st_end, 10);
  if (st_end == text + 8 || status < 100 || status > 999)
    return -1;
  if (status < 200 || status == 204 || status == 304)
    return 1;
  size_t headers_len = header_end - 4;
  size_t headers_scan = headers_len + 2;
  size_t body_len = raw_len - header_end;
  char hval[128];
  int has_len =
      header_value(text, headers_scan, "Content-Length", hval, sizeof(hval));
  if (has_len < 0)
    return -1;
  if (has_len > 0) {
    unsigned long long want = 0;
    if (parse_dec_u64(hval, &want) != 0 || want > resp_cap)
      return -1;
    return body_len >= want ? 1 : 0;
  }
  int chunked =
      header_value(text, headers_scan, "Transfer-Encoding", hval, sizeof(hval));
  if (chunked < 0)
    return -1;
  if (chunked > 0 && ci_eq_n(hval, strlen(hval), "chunked"))
    return chunked_complete(raw + header_end, body_len);
  return 0;
}

static c2_status parse_response(hp_http_request *req, const uint8_t *raw,
                                size_t raw_len) {
  const char *text = (const char *)raw;
  const char *hdr_end = strstr(text, "\r\n\r\n");
  if (hdr_end == NULL)
    return C2_ERR_IO;
  size_t headers_len = (size_t)(hdr_end - text);
  size_t headers_scan = headers_len + 2; /* include the final header CRLF */
  const char *status_line = text;
  if (headers_len < 12 || strncmp(status_line, "HTTP/", 5) != 0)
    return C2_ERR_IO;
  char *endp = NULL;
  long status = strtol(status_line + 8, &endp, 10);
  if (endp == status_line + 8 || status < 100 || status > 999)
    return C2_ERR_IO;
  *req->status = status;

  const uint8_t *body = (const uint8_t *)(hdr_end + 4);
  size_t body_len = raw_len - (size_t)(body - raw);
  char hval[128];
  int has_len =
      header_value(text, headers_scan, "Content-Length", hval, sizeof(hval));
  if (has_len < 0)
    return C2_ERR_IO;
  if (has_len > 0) {
    unsigned long long want = 0;
    if (parse_dec_u64(hval, &want) != 0)
      return C2_ERR_IO;
    if (want > req->resp_cap)
      return C2_ERR_NOMEM;
    if ((unsigned long long)body_len < want)
      return C2_ERR_IO;
    memcpy(req->resp, body, (size_t)want);
    *req->resp_len = (size_t)want;
    return C2_OK;
  }

  int chunked =
      header_value(text, headers_scan, "Transfer-Encoding", hval, sizeof(hval));
  if (chunked < 0)
    return C2_ERR_IO;
  if (chunked > 0 && ci_eq_n(hval, strlen(hval), "chunked")) {
    size_t out = 0;
    if (decode_chunked(body, body_len, req, &out) != 0)
      return C2_ERR_NOMEM;
    *req->resp_len = out;
    return C2_OK;
  }

  if (body_len > req->resp_cap)
    return C2_ERR_NOMEM;
  memcpy(req->resp, body, body_len);
  *req->resp_len = body_len;
  return C2_OK;
}

c2_status hp_http_exchange(const hp_http_request *req, const char *path,
                           const char *authority, const hp_http_io *io) {
  if (req == NULL || path == NULL || authority == NULL || io == NULL ||
      io->send_all == NULL || io->recv_some == NULL)
    return C2_ERR_ARG;

  RAW_TRACE("[http_raw] request %s body=%zu\n", req->method, req->body_len);
  size_t hdr_bytes = 0;
  for (size_t i = 0; i < req->header_count; i++)
    hdr_bytes += strlen(req->headers[i]) + 2;
  size_t cap = 512 + strlen(path) + strlen(authority) + hdr_bytes +
               (req->body ? req->body_len : 0);
  bytebuf out = {malloc(cap), 0, cap};
  if (out.p == NULL)
    return C2_ERR_NOMEM;

  int rc = bb_puts(&out, req->method);
  rc |= bb_put(&out, " ", 1);
  rc |= bb_puts(&out, path);
  rc |= bb_puts(&out, " HTTP/1.1\r\nHost: ");
  rc |= bb_puts(&out, authority);
  rc |= bb_puts(&out, "\r\nConnection: close\r\n");
  for (size_t i = 0; i < req->header_count && rc == 0; i++) {
    if (is_reserved_header(req->headers[i]))
      continue;
    rc |= bb_puts(&out, req->headers[i]);
    rc |= bb_puts(&out, "\r\n");
  }
  if (req->method[0] != 'G') {
    char lenbuf[32];
    int n = snprintf(lenbuf, sizeof(lenbuf), "Content-Length: %zu\r\n",
                     req->body_len);
    if (n < 0 || (size_t)n >= sizeof(lenbuf))
      rc = -1;
    else
      rc |= bb_put(&out, lenbuf, (size_t)n);
  }
  rc |= bb_puts(&out, "\r\n");
  if (rc == 0 && req->body_len > 0)
    rc = bb_put(&out, req->body, req->body_len);
  if (rc == 0)
    rc = io->send_all(io->ctx, out.p, out.len);
  free(out.p);
  if (rc != 0)
    return C2_ERR_IO;

  size_t raw_cap = req->resp_cap + RAW_HEADER_CAP;
  bytebuf raw = {malloc(raw_cap + 1), 0, raw_cap};
  if (raw.p == NULL)
    return C2_ERR_NOMEM;
  uint8_t tmp[8192];
  for (;;) {
    int complete =
        raw.len > 0 ? response_complete(raw.p, raw.len, req->resp_cap) : 0;
    if (complete == 1)
      break;
    if (complete < 0) {
      free(raw.p);
      return C2_ERR_IO;
    }
    int n = io->recv_some(io->ctx, tmp, sizeof(tmp));
    if (n < 0) {
      free(raw.p);
      return C2_ERR_IO;
    }
    if (n == 0)
      break;
    if (raw.len + (size_t)n > raw_cap) {
      free(raw.p);
      return C2_ERR_IO;
    }
    if (bb_put(&raw, tmp, (size_t)n) != 0) {
      free(raw.p);
      return C2_ERR_IO;
    }
  }
  if (raw.len == 0) {
    free(raw.p);
    return C2_ERR_IO;
  }
  raw.p[raw.len] = '\0';

  hp_http_request local = *req;
  c2_status st = parse_response(&local, raw.p, raw.len);
  free(raw.p);
  return st;
}

static int raw_parse_port(const char *port, uint16_t *out) {
  if (port == NULL || port[0] == '\0' || out == NULL)
    return -1;
  uint32_t value = 0;
  for (const char *p = port; *p != '\0'; p++) {
    if (*p < '0' || *p > '9')
      return -1;
    value = value * 10u + (uint32_t)(*p - '0');
    if (value > 65535u)
      return -1;
  }
  if (value == 0)
    return -1;
  *out = (uint16_t)value;
  return 0;
}

int hp_http_tcp_connect(const char *host, const char *port, int timeout_s,
                        const c2_str *doh_url, const c2_str *ca_pem,
                        int resolve_system) {
  if (host == NULL || port == NULL)
    return -1;
  uint16_t port_number = 0;
  if (raw_parse_port(port, &port_number) != 0)
    return -1;
  c2_resolver_config rcfg;
  memset(&rcfg, 0, sizeof(rcfg));
  rcfg.doh_server = doh_url;
  rcfg.ca_pem = ca_pem;
  c2_resolver_addrs addrs;
  int rc = resolve_system ? c2_resolver_resolve_system(host, &addrs)
                          : c2_resolver_resolve(&rcfg, host, &addrs);
  if (rc != 0 || addrs.count == 0)
    return -1;

#ifdef _WIN32
  if (timeout_s <= 0)
    timeout_s = 30;
  if (timeout_s > 0x7fffffff / 1000)
    timeout_s = 0x7fffffff / 1000;
  uint32_t timeout_ms = (uint32_t)timeout_s * 1000u;
  for (size_t i = 0; i < addrs.count; i++) {
    int slot = c2_win_afd_connect_addr(
        addrs.addrs[i].family, addrs.addrs[i].addr, addrs.addrs[i].scope_id,
        port_number, timeout_ms);
    if (slot >= 0)
      return slot;
  }
  return -1;
#else
  int fd = -1;
  for (size_t i = 0; i < addrs.count; i++) {
    const c2_resolver_addr *a = &addrs.addrs[i];
    int family = a->family == C2_HOST_FAMILY_V4 ? AF_INET : AF_INET6;
    long s = c2_linux_socket(family, SOCK_STREAM, 0);
    if (s < 0)
      continue;
    fd = (int)s;
    set_io_timeout(fd, timeout_s);
    struct sockaddr_in sin;
    struct sockaddr_in6 sin6;
    const struct sockaddr *sa = NULL;
    socklen_t salen = 0;
    if (family == AF_INET) {
      memset(&sin, 0, sizeof(sin));
      sin.sin_family = AF_INET;
      sin.sin_port = htons(port_number);
      memcpy(&sin.sin_addr, a->addr, 4);
      sa = (const struct sockaddr *)&sin;
      salen = sizeof(sin);
    } else {
      memset(&sin6, 0, sizeof(sin6));
      sin6.sin6_family = AF_INET6;
      sin6.sin6_port = htons(port_number);
      memcpy(&sin6.sin6_addr, a->addr, 16);
      sin6.sin6_scope_id = a->scope_id;
      sa = (const struct sockaddr *)&sin6;
      salen = sizeof(sin6);
    }
    if (connect_with_timeout(fd, sa, salen, timeout_s) == 0)
      return fd;
    raw_close(fd);
    fd = -1;
  }
  return fd;
#endif
}

c2_status hp_http_raw_perform(const hp_http_request *req) {
  if (req == NULL || req->url == NULL || req->method == NULL ||
      req->resp == NULL || req->resp_len == NULL || req->status == NULL)
    return C2_ERR_ARG;
  *req->resp_len = 0;
  *req->status = 0;

  char host[256], port[16], path[2048], authority[300];
  int tls = 0;
  if (hp_http_parse_url(req->url, host, sizeof(host), port, sizeof(port), path,
                        sizeof(path), authority, sizeof(authority), &tls) != 0)
    return C2_ERR_UNSUPPORTED;
  if (tls)
    return C2_ERR_UNSUPPORTED; /* the libssl transport handles https */

  RAW_TRACE("[http_raw] %s %s:%s%s\n", req->method, host, port, path);
  int fd = hp_http_tcp_connect(host, port, (int)req->timeout_s, req->doh_server,
                               req->ca_pem, req->resolve_system);
  if (fd < 0) {
    RAW_TRACE("[http_raw] connect failed: %s:%s\n", host, port);
    return C2_ERR_IO;
  }

  hp_http_io io = {&fd, raw_send_all, raw_recv_some};
  c2_status st = hp_http_exchange(req, path, authority, &io);
  RAW_TRACE("[http_raw] exchange st=%d status=%ld body=%zu\n", (int)st,
            (long)*req->status, *req->resp_len);
  raw_close(fd);
  return st;
}

#ifndef HP_HTTP_RAW_AS_HELPER
c2_status hp_http_perform(const hp_http_request *req) {
  return hp_http_raw_perform(req);
}

const char *c2_transport_name(void) {
  return "http_raw";
}
#endif

#ifdef HTTP_RAW_FUZZ
/* Fuzz entry points for the response parser and URL parser. Both operate on
 * untrusted bytes; the parser must never read past the supplied buffer. */
int c2_http_raw_fuzz_parse(const uint8_t *data, size_t len) {
  if (data == NULL)
    return 0;
  uint8_t *raw = (uint8_t *)malloc(len + 1);
  if (raw == NULL)
    return 0;
  memcpy(raw, data, len);
  raw[len] = '\0';
  uint8_t resp[64u * 1024u];
  size_t resp_len = 0;
  long status = 0;
  hp_http_request req;
  memset(&req, 0, sizeof(req));
  req.resp = resp;
  req.resp_cap = sizeof(resp);
  req.resp_len = &resp_len;
  req.status = &status;
  (void)parse_response(&req, raw, len);
  free(raw);
  return 0;
}

int c2_http_raw_fuzz_url(const uint8_t *data, size_t len) {
  if (data == NULL)
    return 0;
  char *url = (char *)malloc(len + 1);
  if (url == NULL)
    return 0;
  memcpy(url, data, len);
  url[len] = '\0';
  char host[256], port[16], path[2048], authority[300];
  int tls = 0;
  (void)hp_http_parse_url(url, host, sizeof(host), port, sizeof(port), path,
                          sizeof(path), authority, sizeof(authority), &tls);
  free(url);
  return 0;
}
#endif

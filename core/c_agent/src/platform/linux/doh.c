/*
 * doh.c — DNS-over-HTTPS resolver for the raw-socket transports.
 *
 * A minimal DNS wire message is carried in an HTTPS POST through the shared
 * vendored-mbedTLS HTTP client. The resolver has no host library dependency;
 * the peer is verified against the CA embedded in the agent config. The file
 * is reached only when the config supplies a DoH URL.
 */

#define _GNU_SOURCE

#include "platform/linux/doh.h"

#include "platform.h"
#include "platform/linux/tls_http.h"

#include "http_poll.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifndef DOH_FUZZ
/* Encode a DNS name into a query buffer. */
static int put_dns_name(uint8_t *out, size_t cap, size_t *pos,
                        const char *host) {
  size_t start = *pos;
  const char *p = host;
  while (*p) {
    const char *dot = strchr(p, '.');
    size_t len = dot != NULL ? (size_t)(dot - p) : strlen(p);
    if (len == 0 || len > 63 || *pos + 1 + len > cap)
      return -1;
    out[(*pos)++] = (uint8_t)len;
    memcpy(out + *pos, p, len);
    *pos += len;
    if (dot == NULL)
      break;
    p = dot + 1;
  }
  if (*pos + 1 > cap || *pos == start)
    return -1;
  out[(*pos)++] = 0;
  return 0;
}
#endif /* !DOH_FUZZ */

static uint16_t rd16(const uint8_t *p) {
  return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

#ifndef DOH_FUZZ
static int build_query(const char *host, uint16_t qtype, uint16_t id,
                       uint8_t *out, size_t cap, size_t *out_len) {
  size_t p = 0;
  if (cap < 12)
    return -1;
  out[p++] = (uint8_t)(id >> 8);
  out[p++] = (uint8_t)id;
  out[p++] = 0x01; /* RD */
  out[p++] = 0x00;
  out[p++] = 0x00;
  out[p++] = 0x01; /* QDCOUNT */
  out[p++] = 0;
  out[p++] = 0;
  out[p++] = 0;
  out[p++] = 0;
  out[p++] = 0;
  out[p++] = 0;
  if (put_dns_name(out, cap, &p, host) != 0 || p + 4 > cap)
    return -1;
  out[p++] = (uint8_t)(qtype >> 8);
  out[p++] = (uint8_t)qtype;
  out[p++] = 0;
  out[p++] = 1; /* IN */
  *out_len = p;
  return 0;
}

static uint16_t random_id(void) {
  uint16_t id = 0;
  if (c2_platform_random((uint8_t *)&id, sizeof(id)) != 0)
    id = (uint16_t)c2_platform_monotonic_ms();
  return id;
}

static int doh_post(const char *url, const c2_str *ca_pem, const uint8_t *query,
                    size_t query_len, uint8_t *resp, size_t resp_cap,
                    size_t *resp_len) {
  *resp_len = 0;
  static const char *const headers[2] = {
      "Content-Type: application/dns-message",
      "Accept: application/dns-message",
  };
  size_t body_len = 0;
  long status = 0;
  hp_http_request req;
  memset(&req, 0, sizeof(req));
  req.url = url;
  req.method = "POST";
  req.headers = headers;
  req.header_count = 2;
  req.body = query;
  req.body_len = query_len;
  req.resp = resp;
  req.resp_cap = resp_cap;
  req.resp_len = &body_len;
  req.status = &status;
  req.timeout_s = 15;
  req.ca_pem = ca_pem;
  /* The DoH request itself must not resolve through DoH. */
  req.doh_server = NULL;
  c2_status st = c2_tls_http_perform(&req);
  if (st != C2_OK || status != 200)
    return -1;
  *resp_len = body_len;
  return 0;
}
#endif /* !DOH_FUZZ */

/* Skip a possibly compressed DNS name. */
static int skip_name(const uint8_t *p, size_t len, size_t *pos) {
  while (*pos < len) {
    uint8_t c = p[*pos];
    if ((c & 0xc0) == 0xc0) {
      if (*pos + 1 >= len)
        return -1;
      *pos += 2;
      return 0;
    }
    if (c == 0) {
      (*pos)++;
      return 0;
    }
    if (c > 63 || *pos + 1 + c > len)
      return -1;
    *pos += 1 + c;
  }
  return -1;
}

static int add_addr(c2_doh_addrs *out, const struct sockaddr *addr,
                    socklen_t addr_len, int family, int socktype) {
  if (out->count >= C2_DOH_MAX_ADDRS)
    return 0;
  for (size_t i = 0; i < out->count; i++) {
    if (out->addrs[i].addr_len == addr_len &&
        memcmp(&out->addrs[i].addr, addr, addr_len) == 0)
      return 0;
  }
  c2_doh_addr *dst = &out->addrs[out->count++];
  memcpy(&dst->addr, addr, addr_len);
  dst->addr_len = addr_len;
  dst->family = family;
  dst->socktype = socktype;
  dst->protocol = socktype == SOCK_STREAM ? IPPROTO_TCP : IPPROTO_UDP;
  return 0;
}

static int parse_response(const uint8_t *p, size_t len, uint16_t id,
                          uint16_t qtype, uint16_t port, int socktype,
                          c2_doh_addrs *out) {
  if (len < 12 || rd16(p) != id || (p[2] & 0x80) == 0 || (p[3] & 0x0f) != 0)
    return -1;
  uint16_t qd = rd16(p + 4);
  uint16_t an = rd16(p + 6);
  size_t pos = 12;
  for (uint16_t i = 0; i < qd; i++) {
    if (skip_name(p, len, &pos) != 0 || pos + 4 > len)
      return -1;
    pos += 4;
  }
  for (uint16_t i = 0; i < an; i++) {
    if (skip_name(p, len, &pos) != 0 || pos + 10 > len)
      return -1;
    uint16_t type = rd16(p + pos);
    uint16_t class_ = rd16(p + pos + 2);
    uint16_t rdlen = rd16(p + pos + 8);
    pos += 10;
    if (pos + rdlen > len)
      return -1;
    if (class_ != 1 || type != qtype) {
      pos += rdlen;
      continue;
    }
    if (type == 1 && rdlen == 4 && socktype == SOCK_STREAM) {
      struct sockaddr_in sin;
      memset(&sin, 0, sizeof(sin));
      sin.sin_family = AF_INET;
      sin.sin_port = htons(port);
      memcpy(&sin.sin_addr, p + pos, 4);
      add_addr(out, (const struct sockaddr *)&sin, sizeof(sin), AF_INET,
               socktype);
    } else if (type == 28 && rdlen == 16) {
      struct sockaddr_in6 sin6;
      memset(&sin6, 0, sizeof(sin6));
      sin6.sin6_family = AF_INET6;
      sin6.sin6_port = htons(port);
      memcpy(&sin6.sin6_addr, p + pos, 16);
      add_addr(out, (const struct sockaddr *)&sin6, sizeof(sin6), AF_INET6,
               socktype);
    }
    pos += rdlen;
  }
  return 0;
}

#ifndef DOH_FUZZ
static int resolve_type(const char *url, const c2_str *ca_pem, const char *host,
                        uint16_t qtype, uint16_t port, int socktype,
                        c2_doh_addrs *out) {
  uint8_t query[512];
  size_t qlen = 0, rlen = 0;
  uint16_t id = random_id();
  if (build_query(host, qtype, id, query, sizeof(query), &qlen) != 0)
    return -1;
  /* Heap-allocate the 64 KiB DNS response buffer so worker threads with small
   * stacks (e.g. musl's 128 KiB default) do not overflow. */
  const size_t resp_cap = 65536u;
  uint8_t *response = (uint8_t *)malloc(resp_cap);
  if (response == NULL)
    return -1;
  int rc = -1;
  if (doh_post(url, ca_pem, query, qlen, response, resp_cap, &rlen) == 0)
    rc = parse_response(response, rlen, id, qtype, port, socktype, out);
  free(response);
  return rc;
}
#endif /* !DOH_FUZZ */

static int numeric_host(const char *host, const char *port, int socktype,
                        c2_doh_addrs *out) {
  unsigned long p = strtoul(port, NULL, 10);
  if (p == 0 || p > 65535)
    return -1;
  struct in_addr a4;
  if (inet_pton(AF_INET, host, &a4) == 1) {
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons((uint16_t)p);
    sin.sin_addr = a4;
    return add_addr(out, (const struct sockaddr *)&sin, sizeof(sin), AF_INET,
                    socktype) == 0
               ? 0
               : -1;
  }
  struct in6_addr a6;
  if (inet_pton(AF_INET6, host, &a6) == 1) {
    struct sockaddr_in6 sin6;
    memset(&sin6, 0, sizeof(sin6));
    sin6.sin6_family = AF_INET6;
    sin6.sin6_port = htons((uint16_t)p);
    sin6.sin6_addr = a6;
    return add_addr(out, (const struct sockaddr *)&sin6, sizeof(sin6), AF_INET6,
                    socktype) == 0
               ? 0
               : -1;
  }
  return -1;
}

int c2_doh_resolve(const c2_str *doh_url, const c2_str *ca_pem,
                   const char *host, const char *port, int socktype,
                   c2_doh_addrs *out) {
  if (doh_url == NULL || host == NULL || port == NULL || out == NULL)
    return -1;
  memset(out, 0, sizeof(*out));
  if (doh_url->len == 0 || doh_url->ptr == NULL)
    return -1;

  if (numeric_host(host, port, socktype, out) == 0)
    return 0;
#ifndef DOH_FUZZ
  char url[512];
  if (doh_url->len >= sizeof(url))
    return -1;
  memcpy(url, doh_url->ptr, doh_url->len);
  url[doh_url->len] = '\0';

  unsigned long p = strtoul(port, NULL, 10);
  if (p == 0 || p > 65535)
    return -1;
  uint16_t pnum = (uint16_t)p;

  /* A and AAAA; either family may be absent. */
  (void)resolve_type(url, ca_pem, host, 1, pnum, socktype, out);
  (void)resolve_type(url, ca_pem, host, 28, pnum, socktype, out);
  return out->count > 0 ? 0 : -1;
#else
  (void)ca_pem;
  return -1;
#endif
}

#ifdef DOH_FUZZ
int c2_doh_fuzz_parse(const uint8_t *data, size_t len) {
  if (data == NULL || len < 12)
    return 0;
  uint16_t id = rd16(data);
  uint16_t qtype = (len & 1) ? 28 : 1;
  c2_doh_addrs out;
  memset(&out, 0, sizeof(out));
  (void)parse_response(data, len, id, qtype, 443, SOCK_STREAM, &out);
  return 0;
}
#endif

/* DoH provider cache behaviour with a stubbed HTTPS exchange. */

#include "resolver_internal.h"

#include "http_poll.h"
#include "test.h"
#include "tls_http.h"

#include <stdlib.h>
#include <string.h>

static uint64_t g_now_ms = 1000;
static int g_tls_calls;
static int g_rcode;

int c2_platform_parse_ip(const char *host, c2_host_addr *out) {
  (void)host;
  (void)out;
  return -1;
}

int c2_platform_resolve_host(const char *host, c2_host_addr *out, size_t max,
                             size_t *count) {
  (void)host;
  (void)out;
  (void)max;
  if (count != NULL)
    *count = 0;
  return -1;
}

int c2_platform_udp_exchange(const char *host, const char *port,
                             const uint8_t *query, size_t query_len,
                             uint8_t *reply, size_t reply_cap,
                             size_t *reply_len, uint32_t timeout_ms) {
  (void)host;
  (void)port;
  (void)query;
  (void)query_len;
  (void)reply;
  (void)reply_cap;
  (void)reply_len;
  (void)timeout_ms;
  return -1;
}

int c2_platform_random(uint8_t *buf, size_t len) {
  memset(buf, 0x42, len);
  return 0;
}

uint64_t c2_platform_monotonic_ms(void) {
  return g_now_ms;
}

static int build_reply(const uint8_t *q, size_t qlen, uint8_t *resp, size_t cap,
                       size_t *resp_len) {
  if (q == NULL || qlen < 16 || resp == NULL || cap < 12)
    return -1;
  size_t pos = 12;
  while (pos < qlen && q[pos] != 0) {
    if ((q[pos] & 0xc0) != 0 || pos + 1 + q[pos] > qlen)
      return -1;
    pos += 1u + q[pos];
  }
  if (pos + 5 > qlen)
    return -1;
  size_t qend = pos + 5;
  if (qend > cap || qend > qlen)
    return -1;
  uint16_t qtype = (uint16_t)((q[qend - 4] << 8) | q[qend - 3]);
  int found = g_rcode == 0 && (qtype == RR_A || qtype == RR_AAAA);
  size_t rdata_len = qtype == RR_A ? 4u : 16u;
  size_t total = qend + (found ? 12u + rdata_len : 0u);
  if (total > cap)
    return -1;
  memset(resp, 0, total);
  resp[0] = q[0];
  resp[1] = q[1];
  resp[2] = 0x81;
  resp[3] = (uint8_t)(0x80 | (g_rcode & 0x0f));
  resp[5] = 1;
  resp[7] = found ? 1 : 0;
  memcpy(resp + 12, q + 12, qend - 12);
  if (found) {
    uint8_t *a = resp + qend;
    a[0] = 0xc0;
    a[1] = 0x0c;
    a[2] = (uint8_t)(qtype >> 8);
    a[3] = (uint8_t)qtype;
    a[5] = 1;
    a[9] = 60;
    a[11] = (uint8_t)rdata_len;
    if (qtype == RR_A) {
      a[12] = 192;
      a[13] = 0;
      a[14] = 2;
      a[15] = 7;
    } else {
      a[12] = 0x20;
      a[13] = 0x01;
      a[14] = 0x0d;
      a[15] = 0xb8;
      a[28] = 1;
    }
  }
  *resp_len = total;
  return 0;
}

c2_status c2_tls_http_perform(const struct hp_http_request *req) {
  g_tls_calls++;
  if (req == NULL || req->resp == NULL || req->resp_len == NULL ||
      req->status == NULL)
    return C2_ERR_ARG;
  size_t len = 0;
  if (build_reply(req->body, req->body_len, req->resp, req->resp_cap, &len) !=
      0)
    return C2_ERR_IO;
  *req->resp_len = len;
  *req->status = 200;
  return C2_OK;
}

static int lookup(const c2_resolver_config *cfg, const char *host,
                  uint16_t qtype, c2_resolver_addrs *out) {
  memset(out, 0, sizeof(*out));
  return c2_resolver_provider_lookup(cfg, host, qtype, out);
}

int main(void) {
  c2_str doh = c2_str_lit("https://1.1.1.1/dns-query");
  c2_str doh2 = c2_str_lit("https://8.8.8.8/dns-query");
  c2_resolver_config cfg = {&doh, NULL};
  c2_resolver_config cfg2 = {&doh2, NULL};
  c2_resolver_addrs out;

  g_rcode = 0;
  CHECK(lookup(&cfg, "example.test", RR_A, &out) == C2_RESOLVER_FOUND);
  CHECK(g_tls_calls == 1);
  CHECK(out.count == 1 && out.addrs[0].addr[3] == 7);

  /* Matching entries are served from memory, case-insensitively. */
  CHECK(lookup(&cfg, "EXAMPLE.TEST", RR_A, &out) == C2_RESOLVER_FOUND);
  CHECK(g_tls_calls == 1);
  CHECK(out.count == 1 && out.addrs[0].addr[3] == 7);

  /* qtype and endpoint are part of the key. */
  CHECK(lookup(&cfg, "example.test", RR_AAAA, &out) == C2_RESOLVER_FOUND);
  CHECK(g_tls_calls == 2);
  CHECK(out.count == 1 && out.addrs[0].family == C2_HOST_FAMILY_V6);
  CHECK(lookup(&cfg2, "example.test", RR_A, &out) == C2_RESOLVER_FOUND);
  CHECK(g_tls_calls == 3);

  /* Answers expire after the cache TTL. */
  g_now_ms += 61000;
  CHECK(lookup(&cfg, "example.test", RR_A, &out) == C2_RESOLVER_FOUND);
  CHECK(g_tls_calls == 4);

  /* NXDOMAIN is not cached. */
  g_rcode = 3;
  CHECK(lookup(&cfg, "missing.test", RR_A, &out) == C2_RESOLVER_NOT_FOUND);
  CHECK(g_tls_calls == 5);
  CHECK(lookup(&cfg, "missing.test", RR_A, &out) == C2_RESOLVER_NOT_FOUND);
  CHECK(g_tls_calls == 6);

  TEST_DONE();
}

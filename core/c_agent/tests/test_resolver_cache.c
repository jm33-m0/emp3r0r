/* DoH provider tests with a stubbed HTTPS exchange.
 *
 * The stub validates the real request contract (URL, POST, headers, body,
 * resolver flags, CA pointer, timeout) and supports injecting HTTP status,
 * malformed, wrong-ID, SERVFAIL, NXDOMAIN and multiple-answer responses. */

#include "resolver_internal.h"

#include "http_poll.h"
#include "test.h"
#include "tls_http.h"

#include <stdlib.h>
#include <string.h>

static uint64_t g_now_ms = 1000;
static int g_tls_calls;
static int g_request_errors;
static int g_rcode;
static long g_status = 200;
static int g_malformed;
static int g_bad_id;
static int g_no_addresses;
static int g_answers = 1;
static const c2_resolver_config *g_cfg;
static char g_expected_url[512];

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
  int address_type = qtype == RR_A || qtype == RR_AAAA;
  int found = g_rcode == 0 && address_type && !g_no_addresses && g_answers > 0;
  size_t rdata_len = qtype == RR_A ? 4u : 16u;
  size_t answer_count = 0;
  if (found) {
    answer_count = qtype == RR_A ? (size_t)g_answers : 1u;
    if (answer_count > 8)
      answer_count = 8;
  }
  size_t answer_size = 12u + rdata_len;
  size_t total = qend + answer_count * answer_size;
  if (total > cap)
    return -1;
  memset(resp, 0, total);
  uint16_t qid = (uint16_t)((q[0] << 8) | q[1]);
  if (g_bad_id)
    qid ^= 1u;
  resp[0] = (uint8_t)(qid >> 8);
  resp[1] = (uint8_t)qid;
  resp[2] = 0x81;
  resp[3] = (uint8_t)(0x80 | (g_rcode & 0x0f));
  resp[5] = 1;
  resp[6] = (uint8_t)(answer_count >> 8);
  resp[7] = (uint8_t)answer_count;
  memcpy(resp + 12, q + 12, qend - 12);
  size_t off = qend;
  for (size_t i = 0; i < answer_count; i++) {
    uint8_t *a = resp + off;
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
      a[15] = (uint8_t)(7 + i);
    } else {
      a[12] = 0x20;
      a[13] = 0x01;
      a[14] = 0x0d;
      a[15] = 0xb8;
      a[27] = 1;
    }
    off += answer_size;
  }
  *resp_len = total;
  return 0;
}

static int has_header(const struct hp_http_request *req, const char *name) {
  if (req->headers == NULL)
    return 0;
  size_t nlen = strlen(name);
  for (size_t i = 0; i < req->header_count; i++) {
    const char *line = req->headers[i];
    if (line != NULL && strncmp(line, name, nlen) == 0 && line[nlen] == ':')
      return 1;
  }
  return 0;
}

c2_status c2_tls_http_perform(const struct hp_http_request *req) {
  g_tls_calls++;
  if (req == NULL || req->resp == NULL || req->resp_len == NULL ||
      req->status == NULL) {
    g_request_errors++;
    return C2_ERR_ARG;
  }
  if (req->url == NULL || strcmp(req->url, g_expected_url) != 0 ||
      req->method == NULL || strcmp(req->method, "POST") != 0)
    g_request_errors++;
  if (req->body == NULL || req->body_len < 16 || !has_header(req, "Accept"))
    g_request_errors++;
  if (req->headers != NULL) {
    int content_ok = 0;
    for (size_t i = 0; i < req->header_count; i++) {
      if (req->headers[i] != NULL &&
          strcmp(req->headers[i], "Content-Type: application/dns-message") == 0)
        content_ok = 1;
    }
    if (!content_ok)
      g_request_errors++;
  }
  if (req->resolve_system != 1 || req->trust_system_roots != 1 ||
      req->doh_server != NULL || req->timeout_s <= 0)
    g_request_errors++;
  if (g_cfg != NULL && req->ca_pem != g_cfg->ca_pem)
    g_request_errors++;

  *req->status = g_status;
  if (g_status != 200) {
    const char msg[] = "server error";
    size_t n = sizeof(msg) - 1;
    if (n > req->resp_cap)
      n = req->resp_cap;
    memcpy(req->resp, msg, n);
    *req->resp_len = n;
    return C2_OK;
  }
  if (g_malformed) {
    const uint8_t bad[] = {0xde, 0xad, 0xbe, 0xef};
    size_t n = sizeof(bad);
    if (n > req->resp_cap)
      n = req->resp_cap;
    memcpy(req->resp, bad, n);
    *req->resp_len = n;
    return C2_OK;
  }
  size_t len = 0;
  if (build_reply(req->body, req->body_len, req->resp, req->resp_cap, &len) !=
      0)
    return C2_ERR_IO;
  *req->resp_len = len;
  return C2_OK;
}

static int lookup(const c2_resolver_config *cfg, const char *host,
                  uint16_t qtype, c2_resolver_addrs *out) {
  memset(out, 0, sizeof(*out));
  g_cfg = cfg;
  g_request_errors = 0;
  const c2_str *url = cfg != NULL ? cfg->doh_server : NULL;
  if (url != NULL && url->ptr != NULL)
    snprintf(g_expected_url, sizeof(g_expected_url), "%.*s", (int)url->len,
             url->ptr);
  else
    snprintf(g_expected_url, sizeof(g_expected_url),
             "https://1.1.1.1/dns-query");
  int rc = c2_resolver_provider_lookup(cfg, host, qtype, out);
  if (rc == C2_RESOLVER_FOUND || g_tls_calls > 0)
    CHECK(g_request_errors == 0);
  return rc;
}

int main(void) {
  c2_str doh = c2_str_lit("https://1.1.1.1/dns-query");
  c2_str doh2 = c2_str_lit("https://8.8.8.8/dns-query");
  c2_str ca = c2_str_lit("-----BEGIN CERTIFICATE-----\nTEST\n");
  c2_resolver_config cfg = {&doh, &ca};
  c2_resolver_config cfg2 = {&doh2, &ca};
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

  /* Multiple A records are preserved and cached. */
  g_answers = 2;
  CHECK(lookup(&cfg, "multi.test", RR_A, &out) == C2_RESOLVER_FOUND);
  CHECK(g_tls_calls == 4);
  CHECK(out.count == 2 && out.addrs[1].addr[3] == 8);
  CHECK(lookup(&cfg, "multi.test", RR_A, &out) == C2_RESOLVER_FOUND);
  CHECK(g_tls_calls == 4);
  CHECK(out.count == 2);
  g_answers = 1;

  /* Answers expire after the cache TTL. */
  g_now_ms += 61000;
  CHECK(lookup(&cfg, "example.test", RR_A, &out) == C2_RESOLVER_FOUND);
  CHECK(g_tls_calls == 5);

  /* HTTP failure, malformed payload, wrong ID, SERVFAIL and empty answers are
   * errors and are never cached. Each retry must hit the network again. */
  g_status = 500;
  CHECK(lookup(&cfg, "status.test", RR_A, &out) == C2_RESOLVER_ERROR);
  CHECK(g_tls_calls == 6);
  g_status = 200;
  CHECK(lookup(&cfg, "status.test", RR_A, &out) == C2_RESOLVER_FOUND);
  CHECK(g_tls_calls == 7);

  g_malformed = 1;
  CHECK(lookup(&cfg, "malformed.test", RR_A, &out) == C2_RESOLVER_ERROR);
  CHECK(g_tls_calls == 8);
  g_malformed = 0;
  CHECK(lookup(&cfg, "malformed.test", RR_A, &out) == C2_RESOLVER_FOUND);
  CHECK(g_tls_calls == 9);

  g_bad_id = 1;
  CHECK(lookup(&cfg, "badid.test", RR_A, &out) == C2_RESOLVER_ERROR);
  CHECK(g_tls_calls == 10);
  g_bad_id = 0;
  CHECK(lookup(&cfg, "badid.test", RR_A, &out) == C2_RESOLVER_FOUND);
  CHECK(g_tls_calls == 11);

  g_rcode = 2; /* SERVFAIL */
  CHECK(lookup(&cfg, "servfail.test", RR_A, &out) == C2_RESOLVER_ERROR);
  CHECK(g_tls_calls == 12);
  CHECK(lookup(&cfg, "servfail.test", RR_A, &out) == C2_RESOLVER_ERROR);
  CHECK(g_tls_calls == 13);

  /* Empty NOERROR (NODATA) returns C2_RESOLVER_NO_DATA and is cached so
   * IPv4-only hosts do not repeat HTTPS AAAA lookups on every poll. */
  g_rcode = 0;
  g_no_addresses = 1;
  CHECK(lookup(&cfg, "empty.test", RR_AAAA, &out) == C2_RESOLVER_NO_DATA);
  CHECK(g_tls_calls == 14);
  CHECK(lookup(&cfg, "empty.test", RR_AAAA, &out) == C2_RESOLVER_NO_DATA);
  CHECK(g_tls_calls == 14);
  g_no_addresses = 0;

  /* NXDOMAIN is not cached. */
  g_rcode = 3;
  CHECK(lookup(&cfg, "missing.test", RR_A, &out) == C2_RESOLVER_NOT_FOUND);
  CHECK(g_tls_calls == 15);
  CHECK(lookup(&cfg, "missing.test", RR_A, &out) == C2_RESOLVER_NOT_FOUND);
  CHECK(g_tls_calls == 16);

  /* Plaintext http:// DoH endpoints are rejected before issuing a request. */
  g_rcode = 0;
  c2_str bad_doh = c2_str_lit("http://1.1.1.1/dns-query");
  c2_resolver_config bad_cfg = {&bad_doh, &ca};
  CHECK(lookup(&bad_cfg, "example.test", RR_A, &out) == C2_RESOLVER_ERROR);
  CHECK(g_tls_calls == 16);

  TEST_DONE();
}

/* Resolver module tests: numeric fast path, DNS query/reply construction and
 * SPCDNS response decoding against a stub provider. */

#include "resolver_internal.h"

#include "test.h"

#include <string.h>

#define TEST_ADDR_COUNT 3

static uint8_t g_family = C2_HOST_FAMILY_V4;
static c2_host_addr g_addrs[TEST_ADDR_COUNT];
static size_t g_addr_count;
static int g_lookup_status = C2_RESOLVER_FOUND;

const char *c2_resolver_provider_name(void) {
  return "test";
}

int c2_resolver_provider_lookup(const c2_resolver_config *cfg, const char *host,
                                uint16_t qtype, c2_resolver_addrs *out) {
  (void)cfg;
  (void)host;
  (void)qtype;
  if (g_lookup_status != C2_RESOLVER_FOUND)
    return g_lookup_status;
  for (size_t i = 0; i < g_addr_count; i++) {
    if (g_addrs[i].family == g_family)
      c2_resolver_add_addr(out, g_addrs[i].family, g_addrs[i].addr,
                           g_addrs[i].scope_id);
  }
  return C2_RESOLVER_FOUND;
}

static void set_v4(c2_host_addr *a, uint8_t a0, uint8_t a1, uint8_t a2,
                   uint8_t a3) {
  memset(a, 0, sizeof(*a));
  a->family = C2_HOST_FAMILY_V4;
  a->addr[0] = a0;
  a->addr[1] = a1;
  a->addr[2] = a2;
  a->addr[3] = a3;
}

int main(void) {
  c2_resolver_config cfg;
  memset(&cfg, 0, sizeof(cfg));
  c2_str doh = c2_str_lit("https://1.1.1.1/dns-query");
  cfg.doh_server = &doh;

  c2_resolver_addrs out;
  CHECK(c2_resolver_resolve(&cfg, "127.0.0.1", &out) == 0);
  CHECK(out.count == 1);
  if (out.count == 1) {
    CHECK(out.addrs[0].family == C2_HOST_FAMILY_V4);
    CHECK(out.addrs[0].addr[0] == 127);
    CHECK(out.addrs[0].addr[3] == 1);
  }
  CHECK(c2_resolver_resolve(&cfg, "::1", &out) == 0);
  CHECK(out.count == 1 && out.addrs[0].family == C2_HOST_FAMILY_V6);
  CHECK(c2_resolver_resolve(&cfg, "", &out) != 0);
  CHECK(c2_resolver_resolve(&cfg, "localhost", &out) == 0);
  CHECK(out.count >= 1);

  /* Provider-backed query -> reply round trip via the SPCDNS codec. */
  memset(g_addrs, 0, sizeof(g_addrs));
  set_v4(&g_addrs[0], 192, 0, 2, 1);
  set_v4(&g_addrs[1], 192, 0, 2, 2);
  g_addr_count = 2;
  g_family = C2_HOST_FAMILY_V4;
  g_lookup_status = C2_RESOLVER_FOUND;
  uint8_t query[512];
  size_t query_len = 0;
  CHECK(c2_resolver_dns_build_query("example.test", RR_A, 0x1234, query,
                                    sizeof(query), &query_len) == 0);
  uint8_t reply[4096];
  size_t reply_len = 0;
  CHECK(c2_resolver_query(&cfg, query, query_len, reply, sizeof(reply),
                          &reply_len) == 0);
  CHECK(reply_len > 12);
  c2_resolver_addrs answers;
  int rcode = -1;
  CHECK(c2_resolver_dns_decode_addrs(reply, reply_len, 0x1234, RR_A, &answers,
                                     &rcode) == 0);
  CHECK(rcode == 0);
  CHECK(answers.count == 2);
  if (answers.count == 2) {
    CHECK(answers.addrs[0].family == C2_HOST_FAMILY_V4);
    CHECK(answers.addrs[0].addr[3] == 1);
    CHECK(answers.addrs[1].addr[3] == 2);
  }

  /* NXDOMAIN mapping and malformed query rejection. */
  g_lookup_status = C2_RESOLVER_NOT_FOUND;
  CHECK(c2_resolver_query(&cfg, query, query_len, reply, sizeof(reply),
                          &reply_len) == 0);
  CHECK(c2_resolver_dns_decode_addrs(reply, reply_len, 0x1234, RR_A, &answers,
                                     &rcode) == 0);
  CHECK(rcode == 3);
  CHECK(answers.count == 0);
  CHECK(c2_resolver_query(&cfg, query, 5, reply, sizeof(reply), &reply_len) !=
        0);
  uint8_t bad[16];
  memset(bad, 0xff, sizeof(bad));
  CHECK(c2_resolver_dns_decode_addrs(bad, sizeof(bad), 0x1234, RR_A, &answers,
                                     &rcode) != 0);

  /* AAAA replies carry a 16-byte address. */
  memset(g_addrs, 0, sizeof(g_addrs));
  g_addrs[0].family = C2_HOST_FAMILY_V6;
  g_addrs[0].addr[15] = 1;
  g_addr_count = 1;
  g_family = C2_HOST_FAMILY_V6;
  g_lookup_status = C2_RESOLVER_FOUND;
  CHECK(c2_resolver_dns_build_query("v6.test", RR_AAAA, 0x4321, query,
                                    sizeof(query), &query_len) == 0);
  CHECK(c2_resolver_query(&cfg, query, query_len, reply, sizeof(reply),
                          &reply_len) == 0);
  CHECK(c2_resolver_dns_decode_addrs(reply, reply_len, 0x4321, RR_AAAA,
                                     &answers, &rcode) == 0);
  CHECK(rcode == 0 && answers.count == 1);
  if (answers.count == 1) {
    CHECK(answers.addrs[0].family == C2_HOST_FAMILY_V6);
    CHECK(answers.addrs[0].addr[15] == 1);
  }
  TEST_DONE();
}

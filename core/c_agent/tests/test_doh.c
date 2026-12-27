/* Resolver module tests: numeric fast path, DNS query/reply construction and
 * SPCDNS response decoding against a stub provider. */

#include "resolver_internal.h"

#include "dns.h"
#include "test.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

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

static int udp_forward_responder(uint16_t *port) {
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0)
    return -1;
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  if (bind(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
    close(fd);
    return -1;
  }
  socklen_t len = sizeof(addr);
  if (getsockname(fd, (struct sockaddr *)&addr, &len) != 0) {
    close(fd);
    return -1;
  }
  *port = ntohs(addr.sin_port);
  pid_t pid = fork();
  if (pid == 0) {
    alarm(5);
    uint8_t query[512];
    struct sockaddr_in peer;
    socklen_t peer_len = sizeof(peer);
    ssize_t n = recvfrom(fd, query, sizeof(query), 0, (struct sockaddr *)&peer,
                         &peer_len);
    if (n < 12)
      _exit(2);
    query[2] = 0x81;
    query[3] = 0x80;
    ssize_t sent =
        sendto(fd, query, (size_t)n, 0, (struct sockaddr *)&peer, peer_len);
    close(fd);
    _exit(sent == n ? 0 : 3);
  }
  close(fd);
  return (int)pid;
}

static void test_udp_forwarding(void) {
  uint8_t query[512];
  size_t query_len = 0;
  CHECK(c2_resolver_dns_build_query("example.test", RR_A, 0x5566, query,
                                    sizeof(query), &query_len) == 0);
  uint16_t port = 0;
  pid_t child = (pid_t)udp_forward_responder(&port);
  CHECK(child > 0);
  if (child > 0) {
    char server[64];
    snprintf(server, sizeof(server), "127.0.0.1:%u", (unsigned)port);
    uint8_t reply[512];
    size_t reply_len = 0;
    CHECK(c2_resolver_forward_udp(query, query_len, server, reply,
                                  sizeof(reply), &reply_len, 1000) == 0);
    CHECK_EQ_LONG(reply_len, query_len);
    CHECK(reply_len >= 12 && reply[0] == 0x55 && reply[1] == 0x66 &&
          reply[2] == 0x81 && reply[3] == 0x80);
    int status = 0;
    CHECK(waitpid(child, &status, 0) == child);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  }
  uint8_t reply[512];
  size_t reply_len = 0;
  CHECK(c2_resolver_forward_udp(query, query_len, "[::1", reply, sizeof(reply),
                                &reply_len, 100) == -1);
  CHECK(c2_resolver_forward_udp(query, query_len, "127.0.0.1:0", reply,
                                sizeof(reply), &reply_len, 100) == -1);
  /* Non-DNS raw bytes must be rejected before touching UDP. */
  static const uint8_t junk[16] = "not-a-dns-query";
  CHECK(c2_resolver_forward_udp(junk, sizeof(junk), "127.0.0.1:53", reply,
                                sizeof(reply), &reply_len, 100) == -1);
}

static void test_spcdns_malformed_rrs(void) {
  c2_resolver_addrs answers;
  int rcode = 0;
  /* Truncated OPT with 4-byte option + 2 trailing bytes (RDLENGTH=6). */
  static const uint8_t bad_opt[] = {
      0x12, 0x34, 0x81, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x00, 0x01, 0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, 0x00,
      0x00, 0x00, 0x06, 0x00, 0x0a, 0x00, 0x00, 0xaa, 0xbb,
  };
  CHECK(c2_resolver_dns_decode_addrs(bad_opt, sizeof(bad_opt), 0x1234, RR_A,
                                     &answers, &rcode) != 0);
  /* Truncated SOA: RDLENGTH=20 but two root labels consume 2 bytes leaving 18. */
  static const uint8_t bad_soa[] = {
      0x12, 0x34, 0x81, 0x80, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
      0x00, 0x00, 0x00, 0x06, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00,
      0x14, 0x00, 0x00, 0,    0,    0,    0,    0,    0,    0,    0,
      0,    0,    0,    0,    0,    0,    0,    0,    0,    0,
  };
  CHECK(c2_resolver_dns_decode_addrs(bad_soa, sizeof(bad_soa), 0x1234, RR_A,
                                     &answers, &rcode) != 0);
  /* Empty HINFO RR (RDLENGTH=0 at EOF). */
  static const uint8_t bad_hinfo[] = {
      0x12, 0x34, 0x81, 0x80, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
      0x00, 0x00, 0x0d, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x00,
  };
  CHECK(c2_resolver_dns_decode_addrs(bad_hinfo, sizeof(bad_hinfo), 0x1234, RR_A,
                                     &answers, &rcode) != 0);
  /* Non-CLASS_IN A record must be ignored. */
  static const uint8_t non_in_a[] = {
      0x12, 0x34, 0x81, 0x80, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
      0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x03, /* CLASS_CH */
      0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 192,  0,    2,    9,
  };
  CHECK(c2_resolver_dns_decode_addrs(non_in_a, sizeof(non_in_a), 0x1234, RR_A,
                                     &answers, &rcode) == 0);
  CHECK(answers.count == 0);

  /* Exact 93-byte fuzz_doh reproducer that previously exhausted the 64 KiB
   * decode arena and aborted in pblock_okay() inside align_memory(). */
  static const uint8_t fuzz_crash_opt[] = {
      0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0xa7, 0x02, 0x00, 0x00, 0x01,
      0x00, 0xf6, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00,
      0x0f, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
      0x29, 0x00, 0x00, 0x00, 0x00, 0x29, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x00, 0x29, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00,
      0x00, 0x0f, 0x02, 0x00, 0x00, 0x00, 0x00, 0x34, 0x01, 0x00, 0x00, 0x01,
      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x0d, 0x0c, 0x0c, 0x0c, 0x0c,
      0x0c, 0x0c, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14,
  };
  uint8_t reply[4096];
  size_t reply_len = 0;
  CHECK(c2_resolver_query(NULL, fuzz_crash_opt, sizeof(fuzz_crash_opt), reply,
                          sizeof(reply), &reply_len) != 0);
  CHECK(c2_resolver_dns_decode_addrs(fuzz_crash_opt, sizeof(fuzz_crash_opt),
                                     0x1234, RR_A, &answers, &rcode) != 0);

  /* Valid response with an odd-length QNAME followed by an OPT RR carrying
   * both EDNS0RR_NSID and raw options: exercises align_memory() on an
   * unaligned arena pointer before allocating edns0_opt_t entries. */
  static const uint8_t opt_edns[] = {
      0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x01, 0x01, 'a',  0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x29,
      0x04, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0e, 0x00, 0x03, 0x00,
      0x04, '4',  '1',  '4',  '2',  0x00, 0x0a, 0x00, 0x02, 0xaa, 0xbb,
  };
  CHECK(c2_resolver_dns_decode_addrs(opt_edns, sizeof(opt_edns), 0x1234, RR_A,
                                     &answers, &rcode) == 0);
  CHECK(rcode == 0 && answers.count == 0);

  /* Sweep decode arena sizes across exact exhaustion boundaries (dest.size == 0
   * before alloc_struct / align_memory) so every boundary returns cleanly. */
  uint8_t *arena = (uint8_t *)malloc(sizeof(dns_query_t) + 512u);
  CHECK(arena != NULL);
  if (arena != NULL) {
    for (size_t cap = sizeof(dns_query_t); cap <= sizeof(dns_query_t) + 512u;
         cap++) {
      size_t sz = cap;
      dns_rcode_t rc =
          dns_decode((dns_decoded_t *)arena, &sz,
                     (dns_packet_t const *)opt_edns, sizeof(opt_edns));
      CHECK(rc == RCODE_NO_MEMORY || rc == RCODE_OKAY);
    }
    free(arena);
  }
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

  /* NXDOMAIN and NODATA mapping and malformed query rejection. */
  g_lookup_status = C2_RESOLVER_NO_DATA;
  CHECK(c2_resolver_query(&cfg, query, query_len, reply, sizeof(reply),
                          &reply_len) == 0);
  CHECK(c2_resolver_dns_decode_addrs(reply, reply_len, 0x1234, RR_A, &answers,
                                     &rcode) == 0);
  CHECK(rcode == 0);
  CHECK(answers.count == 0);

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
  test_spcdns_malformed_rrs();
  test_udp_forwarding();
  TEST_DONE();
}

/* Resolver module tests: numeric fast path, DNS query/reply construction and
 * SPCDNS response decoding against a stub provider. */

#include "resolver_internal.h"

#include "test.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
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
  test_udp_forwarding();
  TEST_DONE();
}

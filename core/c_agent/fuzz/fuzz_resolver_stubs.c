/* Minimal platform/provider stubs for resolver fuzz targets. */
#include "resolver.h"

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

const char *c2_resolver_provider_name(void) {
  return "fuzz";
}

int c2_resolver_provider_lookup(const c2_resolver_config *cfg, const char *host,
                                uint16_t qtype, c2_resolver_addrs *out) {
  (void)cfg;
  (void)host;
  (void)qtype;
  (void)out;
  return C2_RESOLVER_ERROR;
}

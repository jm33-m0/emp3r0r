/*
 * resolver_system.c — OS resolver provider (RESOLVER=system).
 */

#include "resolver_internal.h"

#include <string.h>

const char *c2_resolver_provider_name(void) {
  return "system";
}

int c2_resolver_provider_lookup(const c2_resolver_config *cfg, const char *host,
                                uint16_t qtype, c2_resolver_addrs *out) {
  (void)cfg;
  if (host == NULL || out == NULL)
    return C2_RESOLVER_ERROR;
  c2_resolver_addrs all;
  if (c2_resolver_resolve_system(host, &all) != 0)
    return C2_RESOLVER_NOT_FOUND;
  uint8_t want = qtype == RR_A      ? C2_HOST_FAMILY_V4
                 : qtype == RR_AAAA ? C2_HOST_FAMILY_V6
                                    : 0;
  if (want == 0)
    return C2_RESOLVER_NOT_FOUND;
  size_t before = out->count;
  for (size_t i = 0; i < all.count; i++) {
    if (all.addrs[i].family == want)
      c2_resolver_add_addr(out, all.addrs[i].family, all.addrs[i].addr,
                           all.addrs[i].scope_id);
  }
  return out->count > before ? C2_RESOLVER_FOUND : C2_RESOLVER_NOT_FOUND;
}

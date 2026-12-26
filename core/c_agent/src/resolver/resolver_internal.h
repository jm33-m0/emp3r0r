#ifndef C2_RESOLVER_INTERNAL_H
#define C2_RESOLVER_INTERNAL_H

#include "resolver.h"

#include "dns.h"

#include <stddef.h>
#include <stdint.h>

/* Provider hooks implemented by src/resolver/resolver_<name>.c. */
const char *c2_resolver_provider_name(void);

/* Query one record type. Appends answers to out (which starts empty for the
 * public call) and returns C2_RESOLVER_FOUND, C2_RESOLVER_NOT_FOUND or
 * C2_RESOLVER_ERROR. */
int c2_resolver_provider_lookup(const c2_resolver_config *cfg, const char *host,
                                uint16_t qtype, c2_resolver_addrs *out);

/* Shared DNS wire helpers built on the vendored SPCDNS codec. */
void c2_resolver_add_addr(c2_resolver_addrs *out, uint8_t family,
                          const uint8_t *addr, uint32_t scope_id);
int c2_resolver_dns_build_query(const char *host, uint16_t qtype, uint16_t id,
                                uint8_t *out, size_t cap, size_t *out_len);
int c2_resolver_dns_decode_addrs(const uint8_t *response, size_t len,
                                 uint16_t expect_id, uint16_t qtype,
                                 c2_resolver_addrs *out, int *rcode);

#endif /* C2_RESOLVER_INTERNAL_H */

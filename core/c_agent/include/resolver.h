#ifndef C2_RESOLVER_H
#define C2_RESOLVER_H

/*
 * resolver.h — pluggable DNS resolution for the C agent.
 *
 * The resolver module owns name resolution for transports and for the C2
 * DNS helper (`!dns_query`). The default provider is DoH over the vendored
 * TLS+HTTP exchange; `RESOLVER=system` selects the OS resolver instead.
 */

#include "common.h"
#include "platform.h"

#ifdef __cplusplus
extern "C" {
#endif

#define C2_RESOLVER_MAX_ADDRS C2_HOST_ADDR_MAX
#define C2_RESOLVER_DEFAULT_DOH "https://1.1.1.1/dns-query"

typedef c2_host_addr c2_resolver_addr;

typedef struct {
  c2_resolver_addr addrs[C2_RESOLVER_MAX_ADDRS];
  size_t count;
} c2_resolver_addrs;

typedef struct {
  const c2_str *doh_server; /* NULL/empty uses C2_RESOLVER_DEFAULT_DOH */
  const c2_str *ca_pem;     /* optional extra trust anchor for DoH */
} c2_resolver_config;

/* Provider result codes (internal providers also use these). */
#define C2_RESOLVER_FOUND 0
#define C2_RESOLVER_NOT_FOUND 1
#define C2_RESOLVER_NO_DATA 2
#define C2_RESOLVER_ERROR -1

/* Name of the selected provider, e.g. "doh" or "system". */
const char *c2_resolver_name(void);

/* Resolve host to IPv4/IPv6 addresses. Numeric hosts and "localhost" bypass
 * the network provider. Returns 0 when at least one address is available. */
int c2_resolver_resolve(const c2_resolver_config *cfg, const char *host,
                        c2_resolver_addrs *out);

/* Resolve with the OS resolver (used for DoH bootstrap and the system
 * provider). Includes numeric hosts. */
int c2_resolver_resolve_system(const char *host, c2_resolver_addrs *out);

/* Resolve one raw DNS query packet and build a DNS response packet. Used by
 * `!dns_query`; returns 0 on success. */
int c2_resolver_query(const c2_resolver_config *cfg, const uint8_t *query,
                      size_t query_len, uint8_t *reply, size_t reply_cap,
                      size_t *reply_len);

/* Forward a raw DNS query to host[:port] over UDP and return the raw reply.
 * Used by `!dns_query --server`. Returns 0 on success. */
int c2_resolver_forward_udp(const uint8_t *query, size_t query_len,
                            const char *server, uint8_t *reply,
                            size_t reply_cap, size_t *reply_len,
                            uint32_t timeout_ms);

#ifdef C2_RESOLVER_FUZZ
/* Fuzz entry point: decode an attacker-controlled DNS response and collect
 * A/AAAA answers without networking. */
int c2_resolver_fuzz_decode(const uint8_t *data, size_t len);
#endif

#ifdef __cplusplus
}
#endif

#endif /* C2_RESOLVER_H */

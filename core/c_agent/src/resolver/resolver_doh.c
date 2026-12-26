/*
 * resolver_doh.c — DNS-over-HTTPS resolver provider.
 *
 * DNS messages are encoded and decoded with the vendored SPCDNS codec and
 * carried over the shared HTTPS exchange (vendored mbedTLS + HTTP/1.1). The
 * DoH endpoint defaults to C2_RESOLVER_DEFAULT_DOH when the build config has
 * no explicit --doh URL.
 */

#include "resolver_internal.h"

#include "http_poll.h"
#include "tls_http.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

/* http_poll resolves the endpoint for every HTTP request; cache successful
 * answers briefly so a module download does not pay a fresh TLS DoH round trip
 * and OS root-store enumeration per request. */
#define DOH_CACHE_ENTRIES 16u
#define DOH_CACHE_TTL_MS 60000u
#define DOH_URL_MAX 512u
#define DOH_SERVER_KEY_MAX DOH_URL_MAX

typedef struct {
  int used;
  char server[DOH_SERVER_KEY_MAX];
  char host[256];
  uint16_t qtype;
  uint64_t expires_ms;
  c2_resolver_addrs addrs;
} doh_cache_entry;

static doh_cache_entry g_doh_cache[DOH_CACHE_ENTRIES];
static atomic_flag g_doh_cache_lock = ATOMIC_FLAG_INIT;
static unsigned g_doh_cache_next;

static void doh_cache_lock(void) {
  while (atomic_flag_test_and_set_explicit(&g_doh_cache_lock,
                                           memory_order_acquire))
    ;
}

static void doh_cache_unlock(void) {
  atomic_flag_clear_explicit(&g_doh_cache_lock, memory_order_release);
}

static int is_https_url(const char *url) {
  static const char prefix[] = "https://";
  if (url == NULL)
    return 0;
  for (size_t i = 0; i < sizeof(prefix) - 1; i++) {
    unsigned char c = (unsigned char)url[i];
    if (c >= 'A' && c <= 'Z')
      c = (unsigned char)(c + 32);
    if (c != (unsigned char)prefix[i])
      return 0;
  }
  return url[sizeof(prefix) - 1] != '\0';
}

static int doh_effective_url(const c2_str *doh_url, char *url, size_t cap) {
  if (url == NULL || cap < 2)
    return -1;
  if (doh_url != NULL && doh_url->ptr != NULL && doh_url->len > 0) {
    if (doh_url->len >= cap)
      return -1;
    memcpy(url, doh_url->ptr, doh_url->len);
    url[doh_url->len] = '\0';
    return is_https_url(url) ? 0 : -1;
  }
  size_t n = sizeof(C2_RESOLVER_DEFAULT_DOH) - 1;
  if (n >= cap)
    return -1;
  memcpy(url, C2_RESOLVER_DEFAULT_DOH, n + 1);
  return 0;
}

static int doh_cache_get(const char *server, const char *host, uint16_t qtype,
                         c2_resolver_addrs *out, int *out_rc) {
  uint64_t now = c2_platform_monotonic_ms();
  if (now == 0 || server == NULL || host == NULL || out == NULL ||
      out_rc == NULL)
    return 0;
  int hit = 0;
  doh_cache_lock();
  for (unsigned i = 0; i < DOH_CACHE_ENTRIES; i++) {
    doh_cache_entry *e = &g_doh_cache[i];
    if (!e->used)
      continue;
    if (e->expires_ms <= now) {
      e->used = 0;
      continue;
    }
    if (e->qtype != qtype || strcmp(e->server, server) != 0 ||
        !c2_str_eq_ci(e->host, host))
      continue;
    for (size_t j = 0; j < e->addrs.count; j++)
      c2_resolver_add_addr(out, e->addrs.addrs[j].family,
                           e->addrs.addrs[j].addr, e->addrs.addrs[j].scope_id);
    *out_rc = e->addrs.count > 0 ? C2_RESOLVER_FOUND : C2_RESOLVER_NO_DATA;
    hit = 1;
    break;
  }
  doh_cache_unlock();
  return hit;
}

static void doh_cache_put(const char *server, const char *host, uint16_t qtype,
                          const c2_resolver_addrs *addrs) {
  uint64_t now = c2_platform_monotonic_ms();
  if (now == 0 || server == NULL || host == NULL || addrs == NULL)
    return;
  if (strlen(server) >= DOH_SERVER_KEY_MAX ||
      strlen(host) >= sizeof(g_doh_cache[0].host))
    return;
  doh_cache_lock();
  doh_cache_entry *slot = NULL;
  doh_cache_entry *free_slot = NULL;
  for (unsigned i = 0; i < DOH_CACHE_ENTRIES; i++) {
    doh_cache_entry *e = &g_doh_cache[i];
    if (!e->used || e->expires_ms <= now) {
      e->used = 0;
      if (free_slot == NULL)
        free_slot = e;
      continue;
    }
    if (e->qtype == qtype && strcmp(e->server, server) == 0 &&
        c2_str_eq_ci(e->host, host)) {
      slot = e;
      break;
    }
  }
  if (slot == NULL)
    slot = free_slot;
  if (slot == NULL)
    slot = &g_doh_cache[g_doh_cache_next++ % DOH_CACHE_ENTRIES];
  memset(slot, 0, sizeof(*slot));
  snprintf(slot->server, sizeof(slot->server), "%s", server);
  snprintf(slot->host, sizeof(slot->host), "%s", host);
  slot->qtype = qtype;
  slot->expires_ms = now + DOH_CACHE_TTL_MS;
  size_t count = addrs->count;
  if (count > C2_RESOLVER_MAX_ADDRS)
    count = C2_RESOLVER_MAX_ADDRS;
  slot->addrs.count = count;
  for (size_t i = 0; i < count; i++)
    slot->addrs.addrs[i] = addrs->addrs[i];
  slot->used = 1;
  doh_cache_unlock();
}

const char *c2_resolver_provider_name(void) {
  return "doh";
}

static uint16_t doh_query_id(void) {
  uint16_t id = 0;
  if (c2_platform_random((uint8_t *)&id, sizeof(id)) != 0)
    id = (uint16_t)c2_platform_monotonic_ms();
  return id;
}

static int doh_post(const c2_str *doh_url, const c2_str *ca_pem,
                    const uint8_t *query, size_t query_len, uint8_t *resp,
                    size_t resp_cap, size_t *resp_len) {
  if (resp_len == NULL)
    return -1;
  *resp_len = 0;
  char url[DOH_URL_MAX];
  if (doh_effective_url(doh_url, url, sizeof(url)) != 0)
    return -1;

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
  /* The DoH endpoint itself uses the OS resolver (numeric by default) and
   * trusts both the configured C2 CA and the platform trust store. */
  req.doh_server = NULL;
  req.resolve_system = 1;
  req.trust_system_roots = 1;
  if (c2_tls_http_perform(&req) != C2_OK || status != 200 || body_len == 0)
    return -1;
  *resp_len = body_len;
  return 0;
}

int c2_resolver_provider_lookup(const c2_resolver_config *cfg, const char *host,
                                uint16_t qtype, c2_resolver_addrs *out) {
  if (host == NULL || out == NULL)
    return C2_RESOLVER_ERROR;
  const c2_str *doh_url = cfg != NULL ? cfg->doh_server : NULL;
  char server[DOH_SERVER_KEY_MAX] = {0};
  if (doh_effective_url(doh_url, server, sizeof(server)) != 0)
    return C2_RESOLVER_ERROR;
  int cached_rc = C2_RESOLVER_ERROR;
  if (doh_cache_get(server, host, qtype, out, &cached_rc))
    return cached_rc;
  uint8_t query[512];
  size_t query_len = 0;
  uint16_t id = doh_query_id();
  if (c2_resolver_dns_build_query(host, qtype, id, query, sizeof(query),
                                  &query_len) != 0)
    return C2_RESOLVER_ERROR;

  size_t resp_cap = 65536u;
  uint8_t *resp = (uint8_t *)malloc(resp_cap);
  if (resp == NULL)
    return C2_RESOLVER_ERROR;
  const c2_str *ca_pem = cfg != NULL ? cfg->ca_pem : NULL;
  size_t resp_len = 0;
  int rc = C2_RESOLVER_ERROR;
  if (doh_post(doh_url, ca_pem, query, query_len, resp, resp_cap, &resp_len) ==
      0) {
    c2_resolver_addrs got;
    memset(&got, 0, sizeof(got));
    int rcode = 0;
    if (c2_resolver_dns_decode_addrs(resp, resp_len, id, qtype, &got, &rcode) !=
        0) {
      rc = C2_RESOLVER_ERROR;
    } else if (rcode == RCODE_NAME_ERROR) {
      rc = C2_RESOLVER_NOT_FOUND;
    } else if (rcode != RCODE_OKAY) {
      rc = C2_RESOLVER_ERROR;
    } else if (got.count == 0) {
      if (server[0] != '\0')
        doh_cache_put(server, host, qtype, &got);
      rc = C2_RESOLVER_NO_DATA;
    } else {
      for (size_t i = 0; i < got.count; i++)
        c2_resolver_add_addr(out, got.addrs[i].family, got.addrs[i].addr,
                             got.addrs[i].scope_id);
      if (server[0] != '\0')
        doh_cache_put(server, host, qtype, &got);
      rc = C2_RESOLVER_FOUND;
    }
  }
  free(resp);
  return rc;
}

/*
 * resolver.c — pluggable DNS resolution and `!dns_query` wire helpers.
 *
 * The selected provider (resolver_doh.c by default, resolver_system.c for
 * RESOLVER=system) owns the network lookup. This file owns provider-neutral
 * address handling, DNS wire encoding/decoding through the vendored SPCDNS
 * codec, and response construction for the C2 DNS helper.
 */

#include "resolver_internal.h"

#include "dns.h"

#include <stdlib.h>
#include <string.h>

#define C2_RESOLVER_QUERY_MAX 4096u
#define C2_RESOLVER_DECODE_CAP (256u * 1024u)

void c2_resolver_add_addr(c2_resolver_addrs *out, uint8_t family,
                          const uint8_t *addr, uint32_t scope_id) {
  if (out == NULL || addr == NULL ||
      (family != C2_HOST_FAMILY_V4 && family != C2_HOST_FAMILY_V6) ||
      out->count >= C2_RESOLVER_MAX_ADDRS)
    return;
  size_t len = family == C2_HOST_FAMILY_V4 ? 4u : 16u;
  for (size_t i = 0; i < out->count; i++) {
    if (out->addrs[i].family == family && out->addrs[i].scope_id == scope_id &&
        memcmp(out->addrs[i].addr, addr, len) == 0)
      return;
  }
  c2_resolver_addr *dst = &out->addrs[out->count++];
  memset(dst, 0, sizeof(*dst));
  dst->family = family;
  dst->scope_id = scope_id;
  memcpy(dst->addr, addr, len);
}

const char *c2_resolver_name(void) {
  return c2_resolver_provider_name();
}

int c2_resolver_resolve_system(const char *host, c2_resolver_addrs *out) {
  if (out == NULL)
    return -1;
  memset(out, 0, sizeof(*out));
  if (host == NULL || host[0] == '\0')
    return -1;
  size_t count = 0;
  if (c2_platform_resolve_host(host, out->addrs, C2_RESOLVER_MAX_ADDRS,
                               &count) != 0 ||
      count == 0)
    return -1;
  out->count = count;
  return 0;
}

static int clean_host(const char *host, char *out, size_t cap) {
  if (host == NULL || host[0] == '\0' || out == NULL || cap < 2)
    return -1;
  size_t len = strlen(host);
  if (len >= cap)
    return -1;
  if (len > 1 && host[len - 1] == '.')
    len--;
  if (len == 0 || len >= cap || (len == 1 && host[0] == '.'))
    return -1;
  memcpy(out, host, len);
  out[len] = '\0';
  return 0;
}

static int family_for_qtype(uint16_t qtype, uint8_t *family) {
  if (qtype == RR_A) {
    *family = C2_HOST_FAMILY_V4;
    return 0;
  }
  if (qtype == RR_AAAA) {
    *family = C2_HOST_FAMILY_V6;
    return 0;
  }
  return -1;
}

static int resolver_lookup_type(const c2_resolver_config *cfg, const char *host,
                                uint16_t qtype, c2_resolver_addrs *out) {
  char clean[256];
  if (clean_host(host, clean, sizeof(clean)) != 0)
    return C2_RESOLVER_ERROR;
  uint8_t want_family = 0;
  if (family_for_qtype(qtype, &want_family) != 0)
    return C2_RESOLVER_NOT_FOUND;

  if (c2_str_eq_ci(clean, "localhost")) {
    size_t before = out->count;
    if (want_family == C2_HOST_FAMILY_V4) {
      static const uint8_t v4[4] = {127, 0, 0, 1};
      c2_resolver_add_addr(out, C2_HOST_FAMILY_V4, v4, 0);
    } else {
      static const uint8_t v6[16] = {0, 0, 0, 0, 0, 0, 0, 0,
                                     0, 0, 0, 0, 0, 0, 0, 1};
      c2_resolver_add_addr(out, C2_HOST_FAMILY_V6, v6, 0);
    }
    return out->count > before ? C2_RESOLVER_FOUND : C2_RESOLVER_NO_DATA;
  }

  c2_host_addr numeric;
  if (c2_platform_parse_ip(clean, &numeric) == 0) {
    if (numeric.family == want_family) {
      size_t before = out->count;
      c2_resolver_add_addr(out, numeric.family, numeric.addr, numeric.scope_id);
      return out->count > before ? C2_RESOLVER_FOUND : C2_RESOLVER_NO_DATA;
    }
    return C2_RESOLVER_NO_DATA;
  }

  size_t before = out->count;
  int rc = c2_resolver_provider_lookup(cfg, clean, qtype, out);
  if (rc == C2_RESOLVER_FOUND && out->count == before)
    return C2_RESOLVER_NO_DATA;
  return rc;
}

int c2_resolver_resolve(const c2_resolver_config *cfg, const char *host,
                        c2_resolver_addrs *out) {
  if (out == NULL)
    return -1;
  memset(out, 0, sizeof(*out));
  if (host == NULL || host[0] == '\0')
    return -1;
  (void)resolver_lookup_type(cfg, host, RR_A, out);
  (void)resolver_lookup_type(cfg, host, RR_AAAA, out);
  return out->count > 0 ? C2_RESOLVER_FOUND : C2_RESOLVER_ERROR;
}

int c2_resolver_dns_build_query(const char *host, uint16_t qtype, uint16_t id,
                                uint8_t *out, size_t cap, size_t *out_len) {
  if (out_len == NULL)
    return -1;
  *out_len = 0;
  if (host == NULL || out == NULL || cap < 12 || qtype == RR_OPT)
    return -1;
  char name[256];
  if (clean_host(host, name, sizeof(name)) != 0)
    return -1;
  size_t name_len = strlen(name);
  if (name_len > 253)
    return -1;
  /* SPCDNS requires an FQDN with a trailing dot; validate labels first. */
  size_t label_start = 0;
  for (size_t i = 0; i <= name_len; i++) {
    if (i == name_len || name[i] == '.') {
      size_t label_len = i - label_start;
      if (label_len == 0 || label_len > 63)
        return -1;
      label_start = i + 1;
    }
  }
  name[name_len++] = '.';
  name[name_len] = '\0';

  dns_packet_t packet[DNS_BUFFER_UDP];
  size_t pkt_len = sizeof(packet);
  dns_query_t query;
  memset(&query, 0, sizeof(query));
  query.id = (int)id;
  query.query = true;
  query.rd = true;
  query.qdcount = 1;
  dns_question_t question;
  memset(&question, 0, sizeof(question));
  question.name = name;
  question.type = (dns_type_t)qtype;
  question.class = CLASS_IN;
  query.questions = &question;
  dns_rcode_t rc = dns_encode(packet, &pkt_len, &query);
  if (rc != RCODE_OKAY || pkt_len < 12 || pkt_len > cap)
    return -1;
  memcpy(out, packet, pkt_len);
  *out_len = pkt_len;
  return 0;
}

int c2_resolver_dns_decode_addrs(const uint8_t *response, size_t len,
                                 uint16_t expect_id, uint16_t qtype,
                                 c2_resolver_addrs *out, int *rcode) {
  if (rcode != NULL)
    *rcode = RCODE_SERVER_FAILURE;
  if (out != NULL)
    memset(out, 0, sizeof(*out));
  if (response == NULL || out == NULL || len < 12 || len > 65535u)
    return -1;
  uint8_t *input = (uint8_t *)malloc(len);
  uint8_t *decoded = (uint8_t *)malloc(C2_RESOLVER_DECODE_CAP);
  if (input == NULL || decoded == NULL) {
    free(input);
    free(decoded);
    return -1;
  }
  memcpy(input, response, len);
  size_t decoded_len = C2_RESOLVER_DECODE_CAP;
  dns_rcode_t rc = dns_decode((dns_decoded_t *)decoded, &decoded_len,
                              (dns_packet_t const *)input, len);
  free(input);
  if (rc != RCODE_OKAY) {
    free(decoded);
    return -1;
  }
  dns_query_t *resp = (dns_query_t *)decoded;
  if (resp->query || resp->id != (int)expect_id) {
    free(decoded);
    return -1;
  }
  if (rcode != NULL)
    *rcode = (int)resp->rcode;
  for (size_t i = 0; i < resp->ancount; i++) {
    dns_answer_t *ans = &resp->answers[i];
    if (ans->generic.class != CLASS_IN)
      continue;
    if (ans->generic.type == RR_A && qtype == RR_A) {
      c2_resolver_add_addr(out, C2_HOST_FAMILY_V4,
                           (const uint8_t *)&ans->a.address, 0);
    } else if (ans->generic.type == RR_AAAA && qtype == RR_AAAA) {
      c2_resolver_add_addr(out, C2_HOST_FAMILY_V6, ans->aaaa.address.s6_addr,
                           0);
    }
  }
  free(decoded);
  return 0;
}

static int parse_query_packet(const uint8_t *query, size_t query_len,
                              uint16_t *id, uint16_t *qtype, int *rd,
                              char *qname, size_t qname_cap) {
  if (query == NULL || query_len < 12 || query_len > C2_RESOLVER_QUERY_MAX)
    return -1;
  uint8_t *input = (uint8_t *)malloc(query_len);
  uint8_t *decoded = (uint8_t *)malloc(64u * 1024u);
  if (input == NULL || decoded == NULL) {
    free(input);
    free(decoded);
    return -1;
  }
  memcpy(input, query, query_len);
  size_t decoded_len = 64u * 1024u;
  dns_rcode_t rc = dns_decode((dns_decoded_t *)decoded, &decoded_len,
                              (dns_packet_t const *)input, query_len);
  free(input);
  if (rc != RCODE_OKAY) {
    free(decoded);
    return -1;
  }
  dns_query_t *q = (dns_query_t *)decoded;
  int ok = 0;
  if (q->query && q->qdcount == 1 && q->questions != NULL &&
      q->questions[0].name != NULL && q->questions[0].class == CLASS_IN &&
      q->questions[0].type != RR_OPT) {
    const char *name = q->questions[0].name;
    size_t n = strlen(name);
    if (n > 0 && n < qname_cap && !(n == 1 && name[0] == '.')) {
      memcpy(qname, name, n + 1);
      *id = (uint16_t)q->id;
      *qtype = (uint16_t)q->questions[0].type;
      *rd = q->rd ? 1 : 0;
      ok = 1;
    }
  }
  free(decoded);
  return ok ? 0 : -1;
}

static int build_dns_reply(uint16_t id, int rd, const char *qname,
                           uint16_t qtype, const c2_resolver_addrs *addrs,
                           int rcode, uint8_t *reply, size_t reply_cap,
                           size_t *reply_len) {
  if (reply == NULL || reply_cap < 12 || qname == NULL)
    return -1;
  size_t answer_cap = 0;
  if (addrs != NULL) {
    for (size_t i = 0; i < addrs->count && answer_cap < C2_RESOLVER_MAX_ADDRS;
         i++) {
      if ((qtype == RR_A && addrs->addrs[i].family == C2_HOST_FAMILY_V4) ||
          (qtype == RR_AAAA && addrs->addrs[i].family == C2_HOST_FAMILY_V6))
        answer_cap++;
    }
  }
  dns_answer_t *answers =
      answer_cap ? (dns_answer_t *)calloc(answer_cap, sizeof(*answers)) : NULL;
  if (answer_cap && answers == NULL)
    return -1;
  size_t n = 0;
  if (addrs != NULL) {
    for (size_t i = 0;
         i < addrs->count && n < answer_cap && n < C2_RESOLVER_MAX_ADDRS; i++) {
      const c2_resolver_addr *a = &addrs->addrs[i];
      if (qtype == RR_A && a->family == C2_HOST_FAMILY_V4) {
        dns_a_t *rr = &answers[n++].a;
        memset(rr, 0, sizeof(*rr));
        rr->name = qname;
        rr->type = RR_A;
        rr->class = CLASS_IN;
        rr->ttl = 60;
        memcpy(&rr->address, a->addr, 4);
      } else if (qtype == RR_AAAA && a->family == C2_HOST_FAMILY_V6) {
        dns_aaaa_t *rr = &answers[n++].aaaa;
        memset(rr, 0, sizeof(*rr));
        rr->name = qname;
        rr->type = RR_AAAA;
        rr->class = CLASS_IN;
        rr->ttl = 60;
        memcpy(rr->address.s6_addr, a->addr, 16);
      }
    }
  }

  dns_query_t resp;
  memset(&resp, 0, sizeof(resp));
  resp.id = (int)id;
  resp.query = false;
  resp.rd = rd != 0;
  resp.ra = true;
  resp.rcode = (dns_rcode_t)(rcode & 0x0f);
  resp.qdcount = 1;
  resp.ancount = n;
  dns_question_t question;
  memset(&question, 0, sizeof(question));
  question.name = qname;
  question.type = (dns_type_t)qtype;
  question.class = CLASS_IN;
  resp.questions = &question;
  resp.answers = n ? answers : NULL;

  uint8_t *packet = (uint8_t *)malloc(65535u);
  if (packet == NULL) {
    free(answers);
    return -1;
  }
  size_t plen = 65535u;
  dns_rcode_t rc = dns_encode((dns_packet_t *)packet, &plen, &resp);
  free(answers);
  if (rc != RCODE_OKAY || plen < 12 || plen > reply_cap) {
    free(packet);
    return -1;
  }
  memcpy(reply, packet, plen);
  free(packet);
  if (reply_len != NULL)
    *reply_len = plen;
  return 0;
}

int c2_resolver_query(const c2_resolver_config *cfg, const uint8_t *query,
                      size_t query_len, uint8_t *reply, size_t reply_cap,
                      size_t *reply_len) {
  if (reply_len != NULL)
    *reply_len = 0;
  uint16_t id = 0, qtype = 0;
  int rd = 0;
  char qname[256];
  if (parse_query_packet(query, query_len, &id, &qtype, &rd, qname,
                         sizeof(qname)) != 0)
    return -1;

  c2_resolver_addrs addrs;
  memset(&addrs, 0, sizeof(addrs));
  int rcode = RCODE_OKAY;
  if (qtype == RR_A || qtype == RR_AAAA) {
    int rc = resolver_lookup_type(cfg, qname, qtype, &addrs);
    if (rc == C2_RESOLVER_NOT_FOUND)
      rcode = RCODE_NAME_ERROR;
    else if (rc != C2_RESOLVER_FOUND && rc != C2_RESOLVER_NO_DATA)
      rcode = RCODE_SERVER_FAILURE;
  }
  return build_dns_reply(id, rd, qname, qtype, &addrs, rcode, reply, reply_cap,
                         reply_len);
}

static int split_server(const char *server, char *host, size_t host_cap,
                        char *port, size_t port_cap) {
  if (server == NULL || server[0] == '\0' || host == NULL || port == NULL)
    return -1;
  const char *h = server;
  const char *p = NULL;
  size_t hlen = 0;
  if (server[0] == '[') {
    const char *end = strchr(server, ']');
    if (end == NULL)
      return -1;
    h = server + 1;
    hlen = (size_t)(end - h);
    if (end[1] == ':')
      p = end + 2;
    else if (end[1] != '\0')
      return -1;
  } else {
    const char *colon = strrchr(server, ':');
    const char *first = strchr(server, ':');
    if (colon != NULL && colon == first)
      p = colon + 1;
    hlen = p != NULL ? (size_t)(colon - server) : strlen(server);
  }
  if (hlen == 0 || hlen >= host_cap)
    return -1;
  memcpy(host, h, hlen);
  host[hlen] = '\0';
  const char *ps = p != NULL ? p : "53";
  size_t plen = strlen(ps);
  if (plen == 0 || plen >= port_cap)
    return -1;
  memcpy(port, ps, plen + 1);
  return 0;
}

int c2_resolver_forward_udp(const uint8_t *query, size_t query_len,
                            const char *server, uint8_t *reply,
                            size_t reply_cap, size_t *reply_len,
                            uint32_t timeout_ms) {
  if (reply_len != NULL)
    *reply_len = 0;
  if (query == NULL || query_len < 12 || query_len > C2_RESOLVER_QUERY_MAX ||
      reply == NULL || reply_cap == 0)
    return -1;
  uint16_t id = 0, qtype = 0;
  int rd = 0;
  char qname[256];
  if (parse_query_packet(query, query_len, &id, &qtype, &rd, qname,
                         sizeof(qname)) != 0)
    return -1;
  char host[256], port[16];
  if (split_server(server, host, sizeof(host), port, sizeof(port)) != 0)
    return -1;
  size_t rlen = 0;
  if (c2_platform_udp_exchange(host, port, query, query_len, reply, reply_cap,
                               &rlen, timeout_ms) != 0 ||
      rlen < 12 || reply[0] != query[0] || reply[1] != query[1] ||
      (reply[2] & 0x80u) == 0)
    return -1;
  if (reply_len != NULL)
    *reply_len = rlen;
  return 0;
}

#ifdef C2_RESOLVER_FUZZ
int c2_resolver_fuzz_decode(const uint8_t *data, size_t len) {
  if (data == NULL || len < 12)
    return 0;
  uint16_t id = (uint16_t)(((uint16_t)data[0] << 8) | data[1]);
  uint16_t qtype = (len & 1u) ? RR_AAAA : RR_A;
  c2_resolver_addrs out;
  memset(&out, 0, sizeof(out));
  int rcode = 0;
  (void)c2_resolver_dns_decode_addrs(data, len, id, qtype, &out, &rcode);
  return 0;
}
#endif

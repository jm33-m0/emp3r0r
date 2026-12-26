/*
 * transport_mbedtls.c — HTTP-poll transport over vendored mbedTLS.
 *
 * Plain HTTP URLs use the shared raw exchange; https:// URLs wrap the same
 * hp_http_io contract in an mbedTLS client connection verified against the CA
 * embedded in the agent config (and, for DoH, optionally the platform trust
 * store). Select with TRANSPORT=mbedtls or link it as the DoH TLS helper.
 */

#include "http_poll.h"
#include "http_wire.h"

#include "platform.h"
#include "tls_http.h"

#include <limits.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#if defined(C2_PLATFORM_LINUX)
#include "platform/linux/syscall.h"

#include <errno.h>
#include <sys/socket.h>
#elif defined(C2_PLATFORM_WINDOWS)
#include "../platform/windows/afd.h"
#endif

static int tls_entropy(void *ctx, unsigned char *out, size_t len) {
  (void)ctx;
  return c2_platform_random((uint8_t *)out, len) == 0
             ? 0
             : MBEDTLS_ERR_CTR_DRBG_ENTROPY_SOURCE_FAILED;
}

static int tls_bio_send(void *ctx, const unsigned char *buf, size_t len) {
  int fd = *(int *)ctx;
  size_t off = 0;
  while (off < len) {
    size_t chunk = len - off;
    if (chunk > (size_t)INT_MAX)
      chunk = (size_t)INT_MAX;
#if defined(C2_PLATFORM_LINUX)
    long n = c2_linux_sendto(fd, buf + off, chunk, MSG_NOSIGNAL, NULL, 0);
    if (n == -EINTR)
      continue;
    if (n <= 0)
      return MBEDTLS_ERR_NET_SEND_FAILED;
    off += (size_t)n;
#else
    int n = c2_win_afd_send(fd, buf + off, chunk);
    if (n <= 0)
      return MBEDTLS_ERR_NET_SEND_FAILED;
    off += (size_t)n;
#endif
  }
  return (int)len;
}

static int tls_bio_recv(void *ctx, unsigned char *buf, size_t len) {
  int fd = *(int *)ctx;
  size_t chunk = len > (size_t)INT_MAX ? (size_t)INT_MAX : len;
  for (;;) {
#if defined(C2_PLATFORM_LINUX)
    long n = c2_linux_recvfrom(fd, buf, chunk, 0, NULL, NULL);
    if (n == -EINTR)
      continue;
    if (n < 0)
      return MBEDTLS_ERR_NET_RECV_FAILED;
    return (int)n;
#else
    int n = c2_win_afd_recv(fd, buf, chunk);
    if (n < 0)
      return MBEDTLS_ERR_NET_RECV_FAILED;
    return n;
#endif
  }
}

static int tls_io_send(void *ctx, const uint8_t *buf, size_t len) {
  mbedtls_ssl_context *ssl = (mbedtls_ssl_context *)ctx;
  size_t off = 0;
  while (off < len) {
    size_t chunk = len - off;
    if (chunk > (size_t)INT_MAX)
      chunk = (size_t)INT_MAX;
    int n = mbedtls_ssl_write(ssl, buf + off, chunk);
    if (n == MBEDTLS_ERR_SSL_WANT_WRITE || n == MBEDTLS_ERR_SSL_WANT_READ)
      continue;
    if (n <= 0)
      return -1;
    off += (size_t)n;
  }
  return 0;
}

static int tls_io_recv(void *ctx, uint8_t *buf, size_t cap) {
  mbedtls_ssl_context *ssl = (mbedtls_ssl_context *)ctx;
  if (cap > (size_t)INT_MAX)
    cap = (size_t)INT_MAX;
  for (;;) {
    int n = mbedtls_ssl_read(ssl, buf, cap);
    if (n > 0)
      return n;
    if (n == 0 || n == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY)
      return 0;
    if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE)
      continue;
    return -1;
  }
}

static int tls_parse_pem(mbedtls_x509_crt *ca, const uint8_t *data, size_t len,
                         int allow_partial) {
  if (data == NULL || len == 0)
    return -1;
  unsigned char *buf = (unsigned char *)malloc(len + 1);
  if (buf == NULL)
    return -1;
  memcpy(buf, data, len);
  buf[len] = '\0';
  int rc = mbedtls_x509_crt_parse(ca, buf, len + 1);
  free(buf);
  if (rc == 0)
    return 0;
  return allow_partial && rc > 0 ? 0 : -1;
}

static int tls_load_ca(mbedtls_x509_crt *ca, const c2_str *pem,
                       int system_roots) {
  int loaded = 0;
  if (pem != NULL && pem->ptr != NULL && pem->len > 0) {
    if (tls_parse_pem(ca, (const uint8_t *)pem->ptr, pem->len, 0) != 0)
      return -1;
    loaded = 1;
  }
  if (system_roots) {
    uint8_t *roots = NULL;
    size_t roots_len = 0;
    if (c2_platform_system_roots_pem(&roots, &roots_len) == 0 &&
        roots != NULL && roots_len > 0) {
      int rc = tls_parse_pem(ca, roots, roots_len, 1);
      free(roots);
      if (rc != 0)
        return -1;
      loaded = 1;
    } else if (!loaded) {
      return -1;
    }
  }
  return loaded ? 0 : -1;
}

c2_status c2_tls_http_perform(const struct hp_http_request *req) {
  if (req == NULL || req->url == NULL || req->method == NULL ||
      req->resp == NULL || req->resp_len == NULL || req->status == NULL)
    return C2_ERR_ARG;
  *req->resp_len = 0;
  *req->status = 0;

  char host[256], port[16], path[2048], authority[300];
  int tls = 0;
  if (hp_http_parse_url(req->url, host, sizeof(host), port, sizeof(port), path,
                        sizeof(path), authority, sizeof(authority), &tls) != 0)
    return C2_ERR_UNSUPPORTED;
  if (!tls)
    return hp_http_raw_perform(req);

  int fd = hp_http_tcp_connect(host, port, (int)req->timeout_s, req->doh_server,
                               req->ca_pem, req->resolve_system);
  if (fd < 0)
    return C2_ERR_IO;

  mbedtls_ssl_context ssl;
  mbedtls_ssl_config conf;
  mbedtls_ctr_drbg_context drbg;
  mbedtls_x509_crt ca;
  mbedtls_ssl_init(&ssl);
  mbedtls_ssl_config_init(&conf);
  mbedtls_ctr_drbg_init(&drbg);
  mbedtls_x509_crt_init(&ca);

  c2_status st = C2_ERR_IO;
  if (tls_load_ca(&ca, req->ca_pem, req->trust_system_roots) != 0) {
    st = C2_ERR_AUTH;
    goto out;
  }
  if (mbedtls_ctr_drbg_seed(&drbg, tls_entropy, NULL, NULL, 0) != 0)
    goto out;
  if (mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT,
                                  MBEDTLS_SSL_TRANSPORT_STREAM,
                                  MBEDTLS_SSL_PRESET_DEFAULT) != 0)
    goto out;
  mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &drbg);
  mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED);
  mbedtls_ssl_conf_ca_chain(&conf, &ca, NULL);
  if (mbedtls_ssl_setup(&ssl, &conf) != 0)
    goto out;
  if (mbedtls_ssl_set_hostname(&ssl, host) != 0)
    goto out;
  mbedtls_ssl_set_bio(&ssl, &fd, tls_bio_send, tls_bio_recv, NULL);

  int hrc;
  do {
    hrc = mbedtls_ssl_handshake(&ssl);
  } while (hrc == MBEDTLS_ERR_SSL_WANT_READ ||
           hrc == MBEDTLS_ERR_SSL_WANT_WRITE);
  if (hrc != 0) {
    st = mbedtls_ssl_get_verify_result(&ssl) != 0 ? C2_ERR_AUTH : C2_ERR_IO;
    goto out;
  }

  hp_http_io io = {&ssl, tls_io_send, tls_io_recv};
  st = hp_http_exchange(req, path, authority, &io);
  (void)mbedtls_ssl_close_notify(&ssl);

out:
  mbedtls_ssl_free(&ssl);
  mbedtls_ssl_config_free(&conf);
  mbedtls_ctr_drbg_free(&drbg);
  mbedtls_x509_crt_free(&ca);
#if defined(C2_PLATFORM_LINUX)
  (void)c2_linux_close(fd);
#else
  c2_win_afd_close(fd);
#endif
  return st;
}

#ifndef C2_TLS_HTTP_HELPER
c2_status hp_http_perform(const hp_http_request *req) {
  return c2_tls_http_perform(req);
}

const char *c2_transport_name(void) {
  return "mbedtls";
}
#endif

/*
 * Live DoH over TLS test: real resolver_doh + vendored mbedTLS transport/HTTP
 * against a loopback HTTPS DoH server using an ephemeral self-signed P-256
 * certificate generated at test startup.
 * The TLS server accepts exactly two exchanges (A and AAAA); the third lookup
 * must be a cache hit and therefore make no new connection.
 */

#define _GNU_SOURCE

#include "resolver_internal.h"

#include "test.h"

#include <arpa/inet.h>
#include <errno.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/ecp.h>
#include <mbedtls/entropy.h>
#include <mbedtls/md.h>
#include <mbedtls/oid.h>
#include <mbedtls/pk.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

/* Generate an ephemeral self-signed ECDSA P-256 certificate for 127.0.0.1 so
 * the test ships no committed private key and works under any system clock. */
static int generate_loopback_cert(char *cert_pem, size_t cert_cap,
                                  size_t *cert_len, char *key_pem,
                                  size_t key_cap, size_t *key_len) {
  mbedtls_entropy_context entropy;
  mbedtls_ctr_drbg_context drbg;
  mbedtls_pk_context key;
  mbedtls_x509write_cert crt;
  mbedtls_entropy_init(&entropy);
  mbedtls_ctr_drbg_init(&drbg);
  mbedtls_pk_init(&key);
  mbedtls_x509write_crt_init(&crt);
  int rc = -1;
  static const unsigned char serial[] = {0x01};
  /* DER SubjectAltName: SEQUENCE { [7] IMPLICIT OCTET STRING 127.0.0.1 }. */
  static const unsigned char san_ip[] = {0x30, 0x06, 0x87, 0x04, 127, 0, 0, 1};

  if (mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy,
                            (const unsigned char *)"doh-cert", 8) != 0)
    goto out;
  if (mbedtls_pk_setup(&key, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY)) !=
          0 ||
      mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(key),
                          mbedtls_ctr_drbg_random, &drbg) != 0)
    goto out;
  mbedtls_x509write_crt_set_version(&crt, MBEDTLS_X509_CRT_VERSION_3);
  mbedtls_x509write_crt_set_md_alg(&crt, MBEDTLS_MD_SHA256);
  mbedtls_x509write_crt_set_subject_key(&crt, &key);
  mbedtls_x509write_crt_set_issuer_key(&crt, &key);
  if (mbedtls_x509write_crt_set_subject_name(&crt, "CN=127.0.0.1") != 0 ||
      mbedtls_x509write_crt_set_issuer_name(&crt, "CN=127.0.0.1") != 0 ||
      mbedtls_x509write_crt_set_serial_raw(&crt, (unsigned char *)serial,
                                           sizeof(serial)) != 0 ||
      mbedtls_x509write_crt_set_validity(&crt, "20000101000000",
                                         "20991231235959") != 0 ||
      mbedtls_x509write_crt_set_basic_constraints(&crt, 1, -1) != 0 ||
      mbedtls_x509write_crt_set_extension(
          &crt, MBEDTLS_OID_SUBJECT_ALT_NAME,
          MBEDTLS_OID_SIZE(MBEDTLS_OID_SUBJECT_ALT_NAME), 0, san_ip,
          sizeof(san_ip)) != 0)
    goto out;
  if (mbedtls_x509write_crt_pem(&crt, (unsigned char *)cert_pem, cert_cap,
                                mbedtls_ctr_drbg_random, &drbg) != 0 ||
      mbedtls_pk_write_key_pem(&key, (unsigned char *)key_pem, key_cap) != 0)
    goto out;
  *cert_len = strlen(cert_pem);
  *key_len = strlen(key_pem);
  rc = 0;
out:
  mbedtls_x509write_crt_free(&crt);
  mbedtls_pk_free(&key);
  mbedtls_ctr_drbg_free(&drbg);
  mbedtls_entropy_free(&entropy);
  return rc;
}

static int ssl_send(void *ctx, const unsigned char *buf, size_t len) {
  int fd = *(int *)ctx;
  size_t off = 0;
  while (off < len) {
    ssize_t n = send(fd, buf + off, len - off, 0);
    if (n <= 0) {
      if (n < 0 && errno == EINTR)
        continue;
      return -1;
    }
    off += (size_t)n;
  }
  return (int)len;
}

static int ssl_recv(void *ctx, unsigned char *buf, size_t len) {
  int fd = *(int *)ctx;
  for (;;) {
    ssize_t n = recv(fd, buf, len, 0);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0)
      return n == 0 ? 0 : -1;
    return (int)n;
  }
}

static int ssl_write_all(mbedtls_ssl_context *ssl, const unsigned char *buf,
                         size_t len) {
  size_t off = 0;
  while (off < len) {
    int n = mbedtls_ssl_write(ssl, buf + off, len - off);
    if (n == MBEDTLS_ERR_SSL_WANT_WRITE || n == MBEDTLS_ERR_SSL_WANT_READ)
      continue;
    if (n <= 0)
      return -1;
    off += (size_t)n;
  }
  return 0;
}

static int contains_ci(const char *haystack, size_t hay_len,
                       const char *needle) {
  size_t nlen = strlen(needle);
  if (nlen == 0 || hay_len < nlen)
    return 0;
  for (size_t i = 0; i + nlen <= hay_len; i++) {
    size_t j = 0;
    while (j < nlen) {
      char a = haystack[i + j];
      char b = needle[j];
      if (a >= 'A' && a <= 'Z')
        a = (char)(a - 'A' + 'a');
      if (b >= 'A' && b <= 'Z')
        b = (char)(b - 'A' + 'a');
      if (a != b)
        break;
      j++;
    }
    if (j == nlen)
      return 1;
  }
  return 0;
}

static int server_dns_reply(const uint8_t *q, size_t qlen, uint8_t *resp,
                            size_t cap, size_t *resp_len) {
  if (q == NULL || qlen < 16 || resp == NULL || cap < 12)
    return -1;
  size_t pos = 12;
  while (pos < qlen && q[pos] != 0) {
    if ((q[pos] & 0xc0) != 0 || pos + 1 + q[pos] > qlen)
      return -1;
    pos += 1u + q[pos];
  }
  if (pos + 5 > qlen)
    return -1;
  size_t qend = pos + 5;
  uint16_t qtype = (uint16_t)((q[qend - 4] << 8) | q[qend - 3]);
  size_t rdata_len = qtype == RR_A ? 4u : qtype == RR_AAAA ? 16u : 0u;
  if (rdata_len == 0 || qend + 12u + rdata_len > cap)
    return -1;
  size_t total = qend + 12u + rdata_len;
  memset(resp, 0, total);
  resp[0] = q[0];
  resp[1] = q[1];
  resp[2] = 0x81;
  resp[3] = 0x80;
  resp[5] = 1;
  resp[7] = 1;
  memcpy(resp + 12, q + 12, qend - 12);
  uint8_t *a = resp + qend;
  a[0] = 0xc0;
  a[1] = 0x0c;
  a[2] = (uint8_t)(qtype >> 8);
  a[3] = (uint8_t)qtype;
  a[5] = 1;
  a[9] = 60;
  a[11] = (uint8_t)rdata_len;
  if (qtype == RR_A) {
    a[12] = 192;
    a[13] = 0;
    a[14] = 2;
    a[15] = 7;
  } else {
    a[12] = 0x20;
    a[13] = 0x01;
    a[14] = 0x0d;
    a[15] = 0xb8;
    a[27] = 1;
  }
  *resp_len = total;
  return 0;
}

static int handle_client(int fd, mbedtls_ssl_config *conf) {
  struct timeval tv = {.tv_sec = 5, .tv_usec = 0};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  mbedtls_ssl_context ssl;
  mbedtls_ssl_init(&ssl);
  int rc = -1;
  if (mbedtls_ssl_setup(&ssl, conf) != 0)
    goto out;
  mbedtls_ssl_set_bio(&ssl, &fd, ssl_send, ssl_recv, NULL);
  if (mbedtls_ssl_handshake(&ssl) != 0)
    goto out;

  char hdr[4096];
  size_t hdr_len = 0;
  char *end = NULL;
  while (hdr_len < sizeof(hdr) - 1) {
    int n = mbedtls_ssl_read(&ssl, (unsigned char *)hdr + hdr_len,
                             sizeof(hdr) - 1 - hdr_len);
    if (n <= 0)
      goto out;
    hdr_len += (size_t)n;
    hdr[hdr_len] = '\0';
    end = strstr(hdr, "\r\n\r\n");
    if (end != NULL)
      break;
  }
  if (end == NULL)
    goto out;
  size_t body_start = (size_t)(end - hdr) + 4;
  if (hdr_len < body_start || strncmp(hdr, "POST /dns-query ", 16) != 0 ||
      !contains_ci(hdr, body_start, "content-type: application/dns-message"))
    goto out;
  long content_length = -1;
  for (char *line = hdr; line < end;) {
    char *eol = strstr(line, "\r\n");
    if (eol == NULL || eol > end)
      break;
    if (contains_ci(line, (size_t)(eol - line), "content-length:")) {
      const char *colon = strchr(line, ':');
      if (colon != NULL)
        content_length = strtol(colon + 1, NULL, 10);
    }
    line = eol + 2;
  }
  if (content_length < 16 || content_length > 4096)
    goto out;
  uint8_t query[4096];
  size_t have = hdr_len - body_start;
  if (have > (size_t)content_length)
    have = (size_t)content_length;
  memcpy(query, hdr + body_start, have);
  while (have < (size_t)content_length) {
    int n = mbedtls_ssl_read(&ssl, query + have, (size_t)content_length - have);
    if (n <= 0)
      goto out;
    have += (size_t)n;
  }
  uint8_t dns[4096];
  size_t dns_len = 0;
  if (server_dns_reply(query, (size_t)content_length, dns, sizeof(dns),
                       &dns_len) != 0)
    goto out;
  char http[256];
  int http_len = snprintf(http, sizeof(http),
                          "HTTP/1.1 200 OK\r\n"
                          "Content-Type: application/dns-message\r\n"
                          "Content-Length: %zu\r\n"
                          "Connection: close\r\n\r\n",
                          dns_len);
  if (http_len <= 0 || http_len >= (int)sizeof(http))
    goto out;
  if (ssl_write_all(&ssl, (const unsigned char *)http, (size_t)http_len) != 0 ||
      ssl_write_all(&ssl, dns, dns_len) != 0)
    goto out;
  (void)mbedtls_ssl_close_notify(&ssl);
  rc = 0;
out:
  mbedtls_ssl_free(&ssl);
  return rc;
}

static int doh_server_run(int listen_fd, const char *cert_pem, size_t cert_len,
                          const char *key_pem, size_t key_len,
                          int connections) {
  mbedtls_entropy_context entropy;
  mbedtls_ctr_drbg_context drbg;
  mbedtls_x509_crt cert;
  mbedtls_pk_context key;
  mbedtls_ssl_config conf;
  mbedtls_entropy_init(&entropy);
  mbedtls_ctr_drbg_init(&drbg);
  mbedtls_x509_crt_init(&cert);
  mbedtls_pk_init(&key);
  mbedtls_ssl_config_init(&conf);
  int rc = 0;
  if (mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy,
                            (const unsigned char *)"doh-test", 8) != 0 ||
      mbedtls_x509_crt_parse(&cert, (const unsigned char *)cert_pem,
                             cert_len + 1) != 0 ||
      mbedtls_pk_parse_key(&key, (const unsigned char *)key_pem, key_len + 1,
                           NULL, 0, mbedtls_ctr_drbg_random, &drbg) != 0 ||
      mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_SERVER,
                                  MBEDTLS_SSL_TRANSPORT_STREAM,
                                  MBEDTLS_SSL_PRESET_DEFAULT) != 0) {
    rc = 2;
    goto out;
  }
  mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &drbg);
  mbedtls_ssl_conf_own_cert(&conf, &cert, &key);
  for (int i = 0; i < connections; i++) {
    struct pollfd pfd = {.fd = listen_fd, .events = POLLIN};
    if (poll(&pfd, 1, 5000) <= 0) {
      rc = 3;
      break;
    }
    int fd = accept(listen_fd, NULL, NULL);
    if (fd < 0) {
      rc = 3;
      break;
    }
    if (handle_client(fd, &conf) != 0)
      rc = 4;
    close(fd);
    if (rc != 0)
      break;
  }
out:
  mbedtls_ssl_config_free(&conf);
  mbedtls_pk_free(&key);
  mbedtls_x509_crt_free(&cert);
  mbedtls_ctr_drbg_free(&drbg);
  mbedtls_entropy_free(&entropy);
  return rc;
}

int main(void) {
  signal(SIGPIPE, SIG_IGN);
  char cert_pem[4096] = {0};
  char key_pem[4096] = {0};
  size_t cert_len = 0, key_len = 0;
  CHECK(generate_loopback_cert(cert_pem, sizeof(cert_pem), &cert_len, key_pem,
                               sizeof(key_pem), &key_len) == 0);
  CHECK(cert_len > 100 && key_len > 100);
  if (cert_len == 0 || key_len == 0)
    TEST_DONE();

  int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
  CHECK(listen_fd >= 0);
  if (listen_fd < 0)
    TEST_DONE();
  int one = 1;
  setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  socklen_t addr_len = sizeof(addr);
  if (bind(listen_fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0 ||
      listen(listen_fd, 4) != 0 ||
      getsockname(listen_fd, (struct sockaddr *)&addr, &addr_len) != 0) {
    CHECK(0);
    close(listen_fd);
    TEST_DONE();
  }
  uint16_t port = ntohs(addr.sin_port);

  pid_t child = fork();
  CHECK(child >= 0);
  if (child == 0) {
    alarm(15);
    int rc = doh_server_run(listen_fd, cert_pem, cert_len, key_pem, key_len, 2);
    close(listen_fd);
    _exit(rc);
  }
  if (child < 0) {
    close(listen_fd);
    TEST_DONE();
  }
  close(listen_fd);

  char url_text[128];
  snprintf(url_text, sizeof(url_text), "https://127.0.0.1:%u/dns-query",
           (unsigned)port);
  c2_str url = c2_str_of(url_text, strlen(url_text));
  c2_str ca = c2_str_of(cert_pem, cert_len);
  c2_resolver_config cfg = {&url, &ca};
  c2_resolver_addrs out;
  memset(&out, 0, sizeof(out));
  CHECK(c2_resolver_provider_lookup(&cfg, "example.test", RR_A, &out) ==
        C2_RESOLVER_FOUND);
  CHECK(out.count == 1 && out.addrs[0].family == C2_HOST_FAMILY_V4 &&
        out.addrs[0].addr[3] == 7);

  memset(&out, 0, sizeof(out));
  CHECK(c2_resolver_provider_lookup(&cfg, "example.test", RR_AAAA, &out) ==
        C2_RESOLVER_FOUND);
  CHECK(out.count == 1 && out.addrs[0].family == C2_HOST_FAMILY_V6 &&
        out.addrs[0].addr[15] == 1);

  /* The server accepted exactly two connections; this lookup must come from
   * the cache instead of attempting a third connection. */
  memset(&out, 0, sizeof(out));
  CHECK(c2_resolver_provider_lookup(&cfg, "example.test", RR_A, &out) ==
        C2_RESOLVER_FOUND);
  CHECK(out.count == 1 && out.addrs[0].addr[3] == 7);

  int status = 0;
  CHECK(waitpid(child, &status, 0) == child);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  TEST_DONE();
}

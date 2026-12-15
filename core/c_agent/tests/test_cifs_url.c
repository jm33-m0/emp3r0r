/*
 * test_cifs_url.c — regression tests for cifs_parse_http_url.
 */

#include "../../modules/cifs/cifs_url.h"

#include "test.h"

#include <string.h>

static void test_valid_urls(void) {
  cifs_http_url u;
  char err[128];

  /* Explicit port + path (both http and https). */
  memset(&u, 0, sizeof(u));
  err[0] = '\0';
  CHECK_EQ_LONG(cifs_parse_http_url("http://127.0.0.1:8080/payload.bin", &u,
                                    err, (int)sizeof(err)),
                0);
  CHECK_EQ_LONG(u.secure, 0);
  CHECK(strcmp(u.host, "127.0.0.1") == 0);
  CHECK_EQ_LONG(u.port, 8080);
  CHECK(u.path != NULL && strcmp(u.path, "/payload.bin") == 0);

  memset(&u, 0, sizeof(u));
  err[0] = '\0';
  CHECK_EQ_LONG(cifs_parse_http_url("https://c2.example:8443/dir/stage.exe?v=1",
                                    &u, err, (int)sizeof(err)),
                0);
  CHECK_EQ_LONG(u.secure, 1);
  CHECK(strcmp(u.host, "c2.example") == 0);
  CHECK_EQ_LONG(u.port, 8443);
  CHECK(u.path != NULL && strcmp(u.path, "/dir/stage.exe?v=1") == 0);

  /* Explicit port with trailing slash and boundary ports. */
  memset(&u, 0, sizeof(u));
  CHECK_EQ_LONG(
      cifs_parse_http_url("http://host:1/", &u, err, (int)sizeof(err)), 0);
  CHECK_EQ_LONG(u.port, 1);
  CHECK(u.path != NULL && strcmp(u.path, "/") == 0);

  memset(&u, 0, sizeof(u));
  CHECK_EQ_LONG(
      cifs_parse_http_url("https://host:65535/a/b", &u, err, (int)sizeof(err)),
      0);
  CHECK_EQ_LONG(u.port, 65535);
  CHECK(u.path != NULL && strcmp(u.path, "/a/b") == 0);

  /* Explicit port without path. */
  memset(&u, 0, sizeof(u));
  CHECK_EQ_LONG(
      cifs_parse_http_url("http://host:9000", &u, err, (int)sizeof(err)), 0);
  CHECK_EQ_LONG(u.secure, 0);
  CHECK(strcmp(u.host, "host") == 0);
  CHECK_EQ_LONG(u.port, 9000);
  CHECK(u.path != NULL && strcmp(u.path, "/") == 0);

  /* Default ports with and without path. */
  memset(&u, 0, sizeof(u));
  CHECK_EQ_LONG(
      cifs_parse_http_url("http://host/file", &u, err, (int)sizeof(err)), 0);
  CHECK_EQ_LONG(u.secure, 0);
  CHECK_EQ_LONG(u.port, 80);
  CHECK(u.path != NULL && strcmp(u.path, "/file") == 0);

  memset(&u, 0, sizeof(u));
  CHECK_EQ_LONG(cifs_parse_http_url("https://host", &u, err, (int)sizeof(err)),
                0);
  CHECK_EQ_LONG(u.secure, 1);
  CHECK_EQ_LONG(u.port, 443);
  CHECK(u.path != NULL && strcmp(u.path, "/") == 0);

  /* Max host length (1024) succeeds. */
  char max_url[7 + 1024 + 5 + 2 + 1];
  memcpy(max_url, "http://", 7);
  memset(max_url + 7, 'a', 1024);
  memcpy(max_url + 7 + 1024, ":8080/x", 8);
  memset(&u, 0, sizeof(u));
  CHECK_EQ_LONG(cifs_parse_http_url(max_url, &u, err, (int)sizeof(err)), 0);
  CHECK_EQ_LONG((long)strlen(u.host), 1024);
  CHECK_EQ_LONG(u.port, 8080);
  CHECK(u.path != NULL && strcmp(u.path, "/x") == 0);
}

static void test_invalid_urls(void) {
  cifs_http_url u;
  char err[128];

  static const char *const bad_ports[] = {
      "http://host:",       "http://host:/path",   "http://host:0",
      "http://host:0/path", "http://host:65536/a", "http://host:100000/a",
      "http://host:80a/a",  "http://host:80:90/a", "https://host:-1/a",
  };
  for (size_t i = 0; i < sizeof(bad_ports) / sizeof(bad_ports[0]); i++) {
    err[0] = '\0';
    CHECK_EQ_LONG(cifs_parse_http_url(bad_ports[i], &u, err, (int)sizeof(err)),
                  -1);
    CHECK(strcmp(err, "invalid URL port") == 0);
  }

  static const char *const bad_hosts[] = {
      "http://",
      "http:///path",
      "http://:8080/path",
  };
  for (size_t i = 0; i < sizeof(bad_hosts) / sizeof(bad_hosts[0]); i++) {
    err[0] = '\0';
    CHECK_EQ_LONG(cifs_parse_http_url(bad_hosts[i], &u, err, (int)sizeof(err)),
                  -1);
    CHECK(strcmp(err, "invalid URL host") == 0);
  }

  char over_host[7 + 1025 + 2 + 1];
  memcpy(over_host, "http://", 7);
  memset(over_host + 7, 'b', 1025);
  memcpy(over_host + 7 + 1025, "/x", 3);
  err[0] = '\0';
  CHECK_EQ_LONG(cifs_parse_http_url(over_host, &u, err, (int)sizeof(err)), -1);
  CHECK(strcmp(err, "invalid URL host") == 0);

  err[0] = '\0';
  CHECK_EQ_LONG(
      cifs_parse_http_url("ftp://host/file", &u, err, (int)sizeof(err)), -1);
  CHECK(strcmp(err, "not an http(s) URL") == 0);

  err[0] = '\0';
  CHECK_EQ_LONG(cifs_parse_http_url(NULL, &u, err, (int)sizeof(err)), -1);
  CHECK(strcmp(err, "not an http(s) URL") == 0);
}

int main(void) {
  test_valid_urls();
  test_invalid_urls();
  TEST_DONE();
}

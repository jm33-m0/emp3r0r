/* HTTP/1.1 response framing tests for the shared raw/TLS exchange. */

#include "http_wire.h"
#include "test.h"

#include <string.h>

typedef struct {
  const uint8_t *data;
  size_t len;
  size_t off;
  size_t chunk;
  int extra_reads;
} fake_io;

static int fake_send(void *ctx, const uint8_t *buf, size_t len) {
  (void)ctx;
  (void)buf;
  (void)len;
  return 0;
}

/* Simulate a keep-alive peer that never closes: once the scripted response is
 * delivered, another read is an error rather than EOF. */
static int fake_recv(void *ctx, uint8_t *buf, size_t cap) {
  fake_io *io = (fake_io *)ctx;
  if (io->off >= io->len) {
    io->extra_reads++;
    return -1;
  }
  size_t n = io->len - io->off;
  if (n > cap)
    n = cap;
  if (io->chunk > 0 && n > io->chunk)
    n = io->chunk;
  memcpy(buf, io->data + io->off, n);
  io->off += n;
  return (int)n;
}

static c2_status run_exchange(const char *response, size_t chunk, uint8_t *body,
                              size_t body_cap, size_t *body_len, long *status,
                              int *extra_reads) {
  fake_io fio;
  memset(&fio, 0, sizeof(fio));
  fio.data = (const uint8_t *)response;
  fio.len = strlen(response);
  fio.chunk = chunk;
  hp_http_io io = {&fio, fake_send, fake_recv};
  hp_http_request req;
  memset(&req, 0, sizeof(req));
  req.method = "GET";
  req.resp = body;
  req.resp_cap = body_cap;
  req.resp_len = body_len;
  req.status = status;
  req.timeout_s = 1;
  c2_status st = hp_http_exchange(&req, "/", "example.test", &io);
  *extra_reads = fio.extra_reads;
  return st;
}

int main(void) {
  uint8_t body[64];
  size_t body_len = 0;
  long status = 0;
  int extra = 0;

  const char *fixed = "HTTP/1.1 200 OK\r\n"
                      "Content-Length: 5\r\n"
                      "Connection: keep-alive\r\n"
                      "\r\n"
                      "hello";
  CHECK(run_exchange(fixed, 7, body, sizeof(body), &body_len, &status,
                     &extra) == C2_OK);
  CHECK(status == 200);
  CHECK(body_len == 5);
  CHECK_BYTES(body, "hello", 5);
  CHECK(extra == 0);

  const char *chunked = "HTTP/1.1 200 OK\r\n"
                        "Transfer-Encoding: chunked\r\n"
                        "Connection: keep-alive\r\n"
                        "\r\n"
                        "5\r\nhello\r\n0\r\n\r\n";
  CHECK(run_exchange(chunked, 5, body, sizeof(body), &body_len, &status,
                     &extra) == C2_OK);
  CHECK(status == 200);
  CHECK(body_len == 5);
  CHECK_BYTES(body, "hello", 5);
  CHECK(extra == 0);

  const char *chunk_trailer = "HTTP/1.1 200 OK\r\n"
                              "Transfer-Encoding: chunked\r\n"
                              "\r\n"
                              "5;ext=1\r\nhello\r\n0\r\nX-Trailer: 1\r\n\r\n";
  CHECK(run_exchange(chunk_trailer, 3, body, sizeof(body), &body_len, &status,
                     &extra) == C2_OK);
  CHECK(body_len == 5);
  CHECK_BYTES(body, "hello", 5);
  CHECK(extra == 0);

  const char *truncated = "HTTP/1.1 200 OK\r\n"
                          "Content-Length: 10\r\n"
                          "\r\n"
                          "hello";
  {
    fake_io fio;
    memset(&fio, 0, sizeof(fio));
    fio.data = (const uint8_t *)truncated;
    fio.len = strlen(truncated);
    hp_http_io io = {&fio, fake_send, fake_recv};
    hp_http_request req;
    memset(&req, 0, sizeof(req));
    req.method = "GET";
    req.resp = body;
    req.resp_cap = sizeof(body);
    req.resp_len = &body_len;
    req.status = &status;
    req.timeout_s = 1;
    CHECK(hp_http_exchange(&req, "/", "example.test", &io) != C2_OK);
  }

  const char *bad_chunk = "HTTP/1.1 200 OK\r\n"
                          "Transfer-Encoding: chunked\r\n"
                          "\r\n"
                          "zz\r\nhello\r\n0\r\n\r\n";
  CHECK(run_exchange(bad_chunk, 4, body, sizeof(body), &body_len, &status,
                     &extra) != C2_OK);

  const char *trailing_junk_chunk = "HTTP/1.1 200 OK\r\n"
                                    "Transfer-Encoding: chunked\r\n"
                                    "\r\n"
                                    "5xyz\r\nhello\r\n0\r\n\r\n";
  CHECK(run_exchange(trailing_junk_chunk, 4, body, sizeof(body), &body_len,
                     &status, &extra) != C2_OK);

  const char *neg_chunk = "HTTP/1.1 200 OK\r\n"
                          "Transfer-Encoding: chunked\r\n"
                          "\r\n"
                          "-1\r\nhello\r\n0\r\n\r\n";
  CHECK(run_exchange(neg_chunk, 4, body, sizeof(body), &body_len, &status,
                     &extra) != C2_OK);

  const char *bad_len = "HTTP/1.1 200 OK\r\n"
                        "Content-Length: 5xyz\r\n"
                        "\r\n"
                        "hello";
  CHECK(run_exchange(bad_len, 8, body, sizeof(body), &body_len, &status,
                     &extra) != C2_OK);

  const char *no_content = "HTTP/1.1 204 No Content\r\n"
                           "Connection: keep-alive\r\n"
                           "\r\n";
  CHECK(run_exchange(no_content, 6, body, sizeof(body), &body_len, &status,
                     &extra) == C2_OK);
  CHECK(status == 204);
  CHECK(body_len == 0);
  CHECK(extra == 0);

  TEST_DONE();
}

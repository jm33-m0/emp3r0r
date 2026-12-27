/*
 * test_fetch_empty.c — c2_deliver_file accepts a verified zero-byte transfer.
 *
 * The C2 sends the file size and SHA-256 in the put command. An empty file has
 * SHA-256 e3b0c442...; the agent must not reject it as "the C2 served no data".
 * A non-empty expected transfer that delivers zero bytes still fails.
 */

#define _GNU_SOURCE

#include "fetch.h"

#include "crypto.h"
#include "memfile.h"
#include "stub_crypto.h"
#include "test.h"

#include "platform.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const char *EMPTY_SHA256 =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
static const char *OTHER_SHA256 =
    "1111111111111111111111111111111111111111111111111111111111111111";

/* Fake transport: open returns a stream that is a clean EOF after the MsgAuth
 * write is discarded. */
typedef struct {
  uint8_t written[8192];
  size_t written_len;
} empty_stream_ctx;

static long es_read(void *ctx, uint8_t *buf, size_t cap) {
  (void)ctx;
  (void)buf;
  (void)cap;
  return 0;
}

static long es_write(void *ctx, const uint8_t *buf, size_t len) {
  empty_stream_ctx *c = (empty_stream_ctx *)ctx;
  if (c->written_len + len <= sizeof(c->written)) {
    memcpy(c->written + c->written_len, buf, len);
    c->written_len += len;
  }
  return (long)len;
}

static void es_close(void *ctx) {
  (void)ctx;
}

static const c2_stream_ops g_es_ops = {es_read, es_write, es_close, NULL};

static empty_stream_ctx stream_ctx;

static c2_status fake_open(void *ctx, const char *url,
                           const c2_http_profile *profile, c2_stream *out) {
  (void)ctx;
  (void)url;
  (void)profile;
  out->ops = &g_es_ops;
  out->ctx = &stream_ctx;
  return C2_OK;
}

static const c2_transport_ops g_fake_transport_ops = {fake_open};

/* Minimal SHA-256 streaming stub: enough for the empty-string digest and to
 * reject a non-empty digest. The test only needs the empty case to match. */
typedef struct {
  size_t len;
} stub_sha_ctx;

static void *stub_sha_new(void *ctx) {
  (void)ctx;
  stub_sha_ctx *h = (stub_sha_ctx *)malloc(sizeof(*h));
  if (h != NULL)
    h->len = 0;
  return h;
}

static int stub_sha_update(void *ctx, void *h, const uint8_t *data,
                           size_t len) {
  (void)ctx;
  (void)data;
  stub_sha_ctx *s = (stub_sha_ctx *)h;
  if (s == NULL)
    return -1;
  s->len += len;
  return 0;
}

static int stub_sha_final(void *ctx, void *h, uint8_t out[C2_SHA256_BYTES]) {
  (void)ctx;
  stub_sha_ctx *s = (stub_sha_ctx *)h;
  size_t len = s != NULL ? s->len : 0;
  free(s);
  /* For an empty stream, return the real empty SHA-256. For any other length,
   * return a digest that will not match EMPTY_SHA256. */
  static const uint8_t empty_digest[C2_SHA256_BYTES] = {
      0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4,
      0xc8, 0x99, 0x6f, 0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b,
      0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55};
  if (len == 0) {
    memcpy(out, empty_digest, C2_SHA256_BYTES);
  } else {
    memset(out, 0x11, C2_SHA256_BYTES);
  }
  return 0;
}

static void init_crypto(c2_crypto_backend *be, uint32_t *rng) {
  stub_crypto_init(be, rng);
  be->sha256_new = stub_sha_new;
  be->sha256_update = stub_sha_update;
  be->sha256_final = stub_sha_final;
}

int main(void) {
  uint32_t rng = 1;
  c2_crypto_backend be;
  init_crypto(&be, &rng);

  c2_agent_config cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.magic_string = c2_str_lit("test-magic");
  cfg.agent_uuid = c2_str_lit("11111111-2222-3333-4444-555555555555");
  cfg.agent_uuid_sig = c2_bytes_of((const uint8_t *)"sig", 3);
  cfg.routes.www = c2_str_lit("c2-www");

  memset(&stream_ctx, 0, sizeof(stream_ctx));
  c2_transport transport = {&g_fake_transport_ops, &stream_ctx};
  c2_agent_session s;
  CHECK_EQ_LONG(c2_session_init(&s, &be, transport, &cfg, NULL), C2_OK);

  c2_memfile mem;
  c2_memfile_init(&mem, &be, c2_str_lit("mem-key"), 0);

  char got[C2_SHA256_BYTES * 2 + 1] = {0};
  char err[192] = {0};

  /* Zero-byte transfer with the empty SHA-256 and expected size 0 succeeds
   * and round-trips through memfs. */
  CHECK_EQ_LONG(c2_deliver_file(&s, &mem, c2_str_lit("hosted.bin"),
                                "memfs:///empty.bin", EMPTY_SHA256, 0, got,
                                sizeof(got), err, sizeof(err)),
                C2_OK);
  CHECK(c2_memfile_has(&mem, c2_str_lit("memfs:///empty.bin")));
  CHECK_EQ_LONG(c2_memfile_plain_len_at(&mem, 0), 0);
  uint8_t *back = NULL;
  size_t back_len = 99;
  CHECK_EQ_LONG(c2_memfile_read_alloc(&mem, c2_str_lit("memfs:///empty.bin"),
                                      &back, &back_len),
                C2_OK);
  CHECK_EQ_LONG((long)back_len, 0);
  free(back);

  /* Zero-byte transfer with expected_size < 0 succeeds when EMPTY_SHA256
   * verifies emptiness. */
  memset(err, 0, sizeof(err));
  CHECK_EQ_LONG(c2_deliver_file(&s, &mem, c2_str_lit("hosted-digest.bin"),
                                "memfs:///empty-digest.bin", EMPTY_SHA256, -1,
                                got, sizeof(got), err, sizeof(err)),
                C2_OK);
  CHECK(c2_memfile_has(&mem, c2_str_lit("memfs:///empty-digest.bin")));

  /* Verified zero-byte disk file delivery writes and renames cleanly. */
  char dir_tmpl[] = "/tmp/fetch_empty_test_XXXXXX";
  char *dir = mkdtemp(dir_tmpl);
  CHECK(dir != NULL);
  if (dir != NULL) {
    char disk_path[512];
    char part_path[528];
    snprintf(disk_path, sizeof(disk_path), "%s/empty.txt", dir);
    snprintf(part_path, sizeof(part_path), "%s.part", disk_path);
    memset(err, 0, sizeof(err));
    CHECK_EQ_LONG(c2_deliver_file(&s, &mem, c2_str_lit("hosted-disk.bin"),
                                  disk_path, EMPTY_SHA256, 0, got, sizeof(got),
                                  err, sizeof(err)),
                  C2_OK);
    struct stat st;
    CHECK_EQ_LONG(stat(disk_path, &st), 0);
    CHECK_EQ_LONG((long)st.st_size, 0);
    CHECK(stat(part_path, &st) != 0);
    CHECK_EQ_LONG(remove(disk_path), 0);
    CHECK_EQ_LONG(rmdir(dir), 0);
  }

  /* A non-empty expected transfer that delivers zero bytes must fail with a
   * size mismatch. */
  memset(err, 0, sizeof(err));
  CHECK_EQ_LONG(c2_deliver_file(&s, &mem, c2_str_lit("hosted2.bin"),
                                "memfs:///missing.bin", EMPTY_SHA256, 1, got,
                                sizeof(got), err, sizeof(err)),
                C2_ERR_PROTO);
  CHECK(strstr(err, "transfer size mismatch") != NULL);
  CHECK(!c2_memfile_has(&mem, c2_str_lit("memfs:///missing.bin")));

  /* Unspecified size with empty checksum still reports no data. */
  memset(err, 0, sizeof(err));
  CHECK_EQ_LONG(c2_deliver_file(&s, &mem, c2_str_lit("hosted3.bin"),
                                "memfs:///nodata.bin", "", -1, got, sizeof(got),
                                err, sizeof(err)),
                C2_ERR_PROTO);
  CHECK(strstr(err, "the C2 served no data") != NULL);
  CHECK(!c2_memfile_has(&mem, c2_str_lit("memfs:///nodata.bin")));

  /* Unspecified size with a non-empty checksum reports no data rather than
   * masking it as a checksum mismatch. */
  memset(err, 0, sizeof(err));
  CHECK_EQ_LONG(c2_deliver_file(&s, &mem, c2_str_lit("hosted4.bin"),
                                "memfs:///nodata-hash.bin", OTHER_SHA256, -1,
                                got, sizeof(got), err, sizeof(err)),
                C2_ERR_PROTO);
  CHECK(strstr(err, "the C2 served no data") != NULL);
  CHECK(!c2_memfile_has(&mem, c2_str_lit("memfs:///nodata-hash.bin")));

  /* Explicit size 0 with a mismatched checksum fails with C2_ERR_CRYPTO. */
  memset(err, 0, sizeof(err));
  CHECK_EQ_LONG(c2_deliver_file(&s, &mem, c2_str_lit("hosted5.bin"),
                                "memfs:///badhash.bin", OTHER_SHA256, 0, got,
                                sizeof(got), err, sizeof(err)),
                C2_ERR_CRYPTO);
  CHECK(strstr(err, "checksum mismatch") != NULL);
  CHECK(!c2_memfile_has(&mem, c2_str_lit("memfs:///badhash.bin")));

  c2_memfile_free(&mem);
  c2_session_cleanup(&s);
  TEST_DONE();
}

#include "bof_host.h"

#include "fuzz_common.h"
#include "platform.h"
#include "stub_crypto.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/*
 * fuzz_host_bridge.c — exercise the BOF host bridge with attacker-shaped
 * memfs paths and payloads. The session and platform hooks are stubs, so the
 * fuzz target stays local and exercises path normalization, memfile listing,
 * upload chunking, and buffer ownership without touching disk or network.
 */

static c2_agent_session g_session;

c2_status c2_fs_stat_path(const char *path, c2_fs_stat *out) {
  (void)path;
  if (out != NULL)
    memset(out, 0, sizeof(*out));
  return C2_ERR_IO;
}

int c2_platform_relay_start(c2_secureconn *sc, int fd, int idle_seconds,
                            char *err, int err_cap) {
  (void)sc;
  (void)fd;
  (void)idle_seconds;
  c2_err_set(err, err_cap, "relay unsupported");
  return C2_ERR_UNSUPPORTED;
}

void c2_platform_close_socket(int fd) {
  (void)fd;
}
int c2_platform_relay_live(void) {
  return 0;
}
void c2_platform_relay_reap(void) {
}

c2_status c2_session_open_route(c2_agent_session *s, c2_str route,
                                c2_str stream_id, c2_secureconn *sc) {
  (void)s;
  (void)route;
  (void)stream_id;
  (void)sc;
  return C2_ERR_UNSUPPORTED;
}

c2_status c2_session_upload_stream(c2_agent_session *s, c2_str token,
                                   c2_upload_reader_fn next, void *ctx) {
  (void)s;
  (void)token;
  if (next == NULL)
    return C2_ERR_ARG;
  uint8_t buf[257];
  size_t total = 0;
  for (;;) {
    size_t len = 0;
    c2_status st = next(ctx, buf, sizeof(buf), &len);
    if (st != C2_OK)
      return st;
    if (len > sizeof(buf))
      return C2_ERR_PROTO;
    if (len == 0)
      return C2_OK;
    if (len > (size_t)64u * 1024u * 1024u - total)
      return C2_ERR_OVERFLOW;
    total += len;
  }
}

c2_status c2_secureconn_set_timeout(c2_secureconn *sc, int seconds) {
  (void)sc;
  (void)seconds;
  return C2_ERR_UNSUPPORTED;
}

void c2_secureconn_close(c2_secureconn *sc) {
  (void)sc;
}

typedef struct {
  int calls;
  int stop_after;
  int bad;
} list_state;

static int list_visit(void *vctx, const char *name, uint64_t size, int is_dir) {
  list_state *s = (list_state *)vctx;
  if (name == NULL || is_dir != 0)
    s->bad = 1;
  (void)size;
  s->calls++;
  return (s->stop_after > 0 && s->calls >= s->stop_after) ? 1 : 0;
}

static void make_mem_path(const uint8_t *data, size_t size, char *out,
                          size_t cap) {
  static const char prefix[] = "memfs:///";
  const size_t prefix_len = sizeof(prefix) - 1;
  if (cap <= prefix_len) {
    if (cap > 0)
      out[0] = '\0';
    return;
  }
  memcpy(out, prefix, prefix_len);
  size_t n = size;
  if (n > cap - prefix_len - 1)
    n = cap - prefix_len - 1;
  if (n > 0)
    memcpy(out + prefix_len, data, n);
  out[prefix_len + n] = '\0';
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  uint32_t rng = 0x9e3779b9u ^ (uint32_t)size;
  c2_crypto_backend be;
  stub_crypto_init(&be, &rng);
  memset(&g_session, 0, sizeof(g_session));
  g_session.be = &be;

  c2_memfile mem;
  c2_memfile_init(&mem, &be, c2_str_lit("fuzz-host-bridge"),
                  4u * 1024u * 1024u);
  c2_bof_host_ctx ctx = {&g_session, &mem};
  char err[160] = {0};

  (void)c2_memfile_write(&mem, c2_str_lit("memfs:///fuzz"), data, size);
  const uint8_t small[] = {'a', 'b'};
  (void)c2_memfile_write(&mem, c2_str_lit("memfs:///group/a"), small,
                         sizeof(small));

  uint8_t *back = NULL;
  size_t back_len = 0;
  int rc = c2_bof_host_read(&ctx, "memfs:///fuzz", &back, &back_len, err,
                            (int)sizeof(err));
  if (rc == C2_OK) {
    if (back == NULL || back_len != size ||
        (size && memcmp(back, data, size) != 0))
      c2_fuzz_fail("host read round trip mismatch");
  }
  c2_bof_host_release(&ctx, back);

  char path[192];
  make_mem_path(data, size, path, sizeof(path));
  back = NULL;
  back_len = 0;
  rc = c2_bof_host_read(&ctx, path, &back, &back_len, err, (int)sizeof(err));
  c2_bof_host_release(&ctx, back);

  rc = c2_bof_host_write(&ctx, path, data, size, err, (int)sizeof(err));
  if (rc == C2_OK) {
    back = NULL;
    back_len = 0;
    rc = c2_bof_host_read(&ctx, path, &back, &back_len, err, (int)sizeof(err));
    if (rc == C2_OK && (back == NULL || back_len != size ||
                        (size && memcmp(back, data, size) != 0)))
      c2_fuzz_fail("host write round trip mismatch");
    c2_bof_host_release(&ctx, back);
  }

  list_state all = {0};
  rc = c2_bof_host_list(&ctx, "memfs:///", list_visit, &all, err,
                        (int)sizeof(err));
  if (rc != C2_OK || all.bad || all.calls < 2)
    c2_fuzz_fail("host list failed");

  list_state group = {0};
  rc = c2_bof_host_list(&ctx, "memfs:///group", list_visit, &group, err,
                        (int)sizeof(err));
  if (rc != C2_OK || group.bad)
    c2_fuzz_fail("host group list failed");

  list_state stop = {.stop_after = 1};
  rc = c2_bof_host_list(&ctx, "memfs:///", list_visit, &stop, err,
                        (int)sizeof(err));
  if (rc != C2_ERR_PROTO || stop.bad || stop.calls != 1)
    c2_fuzz_fail("host list stop contract violated");

  list_state arbitrary = {0};
  (void)c2_bof_host_list(&ctx, path, list_visit, &arbitrary, err,
                         (int)sizeof(err));

  unsigned long offset = size > 0 ? (unsigned long)(data[0] % (size + 1)) : 0;
  (void)c2_bof_host_upload(&ctx, "token", "memfs:///fuzz", offset, err,
                           (int)sizeof(err));

  (void)c2_bof_host_sha256(&ctx, data, size, err, 4, err, (int)sizeof(err));
  (void)c2_bof_host_list(&ctx, path, NULL, NULL, err, (int)sizeof(err));
  (void)c2_bof_host_relay(&ctx, "token", -1, 1, err, (int)sizeof(err));

  c2_memfile_free(&mem);
  return 0;
}

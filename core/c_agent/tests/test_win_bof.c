/*
 * test_win_bof.c — Windows BOF runner bridge lifecycle tests.
 *
 * Exercises src/platform/windows/bof.c directly on the host with an in-process
 * stub loader to verify that SetHostBridge installs the bridge before
 * LoadAndRun and clears the stack-local bridge context before the loader is
 * released, on both success and failure paths.
 */

#include "bof.h"

#include "host_bridge.h"
#include "platform.h"
#include "test.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct c2_module {
  int hidden;
  int freed;
};

static struct c2_module g_mod;
static int g_set_calls;
static void *g_bridge_ctx;
static host_read_fn g_bridge_read;
static host_write_fn g_bridge_write;
static host_upload_fn g_bridge_upload;
static host_sha256_fn g_bridge_sha256;
static host_relay_fn g_bridge_relay;
static host_list_fn g_bridge_list;
static host_free_fn g_bridge_free;

static int g_run_rc;
static int g_run_saw_bridge;
static int g_bridge_cleared_before_free;
static int g_free_calls;
static const char *g_last_err_text;

static int g_host_read_calls;
static void *g_host_read_ctx;

static int fake_host_read(void *ctx, const char *path, uint8_t **out,
                          size_t *len, char *err, int err_cap) {
  (void)err;
  (void)err_cap;
  g_host_read_calls++;
  g_host_read_ctx = ctx;
  if (path == NULL || strcmp(path, "memfs:///probe") != 0)
    return C2_ERR_IO;
  uint8_t *buf = (uint8_t *)malloc(2);
  if (buf == NULL)
    return C2_ERR_NOMEM;
  buf[0] = 'o';
  buf[1] = 'k';
  *out = buf;
  *len = 2;
  return C2_OK;
}

static void fake_host_release(void *ctx, void *ptr) {
  (void)ctx;
  free(ptr);
}

static void C2_HOST_CDECL fake_set_host_bridge(
    void *ctx, host_read_fn read, host_write_fn write, host_upload_fn upload,
    host_sha256_fn sha256, host_relay_fn relay, host_list_fn list,
    host_free_fn free_fn) {
  g_set_calls++;
  g_bridge_ctx = ctx;
  g_bridge_read = read;
  g_bridge_write = write;
  g_bridge_upload = upload;
  g_bridge_sha256 = sha256;
  g_bridge_relay = relay;
  g_bridge_list = list;
  g_bridge_free = free_fn;
}

static int C2_HOST_CDECL fake_load_and_run(char *buffer, uint32_t size,
                                           int(C2_HOST_CDECL *callback)(char *,
                                                                        int)) {
  (void)buffer;
  (void)size;
  if (g_bridge_ctx != NULL && g_bridge_read != NULL && g_bridge_free != NULL) {
    unsigned char *data = NULL;
    unsigned long data_len = 0;
    char err[64] = {0};
    int rc = g_bridge_read(g_bridge_ctx, "memfs:///probe", &data, &data_len,
                           err, (int)sizeof(err));
    if (rc == C2_OK && data != NULL && data_len == 2 && data[0] == 'o' &&
        data[1] == 'k') {
      g_run_saw_bridge = 1;
    }
    g_bridge_free(g_bridge_ctx, data);
  }
  if (g_run_rc == 0 && callback != NULL) {
    char msg[] = "win-bof-ok";
    callback(msg, (int)(sizeof(msg) - 1));
  }
  return g_run_rc;
}

static const char *C2_HOST_CDECL fake_last_error(void) {
  return g_last_err_text;
}

c2_module *c2_module_map(const uint8_t *image, size_t len, char *err,
                         size_t err_cap) {
  (void)image;
  (void)len;
  (void)err;
  (void)err_cap;
  memset(&g_mod, 0, sizeof(g_mod));
  return &g_mod;
}

void *c2_module_sym(const c2_module *m, const char *name) {
  if (m == NULL || m->hidden || name == NULL)
    return NULL;
  if (strcmp(name, "LoadAndRun") == 0)
    return (void *)(uintptr_t)fake_load_and_run;
  if (strcmp(name, "LastErrorSymbol") == 0)
    return (void *)(uintptr_t)fake_last_error;
  if (strcmp(name, "SetHostBridge") == 0)
    return (void *)(uintptr_t)fake_set_host_bridge;
  return NULL;
}

void c2_module_hide(c2_module *m) {
  if (m != NULL)
    m->hidden = 1;
}

void c2_module_free(c2_module *m) {
  g_free_calls++;
  g_bridge_cleared_before_free =
      (g_bridge_ctx == NULL && g_bridge_read == NULL &&
       g_bridge_write == NULL && g_bridge_upload == NULL &&
       g_bridge_sha256 == NULL && g_bridge_relay == NULL &&
       g_bridge_list == NULL && g_bridge_free == NULL);
  if (m != NULL)
    m->freed = 1;
}

static void reset_state(void) {
  g_set_calls = 0;
  g_bridge_ctx = (void *)(uintptr_t)0xdeadbeefu;
  g_bridge_read = NULL;
  g_bridge_write = NULL;
  g_bridge_upload = NULL;
  g_bridge_sha256 = NULL;
  g_bridge_relay = NULL;
  g_bridge_list = NULL;
  g_bridge_free = NULL;
  g_run_rc = 0;
  g_run_saw_bridge = 0;
  g_bridge_cleared_before_free = 0;
  g_free_calls = 0;
  g_last_err_text = NULL;
  g_host_read_calls = 0;
  g_host_read_ctx = NULL;
}

static void test_bridge_cleared_on_success(void) {
  reset_state();
  int sentinel = 42;
  c2_bof_host host = {0};
  host.ctx = &sentinel;
  host.read = fake_host_read;
  host.release = fake_host_release;

  const uint8_t loader[4] = {1, 2, 3, 4};
  const uint8_t bof[4] = {5, 6, 7, 8};
  char *out = NULL;
  size_t out_len = 0;

  c2_status st = c2_bof_run_len(loader, sizeof(loader), bof, sizeof(bof), "go",
                                NULL, 0, &host, &out, &out_len);
  CHECK_EQ_LONG(st, C2_OK);
  CHECK(out != NULL && out_len == 10 && strcmp(out, "win-bof-ok") == 0);
  CHECK_EQ_LONG(g_run_saw_bridge, 1);
  CHECK_EQ_LONG(g_host_read_calls, 1);
  CHECK(g_host_read_ctx == &sentinel);
  CHECK_EQ_LONG(g_set_calls, 2);
  CHECK_EQ_LONG(g_free_calls, 1);
  CHECK_EQ_LONG(g_bridge_cleared_before_free, 1);
  free(out);
}

static void test_bridge_cleared_on_loader_error(void) {
  reset_state();
  g_run_rc = -3;
  g_last_err_text = "missing symbol";
  int sentinel = 99;
  c2_bof_host host = {0};
  host.ctx = &sentinel;
  host.read = fake_host_read;
  host.release = fake_host_release;

  const uint8_t loader[4] = {1, 2, 3, 4};
  const uint8_t bof[4] = {5, 6, 7, 8};
  char *out = NULL;
  size_t out_len = 0;

  c2_status st = c2_bof_run_len(loader, sizeof(loader), bof, sizeof(bof), "go",
                                NULL, 0, &host, &out, &out_len);
  CHECK_EQ_LONG(st, C2_ERR_PROTO);
  CHECK(out != NULL && strstr(out, "missing symbol") != NULL);
  CHECK_EQ_LONG(g_set_calls, 2);
  CHECK_EQ_LONG(g_free_calls, 1);
  CHECK_EQ_LONG(g_bridge_cleared_before_free, 1);
  free(out);
}

static void test_bridge_cleared_when_host_null(void) {
  reset_state();
  const uint8_t loader[4] = {1, 2, 3, 4};
  const uint8_t bof[4] = {5, 6, 7, 8};
  char *out = NULL;
  size_t out_len = 0;

  c2_status st = c2_bof_run_len(loader, sizeof(loader), bof, sizeof(bof), "go",
                                NULL, 0, NULL, &out, &out_len);
  CHECK_EQ_LONG(st, C2_OK);
  CHECK_EQ_LONG(g_run_saw_bridge, 0);
  CHECK_EQ_LONG(g_free_calls, 1);
  CHECK_EQ_LONG(g_bridge_cleared_before_free, 1);
  free(out);
}

int main(void) {
  test_bridge_cleared_on_success();
  test_bridge_cleared_on_loader_error();
  test_bridge_cleared_when_host_null();
  TEST_DONE();
}

/*
 * test_sysinfo.c — check-in body.
 *
 * The beacon reports identity, cwd, the selected transport, its own process
 * facts, one local interface address and elevation. It must not walk the
 * process table, enumerate users/groups, or query packages.
 */

#include "sysinfo.h"

#include "cbor.h"

#include "test.h"

#include <stdio.h>
#include <string.h>

static int str_eq(c2_str s, const char *lit) {
  size_t n = strlen(lit);
  return s.ptr != NULL && s.len == n && memcmp(s.ptr, lit, n) == 0;
}

static int str_has(c2_str s, const char *lit) {
  size_t n = strlen(lit);
  if (s.ptr == NULL || s.len < n)
    return 0;
  for (size_t i = 0; i + n <= s.len; i++)
    if (memcmp(s.ptr + i, lit, n) == 0)
      return 1;
  return 0;
}

int main(void) {
  c2_agent_config cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.cc_address = c2_str_lit("127.0.0.1:8080");
  cfg.c2_channel_mode = c2_str_lit("http_poll");

  c2_agent_info info;
  c2_sysinfo_store store;
  CHECK_EQ_LONG(c2_gather_agent_info(&info, &cfg, NULL, "9.9.9", &store),
                C2_OK);

  CHECK(str_eq(info.goos, "linux"));
  CHECK(info.goarch.ptr != NULL && info.goarch.len > 0);
  CHECK(info.os.ptr != NULL && info.os.len > 0);
  CHECK(info.hostname.ptr != NULL && info.hostname.len > 0);
  CHECK(info.name.ptr != NULL && info.name.len > 0);
  CHECK(info.user.ptr != NULL && info.user.len > 0);
  CHECK(info.cwd.ptr != NULL && info.cwd.len > 0);
  CHECK(str_eq(info.version, "9.9.9"));
  CHECK(str_has(info.transport, "HTTP (127.0.0.1:8080)"));

  CHECK(info.kernel.ptr != NULL && info.kernel.len > 0);
  CHECK(info.process.has_pid && info.process.pid > 0);
  CHECK(info.process.has_ppid);
  CHECK(info.process.cmdline.len > 0);
  CHECK(info.has_root);
  CHECK(info.ips.count <= 1);

  /* Deliberately not collected. */
  CHECK(info.groups.len == 0);
  CHECK(info.uptime.len == 0);
  CHECK(info.hardware.len == 0);
  CHECK(info.cpu.len == 0);
  CHECK(info.has_internet == 0);
  CHECK(info.has_ncsi == 0);

  /* A custom transport reports its configured name, not an HTTP label. */
  {
    c2_agent_config custom = cfg;
    custom.c2_channel_mode = c2_str_lit("tor");
    c2_agent_info custom_info;
    c2_sysinfo_store custom_store;
    CHECK_EQ_LONG(c2_gather_agent_info(&custom_info, &custom, NULL, "9.9.9",
                                       &custom_store),
                  C2_OK);
    CHECK(str_has(custom_info.transport, "tor (127.0.0.1:8080)"));
  }

  uint8_t buf[16384];
  CborEncoder enc;
  cbor_encoder_init(&enc, buf, sizeof(buf), 0);
  CHECK_EQ_LONG(c2_agent_info_encode(&enc, &info), C2_OK);
  CHECK(cbor_encoder_get_buffer_size(&enc, buf) > 0);

  TEST_DONE();
}

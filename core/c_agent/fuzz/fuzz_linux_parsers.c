#include "platform/linux/parsers.h"

#include "fuzz_common.h"

#include <stdint.h>
#include <string.h>

/*
 * Fuzz the pure Linux host-fact and netlink parsers with arbitrary bytes. The
 * only contract is bounds safety and a bounded result; malformed input must
 * yield a shorter or empty result, never an over-read.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  char name[64];
  char out[64];
  uint32_t uid = size > 0 ? (uint32_t)data[0] : 0;
  (void)c2_linux_passwd_lookup_uid((const char *)data, size, uid, name,
                                   sizeof(name));
  (void)c2_linux_os_release_pretty((const char *)data, size, out, sizeof(out));
  if (size > 0) {
    char cmdbuf[128];
    size_t n = size < sizeof(cmdbuf) ? size : sizeof(cmdbuf);
    memcpy(cmdbuf, data, n);
    size_t flat = c2_linux_cmdline_flatten(cmdbuf, n);
    if (flat > n)
      c2_fuzz_fail("flatten grew the buffer");
  }
  uint32_t eff[2] = {0, 0};
  if (size >= 8) {
    memcpy(eff, data, sizeof(eff));
    int e = c2_linux_caps_elevated(eff);
    if (e != 0 && e != 1)
      c2_fuzz_fail("caps result is not boolean");
  }
  c2_linux_ipv4 addrs[C2_LINUX_NETLINK_ADDR_MAX];
  size_t na = c2_linux_netlink_parse_addrs(data, size, addrs,
                                           C2_LINUX_NETLINK_ADDR_MAX);
  if (na > C2_LINUX_NETLINK_ADDR_MAX)
    c2_fuzz_fail("addr parser exceeded capacity");
  c2_linux_iflink links[16];
  size_t nl = c2_linux_netlink_parse_links(data, size, links, 16);
  if (nl > 16)
    c2_fuzz_fail("link parser exceeded capacity");
  return 0;
}

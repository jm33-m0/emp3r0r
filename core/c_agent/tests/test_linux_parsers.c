/*
 * test_linux_parsers.c — pure Linux host-fact parsers on valid and hostile
 * inputs. No host state is required, so every branch is deterministic.
 */

#include "platform/linux/parsers.h"

#include "test.h"

#include <linux/capability.h>
#include <linux/if_addr.h>
#include <linux/if_link.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>

#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

static void test_passwd(void) {
  const char *passwd = "root:x:0:0:root:/root:/bin/bash\n"
                       "bad-line\n"
                       "alice:x:1000:1000:Alice:/home/alice:/bin/sh\n"
                       "colon:x:12a:0:::\n"
                       "long:"
                       "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
                       ":65534:65534:::\n";
  char name[32];
  CHECK(c2_linux_passwd_lookup_uid(passwd, strlen(passwd), 0, name,
                                   sizeof(name)) == 0);
  CHECK(strcmp(name, "root") == 0);
  CHECK(c2_linux_passwd_lookup_uid(passwd, strlen(passwd), 1000, name,
                                   sizeof(name)) == 0);
  CHECK(strcmp(name, "alice") == 0);
  CHECK(c2_linux_passwd_lookup_uid(passwd, strlen(passwd), 65534, name,
                                   sizeof(name)) == 0);
  CHECK(strcmp(name, "long") == 0);
  CHECK(c2_linux_passwd_lookup_uid(passwd, strlen(passwd), 9999, name,
                                   sizeof(name)) != 0);
  CHECK(c2_linux_passwd_lookup_uid(passwd, strlen(passwd), 0, name, 4) != 0);
  CHECK(c2_linux_passwd_lookup_uid("", 0, 0, name, sizeof(name)) != 0);
  CHECK(c2_linux_passwd_lookup_uid("no-newline:x:7:7:::", 20, 7, name,
                                   sizeof(name)) == 0);
  CHECK(strcmp(name, "no-newline") == 0);
  CHECK(c2_linux_passwd_lookup_uid("n:x:4294967296:0:::\n", 20, 0, name,
                                   sizeof(name)) != 0);
}

static void test_os_release(void) {
  const char *text = "NAME=Test\n"
                     "PRETTY_NAME=\"Test Linux 1.2\"\n"
                     "ID=test\n";
  char out[64];
  CHECK(c2_linux_os_release_pretty(text, strlen(text), out, sizeof(out)) == 0);
  CHECK(strcmp(out, "Test Linux 1.2") == 0);
  CHECK(c2_linux_os_release_pretty("PRETTY_NAME=Plain\n", 19, out,
                                   sizeof(out)) == 0);
  CHECK(strcmp(out, "Plain") == 0);
  CHECK(c2_linux_os_release_pretty("NAME=x\n", 7, out, sizeof(out)) != 0);
  CHECK(c2_linux_os_release_pretty("PRETTY_NAME=\"unterminated\n", 27, out,
                                   sizeof(out)) == 0);
  /* Single-quote value must not underflow vlen and over-read. */
  const char single_quote[] = "PRETTY_NAME=\"";
  CHECK(c2_linux_os_release_pretty(single_quote, sizeof(single_quote) - 1, out,
                                   sizeof(out)) == 0);
  CHECK(strcmp(out, "\"") == 0);
  /* Empty quoted string and CRLF-terminated quoted value. */
  const char empty_quote[] = "PRETTY_NAME=\"\"\n";
  CHECK(c2_linux_os_release_pretty(empty_quote, sizeof(empty_quote) - 1, out,
                                   sizeof(out)) == 0);
  CHECK(strcmp(out, "") == 0);
  const char crlf[] = "PRETTY_NAME=\"Test CRLF\"\r\n";
  CHECK(c2_linux_os_release_pretty(crlf, sizeof(crlf) - 1, out, sizeof(out)) ==
        0);
  CHECK(strcmp(out, "Test CRLF") == 0);
  CHECK(c2_linux_os_release_pretty(text, strlen(text), out, 4) == 0);
  CHECK(strlen(out) <= 3);
}

static void test_cmdline(void) {
  char buf[32];
  memcpy(buf, "a\0b\0c\0", 6);
  size_t n = c2_linux_cmdline_flatten(buf, 6);
  CHECK(n == 5);
  CHECK(memcmp(buf, "a b c", 5) == 0);
  memcpy(buf, "\0\0", 2);
  CHECK(c2_linux_cmdline_flatten(buf, 2) == 0);
  CHECK(c2_linux_cmdline_flatten(NULL, 4) == 0);
}

static void test_caps(void) {
  uint32_t none[2] = {0, 0};
  CHECK(c2_linux_caps_elevated(none) == 0);
  uint32_t dac[2] = {1u << CAP_DAC_OVERRIDE, 0};
  CHECK(c2_linux_caps_elevated(dac) == 1);
  uint32_t unrelated[2] = {1u << CAP_KILL, 1u};
  CHECK(c2_linux_caps_elevated(unrelated) == 0);
  CHECK(c2_linux_caps_elevated(NULL) == 0);
}

static size_t put_hdr(uint8_t *buf, size_t off, uint16_t type, uint32_t len) {
  struct nlmsghdr nh;
  memset(&nh, 0, sizeof(nh));
  nh.nlmsg_len = len;
  nh.nlmsg_type = type;
  nh.nlmsg_flags = NLM_F_REQUEST;
  nh.nlmsg_seq = 1;
  memcpy(buf + off, &nh, sizeof(nh));
  return sizeof(nh);
}

static void test_netlink(void) {
  uint8_t buf[512];
  memset(buf, 0, sizeof(buf));
  size_t off = 0;
  size_t nhsz = put_hdr(buf, off, RTM_NEWADDR,
                        (uint32_t)(NLMSG_LENGTH(sizeof(struct ifaddrmsg))));
  struct ifaddrmsg ifa;
  memset(&ifa, 0, sizeof(ifa));
  ifa.ifa_family = AF_INET;
  ifa.ifa_index = 3;
  memcpy(buf + off + nhsz, &ifa, sizeof(ifa));
  off += NLMSG_ALIGN(nhsz + sizeof(ifa));
  struct rtattr rta;
  memset(&rta, 0, sizeof(rta));
  rta.rta_len = (uint16_t)RTA_LENGTH(4);
  rta.rta_type = IFA_LOCAL;
  memcpy(buf + off, &rta, sizeof(rta));
  uint8_t addr[4] = {192, 168, 1, 5};
  memcpy(buf + off + sizeof(rta), addr, 4);
  off += RTA_ALIGN(rta.rta_len);
  ((struct nlmsghdr *)buf)->nlmsg_len = (uint32_t)(off);
  c2_linux_ipv4 addrs[4];
  CHECK(c2_linux_netlink_parse_addrs(buf, off, addrs, 4) == 1);
  CHECK(addrs[0].ifindex == 3);
  CHECK(memcmp(addrs[0].addr, addr, 4) == 0);

  /* A trailing IFA_ADDRESS (peer on point-to-point links) must not overwrite
   * IFA_LOCAL, and an unaligned input buffer must parse without UB. */
  {
    uint8_t raw[256];
    memset(raw, 0, sizeof(raw));
    uint8_t *u = raw + 1;
    size_t uoff = 0;
    size_t unh = put_hdr(u, uoff, RTM_NEWADDR, 0);
    memcpy(u + uoff + unh, &ifa, sizeof(ifa));
    uoff += NLMSG_ALIGN(unh + sizeof(ifa));
    struct rtattr a_local = {.rta_len = (uint16_t)RTA_LENGTH(4),
                             .rta_type = IFA_LOCAL};
    uint8_t local_ip[4] = {10, 0, 0, 2};
    memcpy(u + uoff, &a_local, sizeof(a_local));
    memcpy(u + uoff + sizeof(a_local), local_ip, 4);
    uoff += RTA_ALIGN(a_local.rta_len);
    struct rtattr a_peer = {.rta_len = (uint16_t)RTA_LENGTH(4),
                            .rta_type = IFA_ADDRESS};
    uint8_t peer_ip[4] = {10, 0, 0, 1};
    memcpy(u + uoff, &a_peer, sizeof(a_peer));
    memcpy(u + uoff + sizeof(a_peer), peer_ip, 4);
    uoff += RTA_ALIGN(a_peer.rta_len);
    uint32_t total = (uint32_t)uoff;
    memcpy(u, &total, sizeof(total));
    CHECK(c2_linux_netlink_parse_addrs(u, uoff, addrs, 4) == 1);
    CHECK(memcmp(addrs[0].addr, local_ip, 4) == 0);
  }

  /* Truncated attribute length must not read past the message. */
  ((struct nlmsghdr *)buf)->nlmsg_len = (uint32_t)(off - 2);
  CHECK(c2_linux_netlink_parse_addrs(buf, off, addrs, 4) == 0);
  /* Truncated outer message. */
  CHECK(c2_linux_netlink_parse_addrs(buf, sizeof(struct nlmsghdr) - 1, addrs,
                                     4) == 0);

  memset(buf, 0, sizeof(buf));
  size_t loff = 0;
  size_t lnh = put_hdr(buf, loff, RTM_NEWLINK,
                       (uint32_t)(NLMSG_LENGTH(sizeof(struct ifinfomsg))));
  struct ifinfomsg ifi;
  memset(&ifi, 0, sizeof(ifi));
  ifi.ifi_index = 7;
  ifi.ifi_flags = 0x41;
  memcpy(buf + loff + lnh, &ifi, sizeof(ifi));
  loff += NLMSG_ALIGN(lnh + sizeof(ifi));
  c2_linux_iflink links[4];
  CHECK(c2_linux_netlink_parse_links(buf, loff, links, 4) == 1);
  CHECK(links[0].ifindex == 7);
  CHECK(links[0].flags == 0x41);
}

int main(void) {
  test_passwd();
  test_os_release();
  test_cmdline();
  test_caps();
  test_netlink();
  TEST_DONE();
}

/*
 * parsers.c — pure parsers for Linux host facts and netlink replies.
 *
 * Every function is bounds-checked against its input length and allocation
 * free. Malformed input yields "not found" or a shorter result, never an
 * out-of-bounds read.
 */

#include "platform/linux/parsers.h"

#include <linux/capability.h>
#include <linux/if_addr.h>
#include <linux/if_link.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <sys/socket.h>

#include <string.h>

static int is_field_char(char c) {
  return c != '\n' && c != '\r' && c != ':' && c != '\0';
}

int c2_linux_passwd_lookup_uid(const char *text, size_t len, uint32_t uid,
                               char *name, size_t cap) {
  if (text == NULL || name == NULL || cap == 0)
    return -1;
  size_t off = 0;
  while (off < len) {
    size_t end = off;
    while (end < len && text[end] != '\n')
      end++;
    /* Fields: name:passwd:uid:gid:... */
    size_t c1 = off;
    while (c1 < end && text[c1] != ':')
      c1++;
    size_t c2 = c1 < end ? c1 + 1 : end;
    while (c2 < end && text[c2] != ':')
      c2++;
    size_t c3 = c2 < end ? c2 + 1 : end;
    size_t uid_end = c3;
    while (uid_end < end && text[uid_end] != ':')
      uid_end++;

    int parsed = 0;
    uint64_t v = 0;
    for (size_t i = c3; i < uid_end; i++) {
      char c = text[i];
      if (c < '0' || c > '9') {
        parsed = 0;
        break;
      }
      v = v * 10u + (uint64_t)(c - '0');
      if (v > UINT32_MAX) {
        parsed = 0;
        break;
      }
      parsed = 1;
    }
    if (parsed && c3 < uid_end && c1 > off && v == uid) {
      size_t nlen = c1 - off;
      if (nlen >= cap)
        return -1;
      for (size_t i = 0; i < nlen; i++)
        if (!is_field_char(text[off + i]))
          return -1;
      memcpy(name, text + off, nlen);
      name[nlen] = '\0';
      return 0;
    }
    off = end < len ? end + 1 : len;
  }
  return -1;
}

int c2_linux_os_release_pretty(const char *text, size_t len, char *out,
                               size_t cap) {
  if (text == NULL || out == NULL || cap == 0)
    return -1;
  static const char key[] = "PRETTY_NAME=";
  const size_t klen = sizeof(key) - 1;
  size_t off = 0;
  while (off < len) {
    size_t end = off;
    while (end < len && text[end] != '\n')
      end++;
    if (end - off >= klen && memcmp(text + off, key, klen) == 0) {
      size_t start = off + klen;
      size_t vlen = end - start;
      while (vlen > 0 && text[start + vlen - 1] == '\r')
        vlen--;
      if (vlen >= 2 && text[start] == '"' && text[start + vlen - 1] == '"') {
        start++;
        vlen -= 2;
      }
      if (vlen >= cap)
        vlen = cap - 1;
      for (size_t i = 0; i < vlen; i++) {
        if (text[start + i] == '\r') {
          vlen = i;
          break;
        }
      }
      memcpy(out, text + start, vlen);
      out[vlen] = '\0';
      return 0;
    }
    off = end < len ? end + 1 : len;
  }
  return -1;
}

size_t c2_linux_cmdline_flatten(char *buf, size_t len) {
  if (buf == NULL || len == 0)
    return 0;
  for (size_t i = 0; i + 1 < len; i++)
    if (buf[i] == '\0')
      buf[i] = ' ';
  size_t n = len;
  while (n > 0 && (buf[n - 1] == ' ' || buf[n - 1] == '\0' ||
                   buf[n - 1] == '\n' || buf[n - 1] == '\r'))
    n--;
  return n;
}

static int cap_bit(const uint32_t eff[2], unsigned cap) {
  if (cap >= 64)
    return 0;
  return (eff[cap / 32] & (1u << (cap % 32))) != 0;
}

int c2_linux_caps_elevated(const uint32_t eff[2]) {
  if (eff == NULL)
    return 0;
  return cap_bit(eff, CAP_DAC_OVERRIDE) || cap_bit(eff, CAP_DAC_READ_SEARCH) ||
         cap_bit(eff, CAP_FOWNER) || cap_bit(eff, CAP_SETGID) ||
         cap_bit(eff, CAP_SETUID) || cap_bit(eff, CAP_SYS_PTRACE) ||
         cap_bit(eff, CAP_SYS_ADMIN) || cap_bit(eff, CAP_SYS_MODULE) ||
         cap_bit(eff, CAP_SYS_CHROOT) || cap_bit(eff, CAP_NET_ADMIN) ||
         cap_bit(eff, CAP_NET_RAW);
}

static size_t nl_align(size_t n) {
  return (n + (size_t)(NLMSG_ALIGNTO - 1)) & ~(size_t)(NLMSG_ALIGNTO - 1);
}

static size_t rta_align(size_t n) {
  return (n + (size_t)(RTA_ALIGNTO - 1)) & ~(size_t)(RTA_ALIGNTO - 1);
}

static int valid_nlmsg(const struct nlmsghdr *nh, size_t remaining) {
  return remaining >= sizeof(*nh) && nh->nlmsg_len >= sizeof(*nh) &&
         nh->nlmsg_len <= remaining;
}

size_t c2_linux_netlink_parse_addrs(const uint8_t *buf, size_t len,
                                    c2_linux_ipv4 *out, size_t cap) {
  if (buf == NULL || out == NULL || cap == 0)
    return 0;
  size_t count = 0;
  size_t off = 0;
  while (off < len) {
    size_t rem = len - off;
    if (rem < sizeof(struct nlmsghdr))
      break;
    struct nlmsghdr nh;
    memcpy(&nh, buf + off, sizeof(nh));
    if (!valid_nlmsg(&nh, rem))
      break;
    if (nh.nlmsg_type == NLMSG_DONE || nh.nlmsg_type == NLMSG_ERROR)
      break;
    if (nh.nlmsg_type == RTM_NEWADDR &&
        nh.nlmsg_len >= sizeof(nh) + sizeof(struct ifaddrmsg)) {
      struct ifaddrmsg ifa;
      memcpy(&ifa, buf + off + sizeof(nh), sizeof(ifa));
      if (ifa.ifa_family == AF_INET) { /* AF_INET stable kernel value */
        size_t attr_off = sizeof(nh) + sizeof(ifa);
        size_t end = nh.nlmsg_len;
        int have = 0; /* 1 = IFA_ADDRESS, 2 = IFA_LOCAL (preferred) */
        uint8_t addr[4] = {0, 0, 0, 0};
        while (attr_off + sizeof(struct rtattr) <= end) {
          struct rtattr rta;
          memcpy(&rta, buf + off + attr_off, sizeof(rta));
          size_t rlen = rta.rta_len;
          if (rlen < sizeof(rta) || rlen > end - attr_off)
            break;
          if ((rta.rta_type == IFA_LOCAL ||
               (rta.rta_type == IFA_ADDRESS && have == 0)) &&
              rlen - sizeof(rta) == 4) {
            memcpy(addr, buf + off + attr_off + sizeof(rta), 4);
            have = (rta.rta_type == IFA_LOCAL) ? 2 : 1;
          }
          size_t step = rta_align(rlen);
          if (step == 0 || attr_off + step <= attr_off)
            break;
          attr_off += step;
        }
        if (have && count < cap) {
          out[count].ifindex = ifa.ifa_index;
          memcpy(out[count].addr, addr, 4);
          count++;
        }
      }
    }
    size_t step = nl_align(nh.nlmsg_len);
    if (step == 0 || off + step <= off)
      break;
    off += step;
  }
  return count;
}

size_t c2_linux_netlink_parse_links(const uint8_t *buf, size_t len,
                                    c2_linux_iflink *out, size_t cap) {
  if (buf == NULL || out == NULL || cap == 0)
    return 0;
  size_t count = 0;
  size_t off = 0;
  while (off < len) {
    size_t rem = len - off;
    if (rem < sizeof(struct nlmsghdr))
      break;
    struct nlmsghdr nh;
    memcpy(&nh, buf + off, sizeof(nh));
    if (!valid_nlmsg(&nh, rem))
      break;
    if (nh.nlmsg_type == NLMSG_DONE || nh.nlmsg_type == NLMSG_ERROR)
      break;
    if (nh.nlmsg_type == RTM_NEWLINK &&
        nh.nlmsg_len >= sizeof(nh) + sizeof(struct ifinfomsg) && count < cap) {
      struct ifinfomsg ifi;
      memcpy(&ifi, buf + off + sizeof(nh), sizeof(ifi));
      out[count].ifindex = ifi.ifi_index;
      out[count].flags = ifi.ifi_flags;
      count++;
    }
    size_t step = nl_align(nh.nlmsg_len);
    if (step == 0 || off + step <= off)
      break;
    off += step;
  }
  return count;
}

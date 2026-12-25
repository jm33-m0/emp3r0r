#ifndef C2_PLATFORM_LINUX_PARSERS_H
#define C2_PLATFORM_LINUX_PARSERS_H

/*
 * Pure parsers for the Linux host-fact and netlink paths.
 *
 * They operate on length-delimited, untrusted buffers and have no libc or
 * syscall dependency, so the unit tests and fuzzers drive the exact code the
 * backend uses.
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Resolve a numeric UID against an /etc/passwd image. 0 when found. */
int c2_linux_passwd_lookup_uid(const char *text, size_t len, uint32_t uid,
                               char *name, size_t cap);

/* Extract PRETTY_NAME from an /etc/os-release image. 0 when found. */
int c2_linux_os_release_pretty(const char *text, size_t len, char *out,
                               size_t cap);

/* Replace /proc/self/cmdline NUL separators with spaces and trim trailing
 * spaces. Returns the flattened length; the caller appends the terminator. */
size_t c2_linux_cmdline_flatten(char *buf, size_t len);

/* 1 when the two-word effective capability mask grants a privileged
 * capability. */
int c2_linux_caps_elevated(const uint32_t eff[2]);

#define C2_LINUX_NETLINK_ADDR_MAX 16u
typedef struct {
  uint32_t ifindex;
  uint8_t addr[4];
} c2_linux_ipv4;

typedef struct {
  uint32_t ifindex;
  uint32_t flags;
} c2_linux_iflink;

/* Parse RTM_GETADDR/RTM_NEWADDR replies: IPv4 local addresses. */
size_t c2_linux_netlink_parse_addrs(const uint8_t *buf, size_t len,
                                    c2_linux_ipv4 *out, size_t cap);

/* Parse RTM_GETLINK/RTM_NEWLINK replies: interface index and flags. */
size_t c2_linux_netlink_parse_links(const uint8_t *buf, size_t len,
                                    c2_linux_iflink *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* C2_PLATFORM_LINUX_PARSERS_H */

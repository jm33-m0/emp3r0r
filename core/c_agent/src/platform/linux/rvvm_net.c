/*
 * rvvm_net.c — Linux RVVM socket, msghdr/mmsg, poll/select/epoll, eventfd,
 * timerfd, and inotify syscall handlers.
 */

#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64

#include "rvvm_linux.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <unistd.h>

_Static_assert(sizeof(struct pollfd) == 8,
               "unexpected host struct pollfd layout");

/* ---- Networking handlers ------------------------------------------------- */

int64_t gate_socket(const uint32_t a[6]) {
  long hfd = c2_linux_socket((int)a[0], (int)a[1] | SOCK_CLOEXEC, (int)a[2]);
  if (c2_linux_is_err(hfd))
    return hfd;
  int gfd = rv_guest_fd_alloc((int)hfd);
  if (gfd < 0) {
    (void)c2_linux_close((int)hfd);
    return -EMFILE;
  }
  return gfd;
}

int64_t gate_socketpair(const uint32_t a[6]) {
  if (rvvm_guest_ptr(a[3], 8) == NULL)
    return -EFAULT;
  int hfds[2] = {-1, -1};
  long r = C2_LX4(__NR_socketpair, (int)a[0], (int)a[1] | SOCK_CLOEXEC,
                  (int)a[2], hfds);
  if (c2_linux_is_err(r))
    return r;
  return gate_fdpair_finish(a[3], hfds);
}

static int64_t gate_sockaddr_out(long host_nr, const uint32_t a[6], int new_fd,
                                 int use_flags) {
  int fd = rv_guest_fd_host_of((int)a[0]);
  if (fd < 0)
    return -EBADF;
  void *addr = NULL;
  void *alenp = NULL;
  socklen_t alen = 0;
  if (a[1] != 0) {
    alenp = rvvm_guest_ptr(a[2], sizeof(alen));
    if (alenp == NULL)
      return -EFAULT;
    rvvm_memcpy(&alen, alenp, sizeof(alen));
    if (alen > RV_SOCKADDR_MAX)
      return -EINVAL;
    addr = alen != 0 ? rvvm_guest_ptr(a[1], alen) : NULL;
    if (alen != 0 && addr == NULL)
      return -EFAULT;
  }
  long r;
  if (use_flags) {
    r = C2_LX4(host_nr, fd, addr, alenp != NULL ? &alen : NULL,
               (int)a[3] | SOCK_CLOEXEC);
  } else {
    r = C2_LX3(host_nr, fd, addr, alenp != NULL ? &alen : NULL);
  }
  if (c2_linux_is_err(r))
    return r;
  if (alenp != NULL)
    rvvm_memcpy(alenp, &alen, sizeof(alen));
  if (new_fd) {
    int gfd = rv_guest_fd_alloc((int)r);
    if (gfd < 0) {
      (void)c2_linux_close((int)r);
      return -EMFILE;
    }
    return gfd;
  }
  return r;
}

int64_t gate_accept(const uint32_t a[6]) {
  uint32_t args[6] = {a[0], a[1], a[2], 0, 0, 0};
  return gate_sockaddr_out(__NR_accept4, args, 1, 1);
}
int64_t gate_accept4(const uint32_t a[6]) {
  return gate_sockaddr_out(__NR_accept4, a, 1, 1);
}
int64_t gate_getsockname(const uint32_t a[6]) {
  return gate_sockaddr_out(__NR_getsockname, a, 0, 0);
}
int64_t gate_getpeername(const uint32_t a[6]) {
  return gate_sockaddr_out(__NR_getpeername, a, 0, 0);
}

int64_t gate_sendto(const uint32_t a[6]) {
  int fd = rv_guest_fd_host_of((int)a[0]);
  if (fd < 0)
    return -EBADF;
  const void *buf = a[2] != 0 ? rvvm_guest_ptr(a[1], a[2]) : NULL;
  if (a[2] != 0 && buf == NULL)
    return -EFAULT;
  if (a[5] > RV_SOCKADDR_MAX)
    return -EINVAL;
  const void *addr = a[5] != 0 ? rvvm_guest_ptr(a[4], a[5]) : NULL;
  if (a[5] != 0 && addr == NULL)
    return -EFAULT;
  return c2_linux_sendto(fd, buf, a[2], (int)a[3], addr, a[5]);
}

int64_t gate_recvfrom(const uint32_t a[6]) {
  int fd = rv_guest_fd_host_of((int)a[0]);
  if (fd < 0)
    return -EBADF;
  void *buf = a[2] != 0 ? rvvm_guest_ptr(a[1], a[2]) : NULL;
  if (a[2] != 0 && buf == NULL)
    return -EFAULT;
  void *addr = NULL;
  void *alenp = NULL;
  unsigned int alen = 0;
  if (a[4] != 0) {
    alenp = rvvm_guest_ptr(a[5], sizeof(alen));
    if (alenp == NULL)
      return -EFAULT;
    rvvm_memcpy(&alen, alenp, sizeof(alen));
    addr = alen != 0 ? rvvm_guest_ptr(a[4], alen) : NULL;
    if (alen != 0 && addr == NULL)
      return -EFAULT;
  }
  long n = c2_linux_recvfrom(fd, buf, a[2], (int)a[3], addr,
                             alenp != NULL ? &alen : NULL);
  if (!c2_linux_is_err(n) && alenp != NULL)
    rvvm_memcpy(alenp, &alen, sizeof(alen));
  return n;
}

int64_t gate_setsockopt(const uint32_t a[6]) {
  int fd = rv_guest_fd_host_of((int)a[0]);
  if (fd < 0)
    return -EBADF;
  int level = (int)a[1];
  int optname = (int)a[2];
  uint32_t optlen = a[4];
  const uint8_t *opt = optlen != 0 ? rvvm_guest_ptr(a[3], optlen) : NULL;
  if (optlen != 0 && opt == NULL)
    return -EFAULT;
  if (level == SOL_SOCKET &&
      (optname == RV_SO_RCVTIMEO_NEW || optname == RV_SO_SNDTIMEO_NEW ||
       optname == RV_SO_RCVTIMEO_OLD || optname == RV_SO_SNDTIMEO_OLD)) {
    int is_new = optname == RV_SO_RCVTIMEO_NEW || optname == RV_SO_SNDTIMEO_NEW;
    uint32_t need = is_new ? 16u : 8u;
    if (optlen < need)
      return -EINVAL;
    struct timeval tv;
    if (is_new) {
      tv.tv_sec = (time_t)rvvm_le64(opt);
      tv.tv_usec = (suseconds_t)rvvm_le64(opt + 8);
    } else {
      tv.tv_sec = (time_t)(int32_t)rvvm_le32(opt);
      tv.tv_usec = (suseconds_t)(int32_t)rvvm_le32(opt + 4);
    }
    int hopt = (optname == RV_SO_RCVTIMEO_NEW || optname == RV_SO_RCVTIMEO_OLD)
                   ? SO_RCVTIMEO
                   : SO_SNDTIMEO;
    return c2_linux_setsockopt(fd, SOL_SOCKET, hopt, &tv, sizeof(tv));
  }
  return c2_linux_setsockopt(fd, level, optname, opt, optlen);
}

int64_t gate_getsockopt(const uint32_t a[6]) {
  int fd = rv_guest_fd_host_of((int)a[0]);
  if (fd < 0)
    return -EBADF;
  int level = (int)a[1];
  int optname = (int)a[2];
  unsigned int optlen = 0;
  void *optlenp = rvvm_guest_ptr(a[4], sizeof(optlen));
  if (optlenp == NULL)
    return -EFAULT;
  rvvm_memcpy(&optlen, optlenp, sizeof(optlen));
  if (optlen > 512)
    return -EINVAL;
  if (level == SOL_SOCKET &&
      (optname == RV_SO_RCVTIMEO_NEW || optname == RV_SO_SNDTIMEO_NEW ||
       optname == RV_SO_RCVTIMEO_OLD || optname == RV_SO_SNDTIMEO_OLD)) {
    int is_new = optname == RV_SO_RCVTIMEO_NEW || optname == RV_SO_SNDTIMEO_NEW;
    unsigned int need = is_new ? 16u : 8u;
    if (optlen < need)
      return -EINVAL;
    if (rvvm_guest_ptr(a[3], need) == NULL)
      return -EFAULT;
    struct timeval tv;
    unsigned int hlen = sizeof(tv);
    int hopt = (optname == RV_SO_RCVTIMEO_NEW || optname == RV_SO_RCVTIMEO_OLD)
                   ? SO_RCVTIMEO
                   : SO_SNDTIMEO;
    long r = c2_linux_getsockopt(fd, SOL_SOCKET, hopt, &tv, &hlen);
    if (c2_linux_is_err(r))
      return r;
    if (is_new) {
      rvvm_guest_wr64(a[3], (uint64_t)(int64_t)tv.tv_sec);
      rvvm_guest_wr64(a[3] + 8u, (uint64_t)(int64_t)tv.tv_usec);
    } else {
      rvvm_guest_wr32(a[3], (uint32_t)(int32_t)tv.tv_sec);
      rvvm_guest_wr32(a[3] + 4u, (uint32_t)(int32_t)tv.tv_usec);
    }
    rvvm_memcpy(optlenp, &need, sizeof(need));
    return 0;
  }
  void *optval = optlen != 0 ? rvvm_guest_ptr(a[3], optlen) : NULL;
  if (optlen != 0 && optval == NULL)
    return -EFAULT;
  long r = c2_linux_getsockopt(fd, level, optname, optval, &optlen);
  if (c2_linux_is_err(r))
    return r;
  rvvm_memcpy(optlenp, &optlen, sizeof(optlen));
  return 0;
}

static int gate_msghdr_from_guest(uint32_t gaddr, struct msghdr *msg,
                                  struct iovec iov[RV_MSG_IOV_MAX]) {
  uint8_t *g = rvvm_guest_ptr(gaddr, 28);
  if (g == NULL)
    return -EFAULT;
  uint32_t gname = rvvm_le32(g + 0);
  uint32_t namelen = rvvm_le32(g + 4);
  uint32_t giov = rvvm_le32(g + 8);
  uint32_t iovcnt = rvvm_le32(g + 12);
  uint32_t gctl = rvvm_le32(g + 16);
  uint32_t ctllen = rvvm_le32(g + 20);
  if (iovcnt > RV_MSG_IOV_MAX)
    return -EINVAL;
  uint8_t *giovp = iovcnt != 0 ? rvvm_guest_ptr(giov, iovcnt * 8u) : NULL;
  if (iovcnt != 0 && giovp == NULL)
    return -EFAULT;
  for (uint32_t i = 0; i < iovcnt; i++) {
    uint32_t base = rvvm_le32(giovp + i * 8u);
    uint32_t len = rvvm_le32(giovp + i * 8u + 4);
    if (len == 0) {
      iov[i].iov_base = NULL;
      iov[i].iov_len = 0;
      continue;
    }
    void *p = rvvm_guest_ptr(base, len);
    if (p == NULL)
      return -EFAULT;
    iov[i].iov_base = p;
    iov[i].iov_len = len;
  }
  rvvm_memzero(msg, sizeof(*msg));
  msg->msg_name = namelen != 0 ? rvvm_guest_ptr(gname, namelen) : NULL;
  msg->msg_namelen = namelen;
  msg->msg_iov = iov;
  msg->msg_iovlen = iovcnt;
  msg->msg_control = ctllen != 0 ? rvvm_guest_ptr(gctl, ctllen) : NULL;
  msg->msg_controllen = ctllen;
  if ((namelen != 0 && msg->msg_name == NULL) ||
      (ctllen != 0 && msg->msg_control == NULL))
    return -EFAULT;
  return 0;
}

static int64_t gate_msg_io(const uint32_t a[6], int is_send) {
  int fd = rv_guest_fd_host_of((int)a[0]);
  if (fd < 0)
    return -EBADF;
  struct msghdr msg;
  struct iovec iov[RV_MSG_IOV_MAX];
  int rc = gate_msghdr_from_guest(a[1], &msg, iov);
  if (rc != 0)
    return rc;
  long n = C2_LX3(is_send ? __NR_sendmsg : __NR_recvmsg, fd, &msg, (int)a[2]);
  if (c2_linux_is_err(n))
    return n;
  if (!is_send) {
    rvvm_guest_wr32(a[1] + 4u, (uint32_t)msg.msg_namelen);
    rvvm_guest_wr32(a[1] + 20u, (uint32_t)msg.msg_controllen);
    rvvm_guest_wr32(a[1] + 24u, (uint32_t)msg.msg_flags);
  }
  return n;
}

int64_t gate_sendmsg(const uint32_t a[6]) {
  return gate_msg_io(a, 1);
}
int64_t gate_recvmsg(const uint32_t a[6]) {
  return gate_msg_io(a, 0);
}

int64_t gate_sendmmsg(const uint32_t a[6]) {
  uint32_t vlen = a[2] > RV_MMSG_MAX ? RV_MMSG_MAX : a[2];
  uint32_t done = 0;
  for (uint32_t i = 0; i < vlen; i++) {
    uint32_t entry = a[1] + i * 32u;
    if (rvvm_guest_ptr(entry, 32) == NULL)
      return done > 0 ? (int64_t)done : -EFAULT;
    uint32_t sub[6] = {a[0], entry, a[3], 0, 0, 0};
    int64_t n = gate_msg_io(sub, 1);
    if (n < 0)
      return done > 0 ? (int64_t)done : n;
    rvvm_guest_wr32(entry + 28u, (uint32_t)n);
    done++;
  }
  return (int64_t)done;
}

int64_t gate_recvmmsg(const uint32_t a[6]) {
  uint32_t vlen = a[2] > RV_MMSG_MAX ? RV_MMSG_MAX : a[2];
  uint32_t done = 0;
  for (uint32_t i = 0; i < vlen; i++) {
    uint32_t entry = a[1] + i * 32u;
    if (rvvm_guest_ptr(entry, 32) == NULL)
      return done > 0 ? (int64_t)done : -EFAULT;
    uint32_t flags = a[3] | (done > 0 ? MSG_DONTWAIT : 0u);
    uint32_t sub[6] = {a[0], entry, flags, 0, 0, 0};
    int64_t n = gate_msg_io(sub, 0);
    if (n < 0)
      return done > 0 ? (int64_t)done : n;
    rvvm_guest_wr32(entry + 28u, (uint32_t)n);
    done++;
  }
  return (int64_t)done;
}

/* ---- Polling, select, epoll, eventfd, timerfd, inotify ------------------- */

static int64_t gate_ppoll_common(const uint32_t a[6], int time64) {
  if (a[3] != 0)
    return -ENOSYS;
  uint32_t nfds = a[1];
  if (nfds > RV_POLL_MAX_FDS)
    return -EINVAL;
  size_t bytes = (size_t)nfds * sizeof(struct pollfd);
  struct pollfd fds[RV_POLL_MAX_FDS];
  uint8_t invalid[RV_POLL_MAX_FDS];
  int has_invalid = 0;
  rvvm_memzero(invalid, sizeof(invalid));
  if (bytes > 0) {
    const void *guest = rvvm_guest_ptr(a[0], (uint32_t)bytes);
    if (guest == NULL)
      return -EFAULT;
    rvvm_memcpy(fds, guest, bytes);
  }
  for (uint32_t i = 0; i < nfds; i++) {
    if (fds[i].fd < 0) {
      fds[i].revents = 0;
      continue;
    }
    int host_fd = rv_guest_fd_host_of(fds[i].fd);
    if (host_fd < 0) {
      invalid[i] = 1;
      has_invalid = 1;
      fds[i].fd = -1;
    } else {
      fds[i].fd = host_fd;
    }
    fds[i].revents = 0;
  }
  struct c2_linux_timespec ts;
  struct c2_linux_timespec *pts = NULL;
  if (a[2] != 0) {
    int rc = gate_ts_to_host(a[2], time64, 0, &ts);
    if (rc != 0)
      return rc;
    pts = &ts;
  }
  if (has_invalid) {
    ts.tv_sec = 0;
    ts.tv_nsec = 0;
    pts = &ts;
  }
  long r = C2_LX5(__NR_ppoll, nfds > 0 ? fds : NULL, nfds, pts, 0, 0);
  if (c2_linux_is_err(r))
    return r;
  for (uint32_t i = 0; i < nfds; i++) {
    if (invalid[i]) {
      fds[i].revents = POLLNVAL;
      r++;
    }
    /* Write back only revents (+6); never overwrite guest pollfd.fd. */
    rvvm_guest_wr16(a[0] + i * 8u + 6u, (uint16_t)fds[i].revents);
  }
  return r;
}

int64_t gate_ppoll(const uint32_t a[6]) {
  return gate_ppoll_common(a, 0);
}
int64_t gate_ppoll64(const uint32_t a[6]) {
  return gate_ppoll_common(a, 1);
}

int64_t gate_pselect6(const uint32_t a[6]) {
  uint32_t nfds = a[0];
  if (nfds > (uint32_t)(RV_GUEST_FD_BASE + RV_GUEST_FD_SLOTS))
    return -EINVAL;
  size_t set_bytes = ((size_t)nfds + 7u) / 8u;
  uint8_t *rfds = (a[1] != 0 && set_bytes > 0)
                      ? rvvm_guest_ptr(a[1], (uint32_t)set_bytes)
                      : NULL;
  uint8_t *wfds = (a[2] != 0 && set_bytes > 0)
                      ? rvvm_guest_ptr(a[2], (uint32_t)set_bytes)
                      : NULL;
  uint8_t *efds = (a[3] != 0 && set_bytes > 0)
                      ? rvvm_guest_ptr(a[3], (uint32_t)set_bytes)
                      : NULL;
  if ((a[1] != 0 && set_bytes > 0 && rfds == NULL) ||
      (a[2] != 0 && set_bytes > 0 && wfds == NULL) ||
      (a[3] != 0 && set_bytes > 0 && efds == NULL))
    return -EFAULT;

  struct pollfd pfds[RV_GUEST_FD_SLOTS];
  int map_gfd[RV_GUEST_FD_SLOTS];
  uint32_t count = 0;
  for (uint32_t gfd = 0; gfd < nfds; gfd++) {
    uint8_t bit = (uint8_t)(1u << (gfd & 7u));
    size_t idx = gfd >> 3;
    short ev = 0;
    if (rfds != NULL && (rfds[idx] & bit) != 0)
      ev |= POLLIN;
    if (wfds != NULL && (wfds[idx] & bit) != 0)
      ev |= POLLOUT;
    if (efds != NULL && (efds[idx] & bit) != 0)
      ev |= POLLPRI;
    if (ev == 0)
      continue;
    int hfd = rv_guest_fd_host_of((int)gfd);
    if (hfd < 0)
      return -EBADF;
    pfds[count].fd = hfd;
    pfds[count].events = ev;
    pfds[count].revents = 0;
    map_gfd[count] = (int)gfd;
    count++;
  }
  struct c2_linux_timespec ts;
  struct c2_linux_timespec *pts = NULL;
  if (a[4] != 0) {
    int rc = gate_ts_to_host(a[4], 1, 0, &ts);
    if (rc != 0)
      return rc;
    pts = &ts;
  }
  long r = C2_LX5(__NR_ppoll, count > 0 ? pfds : NULL, count, pts, 0, 0);
  if (c2_linux_is_err(r))
    return r;
  if (rfds != NULL)
    rvvm_memzero(rfds, set_bytes);
  if (wfds != NULL)
    rvvm_memzero(wfds, set_bytes);
  if (efds != NULL)
    rvvm_memzero(efds, set_bytes);
  int64_t total = 0;
  for (uint32_t i = 0; i < count; i++) {
    uint32_t gfd = (uint32_t)map_gfd[i];
    uint8_t bit = (uint8_t)(1u << (gfd & 7u));
    size_t idx = gfd >> 3;
    short rev = pfds[i].revents;
    if (rfds != NULL && (rev & (POLLIN | POLLHUP | POLLERR)) != 0) {
      rfds[idx] |= bit;
      total++;
    }
    if (wfds != NULL && (rev & (POLLOUT | POLLERR)) != 0) {
      wfds[idx] |= bit;
      total++;
    }
    if (efds != NULL && (rev & POLLPRI) != 0) {
      efds[idx] |= bit;
      total++;
    }
  }
  return total;
}

int64_t gate_epoll_create1(const uint32_t a[6]) {
  long hfd = C2_LX1(__NR_epoll_create1, (int)a[0] | EPOLL_CLOEXEC);
  if (c2_linux_is_err(hfd))
    return hfd;
  int gfd = rv_guest_fd_alloc((int)hfd);
  if (gfd < 0) {
    (void)c2_linux_close((int)hfd);
    return -EMFILE;
  }
  return gfd;
}

int64_t gate_epoll_ctl(const uint32_t a[6]) {
  int epfd = rv_guest_fd_host_of((int)a[0]);
  int tfd = rv_guest_fd_host_of((int)a[2]);
  if (epfd < 0 || tfd < 0)
    return -EBADF;
  struct epoll_event ev;
  struct epoll_event *pev = NULL;
  if (a[3] != 0) {
    const uint8_t *g = rvvm_guest_ptr(a[3], 16);
    if (g == NULL)
      return -EFAULT;
    ev.events = rvvm_le32(g);
    ev.data.u64 = (uint64_t)rvvm_le64(g + 8);
    pev = &ev;
  }
  return C2_LX4(__NR_epoll_ctl, epfd, (int)a[1], tfd, pev);
}

static int64_t gate_epoll_pwait_common(const uint32_t a[6], int pwait2) {
  int epfd = rv_guest_fd_host_of((int)a[0]);
  if (epfd < 0)
    return -EBADF;
  int maxev = (int)a[2];
  if (maxev <= 0)
    return -EINVAL;
  if ((uint32_t)maxev > RV_EPOLL_MAX_EVENTS)
    maxev = (int)RV_EPOLL_MAX_EVENTS;
  if (rvvm_guest_ptr(a[1], (uint32_t)maxev * 16u) == NULL)
    return -EFAULT;
  struct epoll_event evs[RV_EPOLL_MAX_EVENTS];
  long r;
  if (pwait2) {
    struct c2_linux_timespec ts;
    struct c2_linux_timespec *pts = NULL;
    if (a[3] != 0) {
      int rc = gate_ts_to_host(a[3], 1, 0, &ts);
      if (rc != 0)
        return rc;
      pts = &ts;
    }
    int timeout_ms =
        pts == NULL ? -1
                    : (int)(ts.tv_sec * RV_MS_PER_SEC +
                            (ts.tv_nsec + RV_NS_PER_MS - 1) / RV_NS_PER_MS);
    r = C2_LX6(__NR_epoll_pwait, epfd, evs, maxev, timeout_ms, 0, 0);
  } else {
    r = C2_LX6(__NR_epoll_pwait, epfd, evs, maxev, (int)a[3], 0, 0);
  }
  if (c2_linux_is_err(r))
    return r;
  for (long i = 0; i < r; i++) {
    uint32_t dst = a[1] + (uint32_t)i * 16u;
    rvvm_guest_wr32(dst, evs[i].events);
    rvvm_guest_wr32(dst + 4u, 0);
    rvvm_guest_wr64(dst + 8u, evs[i].data.u64);
  }
  return r;
}

int64_t gate_epoll_pwait(const uint32_t a[6]) {
  return gate_epoll_pwait_common(a, 0);
}
int64_t gate_epoll_pwait2(const uint32_t a[6]) {
  return gate_epoll_pwait_common(a, 1);
}

int64_t gate_eventfd2(const uint32_t a[6]) {
  long hfd = C2_LX2(__NR_eventfd2, a[0], (int)a[1] | O_CLOEXEC);
  if (c2_linux_is_err(hfd))
    return hfd;
  int gfd = rv_guest_fd_alloc((int)hfd);
  if (gfd < 0) {
    (void)c2_linux_close((int)hfd);
    return -EMFILE;
  }
  return gfd;
}

int64_t gate_timerfd_create(const uint32_t a[6]) {
  long hfd = C2_LX2(__NR_timerfd_create, (int)a[0], (int)a[1] | O_CLOEXEC);
  if (c2_linux_is_err(hfd))
    return hfd;
  int gfd = rv_guest_fd_alloc((int)hfd);
  if (gfd < 0) {
    (void)c2_linux_close((int)hfd);
    return -EMFILE;
  }
  return gfd;
}

int64_t gate_timerfd_gettime64(const uint32_t a[6]) {
  int fd = rv_guest_fd_host_of((int)a[0]);
  if (fd < 0)
    return -EBADF;
  if (rvvm_guest_ptr(a[1], 32) == NULL)
    return -EFAULT;
  struct c2_linux_timespec its[2];
  long r = C2_LX2(__NR_timerfd_gettime, fd, its);
  if (c2_linux_is_err(r))
    return r;
  (void)gate_ts64_write(a[1], &its[0]);
  (void)gate_ts64_write(a[1] + 16u, &its[1]);
  return 0;
}

int64_t gate_timerfd_settime64(const uint32_t a[6]) {
  int fd = rv_guest_fd_host_of((int)a[0]);
  if (fd < 0)
    return -EBADF;
  struct c2_linux_timespec nits[2], oits[2];
  int rc = gate_ts_to_host(a[2], 1, 0, &nits[0]);
  if (rc != 0)
    return rc;
  rc = gate_ts_to_host(a[2] + 16u, 1, 0, &nits[1]);
  if (rc != 0)
    return rc;
  if (a[3] != 0 && rvvm_guest_ptr(a[3], 32) == NULL)
    return -EFAULT;
  long r =
      C2_LX4(__NR_timerfd_settime, fd, (int)a[1], nits, a[3] != 0 ? oits : 0);
  if (c2_linux_is_err(r))
    return r;
  if (a[3] != 0) {
    (void)gate_ts64_write(a[3], &oits[0]);
    (void)gate_ts64_write(a[3] + 16u, &oits[1]);
  }
  return 0;
}

int64_t gate_inotify_init1(const uint32_t a[6]) {
  long hfd = C2_LX1(__NR_inotify_init1, (int)a[0] | O_CLOEXEC);
  if (c2_linux_is_err(hfd))
    return hfd;
  int gfd = rv_guest_fd_alloc((int)hfd);
  if (gfd < 0) {
    (void)c2_linux_close((int)hfd);
    return -EMFILE;
  }
  return gfd;
}

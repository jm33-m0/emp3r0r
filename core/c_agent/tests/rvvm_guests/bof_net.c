/* Test BOF: socket, ioctl, poll/select, epoll, eventfd, timerfd, and FD table
 * isolation syscalls through the RVVM Linux gate. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/timerfd.h>
#include <sys/uio.h>
#include <unistd.h>

int go(char *args, int len) {
  (void)args;
  (void)len;
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  if (s < 0)
    return 1;
  int one = 1;
  setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);

  struct sockaddr_in self;
  memset(&self, 0, sizeof self);
  self.sin_family = AF_INET;
  self.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  int bound = 0;
  for (int attempt = 0; attempt < 16 && !bound; attempt++) {
    unsigned port = (unsigned)(getpid() * 997 + attempt * 131) % 20000u;
    self.sin_port = htons((unsigned short)(40000u + port));
    if (bind(s, (struct sockaddr *)&self, sizeof self) == 0)
      bound = 1;
  }
  if (!bound)
    return 2;

  static const char msg[] = "ping";
  if (sendto(s, msg, sizeof msg, 0, (struct sockaddr *)&self, sizeof self) !=
      (ssize_t)sizeof msg)
    return 3;

  char buf[8];
  struct sockaddr_in from;
  socklen_t fromlen = sizeof from;
  ssize_t n =
      recvfrom(s, buf, sizeof buf, 0, (struct sockaddr *)&from, &fromlen);
  close(s);
  if (n != (ssize_t)sizeof msg)
    return 4;
  if (memcmp(buf, msg, sizeof msg) != 0)
    return 5;
  if (fromlen != sizeof from || from.sin_family != AF_INET ||
      from.sin_port != self.sin_port)
    return 6;

  /* Only descriptors the guest opened are addressable. stdin and a low number
   * the guest never opened belong to the agent, so closing them must fail
   * instead of reaching the host. */
  if (close(0) == 0 || errno != EBADF)
    return 7;
  if (close(3) == 0 || errno != EBADF)
    return 8;
  if (close(INT_MIN) == 0 || errno != EBADF)
    return 9;
  if (fcntl(INT_MIN, F_GETFD) != -1 || errno != EBADF)
    return 10;

  /* Pointer-taking fcntl commands outside the allowlist must never receive a
   * raw guest address. */
  int fd = open("/dev/null", O_RDONLY);
  if (fd < 0)
    return 11;
  errno = 0;
  if (fcntl(fd, 1035, (void *)(uintptr_t)0xdeadbeefu) != -1 ||
      errno != EINVAL) {
    close(fd);
    return 12;
  }

  /* Async signal ownership commands are rejected. */
  errno = 0;
  if (fcntl(fd, F_SETOWN, 1) != -1 || errno != EINVAL) {
    close(fd);
    return 13;
  }

  /* F_DUPFD / F_DUPFD_CLOEXEC must return tracked guest descriptors (>= 1024)
   * that are usable and closable through the gate. */
  int dup1 = fcntl(fd, F_DUPFD_CLOEXEC, 0);
  if (dup1 < 1024 || dup1 == fd || fcntl(dup1, F_GETFD) < 0) {
    if (dup1 >= 0)
      close(dup1);
    close(fd);
    return 14;
  }
  int dup2 = fcntl(fd, F_DUPFD, dup1 + 1);
  if (dup2 < dup1 + 1 || fcntl(dup2, F_GETFD) < 0) {
    if (dup2 >= 0)
      close(dup2);
    close(dup1);
    close(fd);
    return 15;
  }
  if (close(dup2) != 0 || close(dup2) == 0 || errno != EBADF) {
    close(dup1);
    close(fd);
    return 16;
  }
  if (close(dup1) != 0) {
    close(fd);
    return 17;
  }

  /* O_DIRECTORY must open a directory and reject a regular file. */
  int dfd = open("/", O_RDONLY | O_DIRECTORY);
  if (dfd < 1024 || close(dfd) != 0) {
    close(fd);
    return 18;
  }
  errno = 0;
  if (open("/dev/null", O_RDONLY | O_DIRECTORY) >= 0 || errno != ENOTDIR) {
    close(fd);
    return 19;
  }

  /* RV_SYS_XFER_RELAY with an invalid token pointer must fail with EINVAL
   * without removing or leaking the guest descriptor. */
  errno = 0;
  if (syscall(0x40000006u, (uintptr_t)0xdeadbeefu, fd, 5) != -1 ||
      errno != EINVAL) {
    close(fd);
    return 20;
  }
  if (fcntl(fd, F_GETFD) < 0) {
    close(fd);
    return 21;
  }

  /* Without a host bridge, a valid token removes and closes the descriptor
   * while returning ENOSYS. */
  errno = 0;
  if (syscall(0x40000006u, "tok", fd, 5) != -1 || errno != ENOSYS) {
    close(fd);
    return 22;
  }
  if (close(fd) == 0 || errno != EBADF)
    return 23;

  /* TCP loopback: listen, getsockname, connect, accept4, getpeername,
   * SO_RCVTIMEO translation, shutdown. */
  int srv = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (srv < 1024)
    return 24;
  struct sockaddr_in laddr;
  memset(&laddr, 0, sizeof laddr);
  laddr.sin_family = AF_INET;
  laddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  laddr.sin_port = 0;
  if (bind(srv, (struct sockaddr *)&laddr, sizeof laddr) != 0 ||
      listen(srv, 4) != 0)
    return 25;
  socklen_t llen = sizeof laddr;
  if (getsockname(srv, (struct sockaddr *)&laddr, &llen) != 0 ||
      laddr.sin_port == 0)
    return 26;

  int cli = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (cli < 1024)
    return 27;
  if (connect(cli, (struct sockaddr *)&laddr, sizeof laddr) != 0 &&
      errno != EINPROGRESS)
    return 28;
  struct pollfd lpfd = {srv, POLLIN, 0};
  if (poll(&lpfd, 1, 1000) != 1 || lpfd.fd != srv)
    return 29;
  struct sockaddr_in peer;
  socklen_t plen = sizeof peer;
  int acc = accept4(srv, (struct sockaddr *)&peer, &plen, SOCK_CLOEXEC);
  if (acc < 1024 || peer.sin_family != AF_INET)
    return 30;
  struct sockaddr_in cpeer;
  socklen_t cplen = sizeof cpeer;
  if (getpeername(cli, (struct sockaddr *)&cpeer, &cplen) != 0 ||
      cpeer.sin_port != laddr.sin_port)
    return 31;

  struct timeval tv_set = {1, 250000};
  if (setsockopt(acc, SOL_SOCKET, SO_RCVTIMEO, &tv_set, sizeof tv_set) != 0)
    return 32;
  struct timeval tv_get = {0, 0};
  socklen_t tvlen = sizeof tv_get;
  if (getsockopt(acc, SOL_SOCKET, SO_RCVTIMEO, &tv_get, &tvlen) != 0 ||
      tv_get.tv_sec != 1)
    return 33;

  if (send(cli, "hello", 5, 0) != 5)
    return 34;
  int avail = 0;
  if (ioctl(acc, FIONREAD, &avail) != 0 || avail < 5)
    return 35;
  if (recv(acc, buf, 5, 0) != 5 || memcmp(buf, "hello", 5) != 0)
    return 36;
  if (shutdown(cli, SHUT_WR) != 0)
    return 37;
  close(acc);
  close(cli);
  close(srv);

  /* socketpair + sendmsg/recvmsg + ioctl(FIONBIO) + isatty(1)==0. */
  int sp[2] = {-1, -1};
  if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) != 0)
    return 38;
  if (ioctl(sp[0], FIONBIO, &one) != 0 || isatty(1) != 0)
    return 39;
  char smsg_data[] = "mmsg";
  struct iovec siov = {smsg_data, 4};
  struct msghdr smsg;
  memset(&smsg, 0, sizeof smsg);
  smsg.msg_iov = &siov;
  smsg.msg_iovlen = 1;
  if (sendmsg(sp[1], &smsg, 0) != 4)
    return 40;

  /* Multi-iteration poll() must keep pfd.fd unchanged across calls. */
  struct pollfd pp = {sp[0], POLLIN, 0};
  if (poll(&pp, 1, 100) != 1 || pp.fd != sp[0] || (pp.revents & POLLIN) == 0)
    return 41;
  if (poll(&pp, 1, 100) != 1 || pp.fd != sp[0] || (pp.revents & POLLIN) == 0)
    return 42;

  /* select() (pselect6_time64). Note FD_SETSIZE is 1024 in musl, so verify
   * timeout-only select(0, ...) succeeds cleanly. */
  struct timeval ztv = {0, 0};
  if (select(0, NULL, NULL, NULL, &ztv) != 0)
    return 43;

  struct iovec riov = {buf, 4};
  struct msghdr rmsg;
  memset(&rmsg, 0, sizeof rmsg);
  rmsg.msg_iov = &riov;
  rmsg.msg_iovlen = 1;
  if (recvmsg(sp[0], &rmsg, 0) != 4 || memcmp(buf, "mmsg", 4) != 0)
    return 44;

  /* epoll_create1 / epoll_ctl / epoll_wait + 64-bit epoll_data check. */
  int ep = epoll_create1(EPOLL_CLOEXEC);
  if (ep < 1024)
    return 45;
  struct epoll_event ev;
  memset(&ev, 0, sizeof ev);
  ev.events = EPOLLIN;
  ev.data.u64 = 0x1122334455667788ULL;
  if (epoll_ctl(ep, EPOLL_CTL_ADD, sp[0], &ev) != 0)
    return 46;
  if (write(sp[1], "e", 1) != 1)
    return 47;
  struct epoll_event out_ev;
  memset(&out_ev, 0, sizeof out_ev);
  if (epoll_wait(ep, &out_ev, 1, 100) != 1 ||
      out_ev.data.u64 != 0x1122334455667788ULL)
    return 48;
  close(ep);
  close(sp[0]);
  close(sp[1]);

  /* eventfd2 */
  int efd = eventfd(3, EFD_CLOEXEC | EFD_NONBLOCK);
  if (efd < 1024)
    return 49;
  uint64_t ev_val = 4;
  if (write(efd, &ev_val, 8) != 8)
    return 50;
  ev_val = 0;
  if (read(efd, &ev_val, 8) != 8 || ev_val != 7)
    return 51;
  close(efd);

  /* timerfd_create / timerfd_settime / timerfd_gettime */
  int tfd = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK);
  if (tfd < 1024)
    return 52;
  struct itimerspec its;
  memset(&its, 0, sizeof its);
  its.it_value.tv_nsec = 1000000; /* 1 ms */
  if (timerfd_settime(tfd, 0, &its, NULL) != 0)
    return 53;
  struct itimerspec cur;
  if (timerfd_gettime(tfd, &cur) != 0)
    return 54;
  struct pollfd tp = {tfd, POLLIN, 0};
  if (poll(&tp, 1, 500) != 1 || (tp.revents & POLLIN) == 0)
    return 55;
  uint64_t exp = 0;
  if (read(tfd, &exp, 8) != 8 || exp == 0)
    return 56;
  close(tfd);

  return 0;
}

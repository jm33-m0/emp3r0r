/* Test BOF: socket syscalls. recvfrom has to write the source length back to
 * the guest, so the check uses the address the datagram came from. */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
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

  return 0;
}

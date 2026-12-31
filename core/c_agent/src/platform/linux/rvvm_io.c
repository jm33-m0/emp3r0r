/*
 * rvvm_io.c — Linux RVVM memory, file descriptor, vector I/O, fcntl, ioctl,
 * and file copy/splice syscall handlers.
 */

#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64

#include "rvvm_linux.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <unistd.h>

/* ---- Shared custom handlers ---------------------------------------------- */

int64_t gate_exit(const uint32_t a[6]) {
  rvvm_stop((int)a[0]);
  return 0;
}

int64_t gate_brk(const uint32_t a[6]) {
  return rvvm_guest_brk(a[0]);
}

int64_t gate_mmap(const uint32_t a[6]) {
  uint32_t len = a[1];
  int prot = (int)a[2];
  int flags = (int)a[3];
  int32_t gfd = (int32_t)a[4];
  uint64_t off = (uint64_t)a[5] << 12; /* mmap2 page offset */
  if ((flags & MAP_FIXED) != 0)
    return -ENOSYS;
  if ((flags & MAP_ANONYMOUS) != 0) {
    uint32_t p = rvvm_guest_mmap(len);
    return p == 0 ? -ENOMEM : (int64_t)p;
  }
  int host_fd = rv_guest_fd_host_of(gfd);
  if (host_fd < 0)
    return -EBADF;
  int err = 0;
  uint32_t p = rvvm_guest_mmap_fd(len, prot, flags, host_fd, off, &err);
  return p == 0 ? err : (int64_t)p;
}

int64_t gate_munmap(const uint32_t a[6]) {
  rvvm_guest_munmap(a[0], a[1]);
  return 0;
}

int64_t gate_mremap(const uint32_t a[6]) {
  int err = 0;
  uint32_t p = rvvm_guest_mremap(a[0], a[1], a[2], a[3], &err);
  return p == 0 ? err : (int64_t)p;
}

int64_t gate_close(const uint32_t a[6]) {
  int host_fd = rv_guest_fd_take((int)a[0]);
  if (host_fd < 0)
    return -EBADF;
  return c2_linux_close(host_fd);
}

int64_t gate_write(const uint32_t a[6]) {
  if (a[2] == 0) {
    if (a[0] == 1 || a[0] == 2)
      return 0;
    return rv_guest_fd_host_of((int)a[0]) < 0 ? -EBADF : 0;
  }
  const void *src = rvvm_guest_ptr(a[1], a[2]);
  if (src == NULL)
    return -EFAULT;
  if (a[0] == 1 || a[0] == 2)
    return rvvm_out_append(src, a[2]) != 0 ? -ENOSPC : (int64_t)a[2];
  int fd = rv_guest_fd_host_of((int)a[0]);
  if (fd < 0)
    return -EBADF;
  return c2_linux_write(fd, src, a[2]);
}

static int64_t gate_iov_common(uint32_t gfd, uint32_t giov, uint32_t cnt,
                               int is_write, int has_off, uint64_t off,
                               uint32_t rw_flags) {
  if (cnt > RV_IOV_MAX)
    return -EINVAL;
  int capture = is_write && !has_off && (gfd == 1 || gfd == 2);
  int fd = capture ? -1 : rv_guest_fd_host_of((int)gfd);
  if (!capture && fd < 0)
    return -EBADF;
  const uint8_t *iov = cnt != 0 ? rvvm_guest_ptr(giov, cnt * 8u) : NULL;
  if (cnt != 0 && iov == NULL)
    return -EFAULT;
  if (capture) {
    int64_t total = 0;
    for (uint32_t i = 0; i < cnt; i++) {
      uint32_t base = rvvm_le32(iov + i * 8u);
      uint32_t n = rvvm_le32(iov + i * 8u + 4);
      if (n == 0)
        continue;
      const void *src = rvvm_guest_ptr(base, n);
      if (src == NULL)
        return -EFAULT;
      if (rvvm_out_append(src, n) != 0)
        return -ENOSPC;
      total += n;
    }
    return total;
  }
  struct iovec hiov[RV_IOV_MAX];
  for (uint32_t i = 0; i < cnt; i++) {
    uint32_t base = rvvm_le32(iov + i * 8u);
    uint32_t n = rvvm_le32(iov + i * 8u + 4);
    if (n == 0) {
      hiov[i].iov_base = NULL;
      hiov[i].iov_len = 0;
      continue;
    }
    void *p = rvvm_guest_ptr(base, n);
    if (p == NULL)
      return -EFAULT;
    hiov[i].iov_base = p;
    hiov[i].iov_len = n;
  }
  if (!has_off)
    return C2_LX3(is_write ? __NR_writev : __NR_readv, fd, hiov, cnt);
  long lo = (long)(uint32_t)off;
  long hi = (long)(uint32_t)(off >> 32);
  if (rw_flags != 0) {
    return C2_LX6(is_write ? __NR_pwritev2 : __NR_preadv2, fd, hiov, cnt, lo,
                  hi, rw_flags);
  }
  return C2_LX5(is_write ? __NR_pwritev : __NR_preadv, fd, hiov, cnt, lo, hi);
}

int64_t gate_readv(const uint32_t a[6]) {
  return gate_iov_common(a[0], a[1], a[2], 0, 0, 0, 0);
}
int64_t gate_writev(const uint32_t a[6]) {
  return gate_iov_common(a[0], a[1], a[2], 1, 0, 0, 0);
}
int64_t gate_preadv(const uint32_t a[6]) {
  return gate_iov_common(a[0], a[1], a[2], 0, 1, ((uint64_t)a[4] << 32) | a[3],
                         0);
}
int64_t gate_pwritev(const uint32_t a[6]) {
  return gate_iov_common(a[0], a[1], a[2], 1, 1, ((uint64_t)a[4] << 32) | a[3],
                         0);
}
int64_t gate_preadv2(const uint32_t a[6]) {
  return gate_iov_common(a[0], a[1], a[2], 0, 1, ((uint64_t)a[4] << 32) | a[3],
                         a[5]);
}
int64_t gate_pwritev2(const uint32_t a[6]) {
  return gate_iov_common(a[0], a[1], a[2], 1, 1, ((uint64_t)a[4] << 32) | a[3],
                         a[5]);
}

int64_t gate_llseek(const uint32_t a[6]) {
  int fd = rv_guest_fd_host_of((int)a[0]);
  if (fd < 0)
    return -EBADF;
  if (rvvm_guest_ptr(a[3], 8) == NULL)
    return -EFAULT;
#ifdef __NR__llseek
  int64_t res = 0;
  long r = C2_LX5(__NR__llseek, fd, a[1], a[2], &res, (int)a[4]);
  if (c2_linux_is_err(r))
    return r;
  rvvm_guest_wr64(a[3], (uint64_t)res);
  return 0;
#else
  int64_t off = (int64_t)(((uint64_t)a[1] << 32) | a[2]);
  long r = C2_LX3(__NR_lseek, fd, (long)off, (int)a[4]);
  if (c2_linux_is_err(r))
    return r;
  rvvm_guest_wr64(a[3], (uint64_t)r);
  return 0;
#endif
}

int64_t gate_pread64(const uint32_t a[6]) {
  int fd = rv_guest_fd_host_of((int)a[0]);
  if (fd < 0)
    return -EBADF;
  void *buf = a[2] != 0 ? rvvm_guest_ptr(a[1], a[2]) : NULL;
  if (a[2] != 0 && buf == NULL)
    return -EFAULT;
  uint64_t off = ((uint64_t)a[4] << 32) | a[3];
  return c2_linux_pread64(fd, buf, a[2], off);
}

int64_t gate_pwrite64(const uint32_t a[6]) {
  int fd = rv_guest_fd_host_of((int)a[0]);
  if (fd < 0)
    return -EBADF;
  const void *buf = a[2] != 0 ? rvvm_guest_ptr(a[1], a[2]) : NULL;
  if (a[2] != 0 && buf == NULL)
    return -EFAULT;
  uint64_t off = ((uint64_t)a[4] << 32) | a[3];
#if defined(__arm__)
  return C2_LX6(__NR_pwrite64, fd, buf, a[2], 0, (uint32_t)off,
                (uint32_t)(off >> 32));
#elif defined(__i386__)
  return C2_LX5(__NR_pwrite64, fd, buf, a[2], (uint32_t)off,
                (uint32_t)(off >> 32));
#else
  return C2_LX4(__NR_pwrite64, fd, buf, a[2], (long)off);
#endif
}

int64_t gate_truncate64(const uint32_t a[6]) {
  char path[RVVM_PATH_MAX];
  if (rvvm_guest_path(a[0], path, sizeof(path)) != 0)
    return -EINVAL;
  uint64_t len = ((uint64_t)a[2] << 32) | a[1];
#if defined(__arm__)
  return C2_LX4(__NR_truncate64, path, 0, (uint32_t)len, (uint32_t)(len >> 32));
#elif defined(__i386__)
  return C2_LX3(__NR_truncate64, path, (uint32_t)len, (uint32_t)(len >> 32));
#else
  return C2_LX2(__NR_truncate, path, (long)len);
#endif
}

int64_t gate_ftruncate64(const uint32_t a[6]) {
  int fd = rv_guest_fd_host_of((int)a[0]);
  if (fd < 0)
    return -EBADF;
  uint64_t len = ((uint64_t)a[2] << 32) | a[1];
#if defined(__arm__)
  return C2_LX4(__NR_ftruncate64, fd, 0, (uint32_t)len, (uint32_t)(len >> 32));
#elif defined(__i386__)
  return C2_LX3(__NR_ftruncate64, fd, (uint32_t)len, (uint32_t)(len >> 32));
#else
  return C2_LX2(__NR_ftruncate, fd, (long)len);
#endif
}

int64_t gate_dup(const uint32_t a[6]) {
  int fd = rv_guest_fd_host_of((int)a[0]);
  if (fd < 0)
    return -EBADF;
  long dup_fd = C2_LX3(HOST_NR_FCNTL, fd, F_DUPFD_CLOEXEC, 0);
  if (c2_linux_is_err(dup_fd))
    return dup_fd;
  int guest_fd = rv_guest_fd_alloc((int)dup_fd);
  if (guest_fd < 0) {
    (void)c2_linux_close((int)dup_fd);
    return -EMFILE;
  }
  return guest_fd;
}

int64_t gate_dup3(const uint32_t a[6]) {
  int old_gfd = (int)a[0];
  int new_gfd = (int)a[1];
  uint32_t flags = a[2];
  if ((flags & ~(uint32_t)O_CLOEXEC) != 0)
    return -EINVAL;
  int host_old = rv_guest_fd_host_of(old_gfd);
  if (host_old < 0)
    return -EBADF;
  if (old_gfd == new_gfd)
    return -EINVAL;
  if (!rv_guest_fd_valid(new_gfd))
    return -EBADF;
  long dup_fd = C2_LX3(HOST_NR_FCNTL, host_old, F_DUPFD_CLOEXEC, 0);
  if (c2_linux_is_err(dup_fd))
    return dup_fd;
  rv_guest_fd_replace(new_gfd, (int)dup_fd);
  return new_gfd;
}

int64_t gate_pipe2(const uint32_t a[6]) {
  if (rvvm_guest_ptr(a[0], 8) == NULL)
    return -EFAULT;
  int hfds[2] = {-1, -1};
  int flags = rv_open_flags_to_host(a[1]) | O_CLOEXEC;
  long r = C2_LX2(__NR_pipe2, hfds, flags);
  if (c2_linux_is_err(r))
    return r;
  return gate_fdpair_finish(a[0], hfds);
}

int64_t gate_fcntl(const uint32_t a[6]) {
  int fd = rv_guest_fd_host_of((int)a[0]);
  if (fd < 0)
    return -EBADF;
  int cmd = (int)a[1];
  switch (cmd) {
  case RV_F_DUPFD:
  case RV_F_DUPFD_CLOEXEC: {
    int min_guest = (int)a[2];
    if (min_guest < 0)
      return -EINVAL;
    if (min_guest >= RV_GUEST_FD_BASE + RV_GUEST_FD_SLOTS)
      return -EMFILE;
    long dup_fd = C2_LX3(HOST_NR_FCNTL, fd, F_DUPFD_CLOEXEC, 0);
    if (c2_linux_is_err(dup_fd))
      return dup_fd;
    int guest_fd = rv_guest_fd_alloc_from((int)dup_fd, min_guest);
    if (guest_fd < 0) {
      (void)c2_linux_close((int)dup_fd);
      return -EMFILE;
    }
    return guest_fd;
  }
  case RV_F_GETFL: {
    long r = C2_LX3(HOST_NR_FCNTL, fd, F_GETFL, 0);
    return c2_linux_is_err(r) ? r : rv_open_flags_from_host((int)r);
  }
  case RV_F_SETFL:
    return C2_LX3(HOST_NR_FCNTL, fd, F_SETFL, rv_open_flags_to_host(a[2]));
  case RV_F_GETFD:
  case RV_F_SETFD:
  case RV_F_SETPIPE_SZ:
  case RV_F_GETPIPE_SZ:
  case RV_F_ADD_SEALS:
  case RV_F_GET_SEALS:
    return C2_LX3(HOST_NR_FCNTL, fd, cmd, (int)a[2]);
  case RV_F_GETLK:
  case RV_F_SETLK:
  case RV_F_SETLKW:
  case RV_F_GETLK64:
  case RV_F_SETLK64:
  case RV_F_SETLKW64:
  case RV_F_OFD_GETLK:
  case RV_F_OFD_SETLK:
  case RV_F_OFD_SETLKW: {
    struct flock fl;
    uint8_t *gfl = rvvm_guest_ptr(a[2], 32);
    if (gfl == NULL)
      return -EINVAL;
    gate_flock_from_guest(gfl, &fl);
    int hcmd = cmd;
    if (cmd == RV_F_GETLK || cmd == RV_F_GETLK64)
      hcmd = F_GETLK;
    else if (cmd == RV_F_SETLK || cmd == RV_F_SETLK64)
      hcmd = F_SETLK;
    else if (cmd == RV_F_SETLKW || cmd == RV_F_SETLKW64)
      hcmd = F_SETLKW;
    long r = C2_LX3(HOST_NR_FCNTL, fd, hcmd, &fl);
    if (c2_linux_is_err(r))
      return r;
    gate_flock_to_guest(gfl, &fl);
    return r;
  }
  default:
    return -EINVAL;
  }
}

int64_t gate_ioctl(const uint32_t a[6]) {
  uint32_t req = a[1];
  /* Stdout/stderr are captured output buffers, never a TTY. */
  if (a[0] == 1 || a[0] == 2) {
    if (req == TCGETS || req == TIOCGWINSZ)
      return -ENOTTY;
    return -EBADF;
  }
  int fd = rv_guest_fd_host_of((int)a[0]);
  if (fd < 0)
    return -EBADF;
  if (req == TCGETS || req == TIOCGWINSZ)
    return -ENOTTY;
  if (req == FIONBIO || req == FIONREAD) {
    uint8_t *gp = rvvm_guest_ptr(a[2], 4);
    if (gp == NULL)
      return -EFAULT;
    int val = (int)rvvm_le32(gp);
    long r = C2_LX3(__NR_ioctl, fd, req, &val);
    if (!c2_linux_is_err(r) && req == FIONREAD)
      rvvm_guest_wr32(a[2], (uint32_t)val);
    return r;
  }
  return rv_gate_perf_ioctl(fd, req, a[2]);
}

int64_t gate_utimensat64(const uint32_t a[6]) {
  int dfd = rv_guest_dirfd(a[0]);
  if (dfd == -1)
    return -EBADF;
  char path[RVVM_PATH_MAX];
  const char *pp = NULL;
  if (a[1] != 0) {
    if (rvvm_guest_path(a[1], path, sizeof(path)) != 0)
      return -EINVAL;
    pp = path;
  }
  struct c2_linux_timespec ts[2];
  struct c2_linux_timespec *pts = NULL;
  if (a[2] != 0) {
    int rc = gate_ts_to_host(a[2], 1, 1, &ts[0]);
    if (rc != 0)
      return rc;
    rc = gate_ts_to_host(a[2] + 16u, 1, 1, &ts[1]);
    if (rc != 0)
      return rc;
    pts = ts;
  }
  return C2_LX4(__NR_utimensat, dfd, pp, pts, (int)a[3]);
}

int64_t gate_copy_file_range(const uint32_t a[6]) {
  int fd_in = rv_guest_fd_host_of((int)a[0]);
  int fd_out = rv_guest_fd_host_of((int)a[2]);
  if (fd_in < 0 || fd_out < 0)
    return -EBADF;
  int64_t off_in = 0, off_out = 0;
  if (a[1] != 0) {
    if (rvvm_guest_ptr(a[1], 8) == NULL)
      return -EFAULT;
    off_in = rvvm_guest_rd64(a[1]);
  }
  if (a[3] != 0) {
    if (rvvm_guest_ptr(a[3], 8) == NULL)
      return -EFAULT;
    off_out = rvvm_guest_rd64(a[3]);
  }
  long r = C2_LX6(__NR_copy_file_range, fd_in, a[1] != 0 ? &off_in : NULL,
                  fd_out, a[3] != 0 ? &off_out : NULL, a[4], a[5]);
  if (!c2_linux_is_err(r)) {
    if (a[1] != 0)
      rvvm_guest_wr64(a[1], (uint64_t)off_in);
    if (a[3] != 0)
      rvvm_guest_wr64(a[3], (uint64_t)off_out);
  }
  return r;
}

int64_t gate_splice(const uint32_t a[6]) {
  int fd_in = rv_guest_fd_host_of((int)a[0]);
  int fd_out = rv_guest_fd_host_of((int)a[2]);
  if (fd_in < 0 || fd_out < 0)
    return -EBADF;
  int64_t off_in = 0, off_out = 0;
  if (a[1] != 0) {
    if (rvvm_guest_ptr(a[1], 8) == NULL)
      return -EFAULT;
    off_in = rvvm_guest_rd64(a[1]);
  }
  if (a[3] != 0) {
    if (rvvm_guest_ptr(a[3], 8) == NULL)
      return -EFAULT;
    off_out = rvvm_guest_rd64(a[3]);
  }
  long r = C2_LX6(__NR_splice, fd_in, a[1] != 0 ? &off_in : NULL, fd_out,
                  a[3] != 0 ? &off_out : NULL, a[4], a[5]);
  if (!c2_linux_is_err(r)) {
    if (a[1] != 0)
      rvvm_guest_wr64(a[1], (uint64_t)off_in);
    if (a[3] != 0)
      rvvm_guest_wr64(a[3], (uint64_t)off_out);
  }
  return r;
}

int64_t gate_sendfile64(const uint32_t a[6]) {
  int out_fd = rv_guest_fd_host_of((int)a[0]);
  int in_fd = rv_guest_fd_host_of((int)a[1]);
  if (out_fd < 0 || in_fd < 0)
    return -EBADF;
  off_t off = 0;
  if (a[2] != 0) {
    if (rvvm_guest_ptr(a[2], 8) == NULL)
      return -EFAULT;
    off = (off_t)rvvm_guest_rd64(a[2]);
  }
#ifdef __NR_sendfile64
  long r =
      C2_LX4(__NR_sendfile64, out_fd, in_fd, a[2] != 0 ? &off : NULL, a[3]);
#else
  long r = C2_LX4(__NR_sendfile, out_fd, in_fd, a[2] != 0 ? &off : NULL, a[3]);
#endif
  if (!c2_linux_is_err(r) && a[2] != 0)
    rvvm_guest_wr64(a[2], (uint64_t)(int64_t)off);
  return r;
}

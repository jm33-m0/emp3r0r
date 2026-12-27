/*
 * rvvm.c — Linux syscall gate for the built-in RV32 interpreter.
 *
 * Guest ecall instructions reach rvvm_platform_syscall(); this file translates
 * the RV32 Linux ABI into host calls. Guest descriptors live in a private
 * table and every guest pointer is translated by the core helpers. A future
 * platform backend implements the same small interface in its own file.
 */

#define _GNU_SOURCE
/* Pin off_t to 64 bits on 32-bit hosts so guest lseek/fcntl cannot truncate. */
#define _FILE_OFFSET_BITS 64

#include "rvvm_internal.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#define RV_SYS_GETCWD 17
#define RV_SYS_FCNTL 25
#define RV_SYS_MKDIRAT 34
#define RV_SYS_UNLINKAT 35
#define RV_SYS_CHDIR 49
#define RV_SYS_FCHDIR 50
#define RV_SYS_FCHMODAT 53
#define RV_SYS_OPENAT 56
#define RV_SYS_CLOSE 57
#define RV_SYS_LSEEK 62
#define RV_SYS_GETDENTS64 61
#define RV_SYS_READ 63
#define RV_SYS_WRITE 64
#define RV_SYS_READV 65
#define RV_SYS_WRITEV 66
#define RV_SYS_PPOLL 73         /* 32-bit timespec */
#define RV_SYS_PPOLL_TIME64 414 /* 64-bit timespec */
#define RV_SYS_CLOCK_NANOSLEEP_TIME64 407
#define RV_SYS_READLINKAT 78
#define RV_SYS_EXIT 93
#define RV_SYS_EXIT_GROUP 94
#define RV_SYS_SET_TID_ADDRESS 96
#define RV_SYS_SOCKET 198
#define RV_SYS_BIND 200
#define RV_SYS_CONNECT 203
#define RV_SYS_SENDTO 206
#define RV_SYS_RECVFROM 207
#define RV_SYS_SETSOCKOPT 208
#define RV_SYS_GETSOCKOPT 209
#define RV_SYS_RECVMSG 212
#define RV_SYS_SET_ROBUST_LIST 99
#define RV_SYS_SCHED_GETAFFINITY 123
#define RV_SYS_GETGROUPS 158
#define RV_SYS_UNAME 160
#define RV_SYS_GETPID 172
#define RV_SYS_GETPPID 173
#define RV_SYS_GETUID 174
#define RV_SYS_GETEUID 175
#define RV_SYS_GETGID 176
#define RV_SYS_GETEGID 177
#define RV_SYS_BRK 214
#define RV_SYS_MUNMAP 215
#define RV_SYS_MMAP2 192
#define RV_SYS_MMAP 222
#define RV_SYS_MPROTECT 226
#define RV_SYS_PRLIMIT64 261
#define RV_SYS_GETRANDOM 278
#define RV_SYS_STATX 291
#define RV_SYS_RSEQ 293
#define RV_SYS_CLOCK_GETTIME64 403

/* Private host calls, outside the Linux syscall range. A guest reaches them
 * only when the agent installed a host bridge; otherwise they return -ENOSYS.
 * Keep the numbers in sync with core/internal/cc/modules/rvguest/main.c. */
#define RV_SYS_XFER_READ 0x40000001u
#define RV_SYS_XFER_WRITE 0x40000002u
#define RV_SYS_XFER_UPLOAD 0x40000004u
#define RV_SYS_XFER_SHA256 0x40000005u
#define RV_SYS_XFER_RELAY 0x40000006u

/* Longest a guest may block in clock_nanosleep, in nanoseconds. Scanning BOFs
 * sleep a millisecond per batch of entries; anything longer only stalls the
 * agent's job thread. */
#define RV_MS_PER_SEC 1000
#define RV_NS_PER_MS 1000000
#define RV_NS_PER_SEC 1000000000LL
#define RV_MAX_SLEEP_NS RV_NS_PER_SEC

/* Bounds for the poll array, sockaddr and group list a guest may hand the
 * gate. */
#define RV_POLL_MAX_FDS 64
#define RV_SOCKADDR_MAX 128
#define RV_MAX_GROUPS 65536u
/*
 * Guest file descriptors. A guest never names a host descriptor: sockets and
 * files it opens through the syscall gate are recorded here and returned as
 * RV_GUEST_FD_BASE + slot. Every fd-taking syscall translates back, so a
 * hostile or buggy guest cannot read, write, poll, connect or close the
 * agent's own descriptors (the C2 transport, stdio, or any other agent fd).
 * Guest fds 1 and 2 are not in this table: they are the captured BOF output.
 */
#define RV_GUEST_FD_BASE 1024
#define RV_GUEST_FD_SLOTS 64

/* RV32 guest fcntl commands. The 32-bit ABI also uses the 64-bit lock
 * variants; both forms are accepted and translated to the host command. */
#define RV_F_DUPFD 0
#define RV_F_GETFD 1
#define RV_F_SETFD 2
#define RV_F_GETFL 3
#define RV_F_SETFL 4
#define RV_F_GETLK 5
#define RV_F_SETLK 6
#define RV_F_SETLKW 7
#define RV_F_GETLK64 12
#define RV_F_SETLK64 13
#define RV_F_SETLKW64 14
#define RV_F_OFD_GETLK 36
#define RV_F_OFD_SETLK 37
#define RV_F_OFD_SETLKW 38
#define RV_F_DUPFD_CLOEXEC 1030
#define RV_F_SETPIPE_SZ 1031
#define RV_F_GETPIPE_SZ 1032
#define RV_F_ADD_SEALS 1033
#define RV_F_GET_SEALS 1034

/* RV32 Linux open(2)/fcntl(2) flags whose bit positions differ on arm/arm64. */
#define RV_O_DIRECT 040000u
#define RV_O_LARGEFILE 0100000u
#define RV_O_DIRECTORY 0200000u
#define RV_O_NOFOLLOW 0400000u
#define RV_O_ARCH_MASK                                                         \
  (RV_O_DIRECT | RV_O_LARGEFILE | RV_O_DIRECTORY | RV_O_NOFOLLOW)

static int rv_open_flags_to_host(uint32_t gflags) {
  int hflags = (int)(gflags & ~RV_O_ARCH_MASK);
#ifdef O_DIRECT
  if ((gflags & RV_O_DIRECT) != 0)
    hflags |= O_DIRECT;
#endif
#ifdef O_LARGEFILE
  if ((gflags & RV_O_LARGEFILE) != 0)
    hflags |= O_LARGEFILE;
#endif
  if ((gflags & RV_O_DIRECTORY) != 0)
    hflags |= O_DIRECTORY;
  if ((gflags & RV_O_NOFOLLOW) != 0)
    hflags |= O_NOFOLLOW;
  return hflags;
}

static int rv_open_flags_from_host(int hflags) {
  uint32_t host_arch_mask = (uint32_t)O_DIRECTORY | (uint32_t)O_NOFOLLOW;
#ifdef O_DIRECT
  host_arch_mask |= (uint32_t)O_DIRECT;
#endif
#ifdef O_LARGEFILE
  host_arch_mask |= (uint32_t)O_LARGEFILE;
#endif
  uint32_t gflags = (uint32_t)hflags & ~host_arch_mask;
#ifdef O_DIRECT
  if ((hflags & O_DIRECT) != 0)
    gflags |= RV_O_DIRECT;
#endif
#ifdef O_LARGEFILE
  if ((hflags & O_LARGEFILE) != 0)
    gflags |= RV_O_LARGEFILE;
#endif
  if ((hflags & O_DIRECTORY) != 0)
    gflags |= RV_O_DIRECTORY;
  if ((hflags & O_NOFOLLOW) != 0)
    gflags |= RV_O_NOFOLLOW;
  return (int)gflags;
}

static int rv_guest_fd_host[RV_GUEST_FD_SLOTS];
static uint8_t rv_guest_fd_used[RV_GUEST_FD_SLOTS];

void rvvm_platform_reset(void) {
  for (int i = 0; i < RV_GUEST_FD_SLOTS; i++) {
    if (!rv_guest_fd_used[i])
      continue;
    if (rv_guest_fd_host[i] >= 0)
      close(rv_guest_fd_host[i]);
    rv_guest_fd_used[i] = 0;
    rv_guest_fd_host[i] = -1;
  }
}

/* Record a host descriptor at or above min_guest_fd and return the
 * guest-visible number, or -1 when no slot is free; the caller closes the host
 * descriptor in that case. */
static int rv_guest_fd_alloc_from(int host_fd, int min_guest_fd) {
  if (host_fd < 0)
    return -1;
  int start = 0;
  if (min_guest_fd > RV_GUEST_FD_BASE) {
    if (min_guest_fd >= RV_GUEST_FD_BASE + RV_GUEST_FD_SLOTS)
      return -1;
    start = min_guest_fd - RV_GUEST_FD_BASE;
  }
  for (int i = start; i < RV_GUEST_FD_SLOTS; i++) {
    if (rv_guest_fd_used[i])
      continue;
    rv_guest_fd_used[i] = 1;
    rv_guest_fd_host[i] = host_fd;
    return RV_GUEST_FD_BASE + i;
  }
  return -1;
}

static int rv_guest_fd_alloc(int host_fd) {
  return rv_guest_fd_alloc_from(host_fd, RV_GUEST_FD_BASE);
}

static int rv_guest_fd_slot(int guest_fd) {
  if (guest_fd < RV_GUEST_FD_BASE)
    return -1;
  int slot = guest_fd - RV_GUEST_FD_BASE;
  return slot < RV_GUEST_FD_SLOTS ? slot : -1;
}

/* Translate a guest number to its host descriptor, or -1 when the guest does
 * not own it. */
static int rv_guest_fd_host_of(int guest_fd) {
  int slot = rv_guest_fd_slot(guest_fd);
  if (slot < 0 || !rv_guest_fd_used[slot])
    return -1;
  return rv_guest_fd_host[slot];
}

/* Remove a guest number from the table and return its host descriptor. Used by
 * close and by the relay, which takes ownership of the descriptor. */
static int rv_guest_fd_take(int guest_fd) {
  int slot = rv_guest_fd_slot(guest_fd);
  if (slot < 0 || !rv_guest_fd_used[slot])
    return -1;
  rv_guest_fd_used[slot] = 0;
  int host_fd = rv_guest_fd_host[slot];
  rv_guest_fd_host[slot] = -1;
  return host_fd;
}

/* Directory descriptor for the *at() syscalls: AT_FDCWD passes through, any
 * other value must be a guest-owned descriptor (-1 when it is not). */
static int rv_guest_dirfd(uint32_t raw) {
  int32_t d = (int32_t)raw;
  if (d == AT_FDCWD)
    return AT_FDCWD;
  return rv_guest_fd_host_of(d);
}
int rvvm_platform_random(void *dst, size_t len) {
  uint8_t *out = (uint8_t *)dst;
  size_t off = 0;
  while (off < len) {
    long n = syscall(SYS_getrandom, out + off, len - off, 0);
    if (n > 0) {
      off += (size_t)n;
      continue;
    }
    if (n < 0 && errno == EINTR)
      continue;
    break;
  }
  if (off == len)
    return 0;

  int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
  if (fd < 0)
    return -1;
  while (off < len) {
    ssize_t n = read(fd, out + off, len - off);
    if (n > 0) {
      off += (size_t)n;
      continue;
    }
    if (n < 0 && errno == EINTR)
      continue;
    break;
  }
  int saved = errno;
  close(fd);
  if (off == len)
    return 0;
  errno = saved;
  return -1;
}

void rvvm_platform_ids(uint32_t *uid, uint32_t *euid, uint32_t *gid,
                       uint32_t *egid) {
  if (uid != NULL)
    *uid = (uint32_t)getuid();
  if (euid != NULL)
    *euid = (uint32_t)geteuid();
  if (gid != NULL)
    *gid = (uint32_t)getgid();
  if (egid != NULL)
    *egid = (uint32_t)getegid();
}

/* The RV32 musl struct flock is 32 bytes: short type, short whence, 4-byte
 * pad, 64-bit start/len at offsets 8 and 16, and 32-bit pid at offset 24.
 * Translate through a fixed guest layout so 32-bit hosts with a different
 * native struct flock cannot truncate offsets or misalign fields. */
static int64_t gate_le64(const uint8_t *p) {
  uint64_t v = 0;
  for (int i = 0; i < 8; i++)
    v |= (uint64_t)p[i] << (8 * i);
  return (int64_t)v;
}

static void gate_flock_from_guest(const uint8_t *g, struct flock *fl) {
  rvvm_memzero(fl, sizeof(*fl));
  fl->l_type = (short)(uint16_t)(g[0] | ((uint16_t)g[1] << 8));
  fl->l_whence = (short)(uint16_t)(g[2] | ((uint16_t)g[3] << 8));
  fl->l_start = (off_t)gate_le64(g + 8);
  fl->l_len = (off_t)gate_le64(g + 16);
  fl->l_pid =
      (pid_t)(int32_t)((uint32_t)g[24] | ((uint32_t)g[25] << 8) |
                       ((uint32_t)g[26] << 16) | ((uint32_t)g[27] << 24));
}

static void gate_flock_to_guest(uint8_t *g, const struct flock *fl) {
  rvvm_memzero(g, 32);
  uint16_t type = (uint16_t)(int16_t)fl->l_type;
  uint16_t whence = (uint16_t)(int16_t)fl->l_whence;
  g[0] = (uint8_t)type;
  g[1] = (uint8_t)(type >> 8);
  g[2] = (uint8_t)whence;
  g[3] = (uint8_t)(whence >> 8);
  uint64_t start = (uint64_t)(int64_t)fl->l_start;
  uint64_t len = (uint64_t)(int64_t)fl->l_len;
  for (int i = 0; i < 8; i++) {
    g[8 + i] = (uint8_t)(start >> (8 * i));
    g[16 + i] = (uint8_t)(len >> (8 * i));
  }
  uint32_t pid = (uint32_t)(int32_t)fl->l_pid;
  for (int i = 0; i < 4; i++)
    g[24 + i] = (uint8_t)(pid >> (8 * i));
}

/* The guest pollfd array is copied in and out as a whole, so the layouts must
 * match: int fd, short events, short revents. */
_Static_assert(sizeof(struct pollfd) == 8,
               "unexpected host struct pollfd layout");
_Static_assert(sizeof(gid_t) == 4, "unexpected host gid_t layout");
static int64_t rv_guest_ppoll(uint32_t fds_addr, uint32_t nfds,
                              uint32_t tsp_addr, uint32_t sigmask, int time64) {
  if (sigmask != 0)
    return -ENOSYS;
  if (nfds > RV_POLL_MAX_FDS)
    return -EINVAL;
  size_t bytes = (size_t)nfds * sizeof(struct pollfd);
  struct pollfd fds[RV_POLL_MAX_FDS];
  rvvm_memzero(fds, bytes);
  if (bytes > 0) {
    const void *guest = rvvm_guest_ptr(fds_addr, (uint32_t)bytes);
    if (guest == NULL)
      return -EINVAL;
    rvvm_memcpy(fds, guest, bytes);
  }
  /* Translate guest descriptors. An unowned one reports POLLNVAL, like poll()
   * on a closed descriptor, instead of reaching an agent descriptor. */
  uint8_t invalid[RV_POLL_MAX_FDS];
  int has_invalid = 0;
  rvvm_memzero(invalid, sizeof(invalid));
  for (uint32_t i = 0; i < nfds; i++) {
    int host_fd = rv_guest_fd_host_of(fds[i].fd);
    if (host_fd < 0) {
      invalid[i] = 1;
      has_invalid = 1;
      fds[i].fd = -1;
    } else {
      fds[i].fd = host_fd;
    }
  }
  int timeout_ms = -1;
  if (tsp_addr != 0) {
    const uint8_t *g = rvvm_guest_ptr(tsp_addr, time64 ? 16u : 8u);
    if (g == NULL)
      return -EINVAL;
    int64_t sec = 0;
    int64_t nsec = 0;
    if (time64) {
      sec = gate_le64(g);
      nsec = gate_le64(g + 8);
    } else {
      sec = (int32_t)rvvm_le32(g);
      nsec = (int32_t)rvvm_le32(g + 4);
    }
    if (sec < 0 || nsec < 0 || nsec >= RV_NS_PER_SEC ||
        sec > (INT32_MAX - RV_MS_PER_SEC) / RV_MS_PER_SEC)
      return -EINVAL;
    timeout_ms =
        (int)(sec * RV_MS_PER_SEC + (nsec + RV_NS_PER_MS - 1) / RV_NS_PER_MS);
  }
  if (has_invalid)
    timeout_ms = 0;
  int r = poll(fds, (nfds_t)nfds, timeout_ms);
  int saved = errno;
  if (r >= 0) {
    for (uint32_t i = 0; i < nfds; i++) {
      if (!invalid[i])
        continue;
      fds[i].revents = POLLNVAL;
      r++;
    }
  }
  if (r >= 0 && bytes > 0) {
    void *back = rvvm_guest_ptr(fds_addr, (uint32_t)bytes);
    if (back == NULL)
      return -EINVAL;
    rvvm_memcpy(back, fds, bytes);
  }
  return r < 0 ? -saved : r;
}

int64_t rvvm_platform_syscall(uint32_t nr, uint32_t a0, uint32_t a1,
                              uint32_t a2, uint32_t a3, uint32_t a4,
                              uint32_t a5) {
  switch (nr) {
  case RV_SYS_EXIT:
  case RV_SYS_EXIT_GROUP:
    rvvm_stop((int)a0);
    return 0;
  case RV_SYS_BRK:
    return rvvm_guest_brk(a0);
  case RV_SYS_MMAP:
  case RV_SYS_MMAP2: {
    uint32_t p = rvvm_guest_mmap(a1);
    return p == 0 ? -ENOMEM : (int64_t)p;
  }
  case RV_SYS_MUNMAP:
    rvvm_guest_munmap(a0, a1);
    return 0;
  case RV_SYS_MPROTECT:
    return 0;
  case RV_SYS_SET_TID_ADDRESS:
    return getpid();
  case RV_SYS_SET_ROBUST_LIST:
  case RV_SYS_RSEQ:
    return 0;
  case RV_SYS_FCNTL: {
    int fd = rv_guest_fd_host_of((int)a0);
    if (fd < 0)
      return -EBADF; /* not a descriptor the guest opened */
    /* Lock commands carry the guest's 32-byte struct flock. Translate it so
     * the raw guest pointer never reaches the kernel and 32-bit hosts keep
     * the guest's 64-bit offsets. */
    int cmd = (int)a1;
    int host_cmd = cmd;
    switch (cmd) {
    case RV_F_DUPFD:
    case RV_F_DUPFD_CLOEXEC: {
      int min_guest = (int)a2;
      if (min_guest < 0)
        return -EINVAL;
      if (min_guest >= RV_GUEST_FD_BASE + RV_GUEST_FD_SLOTS)
        return -EMFILE;
      int dup_fd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
      if (dup_fd < 0)
        return -errno;
      int guest_fd = rv_guest_fd_alloc_from(dup_fd, min_guest);
      if (guest_fd < 0) {
        close(dup_fd);
        return -EMFILE;
      }
      return guest_fd;
    }
    case RV_F_GETFL: {
      int r = fcntl(fd, F_GETFL);
      return r < 0 ? -errno : rv_open_flags_from_host(r);
    }
    case RV_F_SETFL: {
      int r = fcntl(fd, F_SETFL, rv_open_flags_to_host(a2));
      return r < 0 ? -errno : r;
    }
    case RV_F_GETFD:
    case RV_F_SETFD:
    case RV_F_SETPIPE_SZ:
    case RV_F_GETPIPE_SZ:
    case RV_F_ADD_SEALS:
    case RV_F_GET_SEALS: {
      int r = fcntl(fd, host_cmd, (int)a2);
      return r < 0 ? -errno : r;
    }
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
      uint8_t *gfl = rvvm_guest_ptr(a2, 32);
      if (gfl == NULL)
        return -EINVAL;
      gate_flock_from_guest(gfl, &fl);
      if (cmd == RV_F_GETLK || cmd == RV_F_GETLK64)
        host_cmd = F_GETLK;
      else if (cmd == RV_F_SETLK || cmd == RV_F_SETLK64)
        host_cmd = F_SETLK;
      else if (cmd == RV_F_SETLKW || cmd == RV_F_SETLKW64)
        host_cmd = F_SETLKW;
      int r = fcntl(fd, host_cmd, &fl);
      if (r < 0)
        return -errno;
      gate_flock_to_guest(gfl, &fl);
      return r;
    }
    default:
      /* Commands outside the allowlist (pointer-taking commands, async signal
       * ownership, etc.) are rejected. */
      return -EINVAL;
    }
  }
  case RV_SYS_SOCKET: {
    int host_fd = socket((int)a0, (int)a1 | SOCK_CLOEXEC, (int)a2);
    if (host_fd < 0)
      return -errno;
    int guest_fd = rv_guest_fd_alloc(host_fd);
    if (guest_fd < 0) {
      close(host_fd);
      return -EMFILE;
    }
    return guest_fd;
  }
  case RV_SYS_BIND: {
    int fd = rv_guest_fd_host_of((int)a0);
    if (fd < 0)
      return -EBADF;
    if (a2 > RV_SOCKADDR_MAX)
      return -EINVAL;
    const void *addr = rvvm_guest_ptr(a1, a2);
    return addr == NULL
               ? -EINVAL
               : (bind(fd, (const struct sockaddr *)addr, a2) < 0 ? -errno : 0);
  }
  case RV_SYS_CONNECT: {
    /* AF_INET, AF_INET6 and AF_UNIX socket addresses have the same layout on
     * 32-bit and 64-bit Linux, so the guest structure crosses the gate as is.
     */
    int fd = rv_guest_fd_host_of((int)a0);
    if (fd < 0)
      return -EBADF;
    if (a2 > RV_SOCKADDR_MAX)
      return -EINVAL;
    const void *addr = rvvm_guest_ptr(a1, a2);
    if (addr == NULL && a2 != 0)
      return -EINVAL;
    return connect(fd, (const struct sockaddr *)addr, (socklen_t)a2) < 0
               ? -errno
               : 0;
  }
  case RV_SYS_SENDTO: {
    int fd = rv_guest_fd_host_of((int)a0);
    if (fd < 0)
      return -EBADF;
    const void *buf = rvvm_guest_ptr(a1, a2);
    if (buf == NULL)
      return -EINVAL;
    if (a5 > RV_SOCKADDR_MAX)
      return -EINVAL;
    const void *addr = a5 != 0 ? rvvm_guest_ptr(a4, a5) : NULL;
    if (a5 != 0 && addr == NULL)
      return -EINVAL;
    ssize_t n = sendto(fd, buf, a2, (int)a3, (const struct sockaddr *)addr, a5);
    return n < 0 ? -errno : n;
  }
  case RV_SYS_RECVFROM: {
    /* The kernel cannot write the address length back through a guest address,
     * so the length word is copied in and out of the local variable. A null
     * address, as musl's recv() passes, has no length word either. */
    int fd = rv_guest_fd_host_of((int)a0);
    if (fd < 0)
      return -EBADF;
    struct sockaddr *addr = NULL;
    void *alenp = NULL;
    socklen_t alen = 0;
    void *buf = rvvm_guest_ptr(a1, a2);
    if (buf == NULL)
      return -EINVAL;
    if (a4 != 0) {
      alenp = rvvm_guest_ptr(a5, sizeof(alen));
      if (alenp == NULL)
        return -EINVAL;
      rvvm_memcpy(&alen, alenp, sizeof(alen));
      addr = (struct sockaddr *)rvvm_guest_ptr(a4, alen);
      if (addr == NULL)
        return -EINVAL;
    }
    ssize_t n =
        recvfrom(fd, buf, a2, (int)a3, addr, alenp != NULL ? &alen : NULL);
    if (n >= 0 && alenp != NULL)
      rvvm_memcpy(alenp, &alen, sizeof(alen));
    return n < 0 ? -errno : n;
  }
  case RV_SYS_SETSOCKOPT: {
    int fd = rv_guest_fd_host_of((int)a0);
    if (fd < 0)
      return -EBADF;
    const void *opt = rvvm_guest_ptr(a3, a4);
    if (opt == NULL && a4 != 0)
      return -EINVAL;
    return setsockopt(fd, (int)a1, (int)a2, opt, a4) < 0 ? -errno : 0;
  }
  case RV_SYS_GETSOCKOPT: {
    /* The kernel writes the length back through a guest address, so the length
     * word is copied in and out of the local variable. */
    int fd = rv_guest_fd_host_of((int)a0);
    if (fd < 0)
      return -EBADF;
    socklen_t optlen = 0;
    void *optlenp = rvvm_guest_ptr(a4, sizeof(optlen));
    if (optlenp == NULL)
      return -EINVAL;
    rvvm_memcpy(&optlen, optlenp, sizeof(optlen));
    if (optlen > 512)
      return -EINVAL;
    void *optval = rvvm_guest_ptr(a3, optlen);
    if (optval == NULL && optlen != 0)
      return -EINVAL;
    if (getsockopt(fd, (int)a1, (int)a2, optval, &optlen) < 0)
      return -errno;
    rvvm_memcpy(optlenp, &optlen, sizeof(optlen));
    return 0;
  }
  case RV_SYS_PPOLL:
  case RV_SYS_PPOLL_TIME64:
    return rv_guest_ppoll(a0, a1, a2, a3, nr == RV_SYS_PPOLL_TIME64);
  case RV_SYS_RECVMSG: {
    int fd = rv_guest_fd_host_of((int)a0);
    if (fd < 0)
      return -EBADF;
    uint8_t *g = rvvm_guest_ptr(a1, 28);
    if (g == NULL)
      return -EINVAL;
    uint32_t gname = rvvm_le32(g + 0);
    uint32_t namelen = rvvm_le32(g + 4);
    uint32_t giov = rvvm_le32(g + 8);
    uint32_t iovcnt = rvvm_le32(g + 12);
    uint32_t gctl = rvvm_le32(g + 16);
    uint32_t ctllen = rvvm_le32(g + 20);
    if (iovcnt > 16)
      return -EINVAL;
    uint8_t *giovp = rvvm_guest_ptr(giov, iovcnt * 8u);
    if (giovp == NULL && iovcnt != 0)
      return -EINVAL;
    struct iovec iov[16];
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
        return -EINVAL;
      iov[i].iov_base = p;
      iov[i].iov_len = len;
    }
    struct msghdr msg;
    rvvm_memzero(&msg, sizeof(msg));
    msg.msg_name = rvvm_guest_ptr(gname, namelen);
    msg.msg_namelen = namelen;
    msg.msg_iov = iov;
    msg.msg_iovlen = iovcnt;
    msg.msg_control = rvvm_guest_ptr(gctl, ctllen);
    msg.msg_controllen = ctllen;
    /* A non-zero length with an untranslatable address would hand the host a
     * null buffer that it treats as valid for no data. */
    if ((namelen != 0 && msg.msg_name == NULL) ||
        (ctllen != 0 && msg.msg_control == NULL))
      return -EFAULT;
    ssize_t n = recvmsg(fd, &msg, (int)a2);
    if (n < 0)
      return -errno;
    rvvm_guest_wr32(a1 + 4, (uint32_t)msg.msg_namelen);
    rvvm_guest_wr32(a1 + 20, (uint32_t)msg.msg_controllen);
    rvvm_guest_wr32(a1 + 24, (uint32_t)msg.msg_flags);
    return n;
  }
  case RV_SYS_LSEEK: {
    /* riscv32 passes a 64-bit off_t in the a1/a2 register pair. */
    int fd = rv_guest_fd_host_of((int)a0);
    if (fd < 0)
      return -EBADF;
    off_t off = (off_t)(((uint64_t)a2 << 32) | a1);
    off_t r = lseek(fd, off, (int)a3);
    return r < 0 ? -errno : r;
  }
  case RV_SYS_SCHED_GETAFFINITY: {
    /* musl passes 0 for the calling thread; the guest has exactly one. The
     * host may not be interrogated about unrelated processes. */
    pid_t pid = (pid_t)a0;
    if (pid != 0 && (uint32_t)pid != (uint32_t)getpid())
      return -EINVAL;
    void *mask = rvvm_guest_ptr(a2, a1);
    if (mask == NULL)
      return -EFAULT;
    long r = syscall(SYS_sched_getaffinity, pid, (size_t)a1, mask);
    if (r < 0)
      return -errno;
    return r;
  }
  case RV_SYS_GETDENTS64: {
    int fd = rv_guest_fd_host_of((int)a0);
    if (fd < 0)
      return -EBADF;
    void *dst = rvvm_guest_ptr(a1, a2);
    if (dst == NULL)
      return -EINVAL;
    long n = syscall(SYS_getdents64, fd, dst, (size_t)a2);
    return n < 0 ? -errno : n;
  }
  case RV_SYS_STATX: {
    char path[RVVM_PATH_MAX];
    int dfd = rv_guest_dirfd(a0);
    if (dfd == -1)
      return -EBADF;
    void *dst = rvvm_guest_ptr(a4, 256);
    if (dst == NULL)
      return -EINVAL;
    if (rvvm_guest_path(a1, path, sizeof(path)) != 0)
      return -EINVAL;
    long n = syscall(SYS_statx, dfd, path, (int)a2, (unsigned int)a3, dst);
    return n < 0 ? -errno : n;
  }
  case RV_SYS_MKDIRAT: {
    char path[RVVM_PATH_MAX];
    int dfd = rv_guest_dirfd(a0);
    if (dfd == -1)
      return -EBADF;
    if (rvvm_guest_path(a1, path, sizeof(path)) != 0)
      return -EINVAL;
    return mkdirat(dfd, path, (mode_t)a2) < 0 ? -errno : 0;
  }
  case RV_SYS_UNLINKAT: {
    char path[RVVM_PATH_MAX];
    int dfd = rv_guest_dirfd(a0);
    if (dfd == -1)
      return -EBADF;
    if (rvvm_guest_path(a1, path, sizeof(path)) != 0)
      return -EINVAL;
    /* musl's remove() and rmdir() arrive here as one call: the flag word is
     * forwarded unchanged, and the kernel rejects anything except 0 and
     * AT_REMOVEDIR. */
    return unlinkat(dfd, path, (int)a2) < 0 ? -errno : 0;
  }
  case RV_SYS_CHDIR: {
    char path[RVVM_PATH_MAX];
    if (rvvm_guest_path(a0, path, sizeof(path)) != 0)
      return -EINVAL;
    return chdir(path) < 0 ? -errno : 0;
  }
  case RV_SYS_FCHDIR: {
    int fd = rv_guest_fd_host_of((int)a0);
    if (fd < 0)
      return -EBADF;
    return fchdir(fd) < 0 ? -errno : 0;
  }
  case RV_SYS_CLOCK_NANOSLEEP_TIME64: {
    /* musl's nanosleep and usleep reach the kernel here. The sleep is clamped
     * so a guest cannot park an agent job thread indefinitely, and a
     * zero-length request only yields. */
    if (rvvm_guest_ptr(a2, 16) == NULL ||
        (a3 != 0 && rvvm_guest_ptr(a3, 16) == NULL))
      return -EINVAL;
    int64_t sec = rvvm_guest_rd64(a2);
    int64_t nsec = rvvm_guest_rd64(a2 + 8);
    if (sec < 0 || nsec < 0 || nsec >= RV_NS_PER_SEC ||
        sec > (INT64_MAX - nsec) / RV_NS_PER_SEC)
      return -EINVAL;
    int64_t total_ns = sec * RV_NS_PER_SEC + nsec;
    if ((a1 & 1 /* TIMER_ABSTIME */) != 0) {
      struct timespec now;
      if (clock_gettime((clockid_t)a0, &now) != 0)
        return -errno;
      int64_t now_ns = (int64_t)now.tv_sec * RV_NS_PER_SEC + now.tv_nsec;
      total_ns = total_ns > now_ns ? total_ns - now_ns : 0;
    }
    if (total_ns <= 0) {
      sched_yield();
      return 0;
    }
    if (total_ns > (int64_t)RV_MAX_SLEEP_NS)
      total_ns = RV_MAX_SLEEP_NS;
    struct timespec ts;
    ts.tv_sec = (time_t)(total_ns / RV_NS_PER_SEC);
    ts.tv_nsec = (long)(total_ns % RV_NS_PER_SEC);
    struct timespec rem;
    while (nanosleep(&ts, &rem) != 0) {
      if (errno != EINTR)
        return -errno;
      ts = rem;
    }
    if (a3 != 0) {
      rvvm_guest_wr32(a3, 0);
      rvvm_guest_wr32(a3 + 4, 0);
      rvvm_guest_wr32(a3 + 8, 0);
      rvvm_guest_wr32(a3 + 12, 0);
    }
    return 0;
  }
  case RV_SYS_PRLIMIT64:
    return 0;
  case RV_SYS_CLOCK_GETTIME64: {
    /* struct __kernel_timespec is two 64-bit fields; write them by hand so the
     * gate does not depend on the host's time_t width. */
    if (rvvm_guest_ptr(a1, 16) == NULL)
      return -EINVAL;
    struct timespec ts;
    if (clock_gettime((clockid_t)a0, &ts) != 0)
      return -errno;
    uint64_t sec = (uint64_t)ts.tv_sec;
    uint64_t nsec = (uint64_t)ts.tv_nsec;
    rvvm_guest_wr32(a1, (uint32_t)sec);
    rvvm_guest_wr32(a1 + 4, (uint32_t)(sec >> 32));
    rvvm_guest_wr32(a1 + 8, (uint32_t)nsec);
    rvvm_guest_wr32(a1 + 12, (uint32_t)(nsec >> 32));
    return 0;
  }
  case RV_SYS_GETRANDOM: {
    if (a1 == 0)
      return 0;
    void *dst = rvvm_guest_ptr(a0, a1);
    if (dst == NULL)
      return -EFAULT;
    if (rvvm_platform_random(dst, a1) != 0)
      return -errno;
    return (int64_t)a1;
  }
  case RV_SYS_GETCWD: {
    if (a1 == 0)
      return -EINVAL;
    char *dst = (char *)rvvm_guest_ptr(a0, a1);
    if (dst == NULL)
      return -EINVAL;
    if (getcwd(dst, a1) == NULL)
      return -errno;
    return (int64_t)(strlen(dst) + 1);
  }
  case RV_SYS_OPENAT: {
    char path[RVVM_PATH_MAX];
    int dfd = rv_guest_dirfd(a0);
    if (dfd == -1)
      return -EBADF;
    if (rvvm_guest_path(a1, path, sizeof(path)) != 0)
      return -EINVAL;
    int host_fd =
        openat(dfd, path, rv_open_flags_to_host(a2) | O_CLOEXEC, (mode_t)a3);
    if (host_fd < 0)
      return -errno;
    int guest_fd = rv_guest_fd_alloc(host_fd);
    if (guest_fd < 0) {
      close(host_fd);
      return -EMFILE;
    }
    return guest_fd;
  }
  case RV_SYS_CLOSE: {
    int host_fd = rv_guest_fd_take((int)a0);
    if (host_fd < 0)
      return -EBADF;
    return close(host_fd) < 0 ? -errno : 0;
  }
  case RV_SYS_READ: {
    int fd = rv_guest_fd_host_of((int)a0);
    if (fd < 0)
      return -EBADF;
    void *dst = rvvm_guest_ptr(a1, a2);
    if (dst == NULL)
      return -EINVAL;
    ssize_t n = read(fd, dst, a2);
    return n < 0 ? -errno : n;
  }
  case RV_SYS_WRITE: {
    const void *src = rvvm_guest_ptr(a1, a2);
    if (src == NULL)
      return -EINVAL;
    if (a0 == 1 || a0 == 2) {
      if (rvvm_out_append(src, a2) != 0)
        return -ENOSPC;
      return (int64_t)a2;
    }
    int fd = rv_guest_fd_host_of((int)a0);
    if (fd < 0)
      return -EBADF;
    ssize_t n = write(fd, src, a2);
    return n < 0 ? -errno : n;
  }
  case RV_SYS_READV: {
    if (a2 > 64)
      return -EINVAL;
    int fd = rv_guest_fd_host_of((int)a0);
    if (fd < 0)
      return -EBADF;
    const uint8_t *iov = rvvm_guest_ptr(a1, a2 * 8u);
    if (iov == NULL && a2 != 0)
      return -EINVAL;
    int64_t total = 0;
    for (uint32_t i = 0; i < a2; i++) {
      uint32_t base = rvvm_le32(iov + i * 8u);
      uint32_t n = rvvm_le32(iov + i * 8u + 4);
      /* A zero-length iovec carries no readable address; musl passes one with
       * a NULL base whenever a stdio buffer has no pending bytes. */
      if (n == 0)
        continue;
      void *dst = rvvm_guest_ptr(base, n);
      if (dst == NULL)
        return -EINVAL;
      ssize_t got = read(fd, dst, n);
      if (got < 0)
        return total > 0 ? total : -errno;
      total += got;
      if ((uint32_t)got < n)
        break;
    }
    return total;
  }
  case RV_SYS_WRITEV: {
    if (a2 > 64)
      return -EINVAL;
    const uint8_t *iov = rvvm_guest_ptr(a1, a2 * 8u);
    if (iov == NULL && a2 != 0)
      return -EINVAL;
    int64_t total = 0;
    for (uint32_t i = 0; i < a2; i++) {
      uint32_t base = rvvm_le32(iov + i * 8u);
      uint32_t n = rvvm_le32(iov + i * 8u + 4);
      /* Zero-length iovecs are ignored, as on Linux; stdio hands one over
       * with a NULL base when its write buffer is empty. */
      if (n == 0)
        continue;
      const void *src = rvvm_guest_ptr(base, n);
      if (src == NULL)
        return -EINVAL;
      if (a0 == 1 || a0 == 2) {
        if (rvvm_out_append(src, n) != 0)
          return -ENOSPC;
        total += n;
      } else {
        int fd = rv_guest_fd_host_of((int)a0);
        if (fd < 0)
          return -EBADF;
        ssize_t wrote = write(fd, src, n);
        if (wrote < 0)
          return total > 0 ? total : -errno;
        total += wrote;
        if ((uint32_t)wrote < n)
          break;
      }
    }
    return total;
  }
  case RV_SYS_READLINKAT: {
    char path[RVVM_PATH_MAX];
    int dfd = rv_guest_dirfd(a0);
    if (dfd == -1)
      return -EBADF;
    void *dst = rvvm_guest_ptr(a2, a3);
    if (dst == NULL || rvvm_guest_path(a1, path, sizeof(path)) != 0)
      return -EINVAL;
    ssize_t n = readlinkat(dfd, path, (char *)dst, a3);
    return n < 0 ? -errno : n;
  }
  case RV_SYS_FCHMODAT: {
    char path[RVVM_PATH_MAX];
    int dfd = rv_guest_dirfd(a0);
    if (dfd == -1)
      return -EBADF;
    if (rvvm_guest_path(a1, path, sizeof(path)) != 0)
      return -EINVAL;
    return fchmodat(dfd, path, (mode_t)a2, 0) < 0 ? -errno : 0;
  }
  case RV_SYS_GETGROUPS: {
    if (a0 > RV_MAX_GROUPS)
      return -EINVAL;
    gid_t *dst = (gid_t *)rvvm_guest_ptr(a1, a0 * (uint32_t)sizeof(gid_t));
    if (dst == NULL && a0 != 0)
      return -EINVAL;
    int n = getgroups((int)a0, dst);
    return n < 0 ? -errno : n;
  }
  case RV_SYS_UNAME: {
    struct utsname *u = (struct utsname *)rvvm_guest_ptr(a0, sizeof(*u));
    if (u == NULL)
      return -EINVAL;
    return uname(u) < 0 ? -errno : 0;
  }
  case RV_SYS_GETPID:
    return getpid();
  case RV_SYS_GETPPID:
    return getppid();
  case RV_SYS_GETUID:
    return getuid();
  case RV_SYS_GETEUID:
    return geteuid();
  case RV_SYS_GETGID:
    return getgid();
  case RV_SYS_GETEGID:
    return getegid();
  case RV_SYS_XFER_READ: {
    char path[RVVM_PATH_MAX];
    if (rvvm_guest_path(a0, path, sizeof(path)) != 0)
      return -EINVAL;
    return rvvm_host_read_into_guest(path, a1, a2);
  }
  case RV_SYS_XFER_WRITE: {
    char path[RVVM_PATH_MAX];
    if (rvvm_guest_path(a0, path, sizeof(path)) != 0)
      return -EINVAL;
    return rvvm_host_write_from_guest(path, a1, a2);
  }
  case RV_SYS_XFER_UPLOAD:
    return rvvm_host_upload_from_guest(a0, a1, a2);
  case RV_SYS_XFER_SHA256:
    return rvvm_host_sha256_to_guest(a0, a1, a2, a3);
  case RV_SYS_XFER_RELAY: {
    /* Validate the token before removing the descriptor from the guest table
     * so a bad pointer cannot orphan or leak the host socket. */
    char token[RVVM_PATH_MAX];
    if (rvvm_guest_path(a0, token, sizeof(token)) != 0)
      return -EINVAL;
    int host_fd = rv_guest_fd_take((int)a1);
    if (host_fd < 0)
      return -EBADF;
    int64_t rc = rvvm_host_relay_from_guest(token, host_fd, a2);
    if (rc == -RVVM_ENOSYS)
      close(host_fd);
    return rc;
  }
  default:
    return -ENOSYS;
  }
}

#ifdef RV_TRACE
const char *rvvm_platform_syscall_name(uint32_t nr) {
  switch (nr) {
  case RV_SYS_GETCWD:
    return "getcwd";
  case RV_SYS_FCNTL:
    return "fcntl";
  case RV_SYS_MKDIRAT:
    return "mkdirat";
  case RV_SYS_UNLINKAT:
    return "unlinkat";
  case RV_SYS_CHDIR:
    return "chdir";
  case RV_SYS_FCHDIR:
    return "fchdir";
  case RV_SYS_FCHMODAT:
    return "fchmodat";
  case RV_SYS_OPENAT:
    return "openat";
  case RV_SYS_CLOSE:
    return "close";
  case RV_SYS_GETDENTS64:
    return "getdents64";
  case RV_SYS_LSEEK:
    return "lseek";
  case RV_SYS_READ:
    return "read";
  case RV_SYS_WRITE:
    return "write";
  case RV_SYS_READV:
    return "readv";
  case RV_SYS_WRITEV:
    return "writev";
  case RV_SYS_PPOLL:
    return "ppoll";
  case RV_SYS_PPOLL_TIME64:
    return "ppoll_time64";
  case RV_SYS_CLOCK_NANOSLEEP_TIME64:
    return "clock_nanosleep_time64";
  case RV_SYS_READLINKAT:
    return "readlinkat";
  case RV_SYS_EXIT:
    return "exit";
  case RV_SYS_EXIT_GROUP:
    return "exit_group";
  case RV_SYS_SET_TID_ADDRESS:
    return "set_tid_address";
  case RV_SYS_SET_ROBUST_LIST:
    return "set_robust_list";
  case RV_SYS_SCHED_GETAFFINITY:
    return "sched_getaffinity";
  case RV_SYS_GETGROUPS:
    return "getgroups";
  case RV_SYS_UNAME:
    return "uname";
  case RV_SYS_GETPID:
    return "getpid";
  case RV_SYS_GETPPID:
    return "getppid";
  case RV_SYS_GETUID:
    return "getuid";
  case RV_SYS_GETEUID:
    return "geteuid";
  case RV_SYS_GETGID:
    return "getgid";
  case RV_SYS_GETEGID:
    return "getegid";
  case RV_SYS_BRK:
    return "brk";
  case RV_SYS_MUNMAP:
    return "munmap";
  case RV_SYS_MMAP2:
    return "mmap2";
  case RV_SYS_MMAP:
    return "mmap";
  case RV_SYS_MPROTECT:
    return "mprotect";
  case RV_SYS_PRLIMIT64:
    return "prlimit64";
  case RV_SYS_GETRANDOM:
    return "getrandom";
  case RV_SYS_STATX:
    return "statx";
  case RV_SYS_RSEQ:
    return "rseq";
  case RV_SYS_CLOCK_GETTIME64:
    return "clock_gettime64";
  case RV_SYS_SOCKET:
    return "socket";
  case RV_SYS_BIND:
    return "bind";
  case RV_SYS_CONNECT:
    return "connect";
  case RV_SYS_SENDTO:
    return "sendto";
  case RV_SYS_RECVFROM:
    return "recvfrom";
  case RV_SYS_SETSOCKOPT:
    return "setsockopt";
  case RV_SYS_GETSOCKOPT:
    return "getsockopt";
  case RV_SYS_RECVMSG:
    return "recvmsg";
  case RV_SYS_XFER_READ:
    return "ReadFile";
  case RV_SYS_XFER_WRITE:
    return "WriteFile";
  case RV_SYS_XFER_UPLOAD:
    return "UploadFile";
  case RV_SYS_XFER_SHA256:
    return "Sha256Hex";
  case RV_SYS_XFER_RELAY:
    return "RelaySocket";
  default:
    return NULL;
  }
}

#endif

/*
 * rvvm.c — table-driven Linux syscall gate for the built-in RV32 interpreter.
 *
 * Guest ecall instructions reach rvvm_platform_syscall(); uniform syscalls run
 * through one declarative descriptor table backed by direct host syscalls
 * (c2_linux_syscall6), while ABI-divergent calls share compact translation
 * helpers. Guest descriptors live in a private table and every guest pointer
 * is bounds-checked against guest RAM before reaching the host kernel.
 */

#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64

#include "platform/linux/syscall.h"
#include "rvvm_linux.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/sysinfo.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <unistd.h>

/* ---- RV32 Linux syscall numbers (asm-generic) ---------------------------- */
#define RV_SYS_SETXATTR 5
#define RV_SYS_LSETXATTR 6
#define RV_SYS_FSETXATTR 7
#define RV_SYS_GETXATTR 8
#define RV_SYS_LGETXATTR 9
#define RV_SYS_FGETXATTR 10
#define RV_SYS_LISTXATTR 11
#define RV_SYS_LLISTXATTR 12
#define RV_SYS_FLISTXATTR 13
#define RV_SYS_REMOVEXATTR 14
#define RV_SYS_LREMOVEXATTR 15
#define RV_SYS_FREMOVEXATTR 16
#define RV_SYS_GETCWD 17
#define RV_SYS_EVENTFD2 19
#define RV_SYS_EPOLL_CREATE1 20
#define RV_SYS_EPOLL_CTL 21
#define RV_SYS_EPOLL_PWAIT 22
#define RV_SYS_DUP 23
#define RV_SYS_DUP3 24
#define RV_SYS_FCNTL 25
#define RV_SYS_INOTIFY_INIT1 26
#define RV_SYS_INOTIFY_ADD_WATCH 27
#define RV_SYS_INOTIFY_RM_WATCH 28
#define RV_SYS_IOCTL 29
#define RV_SYS_MKNODAT 33
#define RV_SYS_MKDIRAT 34
#define RV_SYS_UNLINKAT 35
#define RV_SYS_SYMLINKAT 36
#define RV_SYS_LINKAT 37
#define RV_SYS_STATFS64 43
#define RV_SYS_FSTATFS64 44
#define RV_SYS_TRUNCATE64 45
#define RV_SYS_FTRUNCATE64 46
#define RV_SYS_FACCESSAT 48
#define RV_SYS_CHDIR 49
#define RV_SYS_FCHDIR 50
#define RV_SYS_FCHMOD 52
#define RV_SYS_FCHMODAT 53
#define RV_SYS_FCHOWNAT 54
#define RV_SYS_FCHOWN 55
#define RV_SYS_OPENAT 56
#define RV_SYS_CLOSE 57
#define RV_SYS_PIPE2 59
#define RV_SYS_GETDENTS64 61
#define RV_SYS_LLSEEK 62
#define RV_SYS_READ 63
#define RV_SYS_WRITE 64
#define RV_SYS_READV 65
#define RV_SYS_WRITEV 66
#define RV_SYS_PREAD64 67
#define RV_SYS_PWRITE64 68
#define RV_SYS_PREADV 69
#define RV_SYS_PWRITEV 70
#define RV_SYS_SENDFILE64 71
#define RV_SYS_PPOLL 73
#define RV_SYS_SPLICE 76
#define RV_SYS_TEE 77
#define RV_SYS_READLINKAT 78
#define RV_SYS_SYNC 81
#define RV_SYS_FSYNC 82
#define RV_SYS_FDATASYNC 83
#define RV_SYS_TIMERFD_CREATE 85
#define RV_SYS_CAPGET 90
#define RV_SYS_EXIT 93
#define RV_SYS_EXIT_GROUP 94
#define RV_SYS_SET_TID_ADDRESS 96
#define RV_SYS_SET_ROBUST_LIST 99
#define RV_SYS_NANOSLEEP 101
#define RV_SYS_SCHED_GETAFFINITY 123
#define RV_SYS_SCHED_YIELD 124
#define RV_SYS_RT_SIGACTION 134
#define RV_SYS_RT_SIGPROCMASK 135
#define RV_SYS_GETPGID 155
#define RV_SYS_GETSID 156
#define RV_SYS_GETGROUPS 158
#define RV_SYS_UNAME 160
#define RV_SYS_UMASK 166
#define RV_SYS_GETPID 172
#define RV_SYS_GETPPID 173
#define RV_SYS_GETUID 174
#define RV_SYS_GETEUID 175
#define RV_SYS_GETGID 176
#define RV_SYS_GETEGID 177
#define RV_SYS_GETTID 178
#define RV_SYS_SYSINFO 179
#define RV_SYS_MMAP2_ALT 192
#define RV_SYS_SOCKET 198
#define RV_SYS_SOCKETPAIR 199
#define RV_SYS_BIND 200
#define RV_SYS_LISTEN 201
#define RV_SYS_ACCEPT 202
#define RV_SYS_CONNECT 203
#define RV_SYS_GETSOCKNAME 204
#define RV_SYS_GETPEERNAME 205
#define RV_SYS_SENDTO 206
#define RV_SYS_RECVFROM 207
#define RV_SYS_SETSOCKOPT 208
#define RV_SYS_GETSOCKOPT 209
#define RV_SYS_SHUTDOWN 210
#define RV_SYS_SENDMSG 211
#define RV_SYS_RECVMSG 212
#define RV_SYS_BRK 214
#define RV_SYS_MUNMAP 215
#define RV_SYS_MREMAP 216
#define RV_SYS_MMAP2 222
#define RV_SYS_FADVISE64_64 223
#define RV_SYS_MPROTECT 226
#define RV_SYS_MSYNC 227
#define RV_SYS_MADVISE 233
#define RV_SYS_PERF_EVENT_OPEN 241
#define RV_SYS_ACCEPT4 242
#define RV_SYS_RISCV_FLUSH_ICACHE 259
#define RV_SYS_PRLIMIT64 261
#define RV_SYS_SYNCFS 267
#define RV_SYS_SENDMMSG 269
#define RV_SYS_RENAMEAT2 276
#define RV_SYS_GETRANDOM 278
#define RV_SYS_BPF 280
#define RV_SYS_MEMBARRIER 283
#define RV_SYS_COPY_FILE_RANGE 285
#define RV_SYS_PREADV2 286
#define RV_SYS_PWRITEV2 287
#define RV_SYS_STATX 291
#define RV_SYS_RSEQ 293
#define RV_SYS_CLOCK_GETTIME64 403
#define RV_SYS_CLOCK_GETRES_TIME64 406
#define RV_SYS_CLOCK_NANOSLEEP_TIME64 407
#define RV_SYS_TIMERFD_GETTIME64 410
#define RV_SYS_TIMERFD_SETTIME64 411
#define RV_SYS_UTIMENSAT_TIME64 412
#define RV_SYS_PSELECT6_TIME64 413
#define RV_SYS_PPOLL_TIME64 414
#define RV_SYS_RECVMMSG_TIME64 417
#define RV_SYS_FUTEX_TIME64 422
#define RV_SYS_FACCESSAT2 439
#define RV_SYS_EPOLL_PWAIT2 441
#define RV_SYS_FCHMODAT2 452

/* Private host calls, outside the Linux syscall range. Keep in sync with
 * core/internal/cc/modules/rvguest/main.c. */
#define RV_SYS_XFER_READ 0x40000001u
#define RV_SYS_XFER_WRITE 0x40000002u
#define RV_SYS_XFER_UPLOAD 0x40000004u
#define RV_SYS_XFER_SHA256 0x40000005u
#define RV_SYS_XFER_RELAY 0x40000006u
#define RV_SYS_XFER_LIST 0x40000007u

/* Bounds and ABI constants. */
#define RV_MS_PER_SEC 1000
#define RV_NS_PER_MS 1000000
#define RV_NS_PER_SEC 1000000000LL
#define RV_MAX_SLEEP_NS RV_NS_PER_SEC
#define RV_POLL_MAX_FDS 256u
#define RV_EPOLL_MAX_EVENTS 128u
#define RV_IOV_MAX 64u
#define RV_MSG_IOV_MAX 16u
#define RV_MMSG_MAX 64u
#define RV_SOCKADDR_MAX 128u
#define RV_MAX_GROUPS 65536u
#define RV_UTIME_NOW 0x3fffffff
#define RV_UTIME_OMIT 0x3ffffffe

/* RV32 fcntl commands. */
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

/* RV32 socket timeout options (64-bit timeval vs legacy 32-bit timeval). */
#define RV_SO_RCVTIMEO_OLD 20
#define RV_SO_SNDTIMEO_OLD 21
#define RV_SO_RCVTIMEO_NEW 66
#define RV_SO_SNDTIMEO_NEW 67

/* RV32 open(2)/fcntl(2) flags whose bit positions differ on arm/arm64. */
#define RV_O_DIRECT 040000u
#define RV_O_LARGEFILE 0100000u
#define RV_O_DIRECTORY 0200000u
#define RV_O_NOFOLLOW 0400000u
#define RV_O_ARCH_MASK                                                         \
  (RV_O_DIRECT | RV_O_LARGEFILE | RV_O_DIRECTORY | RV_O_NOFOLLOW)

/* Host 32-bit vs 64-bit syscall numbers for UID/GID/groups/chown. */
#ifdef __NR_getuid32
#define HOST_NR_GETUID __NR_getuid32
#define HOST_NR_GETEUID __NR_geteuid32
#define HOST_NR_GETGID __NR_getgid32
#define HOST_NR_GETEGID __NR_getegid32
#define HOST_NR_GETGROUPS __NR_getgroups32
#define HOST_NR_FCHOWN __NR_fchown32
#else
#define HOST_NR_GETUID __NR_getuid
#define HOST_NR_GETEUID __NR_geteuid
#define HOST_NR_GETGID __NR_getgid
#define HOST_NR_GETEGID __NR_getegid
#define HOST_NR_GETGROUPS __NR_getgroups
#define HOST_NR_FCHOWN __NR_fchown
#endif

#ifdef __NR_fcntl64
#define HOST_NR_FCNTL __NR_fcntl64
#else
#define HOST_NR_FCNTL __NR_fcntl
#endif

/* Linux syscall numbers >= 424 are uniform across all architectures. */
#ifdef __NR_faccessat2
#define HOST_NR_FACCESSAT2 __NR_faccessat2
#else
#define HOST_NR_FACCESSAT2 439
#endif

#ifdef __NR_fchmodat2
#define HOST_NR_FCHMODAT2 __NR_fchmodat2
#else
#define HOST_NR_FCHMODAT2 452
#endif

_Static_assert(sizeof(struct pollfd) == 8,
               "unexpected host struct pollfd layout");
_Static_assert(sizeof(gid_t) == 4, "unexpected host gid_t layout");

/* ---- Guest RAM backing (non-executable RW arena) ------------------------- */

uint8_t *rvvm_platform_ram_alloc(size_t size) {
  long r = c2_linux_mmap(NULL, size, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (c2_linux_is_err(r))
    return NULL;
  return (uint8_t *)(uintptr_t)r;
}

void rvvm_platform_ram_free(uint8_t *ram, size_t size) {
  (void)c2_linux_munmap(ram, size);
}

int rvvm_platform_ram_map_fd(void *dst, size_t len, int prot, int flags,
                             int host_fd, uint64_t off) {
  /* Never grant PROT_EXEC to guest RAM or FD-backed mappings. */
  int hprot = prot & (PROT_READ | PROT_WRITE);
  int share = flags & (MAP_SHARED | MAP_PRIVATE);
  if (share != MAP_SHARED && share != MAP_PRIVATE)
    return -EINVAL;
  long r = c2_linux_mmap(dst, len, hprot, share | MAP_FIXED, host_fd, off);
  return c2_linux_is_err(r) ? (int)r : 0;
}

void rvvm_platform_ram_reset_range(void *dst, size_t len) {
  (void)c2_linux_mmap(dst, len, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
}

/* ---- Guest FD table ------------------------------------------------------ */

typedef struct {
  int host_fd;
  uint8_t used;
  uint8_t has_bpf_map;
  uint32_t bpf_map_type;
  uint32_t bpf_key_size;
  uint32_t bpf_value_size;
} rv_fd_slot;

static rv_fd_slot rv_fds[RV_GUEST_FD_SLOTS];

void rvvm_platform_reset(void) {
  for (int i = 0; i < RV_GUEST_FD_SLOTS; i++) {
    if (!rv_fds[i].used)
      continue;
    if (rv_fds[i].host_fd >= 0)
      (void)c2_linux_close(rv_fds[i].host_fd);
    rvvm_memzero(&rv_fds[i], sizeof(rv_fds[i]));
    rv_fds[i].host_fd = -1;
  }
}

static int rv_guest_fd_slot(int guest_fd) {
  if (guest_fd < RV_GUEST_FD_BASE)
    return -1;
  int slot = guest_fd - RV_GUEST_FD_BASE;
  return slot < RV_GUEST_FD_SLOTS ? slot : -1;
}

int rv_guest_fd_alloc_from(int host_fd, int min_guest_fd) {
  if (host_fd < 0)
    return -1;
  int start = 0;
  if (min_guest_fd > RV_GUEST_FD_BASE) {
    if (min_guest_fd >= RV_GUEST_FD_BASE + RV_GUEST_FD_SLOTS)
      return -1;
    start = min_guest_fd - RV_GUEST_FD_BASE;
  }
  for (int i = start; i < RV_GUEST_FD_SLOTS; i++) {
    if (rv_fds[i].used)
      continue;
    rvvm_memzero(&rv_fds[i], sizeof(rv_fds[i]));
    rv_fds[i].used = 1;
    rv_fds[i].host_fd = host_fd;
    return RV_GUEST_FD_BASE + i;
  }
  return -1;
}

int rv_guest_fd_alloc(int host_fd) {
  return rv_guest_fd_alloc_from(host_fd, RV_GUEST_FD_BASE);
}

int rv_guest_fd_host_of(int guest_fd) {
  int slot = rv_guest_fd_slot(guest_fd);
  if (slot < 0 || !rv_fds[slot].used)
    return -1;
  return rv_fds[slot].host_fd;
}

int rv_guest_fd_take(int guest_fd) {
  int slot = rv_guest_fd_slot(guest_fd);
  if (slot < 0 || !rv_fds[slot].used)
    return -1;
  int host_fd = rv_fds[slot].host_fd;
  rvvm_memzero(&rv_fds[slot], sizeof(rv_fds[slot]));
  rv_fds[slot].host_fd = -1;
  return host_fd;
}

void rv_guest_fd_set_bpf_map(int guest_fd, uint32_t map_type, uint32_t key_size,
                             uint32_t value_size) {
  int slot = rv_guest_fd_slot(guest_fd);
  if (slot < 0 || !rv_fds[slot].used)
    return;
  rv_fds[slot].has_bpf_map = 1;
  rv_fds[slot].bpf_map_type = map_type;
  rv_fds[slot].bpf_key_size = key_size;
  rv_fds[slot].bpf_value_size = value_size;
}

int rv_guest_fd_get_bpf_map(int guest_fd, uint32_t *map_type,
                            uint32_t *key_size, uint32_t *value_size) {
  int slot = rv_guest_fd_slot(guest_fd);
  if (slot < 0 || !rv_fds[slot].used || !rv_fds[slot].has_bpf_map)
    return -1;
  if (map_type != NULL)
    *map_type = rv_fds[slot].bpf_map_type;
  if (key_size != NULL)
    *key_size = rv_fds[slot].bpf_key_size;
  if (value_size != NULL)
    *value_size = rv_fds[slot].bpf_value_size;
  return 0;
}

static int rv_guest_dirfd(uint32_t raw) {
  int32_t d = (int32_t)raw;
  return d == AT_FDCWD ? AT_FDCWD : rv_guest_fd_host_of(d);
}

/* ---- Platform random & IDs ----------------------------------------------- */

int rvvm_platform_random(void *dst, size_t len) {
  uint8_t *out = (uint8_t *)dst;
  size_t off = 0;
  while (off < len) {
    long n = c2_linux_getrandom(out + off, len - off, 0);
    if (n > 0) {
      off += (size_t)n;
      continue;
    }
    if (n == -EINTR)
      continue;
    break;
  }
  if (off == len)
    return 0;
  long fd = c2_linux_openat(AT_FDCWD, "/dev/urandom", O_RDONLY | O_CLOEXEC, 0);
  if (c2_linux_is_err(fd))
    return -1;
  while (off < len) {
    long n = c2_linux_read((int)fd, out + off, len - off);
    if (n > 0) {
      off += (size_t)n;
      continue;
    }
    if (n == -EINTR)
      continue;
    break;
  }
  (void)c2_linux_close((int)fd);
  return off == len ? 0 : -1;
}

void rvvm_platform_ids(uint32_t *uid, uint32_t *euid, uint32_t *gid,
                       uint32_t *egid) {
  if (uid != NULL)
    *uid = (uint32_t)C2_LX0(HOST_NR_GETUID);
  if (euid != NULL)
    *euid = (uint32_t)C2_LX0(HOST_NR_GETEUID);
  if (gid != NULL)
    *gid = (uint32_t)C2_LX0(HOST_NR_GETGID);
  if (egid != NULL)
    *egid = (uint32_t)C2_LX0(HOST_NR_GETEGID);
}

/* ---- Flag, time64, flock, and 64-bit offset helpers ---------------------- */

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

static int gate_ts_read(uint32_t addr, int time64, int64_t *sec,
                        int64_t *nsec) {
  const uint8_t *g = rvvm_guest_ptr(addr, time64 ? 16u : 8u);
  if (g == NULL)
    return -EFAULT;
  if (time64) {
    *sec = rvvm_le64(g);
    *nsec = rvvm_le64(g + 8);
  } else {
    *sec = (int32_t)rvvm_le32(g);
    *nsec = (int32_t)rvvm_le32(g + 4);
  }
  return 0;
}

static int gate_ts_to_host(uint32_t addr, int time64, int allow_utime_special,
                           struct c2_linux_timespec *ts) {
  int64_t sec = 0, nsec = 0;
  int rc = gate_ts_read(addr, time64, &sec, &nsec);
  if (rc != 0)
    return rc;
  if (allow_utime_special && (nsec == RV_UTIME_NOW || nsec == RV_UTIME_OMIT)) {
    ts->tv_sec = 0;
    ts->tv_nsec = (long)nsec;
    return 0;
  }
  if (sec < 0 || nsec < 0 || nsec >= RV_NS_PER_SEC)
    return -EINVAL;
  if (sec > (int64_t)LONG_MAX)
    sec = (int64_t)LONG_MAX;
  ts->tv_sec = (long)sec;
  ts->tv_nsec = (long)nsec;
  return 0;
}

static int gate_ts64_write(uint32_t addr, const struct c2_linux_timespec *ts) {
  if (rvvm_guest_ptr(addr, 16) == NULL)
    return -EFAULT;
  rvvm_guest_wr64(addr, (uint64_t)(int64_t)ts->tv_sec);
  rvvm_guest_wr64(addr + 8u, (uint64_t)(int64_t)ts->tv_nsec);
  return 0;
}

static void gate_flock_from_guest(const uint8_t *g, struct flock *fl) {
  rvvm_memzero(fl, sizeof(*fl));
  fl->l_type = (short)(uint16_t)(g[0] | ((uint16_t)g[1] << 8));
  fl->l_whence = (short)(uint16_t)(g[2] | ((uint16_t)g[3] << 8));
  fl->l_start = (off_t)rvvm_le64(g + 8);
  fl->l_len = (off_t)rvvm_le64(g + 16);
  fl->l_pid = (pid_t)(int32_t)rvvm_le32(g + 24);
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

/* ---- Shared custom handlers ---------------------------------------------- */

static int64_t gate_exit(const uint32_t a[6]) {
  rvvm_stop((int)a[0]);
  return 0;
}

static int64_t gate_brk(const uint32_t a[6]) {
  return rvvm_guest_brk(a[0]);
}

static int64_t gate_mmap(const uint32_t a[6]) {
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

static int64_t gate_munmap(const uint32_t a[6]) {
  rvvm_guest_munmap(a[0], a[1]);
  return 0;
}

static int64_t gate_mremap(const uint32_t a[6]) {
  int err = 0;
  uint32_t p = rvvm_guest_mremap(a[0], a[1], a[2], a[3], &err);
  return p == 0 ? err : (int64_t)p;
}

static int64_t gate_close(const uint32_t a[6]) {
  int host_fd = rv_guest_fd_take((int)a[0]);
  if (host_fd < 0)
    return -EBADF;
  return c2_linux_close(host_fd);
}

static int64_t gate_write(const uint32_t a[6]) {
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

static int64_t gate_readv(const uint32_t a[6]) {
  return gate_iov_common(a[0], a[1], a[2], 0, 0, 0, 0);
}
static int64_t gate_writev(const uint32_t a[6]) {
  return gate_iov_common(a[0], a[1], a[2], 1, 0, 0, 0);
}
static int64_t gate_preadv(const uint32_t a[6]) {
  return gate_iov_common(a[0], a[1], a[2], 0, 1, ((uint64_t)a[4] << 32) | a[3],
                         0);
}
static int64_t gate_pwritev(const uint32_t a[6]) {
  return gate_iov_common(a[0], a[1], a[2], 1, 1, ((uint64_t)a[4] << 32) | a[3],
                         0);
}
static int64_t gate_preadv2(const uint32_t a[6]) {
  return gate_iov_common(a[0], a[1], a[2], 0, 1, ((uint64_t)a[4] << 32) | a[3],
                         a[5]);
}
static int64_t gate_pwritev2(const uint32_t a[6]) {
  return gate_iov_common(a[0], a[1], a[2], 1, 1, ((uint64_t)a[4] << 32) | a[3],
                         a[5]);
}

static int64_t gate_llseek(const uint32_t a[6]) {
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

static int64_t gate_pread64(const uint32_t a[6]) {
  int fd = rv_guest_fd_host_of((int)a[0]);
  if (fd < 0)
    return -EBADF;
  void *buf = a[2] != 0 ? rvvm_guest_ptr(a[1], a[2]) : NULL;
  if (a[2] != 0 && buf == NULL)
    return -EFAULT;
  uint64_t off = ((uint64_t)a[4] << 32) | a[3];
  return c2_linux_pread64(fd, buf, a[2], off);
}

static int64_t gate_pwrite64(const uint32_t a[6]) {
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

static int64_t gate_truncate64(const uint32_t a[6]) {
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

static int64_t gate_ftruncate64(const uint32_t a[6]) {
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

static int64_t gate_dup(const uint32_t a[6]) {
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

static int64_t gate_dup3(const uint32_t a[6]) {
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
  int slot = rv_guest_fd_slot(new_gfd);
  if (slot < 0)
    return -EBADF;
  long dup_fd = C2_LX3(HOST_NR_FCNTL, host_old, F_DUPFD_CLOEXEC, 0);
  if (c2_linux_is_err(dup_fd))
    return dup_fd;
  if (rv_fds[slot].used && rv_fds[slot].host_fd >= 0)
    (void)c2_linux_close(rv_fds[slot].host_fd);
  rvvm_memzero(&rv_fds[slot], sizeof(rv_fds[slot]));
  rv_fds[slot].used = 1;
  rv_fds[slot].host_fd = (int)dup_fd;
  return new_gfd;
}

static int64_t gate_fdpair_finish(uint32_t gaddr, int host_fds[2]) {
  if (rvvm_guest_ptr(gaddr, 8) == NULL) {
    (void)c2_linux_close(host_fds[0]);
    (void)c2_linux_close(host_fds[1]);
    return -EFAULT;
  }
  int g0 = rv_guest_fd_alloc(host_fds[0]);
  int g1 = g0 >= 0 ? rv_guest_fd_alloc(host_fds[1]) : -1;
  if (g0 < 0 || g1 < 0) {
    if (g0 >= 0)
      (void)rv_guest_fd_take(g0);
    (void)c2_linux_close(host_fds[0]);
    (void)c2_linux_close(host_fds[1]);
    return -EMFILE;
  }
  rvvm_guest_wr32(gaddr, (uint32_t)g0);
  rvvm_guest_wr32(gaddr + 4u, (uint32_t)g1);
  return 0;
}

static int64_t gate_pipe2(const uint32_t a[6]) {
  if (rvvm_guest_ptr(a[0], 8) == NULL)
    return -EFAULT;
  int hfds[2] = {-1, -1};
  int flags = rv_open_flags_to_host(a[1]) | O_CLOEXEC;
  long r = C2_LX2(__NR_pipe2, hfds, flags);
  if (c2_linux_is_err(r))
    return r;
  return gate_fdpair_finish(a[0], hfds);
}

static int64_t gate_fcntl(const uint32_t a[6]) {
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

static int64_t gate_ioctl(const uint32_t a[6]) {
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

/* ---- Networking handlers ------------------------------------------------- */

static int64_t gate_socket(const uint32_t a[6]) {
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

static int64_t gate_socketpair(const uint32_t a[6]) {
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

static int64_t gate_accept(const uint32_t a[6]) {
  uint32_t args[6] = {a[0], a[1], a[2], 0, 0, 0};
  return gate_sockaddr_out(__NR_accept4, args, 1, 1);
}
static int64_t gate_accept4(const uint32_t a[6]) {
  return gate_sockaddr_out(__NR_accept4, a, 1, 1);
}
static int64_t gate_getsockname(const uint32_t a[6]) {
  return gate_sockaddr_out(__NR_getsockname, a, 0, 0);
}
static int64_t gate_getpeername(const uint32_t a[6]) {
  return gate_sockaddr_out(__NR_getpeername, a, 0, 0);
}

static int64_t gate_sendto(const uint32_t a[6]) {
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

static int64_t gate_recvfrom(const uint32_t a[6]) {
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

static int64_t gate_setsockopt(const uint32_t a[6]) {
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

static int64_t gate_getsockopt(const uint32_t a[6]) {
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

static int64_t gate_sendmsg(const uint32_t a[6]) {
  return gate_msg_io(a, 1);
}
static int64_t gate_recvmsg(const uint32_t a[6]) {
  return gate_msg_io(a, 0);
}

static int64_t gate_sendmmsg(const uint32_t a[6]) {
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

static int64_t gate_recvmmsg(const uint32_t a[6]) {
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

static int64_t gate_ppoll(const uint32_t a[6]) {
  return gate_ppoll_common(a, 0);
}
static int64_t gate_ppoll64(const uint32_t a[6]) {
  return gate_ppoll_common(a, 1);
}

static int64_t gate_pselect6(const uint32_t a[6]) {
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

static int64_t gate_epoll_create1(const uint32_t a[6]) {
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

static int64_t gate_epoll_ctl(const uint32_t a[6]) {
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

static int64_t gate_epoll_pwait(const uint32_t a[6]) {
  return gate_epoll_pwait_common(a, 0);
}
static int64_t gate_epoll_pwait2(const uint32_t a[6]) {
  return gate_epoll_pwait_common(a, 1);
}

static int64_t gate_eventfd2(const uint32_t a[6]) {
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

static int64_t gate_timerfd_create(const uint32_t a[6]) {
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

static int64_t gate_timerfd_gettime64(const uint32_t a[6]) {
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

static int64_t gate_timerfd_settime64(const uint32_t a[6]) {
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

static int64_t gate_inotify_init1(const uint32_t a[6]) {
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

/* ---- Time, sleep, utimensat, copy/splice/sendfile ------------------------ */

static int64_t gate_clock_gettime64(const uint32_t a[6]) {
  if (rvvm_guest_ptr(a[1], 16) == NULL)
    return -EFAULT;
  struct c2_linux_timespec ts;
  long r = c2_linux_clock_gettime((int)a[0], &ts);
  if (c2_linux_is_err(r))
    return r;
  return gate_ts64_write(a[1], &ts);
}

static int64_t gate_clock_getres64(const uint32_t a[6]) {
  struct c2_linux_timespec ts;
  if (a[1] != 0 && rvvm_guest_ptr(a[1], 16) == NULL)
    return -EFAULT;
  long r = C2_LX2(__NR_clock_getres, (int)a[0], a[1] != 0 ? &ts : NULL);
  if (c2_linux_is_err(r))
    return r;
  return a[1] != 0 ? gate_ts64_write(a[1], &ts) : 0;
}

static int64_t gate_sleep_common(int clk, int flags, uint32_t req_addr,
                                 uint32_t rem_addr, int time64) {
  int64_t sec = 0, nsec = 0;
  int rc = gate_ts_read(req_addr, time64, &sec, &nsec);
  if (rc != 0)
    return rc;
  if (rem_addr != 0 && rvvm_guest_ptr(rem_addr, time64 ? 16u : 8u) == NULL)
    return -EFAULT;
  if (sec < 0 || nsec < 0 || nsec >= RV_NS_PER_SEC ||
      sec > (INT64_MAX - nsec) / RV_NS_PER_SEC)
    return -EINVAL;
  int64_t total_ns = sec * RV_NS_PER_SEC + nsec;
  if ((flags & 1 /* TIMER_ABSTIME */) != 0) {
    struct c2_linux_timespec now;
    long r = c2_linux_clock_gettime(clk, &now);
    if (c2_linux_is_err(r))
      return r;
    int64_t now_ns = (int64_t)now.tv_sec * RV_NS_PER_SEC + now.tv_nsec;
    total_ns = total_ns > now_ns ? total_ns - now_ns : 0;
  }
  if (total_ns <= 0) {
    (void)C2_LX0(__NR_sched_yield);
    return 0;
  }
  if (total_ns > (int64_t)RV_MAX_SLEEP_NS)
    total_ns = RV_MAX_SLEEP_NS;
  struct c2_linux_timespec ts = {(long)(total_ns / RV_NS_PER_SEC),
                                 (long)(total_ns % RV_NS_PER_SEC)};
  struct c2_linux_timespec rem;
  long r;
  while ((r = c2_linux_nanosleep(&ts, &rem)) == -EINTR)
    ts = rem;
  if (c2_linux_is_err(r))
    return r;
  if (rem_addr != 0) {
    if (time64) {
      rvvm_guest_wr64(rem_addr, 0);
      rvvm_guest_wr64(rem_addr + 8u, 0);
    } else {
      rvvm_guest_wr32(rem_addr, 0);
      rvvm_guest_wr32(rem_addr + 4u, 0);
    }
  }
  return 0;
}

static int64_t gate_clock_nanosleep64(const uint32_t a[6]) {
  return gate_sleep_common((int)a[0], (int)a[1], a[2], a[3], 1);
}

static int64_t gate_nanosleep(const uint32_t a[6]) {
  return gate_sleep_common(0 /* CLOCK_REALTIME */, 0, a[0], a[1], 0);
}

static int64_t gate_utimensat64(const uint32_t a[6]) {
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

static int64_t gate_copy_file_range(const uint32_t a[6]) {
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

static int64_t gate_splice(const uint32_t a[6]) {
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

static int64_t gate_sendfile64(const uint32_t a[6]) {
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

/* ---- Translated structs (statfs64, sysinfo), runtime, caps, host bridge -- */

static int64_t gate_statfs_write(uint32_t dst, uint32_t gsz,
                                 const struct statfs *st) {
  if (gsz < 88)
    return -EINVAL;
  if (rvvm_guest_ptr(dst, 88) == NULL)
    return -EFAULT;
  /* RV32 musl struct statfs (88 bytes):
   * u32 f_type(0), u32 f_bsize(4), u64 f_blocks(8), u64 f_bfree(16),
   * u64 f_bavail(24), u64 f_files(32), u64 f_ffree(40), u32 f_fsid[2](48),
   * u32 f_namelen(56), u32 f_frsize(60), u32 f_flags(64), u32 f_spare[4](68). */
  rvvm_guest_wr32(dst + 0u, (uint32_t)st->f_type);
  rvvm_guest_wr32(dst + 4u, (uint32_t)st->f_bsize);
  rvvm_guest_wr64(dst + 8u, (uint64_t)st->f_blocks);
  rvvm_guest_wr64(dst + 16u, (uint64_t)st->f_bfree);
  rvvm_guest_wr64(dst + 24u, (uint64_t)st->f_bavail);
  rvvm_guest_wr64(dst + 32u, (uint64_t)st->f_files);
  rvvm_guest_wr64(dst + 40u, (uint64_t)st->f_ffree);
  uint32_t fsid[2] = {0, 0};
  rvvm_memcpy(fsid, &st->f_fsid, sizeof(fsid));
  rvvm_guest_wr32(dst + 48u, fsid[0]);
  rvvm_guest_wr32(dst + 52u, fsid[1]);
  rvvm_guest_wr32(dst + 56u, (uint32_t)st->f_namelen);
  rvvm_guest_wr32(dst + 60u, (uint32_t)st->f_frsize);
  rvvm_guest_wr32(dst + 64u, (uint32_t)st->f_flags);
  for (uint32_t i = 0; i < 4; i++)
    rvvm_guest_wr32(dst + 68u + i * 4u, 0);
  return 0;
}

static int64_t gate_statfs64(const uint32_t a[6]) {
  char path[RVVM_PATH_MAX];
  if (rvvm_guest_path(a[0], path, sizeof(path)) != 0)
    return -EINVAL;
  struct statfs st;
  rvvm_memzero(&st, sizeof(st));
#ifdef __NR_statfs64
  long r = C2_LX3(__NR_statfs64, path, sizeof(st), &st);
#else
  long r = C2_LX2(__NR_statfs, path, &st);
#endif
  return c2_linux_is_err(r) ? r : gate_statfs_write(a[2], a[1], &st);
}

static int64_t gate_fstatfs64(const uint32_t a[6]) {
  int fd = rv_guest_fd_host_of((int)a[0]);
  if (fd < 0)
    return -EBADF;
  struct statfs st;
  rvvm_memzero(&st, sizeof(st));
#ifdef __NR_fstatfs64
  long r = C2_LX3(__NR_fstatfs64, fd, sizeof(st), &st);
#else
  long r = C2_LX2(__NR_fstatfs, fd, &st);
#endif
  return c2_linux_is_err(r) ? r : gate_statfs_write(a[2], a[1], &st);
}

static int64_t gate_sysinfo(const uint32_t a[6]) {
  uint8_t *dst = rvvm_guest_ptr(a[0], 64);
  if (dst == NULL)
    return -EFAULT;
  struct sysinfo si;
  rvvm_memzero(&si, sizeof(si));
  long r = C2_LX1(__NR_sysinfo, &si);
  if (c2_linux_is_err(r))
    return r;
  /* Scale memory counts if host values exceed 32-bit unsigned long. */
  uint64_t unit = si.mem_unit ? si.mem_unit : 1u;
  uint64_t maxv = (uint64_t)si.totalram | (uint64_t)si.freeram |
                  (uint64_t)si.totalswap | (uint64_t)si.freeswap;
  unsigned shift = 0;
  while ((maxv >> shift) > UINT32_MAX && shift < 32)
    shift++;
  rvvm_memzero(dst, 64);
  rvvm_guest_wr32(a[0] + 0u, (uint32_t)si.uptime);
  rvvm_guest_wr32(a[0] + 4u, (uint32_t)si.loads[0]);
  rvvm_guest_wr32(a[0] + 8u, (uint32_t)si.loads[1]);
  rvvm_guest_wr32(a[0] + 12u, (uint32_t)si.loads[2]);
  rvvm_guest_wr32(a[0] + 16u, (uint32_t)((uint64_t)si.totalram >> shift));
  rvvm_guest_wr32(a[0] + 20u, (uint32_t)((uint64_t)si.freeram >> shift));
  rvvm_guest_wr32(a[0] + 24u, (uint32_t)((uint64_t)si.sharedram >> shift));
  rvvm_guest_wr32(a[0] + 28u, (uint32_t)((uint64_t)si.bufferram >> shift));
  rvvm_guest_wr32(a[0] + 32u, (uint32_t)((uint64_t)si.totalswap >> shift));
  rvvm_guest_wr32(a[0] + 36u, (uint32_t)((uint64_t)si.freeswap >> shift));
  rvvm_guest_wr16(a[0] + 40u, si.procs);
  rvvm_guest_wr32(a[0] + 44u, (uint32_t)((uint64_t)si.totalhigh >> shift));
  rvvm_guest_wr32(a[0] + 48u, (uint32_t)((uint64_t)si.freehigh >> shift));
  rvvm_guest_wr32(a[0] + 52u, (uint32_t)(unit << shift));
  return 0;
}

static int64_t gate_sched_getaffinity(const uint32_t a[6]) {
  pid_t pid = (pid_t)a[0];
  if (pid != 0 && (uint32_t)pid != (uint32_t)c2_linux_getpid())
    return -EINVAL;
  void *mask = rvvm_guest_ptr(a[2], a[1]);
  if (mask == NULL)
    return -EFAULT;
  return C2_LX3(__NR_sched_getaffinity, pid, a[1], mask);
}

static int64_t gate_getgroups(const uint32_t a[6]) {
  if (a[0] > RV_MAX_GROUPS)
    return -EINVAL;
  void *dst = a[0] != 0 ? rvvm_guest_ptr(a[1], a[0] * 4u) : NULL;
  if (a[0] != 0 && dst == NULL)
    return -EFAULT;
  return C2_LX2(HOST_NR_GETGROUPS, (int)a[0], dst);
}

static int64_t gate_getrandom(const uint32_t a[6]) {
  if (a[1] == 0)
    return 0;
  void *dst = rvvm_guest_ptr(a[0], a[1]);
  if (dst == NULL)
    return -EFAULT;
  return rvvm_platform_random(dst, a[1]) != 0 ? -EIO : (int64_t)a[1];
}

static int64_t gate_capget(const uint32_t a[6]) {
  void *hdr = rvvm_guest_ptr(a[0], 8);
  if (hdr == NULL)
    return -EFAULT;
  void *data = a[1] != 0 ? rvvm_guest_ptr(a[1], 24) : NULL;
  if (a[1] != 0 && data == NULL)
    return -EFAULT;
  return c2_linux_capget(hdr, data);
}

static int64_t gate_futex64(const uint32_t a[6]) {
  uint32_t op = a[1] & 0x7fu; /* strip FUTEX_PRIVATE_FLAG / CLOCK_REALTIME */
  if (op == 1 /* FUTEX_WAKE */ || op == 4 /* FUTEX_WAKE_OP */ ||
      op == 10 /* FUTEX_WAKE_BITSET */)
    return 0;
  if (op == 0 /* FUTEX_WAIT */ || op == 9 /* FUTEX_WAIT_BITSET */) {
    const uint8_t *p = rvvm_guest_ptr(a[0], 4);
    if (p == NULL)
      return -EFAULT;
    if (rvvm_le32(p) != a[2])
      return -EAGAIN;
    return -ETIMEDOUT; /* single-threaded guest cannot be woken externally */
  }
  return -ENOSYS;
}

static int64_t gate_rt_sigprocmask(const uint32_t a[6]) {
  if (a[2] != 0) {
    uint32_t sz = a[3] <= 128u ? a[3] : 128u;
    void *oldset = sz != 0 ? rvvm_guest_ptr(a[2], sz) : NULL;
    if (sz != 0 && oldset == NULL)
      return -EFAULT;
    if (oldset != NULL)
      rvvm_memzero(oldset, sz);
  }
  return 0;
}

static int64_t gate_rt_sigaction(const uint32_t a[6]) {
  if (a[2] != 0) {
    void *oldact = rvvm_guest_ptr(a[2], 20);
    if (oldact == NULL)
      return -EFAULT;
    rvvm_memzero(oldact, 20);
  }
  return 0;
}

static int64_t gate_xfer_read(const uint32_t a[6]) {
  char path[RVVM_PATH_MAX];
  if (rvvm_guest_path(a[0], path, sizeof(path)) != 0)
    return -EINVAL;
  return rvvm_host_read_into_guest(path, a[1], a[2]);
}

static int64_t gate_xfer_write(const uint32_t a[6]) {
  char path[RVVM_PATH_MAX];
  if (rvvm_guest_path(a[0], path, sizeof(path)) != 0)
    return -EINVAL;
  return rvvm_host_write_from_guest(path, a[1], a[2]);
}

static int64_t gate_xfer_upload(const uint32_t a[6]) {
  return rvvm_host_upload_from_guest(a[0], a[1], a[2]);
}

static int64_t gate_xfer_sha256(const uint32_t a[6]) {
  return rvvm_host_sha256_to_guest(a[0], a[1], a[2], a[3]);
}

static int64_t gate_xfer_relay(const uint32_t a[6]) {
  char token[RVVM_PATH_MAX];
  if (rvvm_guest_path(a[0], token, sizeof(token)) != 0)
    return -EINVAL;
  int host_fd = rv_guest_fd_take((int)a[1]);
  if (host_fd < 0)
    return -EBADF;
  int64_t rc = rvvm_host_relay_from_guest(token, host_fd, a[2]);
  if (rc == -RVVM_ENOSYS)
    (void)c2_linux_close(host_fd);
  return rc;
}

static int64_t gate_xfer_list(const uint32_t a[6]) {
  char path[RVVM_PATH_MAX];
  if (rvvm_guest_path(a[0], path, sizeof(path)) != 0)
    return -EINVAL;
  return rvvm_host_list_to_guest(path, a[1], a[2]);
}

/* ---- Declarative syscall table ------------------------------------------- */

typedef enum {
  A_NONE = 0,
  A_RAW,        /* zero-extended uint32_t */
  A_I32,        /* sign-extended int32_t */
  A_FD,         /* guest fd -> host fd (-EBADF) */
  A_DIRFD,      /* AT_FDCWD or guest fd -> host dirfd (-EBADF) */
  A_PATH,       /* guest NUL string -> local path buffer (-EINVAL) */
  A_BUF_NEXT,   /* guest ptr (a[i], len=a[i+1]), NULL if len==0 (-EFAULT) */
  A_SOCKADDR,   /* guest sockaddr (a[i], len=a[i+1] <= RV_SOCKADDR_MAX) */
  A_FIXED,      /* guest ptr (a[i], len=desc->fixed_size) (-EFAULT) */
  A_OPEN_FLAGS, /* RV32 O_* -> host O_* | O_CLOEXEC */
} rv_arg_kind;

typedef enum {
  R_RAW = 0,
  R_NEW_FD,
  R_ZERO,
} rv_ret_kind;

typedef int64_t (*rv_sys_fn)(const uint32_t a[6]);

typedef struct {
  uint32_t rv_nr;
  long host_nr;
  uint8_t args[6];
  uint16_t fixed_size;
  uint8_t ret_kind;
  rv_sys_fn fn;
#ifdef RV_TRACE
  const char *name;
#endif
} rv_sys_desc;

#ifdef RV_TRACE
#define RV_NM(s) .name = (s),
#else
#define RV_NM(s)
#endif

#define SYSC(rv, host, nm, ...)                                                \
  { .rv_nr = (rv), .host_nr = (host), .args = {__VA_ARGS__}, RV_NM(nm) }
#define SYSC_FD(rv, host, nm, ...)                                             \
  {                                                                            \
    .rv_nr = (rv), .host_nr = (host), .args = {__VA_ARGS__},                   \
    .ret_kind = R_NEW_FD, RV_NM(nm)                                            \
  }
#define SYSC_FIX(rv, host, nm, sz, ...)                                        \
  {                                                                            \
    .rv_nr = (rv), .host_nr = (host), .args = {__VA_ARGS__},                   \
    .fixed_size = (sz), RV_NM(nm)                                              \
  }
#define SYSC_ZERO(rv, nm)                                                      \
  { .rv_nr = (rv), .ret_kind = R_ZERO, RV_NM(nm) }
#define SYSC_FN(rv, nm, f)                                                     \
  { .rv_nr = (rv), .fn = (f), RV_NM(nm) }

static const rv_sys_desc rv_sys_table[] = {
    /* Extended attributes */
    SYSC(RV_SYS_SETXATTR, __NR_setxattr, "setxattr", A_PATH, A_PATH, A_BUF_NEXT,
         A_RAW, A_I32),
    SYSC(RV_SYS_LSETXATTR, __NR_lsetxattr, "lsetxattr", A_PATH, A_PATH,
         A_BUF_NEXT, A_RAW, A_I32),
    SYSC(RV_SYS_FSETXATTR, __NR_fsetxattr, "fsetxattr", A_FD, A_PATH,
         A_BUF_NEXT, A_RAW, A_I32),
    SYSC(RV_SYS_GETXATTR, __NR_getxattr, "getxattr", A_PATH, A_PATH, A_BUF_NEXT,
         A_RAW),
    SYSC(RV_SYS_LGETXATTR, __NR_lgetxattr, "lgetxattr", A_PATH, A_PATH,
         A_BUF_NEXT, A_RAW),
    SYSC(RV_SYS_FGETXATTR, __NR_fgetxattr, "fgetxattr", A_FD, A_PATH,
         A_BUF_NEXT, A_RAW),
    SYSC(RV_SYS_LISTXATTR, __NR_listxattr, "listxattr", A_PATH, A_BUF_NEXT,
         A_RAW),
    SYSC(RV_SYS_LLISTXATTR, __NR_llistxattr, "llistxattr", A_PATH, A_BUF_NEXT,
         A_RAW),
    SYSC(RV_SYS_FLISTXATTR, __NR_flistxattr, "flistxattr", A_FD, A_BUF_NEXT,
         A_RAW),
    SYSC(RV_SYS_REMOVEXATTR, __NR_removexattr, "removexattr", A_PATH, A_PATH),
    SYSC(RV_SYS_LREMOVEXATTR, __NR_lremovexattr, "lremovexattr", A_PATH,
         A_PATH),
    SYSC(RV_SYS_FREMOVEXATTR, __NR_fremovexattr, "fremovexattr", A_FD, A_PATH),

    /* Filesystem, FDs, pipes, polling, eventing */
    SYSC(RV_SYS_GETCWD, __NR_getcwd, "getcwd", A_BUF_NEXT, A_RAW),
    SYSC_FN(RV_SYS_EVENTFD2, "eventfd2", gate_eventfd2),
    SYSC_FN(RV_SYS_EPOLL_CREATE1, "epoll_create1", gate_epoll_create1),
    SYSC_FN(RV_SYS_EPOLL_CTL, "epoll_ctl", gate_epoll_ctl),
    SYSC_FN(RV_SYS_EPOLL_PWAIT, "epoll_pwait", gate_epoll_pwait),
    SYSC_FN(RV_SYS_DUP, "dup", gate_dup),
    SYSC_FN(RV_SYS_DUP3, "dup3", gate_dup3),
    SYSC_FN(RV_SYS_FCNTL, "fcntl", gate_fcntl),
    SYSC_FN(RV_SYS_INOTIFY_INIT1, "inotify_init1", gate_inotify_init1),
    SYSC(RV_SYS_INOTIFY_ADD_WATCH, __NR_inotify_add_watch, "inotify_add_watch",
         A_FD, A_PATH, A_RAW),
    SYSC(RV_SYS_INOTIFY_RM_WATCH, __NR_inotify_rm_watch, "inotify_rm_watch",
         A_FD, A_I32),
    SYSC_FN(RV_SYS_IOCTL, "ioctl", gate_ioctl),
    SYSC(RV_SYS_MKNODAT, __NR_mknodat, "mknodat", A_DIRFD, A_PATH, A_RAW,
         A_RAW),
    SYSC(RV_SYS_MKDIRAT, __NR_mkdirat, "mkdirat", A_DIRFD, A_PATH, A_RAW),
    SYSC(RV_SYS_UNLINKAT, __NR_unlinkat, "unlinkat", A_DIRFD, A_PATH, A_I32),
    SYSC(RV_SYS_SYMLINKAT, __NR_symlinkat, "symlinkat", A_PATH, A_DIRFD,
         A_PATH),
    SYSC(RV_SYS_LINKAT, __NR_linkat, "linkat", A_DIRFD, A_PATH, A_DIRFD, A_PATH,
         A_I32),
    SYSC_FN(RV_SYS_STATFS64, "statfs64", gate_statfs64),
    SYSC_FN(RV_SYS_FSTATFS64, "fstatfs64", gate_fstatfs64),
    SYSC_FN(RV_SYS_TRUNCATE64, "truncate64", gate_truncate64),
    SYSC_FN(RV_SYS_FTRUNCATE64, "ftruncate64", gate_ftruncate64),
    SYSC(RV_SYS_FACCESSAT, __NR_faccessat, "faccessat", A_DIRFD, A_PATH, A_I32),
    SYSC(RV_SYS_CHDIR, __NR_chdir, "chdir", A_PATH),
    SYSC(RV_SYS_FCHDIR, __NR_fchdir, "fchdir", A_FD),
    SYSC(RV_SYS_FCHMOD, __NR_fchmod, "fchmod", A_FD, A_RAW),
    SYSC(RV_SYS_FCHMODAT, __NR_fchmodat, "fchmodat", A_DIRFD, A_PATH, A_RAW,
         A_I32),
    SYSC(RV_SYS_FCHOWNAT, __NR_fchownat, "fchownat", A_DIRFD, A_PATH, A_RAW,
         A_RAW, A_I32),
    SYSC(RV_SYS_FCHOWN, HOST_NR_FCHOWN, "fchown", A_FD, A_RAW, A_RAW),
    SYSC_FD(RV_SYS_OPENAT, __NR_openat, "openat", A_DIRFD, A_PATH, A_OPEN_FLAGS,
            A_RAW),
    SYSC_FN(RV_SYS_CLOSE, "close", gate_close),
    SYSC_FN(RV_SYS_PIPE2, "pipe2", gate_pipe2),
    SYSC(RV_SYS_GETDENTS64, __NR_getdents64, "getdents64", A_FD, A_BUF_NEXT,
         A_RAW),
    SYSC_FN(RV_SYS_LLSEEK, "_llseek", gate_llseek),
    SYSC(RV_SYS_READ, __NR_read, "read", A_FD, A_BUF_NEXT, A_RAW),
    SYSC_FN(RV_SYS_WRITE, "write", gate_write),
    SYSC_FN(RV_SYS_READV, "readv", gate_readv),
    SYSC_FN(RV_SYS_WRITEV, "writev", gate_writev),
    SYSC_FN(RV_SYS_PREAD64, "pread64", gate_pread64),
    SYSC_FN(RV_SYS_PWRITE64, "pwrite64", gate_pwrite64),
    SYSC_FN(RV_SYS_PREADV, "preadv", gate_preadv),
    SYSC_FN(RV_SYS_PWRITEV, "pwritev", gate_pwritev),
    SYSC_FN(RV_SYS_SENDFILE64, "sendfile64", gate_sendfile64),
    SYSC_FN(RV_SYS_PPOLL, "ppoll", gate_ppoll),
    SYSC_FN(RV_SYS_SPLICE, "splice", gate_splice),
    SYSC(RV_SYS_TEE, __NR_tee, "tee", A_FD, A_FD, A_RAW, A_RAW),
    SYSC(RV_SYS_READLINKAT, __NR_readlinkat, "readlinkat", A_DIRFD, A_PATH,
         A_BUF_NEXT, A_RAW),
    SYSC(RV_SYS_SYNC, __NR_sync, "sync"),
    SYSC(RV_SYS_FSYNC, __NR_fsync, "fsync", A_FD),
    SYSC(RV_SYS_FDATASYNC, __NR_fdatasync, "fdatasync", A_FD),
    SYSC_FN(RV_SYS_TIMERFD_CREATE, "timerfd_create", gate_timerfd_create),
    SYSC_FN(RV_SYS_CAPGET, "capget", gate_capget),

    /* Process, runtime, signals, identity */
    SYSC_FN(RV_SYS_EXIT, "exit", gate_exit),
    SYSC_FN(RV_SYS_EXIT_GROUP, "exit_group", gate_exit),
    SYSC(RV_SYS_SET_TID_ADDRESS, __NR_getpid, "set_tid_address"),
    SYSC_ZERO(RV_SYS_SET_ROBUST_LIST, "set_robust_list"),
    SYSC_FN(RV_SYS_NANOSLEEP, "nanosleep", gate_nanosleep),
    SYSC_FN(RV_SYS_SCHED_GETAFFINITY, "sched_getaffinity",
            gate_sched_getaffinity),
    SYSC(RV_SYS_SCHED_YIELD, __NR_sched_yield, "sched_yield"),
    SYSC_FN(RV_SYS_RT_SIGACTION, "rt_sigaction", gate_rt_sigaction),
    SYSC_FN(RV_SYS_RT_SIGPROCMASK, "rt_sigprocmask", gate_rt_sigprocmask),
    SYSC(RV_SYS_GETPGID, __NR_getpgid, "getpgid", A_I32),
    SYSC(RV_SYS_GETSID, __NR_getsid, "getsid", A_I32),
    SYSC_FN(RV_SYS_GETGROUPS, "getgroups", gate_getgroups),
    SYSC_FIX(RV_SYS_UNAME, __NR_uname, "uname", sizeof(struct utsname),
             A_FIXED),
    SYSC(RV_SYS_UMASK, __NR_umask, "umask", A_RAW),
    SYSC(RV_SYS_GETPID, __NR_getpid, "getpid"),
    SYSC(RV_SYS_GETPPID, __NR_getppid, "getppid"),
    SYSC(RV_SYS_GETUID, HOST_NR_GETUID, "getuid"),
    SYSC(RV_SYS_GETEUID, HOST_NR_GETEUID, "geteuid"),
    SYSC(RV_SYS_GETGID, HOST_NR_GETGID, "getgid"),
    SYSC(RV_SYS_GETEGID, HOST_NR_GETEGID, "getegid"),
    SYSC(RV_SYS_GETTID, __NR_gettid, "gettid"),
    SYSC_FN(RV_SYS_SYSINFO, "sysinfo", gate_sysinfo),

    /* Memory & networking */
    SYSC_FN(RV_SYS_MMAP2_ALT, "mmap2", gate_mmap),
    SYSC_FN(RV_SYS_SOCKET, "socket", gate_socket),
    SYSC_FN(RV_SYS_SOCKETPAIR, "socketpair", gate_socketpair),
    SYSC(RV_SYS_BIND, __NR_bind, "bind", A_FD, A_SOCKADDR, A_RAW),
    SYSC(RV_SYS_LISTEN, __NR_listen, "listen", A_FD, A_I32),
    SYSC_FN(RV_SYS_ACCEPT, "accept", gate_accept),
    SYSC(RV_SYS_CONNECT, __NR_connect, "connect", A_FD, A_SOCKADDR, A_RAW),
    SYSC_FN(RV_SYS_GETSOCKNAME, "getsockname", gate_getsockname),
    SYSC_FN(RV_SYS_GETPEERNAME, "getpeername", gate_getpeername),
    SYSC_FN(RV_SYS_SENDTO, "sendto", gate_sendto),
    SYSC_FN(RV_SYS_RECVFROM, "recvfrom", gate_recvfrom),
    SYSC_FN(RV_SYS_SETSOCKOPT, "setsockopt", gate_setsockopt),
    SYSC_FN(RV_SYS_GETSOCKOPT, "getsockopt", gate_getsockopt),
    SYSC(RV_SYS_SHUTDOWN, __NR_shutdown, "shutdown", A_FD, A_I32),
    SYSC_FN(RV_SYS_SENDMSG, "sendmsg", gate_sendmsg),
    SYSC_FN(RV_SYS_RECVMSG, "recvmsg", gate_recvmsg),
    SYSC_FN(RV_SYS_BRK, "brk", gate_brk),
    SYSC_FN(RV_SYS_MUNMAP, "munmap", gate_munmap),
    SYSC_FN(RV_SYS_MREMAP, "mremap", gate_mremap),
    SYSC_FN(RV_SYS_MMAP2, "mmap", gate_mmap),
    SYSC_ZERO(RV_SYS_FADVISE64_64, "fadvise64_64"),
    SYSC_ZERO(RV_SYS_MPROTECT, "mprotect"),
    SYSC(RV_SYS_MSYNC, __NR_msync, "msync", A_BUF_NEXT, A_RAW, A_I32),
    SYSC_ZERO(RV_SYS_MADVISE, "madvise"),
    SYSC_FN(RV_SYS_PERF_EVENT_OPEN, "perf_event_open", rv_gate_perf_event_open),
    SYSC_FN(RV_SYS_ACCEPT4, "accept4", gate_accept4),
    SYSC_ZERO(RV_SYS_RISCV_FLUSH_ICACHE, "riscv_flush_icache"),
    SYSC_ZERO(RV_SYS_PRLIMIT64, "prlimit64"),
    SYSC(RV_SYS_SYNCFS, __NR_syncfs, "syncfs", A_FD),
    SYSC_FN(RV_SYS_SENDMMSG, "sendmmsg", gate_sendmmsg),
    SYSC(RV_SYS_RENAMEAT2, __NR_renameat2, "renameat2", A_DIRFD, A_PATH,
         A_DIRFD, A_PATH, A_RAW),
    SYSC_FN(RV_SYS_GETRANDOM, "getrandom", gate_getrandom),
    SYSC_FN(RV_SYS_BPF, "bpf", rv_gate_bpf),
    SYSC_ZERO(RV_SYS_MEMBARRIER, "membarrier"),
    SYSC_FN(RV_SYS_COPY_FILE_RANGE, "copy_file_range", gate_copy_file_range),
    SYSC_FN(RV_SYS_PREADV2, "preadv2", gate_preadv2),
    SYSC_FN(RV_SYS_PWRITEV2, "pwritev2", gate_pwritev2),
    SYSC_FIX(RV_SYS_STATX, C2_NR_STATX, "statx", 256, A_DIRFD, A_PATH, A_I32,
             A_RAW, A_FIXED),
    SYSC_ZERO(RV_SYS_RSEQ, "rseq"),

    /* Time64 & modern *at2 / epoll_pwait2 */
    SYSC_FN(RV_SYS_CLOCK_GETTIME64, "clock_gettime64", gate_clock_gettime64),
    SYSC_FN(RV_SYS_CLOCK_GETRES_TIME64, "clock_getres_time64",
            gate_clock_getres64),
    SYSC_FN(RV_SYS_CLOCK_NANOSLEEP_TIME64, "clock_nanosleep_time64",
            gate_clock_nanosleep64),
    SYSC_FN(RV_SYS_TIMERFD_GETTIME64, "timerfd_gettime64",
            gate_timerfd_gettime64),
    SYSC_FN(RV_SYS_TIMERFD_SETTIME64, "timerfd_settime64",
            gate_timerfd_settime64),
    SYSC_FN(RV_SYS_UTIMENSAT_TIME64, "utimensat_time64", gate_utimensat64),
    SYSC_FN(RV_SYS_PSELECT6_TIME64, "pselect6_time64", gate_pselect6),
    SYSC_FN(RV_SYS_PPOLL_TIME64, "ppoll_time64", gate_ppoll64),
    SYSC_FN(RV_SYS_RECVMMSG_TIME64, "recvmmsg_time64", gate_recvmmsg),
    SYSC_FN(RV_SYS_FUTEX_TIME64, "futex_time64", gate_futex64),
    SYSC(RV_SYS_FACCESSAT2, HOST_NR_FACCESSAT2, "faccessat2", A_DIRFD, A_PATH,
         A_I32, A_I32),
    SYSC_FN(RV_SYS_EPOLL_PWAIT2, "epoll_pwait2", gate_epoll_pwait2),
    SYSC(RV_SYS_FCHMODAT2, HOST_NR_FCHMODAT2, "fchmodat2", A_DIRFD, A_PATH,
         A_RAW, A_I32),

    /* Private host bridge */
    SYSC_FN(RV_SYS_XFER_READ, "ReadFile", gate_xfer_read),
    SYSC_FN(RV_SYS_XFER_WRITE, "WriteFile", gate_xfer_write),
    SYSC_FN(RV_SYS_XFER_UPLOAD, "UploadFile", gate_xfer_upload),
    SYSC_FN(RV_SYS_XFER_SHA256, "Sha256Hex", gate_xfer_sha256),
    SYSC_FN(RV_SYS_XFER_RELAY, "RelaySocket", gate_xfer_relay),
    SYSC_FN(RV_SYS_XFER_LIST, "HostListDir", gate_xfer_list),
};

static const rv_sys_desc *rv_sys_find(uint32_t nr) {
  size_t lo = 0;
  size_t hi = sizeof(rv_sys_table) / sizeof(rv_sys_table[0]);
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2;
    if (rv_sys_table[mid].rv_nr == nr)
      return &rv_sys_table[mid];
    if (rv_sys_table[mid].rv_nr < nr)
      lo = mid + 1;
    else
      hi = mid;
  }
  return NULL;
}

static int64_t rv_dispatch_desc(const rv_sys_desc *d, const uint32_t a[6]) {
  if (d->fn != NULL)
    return d->fn(a);
  if (d->ret_kind == R_ZERO)
    return 0;
  if (d->host_nr < 0)
    return -ENOSYS;

  char paths[2][RVVM_PATH_MAX];
  int path_idx = 0;
  long h[6] = {0, 0, 0, 0, 0, 0};

  for (int i = 0; i < 6; i++) {
    switch (d->args[i]) {
    case A_NONE:
      break;
    case A_RAW:
      h[i] = (long)(uintptr_t)a[i];
      break;
    case A_I32:
      h[i] = (long)(int32_t)a[i];
      break;
    case A_FD: {
      int fd = rv_guest_fd_host_of((int)a[i]);
      if (fd < 0)
        return -EBADF;
      h[i] = fd;
      break;
    }
    case A_DIRFD: {
      int dfd = rv_guest_dirfd(a[i]);
      if (dfd == -1)
        return -EBADF;
      h[i] = dfd;
      break;
    }
    case A_PATH:
      if (path_idx >= 2 ||
          rvvm_guest_path(a[i], paths[path_idx], sizeof(paths[0])) != 0)
        return -EINVAL;
      h[i] = (long)(uintptr_t)paths[path_idx++];
      break;
    case A_BUF_NEXT: {
      uint32_t len = (i + 1 < 6) ? a[i + 1] : 0;
      if (len == 0) {
        h[i] = 0;
      } else {
        void *p = rvvm_guest_ptr(a[i], len);
        if (p == NULL)
          return -EFAULT;
        h[i] = (long)(uintptr_t)p;
      }
      break;
    }
    case A_SOCKADDR: {
      uint32_t len = (i + 1 < 6) ? a[i + 1] : 0;
      if (len > RV_SOCKADDR_MAX)
        return -EINVAL;
      if (len == 0) {
        h[i] = 0;
      } else {
        void *p = rvvm_guest_ptr(a[i], len);
        if (p == NULL)
          return -EFAULT;
        h[i] = (long)(uintptr_t)p;
      }
      break;
    }
    case A_FIXED: {
      void *p = rvvm_guest_ptr(a[i], d->fixed_size);
      if (p == NULL)
        return -EFAULT;
      h[i] = (long)(uintptr_t)p;
      break;
    }
    case A_OPEN_FLAGS:
      h[i] = rv_open_flags_to_host(a[i]) | O_CLOEXEC;
      break;
    default:
      return -ENOSYS;
    }
  }

  long r = c2_linux_syscall6(d->host_nr, h[0], h[1], h[2], h[3], h[4], h[5]);
  if (d->ret_kind == R_NEW_FD && !c2_linux_is_err(r)) {
    int gfd = rv_guest_fd_alloc((int)r);
    if (gfd < 0) {
      (void)c2_linux_close((int)r);
      return -EMFILE;
    }
    return gfd;
  }
  return r;
}

int64_t rvvm_platform_syscall(uint32_t nr, uint32_t a0, uint32_t a1,
                              uint32_t a2, uint32_t a3, uint32_t a4,
                              uint32_t a5) {
  const rv_sys_desc *d = rv_sys_find(nr);
  if (d == NULL)
    return -ENOSYS;
  const uint32_t args[6] = {a0, a1, a2, a3, a4, a5};
  return rv_dispatch_desc(d, args);
}

#ifdef RV_TRACE
const char *rvvm_platform_syscall_name(uint32_t nr) {
  const rv_sys_desc *d = rv_sys_find(nr);
  return d != NULL ? d->name : NULL;
}
#endif

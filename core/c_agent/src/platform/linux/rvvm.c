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

int rv_guest_fd_valid(int guest_fd) {
  return rv_guest_fd_slot(guest_fd) >= 0;
}

void rv_guest_fd_replace(int guest_fd, int host_fd) {
  int slot = rv_guest_fd_slot(guest_fd);
  if (slot < 0)
    return;
  if (rv_fds[slot].used && rv_fds[slot].host_fd >= 0)
    (void)c2_linux_close(rv_fds[slot].host_fd);
  rvvm_memzero(&rv_fds[slot], sizeof(rv_fds[slot]));
  rv_fds[slot].used = 1;
  rv_fds[slot].host_fd = host_fd;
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

int rv_guest_dirfd(uint32_t raw) {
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

int rv_open_flags_to_host(uint32_t gflags) {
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

int rv_open_flags_from_host(int hflags) {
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

int gate_ts_read(uint32_t addr, int time64, int64_t *sec, int64_t *nsec) {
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

int gate_ts_to_host(uint32_t addr, int time64, int allow_utime_special,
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

int gate_ts64_write(uint32_t addr, const struct c2_linux_timespec *ts) {
  if (rvvm_guest_ptr(addr, 16) == NULL)
    return -EFAULT;
  rvvm_guest_wr64(addr, (uint64_t)(int64_t)ts->tv_sec);
  rvvm_guest_wr64(addr + 8u, (uint64_t)(int64_t)ts->tv_nsec);
  return 0;
}

void gate_flock_from_guest(const uint8_t *g, struct flock *fl) {
  rvvm_memzero(fl, sizeof(*fl));
  fl->l_type = (short)(uint16_t)(g[0] | ((uint16_t)g[1] << 8));
  fl->l_whence = (short)(uint16_t)(g[2] | ((uint16_t)g[3] << 8));
  fl->l_start = (off_t)rvvm_le64(g + 8);
  fl->l_len = (off_t)rvvm_le64(g + 16);
  fl->l_pid = (pid_t)(int32_t)rvvm_le32(g + 24);
}

void gate_flock_to_guest(uint8_t *g, const struct flock *fl) {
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

int64_t gate_fdpair_finish(uint32_t gaddr, int host_fds[2]) {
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

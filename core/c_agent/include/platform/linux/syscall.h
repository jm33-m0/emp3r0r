#ifndef C2_PLATFORM_LINUX_SYSCALL_H
#define C2_PLATFORM_LINUX_SYSCALL_H

/*
 * Direct kernel entry for the hosted Linux backend.
 *
 * The hosted agent otherwise calls libc, whose wrappers are the natural place
 * for LD_PRELOAD, GOT patching, and syscall-interposition hooks. These inline
 * wrappers enter the kernel through the architecture's syscall instruction
 * with the kernel UAPI numbers, so the platform code does not depend on libc
 * for sensitive primitives. No libc state (errno, TLS) is touched: a wrapper
 * returns the raw kernel result, negative errno in [-4095, -1].
 */

#include <asm/unistd.h>
#include <stddef.h>
#include <stdint.h>

/* statx() is newer than the glibc headers some build targets carry. The syscall
 * number and the 256-byte kernel ABI structure are stable across kernels that
 * implement it; older kernels return -ENOSYS and callers fall back. */
#ifndef __NR_statx
#if defined(__x86_64__)
#define C2_NR_STATX 332
#elif defined(__i386__)
#define C2_NR_STATX 383
#elif defined(__arm__)
#define C2_NR_STATX 397
#elif defined(__aarch64__) || (defined(__riscv) && (__riscv_xlen == 64))
#define C2_NR_STATX 291
#else
#define C2_NR_STATX -1
#endif
#else
#define C2_NR_STATX __NR_statx
#endif

#define C2_STATX_BASIC_STATS 0x000007ffu

struct c2_linux_statx_timestamp {
  int64_t tv_sec;
  uint32_t tv_nsec;
  int32_t reserved;
};

struct c2_linux_statx {
  uint32_t stx_mask;
  uint32_t stx_blksize;
  uint64_t stx_attributes;
  uint32_t stx_nlink;
  uint32_t stx_uid;
  uint32_t stx_gid;
  uint16_t stx_mode;
  uint16_t spare0;
  uint64_t stx_ino;
  uint64_t stx_size;
  uint64_t stx_blocks;
  uint64_t stx_attributes_mask;
  struct c2_linux_statx_timestamp stx_atime;
  struct c2_linux_statx_timestamp stx_btime;
  struct c2_linux_statx_timestamp stx_ctime;
  struct c2_linux_statx_timestamp stx_mtime;
  uint32_t stx_rdev_major;
  uint32_t stx_rdev_minor;
  uint32_t stx_dev_major;
  uint32_t stx_dev_minor;
  uint64_t stx_mnt_id;
  uint32_t stx_dio_mem_align;
  uint32_t stx_dio_offset_align;
  uint8_t tail[256 - 0xa0];
};

#ifdef __cplusplus
extern "C" {
#endif

/* A timespec with native word fields matches the legacy clock_gettime() and
 * nanosleep() syscall ABI on both 32-bit and 64-bit Linux for current epochs. */
struct c2_linux_timespec {
  long tv_sec;
  long tv_nsec;
};

static inline __attribute__((always_inline)) long
c2_linux_syscall6(long n, long a1, long a2, long a3, long a4, long a5,
                  long a6) {
#if defined(__x86_64__)
  long ret;
  register long r10 __asm__("r10") = a4;
  register long r8 __asm__("r8") = a5;
  register long r9 __asm__("r9") = a6;
  __asm__ __volatile__("syscall"
                       : "=a"(ret)
                       : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8),
                         "r"(r9)
                       : "rcx", "r11", "memory");
  return ret;
#elif defined(__aarch64__)
  register long x8 __asm__("x8") = n;
  register long x0 __asm__("x0") = a1;
  register long x1 __asm__("x1") = a2;
  register long x2 __asm__("x2") = a3;
  register long x3 __asm__("x3") = a4;
  register long x4 __asm__("x4") = a5;
  register long x5 __asm__("x5") = a6;
  __asm__ __volatile__("svc #0"
                       : "+r"(x0)
                       : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
                       : "memory");
  return x0;
#elif defined(__riscv) && (__riscv_xlen == 64)
  register long a7 __asm__("a7") = n;
  register long a0 __asm__("a0") = a1;
  register long a1r __asm__("a1") = a2;
  register long a2r __asm__("a2") = a3;
  register long a3r __asm__("a3") = a4;
  register long a4r __asm__("a4") = a5;
  register long a5r __asm__("a5") = a6;
  __asm__ __volatile__("ecall"
                       : "+r"(a0)
                       : "r"(a1r), "r"(a2r), "r"(a3r), "r"(a4r), "r"(a5r),
                         "r"(a7)
                       : "memory");
  return a0;
#elif defined(__arm__)
  register long r7 __asm__("r7") = n;
  register long r0 __asm__("r0") = a1;
  register long r1 __asm__("r1") = a2;
  register long r2 __asm__("r2") = a3;
  register long r3 __asm__("r3") = a4;
  register long r4 __asm__("r4") = a5;
  register long r5 __asm__("r5") = a6;
  __asm__ __volatile__("svc #0"
                       : "+r"(r0)
                       : "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5), "r"(r7)
                       : "memory");
  return r0;
#elif defined(__i386__)
  long args[6] = {a1, a2, a3, a4, a5, a6};
  const long *ap = args;
  long ret = n;
  /* Save %ebx (PIC register) and %ebp (frame pointer) around int $0x80 and
   * load %ecx last so this works with both -fPIC and frame pointers. */
  __asm__ __volatile__("pushl %%ebx\n\t"
                       "pushl %%ebp\n\t"
                       "movl 0(%%ecx), %%ebx\n\t"
                       "movl 8(%%ecx), %%edx\n\t"
                       "movl 12(%%ecx), %%esi\n\t"
                       "movl 16(%%ecx), %%edi\n\t"
                       "movl 20(%%ecx), %%ebp\n\t"
                       "movl 4(%%ecx), %%ecx\n\t"
                       "int $0x80\n\t"
                       "popl %%ebp\n\t"
                       "popl %%ebx"
                       : "+a"(ret), "+c"(ap)
                       :
                       : "edx", "esi", "edi", "memory");
  return ret;
#else
#error "unsupported Linux architecture in syscall.h"
#endif
}

#define C2_LX0(n) c2_linux_syscall6((long)(n), 0, 0, 0, 0, 0, 0)
#define C2_LX1(n, a1) c2_linux_syscall6((long)(n), (long)(a1), 0, 0, 0, 0, 0)
#define C2_LX2(n, a1, a2)                                                      \
  c2_linux_syscall6((long)(n), (long)(a1), (long)(a2), 0, 0, 0, 0)
#define C2_LX3(n, a1, a2, a3)                                                  \
  c2_linux_syscall6((long)(n), (long)(a1), (long)(a2), (long)(a3), 0, 0, 0)
#define C2_LX4(n, a1, a2, a3, a4)                                              \
  c2_linux_syscall6((long)(n), (long)(a1), (long)(a2), (long)(a3), (long)(a4), \
                    0, 0)
#define C2_LX5(n, a1, a2, a3, a4, a5)                                          \
  c2_linux_syscall6((long)(n), (long)(a1), (long)(a2), (long)(a3), (long)(a4), \
                    (long)(a5), 0)
#define C2_LX6(n, a1, a2, a3, a4, a5, a6)                                      \
  c2_linux_syscall6((long)(n), (long)(a1), (long)(a2), (long)(a3), (long)(a4), \
                    (long)(a5), (long)(a6))

static inline int c2_linux_is_err(long rc) {
  return rc < 0 && rc >= -4095;
}

static inline long c2_linux_read(int fd, void *buf, size_t len) {
  return C2_LX3(__NR_read, fd, buf, len);
}

static inline long c2_linux_write(int fd, const void *buf, size_t len) {
  return C2_LX3(__NR_write, fd, buf, len);
}

static inline long c2_linux_close(int fd) {
  return C2_LX1(__NR_close, fd);
}

static inline long c2_linux_openat(int dirfd, const char *path, int flags,
                                   int mode) {
  return C2_LX4(__NR_openat, dirfd, path, flags, mode);
}

static inline long c2_linux_pread64(int fd, void *buf, size_t len,
                                    uint64_t off) {
#if defined(__arm__)
  /* ARM EABI aligns the 64-bit loff_t argument to the (r4, r5) register pair. */
  return C2_LX6(__NR_pread64, fd, buf, len, 0, (uint32_t)off,
                (uint32_t)(off >> 32));
#elif defined(__i386__)
  return C2_LX5(__NR_pread64, fd, buf, len, (uint32_t)off,
                (uint32_t)(off >> 32));
#else
  return C2_LX4(__NR_pread64, fd, buf, len, (long)off);
#endif
}

static inline __attribute__((always_inline)) long
c2_linux_mprotect(void *addr, size_t len, int prot) {
  return C2_LX3(__NR_mprotect, addr, len, prot);
}

static inline long c2_linux_madvise(void *addr, size_t len, int advice) {
  return C2_LX3(__NR_madvise, addr, len, advice);
}

static inline long c2_linux_getpid(void) {
  return C2_LX0(__NR_getpid);
}
static inline long c2_linux_getppid(void) {
  return C2_LX0(__NR_getppid);
}
static inline long c2_linux_getuid(void) {
  return C2_LX0(__NR_getuid);
}
static inline long c2_linux_geteuid(void) {
  return C2_LX0(__NR_geteuid);
}

static inline long c2_linux_poll(void *fds, unsigned long nfds,
                                 long timeout_ms) {
#ifdef __NR_poll
  return C2_LX3(__NR_poll, fds, nfds, timeout_ms);
#elif defined(__NR_ppoll)
  struct c2_linux_timespec ts;
  struct c2_linux_timespec *pts = NULL;
  if (timeout_ms >= 0) {
    ts.tv_sec = (long)(timeout_ms / 1000);
    ts.tv_nsec = (long)(timeout_ms % 1000) * 1000000L;
    pts = &ts;
  }
  return C2_LX5(__NR_ppoll, fds, nfds, pts, 0, 0);
#else
  (void)fds;
  (void)nfds;
  (void)timeout_ms;
  return -38;
#endif
}

static inline long c2_linux_socket(int domain, int type, int protocol) {
  return C2_LX3(__NR_socket, domain, type, protocol);
}

static inline long c2_linux_connect(int fd, const void *addr,
                                    unsigned int len) {
  return C2_LX3(__NR_connect, fd, addr, len);
}

static inline long c2_linux_sendto(int fd, const void *buf, size_t len,
                                   int flags, const void *addr,
                                   unsigned int addrlen) {
  return C2_LX6(__NR_sendto, fd, buf, len, flags, addr, addrlen);
}

static inline long c2_linux_recvfrom(int fd, void *buf, size_t len, int flags,
                                     void *addr, unsigned int *addrlen) {
  return C2_LX6(__NR_recvfrom, fd, buf, len, flags, addr, addrlen);
}

static inline long c2_linux_setsockopt(int fd, int level, int opt,
                                       const void *val, unsigned int len) {
  return C2_LX5(__NR_setsockopt, fd, level, opt, val, len);
}

static inline long c2_linux_getsockopt(int fd, int level, int opt, void *val,
                                       unsigned int *len) {
  return C2_LX5(__NR_getsockopt, fd, level, opt, val, len);
}

static inline long c2_linux_shutdown(int fd, int how) {
  return C2_LX2(__NR_shutdown, fd, how);
}

static inline long c2_linux_bind(int fd, const void *addr, unsigned int len) {
  return C2_LX3(__NR_bind, fd, addr, len);
}

static inline long c2_linux_fcntl(int fd, int cmd, long arg) {
  return C2_LX3(__NR_fcntl, fd, cmd, arg);
}

static inline long c2_linux_uname(void *buf) {
  return C2_LX1(__NR_uname, buf);
}

static inline long c2_linux_getrandom(void *buf, size_t len,
                                      unsigned int flags) {
  return C2_LX3(__NR_getrandom, buf, len, flags);
}

static inline long c2_linux_chdir(const char *path) {
  return C2_LX1(__NR_chdir, path);
}

static inline long c2_linux_getcwd(char *buf, size_t len) {
  return C2_LX2(__NR_getcwd, buf, len);
}

static inline long c2_linux_mkdirat(int dirfd, const char *path, int mode) {
  return C2_LX3(__NR_mkdirat, dirfd, path, mode);
}

static inline long c2_linux_statx(int dirfd, const char *path, int flags,
                                  unsigned int mask, void *buf) {
#if C2_NR_STATX < 0
  (void)dirfd;
  (void)path;
  (void)flags;
  (void)mask;
  (void)buf;
  return -38; /* -ENOSYS */
#else
  return C2_LX5(C2_NR_STATX, dirfd, path, flags, mask, buf);
#endif
}

static inline long c2_linux_capget(void *hdr, void *data) {
  return C2_LX2(__NR_capget, hdr, data);
}

static inline long c2_linux_getdents64(int fd, void *buf, size_t len) {
  return C2_LX3(__NR_getdents64, fd, buf, len);
}

static inline long c2_linux_mmap(void *addr, size_t len, int prot, int flags,
                                 int fd, uint64_t off) {
#if defined(__i386__) || defined(__arm__)
  /* 32-bit kernels take the page offset through mmap2. */
  if ((off & 4095u) != 0 || (off >> 12) > UINT32_MAX)
    return -22; /* -EINVAL */
  return C2_LX6(__NR_mmap2, addr, len, prot, flags, fd,
                (unsigned long)(off >> 12));
#else
  return C2_LX6(__NR_mmap, addr, len, prot, flags, fd, (long)off);
#endif
}

static inline long c2_linux_munmap(void *addr, size_t len) {
  return C2_LX2(__NR_munmap, addr, len);
}

static inline __attribute__((always_inline)) long
c2_linux_nanosleep(const struct c2_linux_timespec *req,
                   struct c2_linux_timespec *rem) {
  return C2_LX2(__NR_nanosleep, req, rem);
}

static inline long c2_linux_clock_gettime(int clk,
                                          struct c2_linux_timespec *ts) {
  return C2_LX2(__NR_clock_gettime, clk, ts);
}

#ifdef __cplusplus
}
#endif

#endif /* C2_PLATFORM_LINUX_SYSCALL_H */

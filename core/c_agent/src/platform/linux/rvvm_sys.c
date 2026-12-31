/*
 * rvvm_sys.c — Linux RVVM time/sleep, statfs/sysinfo, scheduler/groups/caps,
 * futex/signal, and host transfer bridge syscall handlers.
 */

#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64

#include "rvvm_linux.h"

#include <errno.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/statfs.h>
#include <sys/sysinfo.h>
#include <unistd.h>

_Static_assert(sizeof(gid_t) == 4, "unexpected host gid_t layout");

/* ---- Time, sleep, utimensat, copy/splice/sendfile ------------------------ */

int64_t gate_clock_gettime64(const uint32_t a[6]) {
  if (rvvm_guest_ptr(a[1], 16) == NULL)
    return -EFAULT;
  struct c2_linux_timespec ts;
  long r = c2_linux_clock_gettime((int)a[0], &ts);
  if (c2_linux_is_err(r))
    return r;
  return gate_ts64_write(a[1], &ts);
}

int64_t gate_clock_getres64(const uint32_t a[6]) {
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

int64_t gate_clock_nanosleep64(const uint32_t a[6]) {
  return gate_sleep_common((int)a[0], (int)a[1], a[2], a[3], 1);
}

int64_t gate_nanosleep(const uint32_t a[6]) {
  return gate_sleep_common(0 /* CLOCK_REALTIME */, 0, a[0], a[1], 0);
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

int64_t gate_statfs64(const uint32_t a[6]) {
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

int64_t gate_fstatfs64(const uint32_t a[6]) {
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

int64_t gate_sysinfo(const uint32_t a[6]) {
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

int64_t gate_sched_getaffinity(const uint32_t a[6]) {
  pid_t pid = (pid_t)a[0];
  if (pid != 0 && (uint32_t)pid != (uint32_t)c2_linux_getpid())
    return -EINVAL;
  void *mask = rvvm_guest_ptr(a[2], a[1]);
  if (mask == NULL)
    return -EFAULT;
  return C2_LX3(__NR_sched_getaffinity, pid, a[1], mask);
}

int64_t gate_getgroups(const uint32_t a[6]) {
  if (a[0] > RV_MAX_GROUPS)
    return -EINVAL;
  void *dst = a[0] != 0 ? rvvm_guest_ptr(a[1], a[0] * 4u) : NULL;
  if (a[0] != 0 && dst == NULL)
    return -EFAULT;
  return C2_LX2(HOST_NR_GETGROUPS, (int)a[0], dst);
}

int64_t gate_getrandom(const uint32_t a[6]) {
  if (a[1] == 0)
    return 0;
  void *dst = rvvm_guest_ptr(a[0], a[1]);
  if (dst == NULL)
    return -EFAULT;
  return rvvm_platform_random(dst, a[1]) != 0 ? -EIO : (int64_t)a[1];
}

int64_t gate_capget(const uint32_t a[6]) {
  void *hdr = rvvm_guest_ptr(a[0], 8);
  if (hdr == NULL)
    return -EFAULT;
  void *data = a[1] != 0 ? rvvm_guest_ptr(a[1], 24) : NULL;
  if (a[1] != 0 && data == NULL)
    return -EFAULT;
  return c2_linux_capget(hdr, data);
}

int64_t gate_futex64(const uint32_t a[6]) {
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

int64_t gate_rt_sigprocmask(const uint32_t a[6]) {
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

int64_t gate_rt_sigaction(const uint32_t a[6]) {
  if (a[2] != 0) {
    void *oldact = rvvm_guest_ptr(a[2], 20);
    if (oldact == NULL)
      return -EFAULT;
    rvvm_memzero(oldact, 20);
  }
  return 0;
}

int64_t gate_xfer_read(const uint32_t a[6]) {
  char path[RVVM_PATH_MAX];
  if (rvvm_guest_path(a[0], path, sizeof(path)) != 0)
    return -EINVAL;
  return rvvm_host_read_into_guest(path, a[1], a[2]);
}

int64_t gate_xfer_write(const uint32_t a[6]) {
  char path[RVVM_PATH_MAX];
  if (rvvm_guest_path(a[0], path, sizeof(path)) != 0)
    return -EINVAL;
  return rvvm_host_write_from_guest(path, a[1], a[2]);
}

int64_t gate_xfer_upload(const uint32_t a[6]) {
  return rvvm_host_upload_from_guest(a[0], a[1], a[2]);
}

int64_t gate_xfer_sha256(const uint32_t a[6]) {
  return rvvm_host_sha256_to_guest(a[0], a[1], a[2], a[3]);
}

int64_t gate_xfer_relay(const uint32_t a[6]) {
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

int64_t gate_xfer_list(const uint32_t a[6]) {
  char path[RVVM_PATH_MAX];
  if (rvvm_guest_path(a[0], path, sizeof(path)) != 0)
    return -EINVAL;
  return rvvm_host_list_to_guest(path, a[1], a[2]);
}

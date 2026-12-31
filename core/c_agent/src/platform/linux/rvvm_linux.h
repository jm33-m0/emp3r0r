#ifndef C2_PLATFORM_LINUX_RVVM_LINUX_H
#define C2_PLATFORM_LINUX_RVVM_LINUX_H

/*
 * rvvm_linux.h — internal interface shared across the Linux RVVM syscall gate
 * translation units (rvvm.c, rvvm_io.c, rvvm_net.c, rvvm_sys.c, rvvm_bpf.c).
 */

#include "platform/linux/syscall.h"
#include "rvvm_internal.h"

#include <fcntl.h>
#include <stdint.h>

/* Guest file descriptors live in a private table starting at 1024 so a guest
 * can never address or close the agent's own descriptors. */
#define RV_GUEST_FD_BASE 1024
#define RV_GUEST_FD_SLOTS 256

/* Bounds and ABI constants shared across Linux syscall handlers. */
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

/* Host 32-bit vs 64-bit syscall numbers for UID/GID/groups/chown/fcntl. */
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

int rv_guest_fd_alloc(int host_fd);
int rv_guest_fd_alloc_from(int host_fd, int min_guest_fd);
int rv_guest_fd_host_of(int guest_fd);
int rv_guest_fd_take(int guest_fd);
int rv_guest_fd_valid(int guest_fd);
void rv_guest_fd_replace(int guest_fd, int host_fd);
int rv_guest_dirfd(uint32_t raw);

/* Per-slot BPF map metadata so map element lookups/updates/batches can
 * strictly bounds-check guest key and value pointers. */
void rv_guest_fd_set_bpf_map(int guest_fd, uint32_t map_type, uint32_t key_size,
                             uint32_t value_size);
int rv_guest_fd_get_bpf_map(int guest_fd, uint32_t *map_type,
                            uint32_t *key_size, uint32_t *value_size);

/* Shared translation helpers implemented in rvvm.c. */
int rv_open_flags_to_host(uint32_t gflags);
int rv_open_flags_from_host(int hflags);
int gate_ts_read(uint32_t addr, int time64, int64_t *sec, int64_t *nsec);
int gate_ts_to_host(uint32_t addr, int time64, int allow_utime_special,
                    struct c2_linux_timespec *ts);
int gate_ts64_write(uint32_t addr, const struct c2_linux_timespec *ts);
void gate_flock_from_guest(const uint8_t *g, struct flock *fl);
void gate_flock_to_guest(uint8_t *g, const struct flock *fl);
int64_t gate_fdpair_finish(uint32_t gaddr, int host_fds[2]);

/* Implemented in rvvm_io.c. */
int64_t gate_exit(const uint32_t a[6]);
int64_t gate_brk(const uint32_t a[6]);
int64_t gate_mmap(const uint32_t a[6]);
int64_t gate_munmap(const uint32_t a[6]);
int64_t gate_mremap(const uint32_t a[6]);
int64_t gate_close(const uint32_t a[6]);
int64_t gate_write(const uint32_t a[6]);
int64_t gate_readv(const uint32_t a[6]);
int64_t gate_writev(const uint32_t a[6]);
int64_t gate_preadv(const uint32_t a[6]);
int64_t gate_pwritev(const uint32_t a[6]);
int64_t gate_preadv2(const uint32_t a[6]);
int64_t gate_pwritev2(const uint32_t a[6]);
int64_t gate_llseek(const uint32_t a[6]);
int64_t gate_pread64(const uint32_t a[6]);
int64_t gate_pwrite64(const uint32_t a[6]);
int64_t gate_truncate64(const uint32_t a[6]);
int64_t gate_ftruncate64(const uint32_t a[6]);
int64_t gate_dup(const uint32_t a[6]);
int64_t gate_dup3(const uint32_t a[6]);
int64_t gate_pipe2(const uint32_t a[6]);
int64_t gate_fcntl(const uint32_t a[6]);
int64_t gate_ioctl(const uint32_t a[6]);
int64_t gate_utimensat64(const uint32_t a[6]);
int64_t gate_copy_file_range(const uint32_t a[6]);
int64_t gate_splice(const uint32_t a[6]);
int64_t gate_sendfile64(const uint32_t a[6]);

/* Implemented in rvvm_net.c. */
int64_t gate_socket(const uint32_t a[6]);
int64_t gate_socketpair(const uint32_t a[6]);
int64_t gate_accept(const uint32_t a[6]);
int64_t gate_accept4(const uint32_t a[6]);
int64_t gate_getsockname(const uint32_t a[6]);
int64_t gate_getpeername(const uint32_t a[6]);
int64_t gate_sendto(const uint32_t a[6]);
int64_t gate_recvfrom(const uint32_t a[6]);
int64_t gate_setsockopt(const uint32_t a[6]);
int64_t gate_getsockopt(const uint32_t a[6]);
int64_t gate_sendmsg(const uint32_t a[6]);
int64_t gate_recvmsg(const uint32_t a[6]);
int64_t gate_sendmmsg(const uint32_t a[6]);
int64_t gate_recvmmsg(const uint32_t a[6]);
int64_t gate_ppoll(const uint32_t a[6]);
int64_t gate_ppoll64(const uint32_t a[6]);
int64_t gate_pselect6(const uint32_t a[6]);
int64_t gate_epoll_create1(const uint32_t a[6]);
int64_t gate_epoll_ctl(const uint32_t a[6]);
int64_t gate_epoll_pwait(const uint32_t a[6]);
int64_t gate_epoll_pwait2(const uint32_t a[6]);
int64_t gate_eventfd2(const uint32_t a[6]);
int64_t gate_timerfd_create(const uint32_t a[6]);
int64_t gate_timerfd_gettime64(const uint32_t a[6]);
int64_t gate_timerfd_settime64(const uint32_t a[6]);
int64_t gate_inotify_init1(const uint32_t a[6]);

/* Implemented in rvvm_sys.c. */
int64_t gate_clock_gettime64(const uint32_t a[6]);
int64_t gate_clock_getres64(const uint32_t a[6]);
int64_t gate_clock_nanosleep64(const uint32_t a[6]);
int64_t gate_nanosleep(const uint32_t a[6]);
int64_t gate_statfs64(const uint32_t a[6]);
int64_t gate_fstatfs64(const uint32_t a[6]);
int64_t gate_sysinfo(const uint32_t a[6]);
int64_t gate_sched_getaffinity(const uint32_t a[6]);
int64_t gate_getgroups(const uint32_t a[6]);
int64_t gate_getrandom(const uint32_t a[6]);
int64_t gate_capget(const uint32_t a[6]);
int64_t gate_futex64(const uint32_t a[6]);
int64_t gate_rt_sigprocmask(const uint32_t a[6]);
int64_t gate_rt_sigaction(const uint32_t a[6]);
int64_t gate_xfer_read(const uint32_t a[6]);
int64_t gate_xfer_write(const uint32_t a[6]);
int64_t gate_xfer_upload(const uint32_t a[6]);
int64_t gate_xfer_sha256(const uint32_t a[6]);
int64_t gate_xfer_relay(const uint32_t a[6]);
int64_t gate_xfer_list(const uint32_t a[6]);

/* Implemented in rvvm_bpf.c. */
int64_t rv_gate_bpf(const uint32_t a[6]);
int64_t rv_gate_perf_event_open(const uint32_t a[6]);
int64_t rv_gate_perf_ioctl(int host_fd, uint32_t req, uint32_t arg);

#endif /* C2_PLATFORM_LINUX_RVVM_LINUX_H */

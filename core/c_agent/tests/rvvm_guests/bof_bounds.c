/* Test BOF: pointer bounds checking, CLOEXEC hygiene, mremap, runtime/signal/
 * futex syscalls, and bpf(2)/perf_event_open(2) gate validation. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/futex.h>
#include <linux/perf_event.h>
#include <netinet/in.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#define BAD_ADDR ((void *)(uintptr_t)0xdeadbeefu)

int go(char *args, int len) {
  (void)args;
  (void)len;

  /* A cpu_set outside guest RAM must fail before the host sees it. */
  cpu_set_t set;
  if (sched_getaffinity(0, sizeof set, BAD_ADDR) != -1 || errno != EFAULT)
    return 1;
  cpu_set_t *volatile no_set = NULL;
  if (sched_getaffinity(0, sizeof set, no_set) != -1 || errno != EFAULT)
    return 11;
  if (sched_getaffinity(0, sizeof set, &set) != 0)
    return 2;
  /* The guest may only ask about itself. */
  pid_t other = getpid() == 1 ? 2 : 1;
  if (sched_getaffinity(other, sizeof set, &set) != -1 || errno != EINVAL)
    return 3;

  /* Descriptors opened for the guest must not survive exec. */
  int fd = open("/dev/null", O_RDONLY);
  if (fd < 0)
    return 4;
  if (fcntl(fd, F_GETFD) != FD_CLOEXEC)
    return 5;
  close(fd);

  /* recvmsg must reject an untranslatable address instead of handing the host
   * a null buffer with a non-zero length. */
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  if (s < 0)
    return 6;
  if (fcntl(s, F_GETFD) != FD_CLOEXEC)
    return 7;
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
    return 8;

  char byte;
  struct iovec iov;
  iov.iov_base = &byte;
  iov.iov_len = sizeof byte;
  struct msghdr msg;
  memset(&msg, 0, sizeof msg);
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_name = BAD_ADDR;
  msg.msg_namelen = sizeof(struct sockaddr_in);
  if (recvmsg(s, &msg, 0) != -1 || errno != EFAULT)
    return 9;
  msg.msg_name = NULL;
  msg.msg_namelen = 0;
  msg.msg_control = BAD_ADDR;
  msg.msg_controllen = 16;
  if (recvmsg(s, &msg, 0) != -1 || errno != EFAULT)
    return 10;
  close(s);

  /* mremap grow and shrink. */
  uint8_t *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (p == MAP_FAILED)
    return 12;
  p[0] = 0x5a;
  p[4095] = 0xa5;
  uint8_t *p2 = mremap(p, 4096, 8192, MREMAP_MAYMOVE);
  if (p2 == MAP_FAILED || p2[0] != 0x5a || p2[4095] != 0xa5)
    return 13;
  p2[8191] = 0x3c;
  uint8_t *p3 = mremap(p2, 8192, 4096, 0);
  if (p3 != p2 || p3[0] != 0x5a)
    return 14;
  if (munmap(p3, 4096) != 0)
    return 15;

  /* sysinfo, clock_getres, gettid, rt_sigprocmask, futex_time64. */
  struct sysinfo si;
  memset(&si, 0, sizeof si);
  if (sysinfo(&si) != 0 || si.totalram == 0 || si.mem_unit == 0)
    return 16;

  struct timespec res;
  if (clock_getres(CLOCK_MONOTONIC, &res) != 0)
    return 17;
  if (syscall(SYS_gettid) <= 0)
    return 18;

  sigset_t oldset;
  memset(&oldset, 0xff, sizeof oldset);
  if (sigprocmask(SIG_SETMASK, NULL, &oldset) != 0)
    return 19;

  uint32_t fut = 1;
  if (syscall(SYS_futex_time64, &fut, FUTEX_WAKE | FUTEX_PRIVATE_FLAG, 1, 0, 0,
              0) != 0)
    return 20;
  errno = 0;
  if (syscall(SYS_futex_time64, &fut, FUTEX_WAIT | FUTEX_PRIVATE_FLAG, 2, 0, 0,
              0) != -1 ||
      errno != EAGAIN)
    return 21;
  errno = 0;
  if (syscall(SYS_futex_time64, BAD_ADDR, FUTEX_WAIT | FUTEX_PRIVATE_FLAG, 0, 0,
              0, 0) != -1 ||
      errno != EFAULT)
    return 22;

  /* bpf(2) bounds checking and map creation/round-trip when permitted. */
  errno = 0;
  if (syscall(SYS_bpf, BPF_MAP_CREATE, BAD_ADDR, 64) != -1 || errno != EFAULT)
    return 23;
  union bpf_attr ba;
  memset(&ba, 0, sizeof ba);
  errno = 0;
  if (syscall(SYS_bpf, BPF_MAP_CREATE, &ba, 0) != -1 || errno != EINVAL)
    return 24;
  errno = 0;
  if (syscall(SYS_bpf, 9999, &ba, sizeof ba) != -1 || errno != EINVAL)
    return 25;
  ba.map_fd = 3; /* unowned FD */
  errno = 0;
  if (syscall(SYS_bpf, BPF_MAP_LOOKUP_ELEM, &ba, sizeof ba) != -1 ||
      errno != EBADF)
    return 26;

  memset(&ba, 0, sizeof ba);
  ba.map_type = BPF_MAP_TYPE_ARRAY;
  ba.key_size = 4;
  ba.value_size = 4;
  ba.max_entries = 4;
  errno = 0;
  long mfd = syscall(SYS_bpf, BPF_MAP_CREATE, &ba, sizeof ba);
  if (mfd >= 0) {
    if (mfd < 1024)
      return 27;
    uint32_t k = 1, v = 0x12345678u, outv = 0;
    memset(&ba, 0, sizeof ba);
    ba.map_fd = (uint32_t)mfd;
    ba.key = (uintptr_t)&k;
    ba.value = (uintptr_t)&v;
    if (syscall(SYS_bpf, BPF_MAP_UPDATE_ELEM, &ba, sizeof ba) != 0)
      return 28;
    ba.value = (uintptr_t)&outv;
    if (syscall(SYS_bpf, BPF_MAP_LOOKUP_ELEM, &ba, sizeof ba) != 0 ||
        outv != 0x12345678u)
      return 29;
    /* Bad value pointer must be rejected by the gate with EFAULT. */
    ba.value = (uintptr_t)BAD_ADDR;
    errno = 0;
    if (syscall(SYS_bpf, BPF_MAP_LOOKUP_ELEM, &ba, sizeof ba) != -1 ||
        errno != EFAULT)
      return 30;
    struct bpf_map_info minfo;
    memset(&minfo, 0, sizeof minfo);
    memset(&ba, 0, sizeof ba);
    ba.info.bpf_fd = (uint32_t)mfd;
    ba.info.info_len = sizeof minfo;
    ba.info.info = (uintptr_t)&minfo;
    if (syscall(SYS_bpf, BPF_OBJ_GET_INFO_BY_FD, &ba, sizeof ba) != 0 ||
        minfo.type != BPF_MAP_TYPE_ARRAY || minfo.max_entries != 4)
      return 31;
    close((int)mfd);
  } else if (errno != EPERM && errno != EACCES && errno != ENOSYS) {
    return 32;
  }

  /* perf_event_open(2) bounds checking and software dummy event. */
  errno = 0;
  if (syscall(SYS_perf_event_open, BAD_ADDR, 0, -1, -1, 0) != -1 ||
      errno != EFAULT)
    return 33;
  struct perf_event_attr pa;
  memset(&pa, 0, sizeof pa);
  pa.size = 16; /* below PERF_ATTR_SIZE_VER0 */
  errno = 0;
  if (syscall(SYS_perf_event_open, &pa, 0, -1, -1, 0) != -1 || errno != EINVAL)
    return 34;
  pa.type = PERF_TYPE_SOFTWARE;
  pa.size = sizeof pa;
  pa.config = PERF_COUNT_SW_DUMMY;
  pa.disabled = 1;
  errno = 0;
  if (syscall(SYS_perf_event_open, &pa, 0, -1, 3, 0) != -1 || errno != EBADF)
    return 35;
  errno = 0;
  long pfd = syscall(SYS_perf_event_open, &pa, 0, -1, -1, 0);
  if (pfd >= 0) {
    if (pfd < 1024)
      return 36;
    uint64_t id = 0;
    if (ioctl((int)pfd, PERF_EVENT_IOC_ID, &id) != 0 ||
        ioctl((int)pfd, PERF_EVENT_IOC_ENABLE, 0) != 0 ||
        ioctl((int)pfd, PERF_EVENT_IOC_DISABLE, 0) != 0)
      return 37;
    close((int)pfd);
  } else if (errno != EPERM && errno != EACCES && errno != ENOSYS) {
    return 38;
  }

  return 0;
}

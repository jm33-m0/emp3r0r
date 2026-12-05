/*
 * platform.c — Linux implementation of the c2_platform contract.
 *
 * The dependency resolver is split out: dynload.c resolves libc's dl* entry
 * points from /proc/self/maps, elfload.c maps an ELF image in memory, and this
 * file exposes both through the backend-neutral c2_lib / c2_module API.
 */

#define _GNU_SOURCE

#include "platform.h"

#include "obf.h"
#include "platform/linux/dynload.h"
#include "platform/linux/elfload.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <pwd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

/* getrandom(2) predates the glibc headers this tree builds against. The
 * numbers are stable kernel ABI; ENOSYS falls back to /dev/urandom. */
#if !defined(SYS_getrandom)
#if defined(__x86_64__)
#define C2_SYS_GETRANDOM 318
#elif defined(__aarch64__) || defined(__riscv)
#define C2_SYS_GETRANDOM 278
#elif defined(__i386__)
#define C2_SYS_GETRANDOM 355
#elif defined(__arm__)
#define C2_SYS_GETRANDOM 384
#else
#define C2_SYS_GETRANDOM -1
#endif
#else
#define C2_SYS_GETRANDOM SYS_getrandom
#endif

const char *c2_platform_goos(void) {
  return "linux";
}

const char *c2_platform_goarch(void) {
#if defined(__x86_64__)
  return "amd64";
#elif defined(__i386__)
  return "386";
#elif defined(__aarch64__)
  return "arm64";
#elif defined(__arm__)
  return "arm";
#elif defined(__riscv) && (__riscv_xlen == 64)
  return "riscv64";
#else
  return "unknown";
#endif
}

const char *c2_platform_module_ext(void) {
  return "so";
}

size_t c2_platform_bof_dependency(char *out, size_t cap) {
  /* "coffloader_linux", XORed with C2_OBF_KEY. */
  static const uint8_t name[] = {0x39, 0x35, 0x3c, 0x3c, 0x36, 0x35,
                                 0x3b, 0x3e, 0x3f, 0x28, 0x05, 0x36,
                                 0x33, 0x34, 0x2f, 0x22};
  return c2_obf_decode(name, sizeof(name), out, cap);
}

int c2_platform_username(char *out, size_t cap) {
  if (out == NULL || cap == 0)
    return -1;
  struct passwd pw;
  struct passwd *found = NULL;
  char buf[1024];
  if (getpwuid_r(getuid(), &pw, buf, sizeof(buf), &found) != 0 ||
      found == NULL || found->pw_name == NULL) {
    out[0] = '\0';
    return -1;
  }
  snprintf(out, cap, "%s", found->pw_name);
  return 0;
}

void c2_platform_process_facts(c2_process_facts *out) {
  if (out == NULL)
    return;
  memset(out, 0, sizeof(*out));
  out->has_pid = 1;
  out->pid = (int64_t)getpid();
  out->has_ppid = 1;
  out->ppid = (int64_t)getppid();

  int fd = open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
  if (fd >= 0) {
    ssize_t n = read(fd, out->cmdline, sizeof(out->cmdline) - 1);
    close(fd);
    if (n > 0) {
      out->cmdline[n] = '\0';
      /* /proc/self/cmdline separates arguments with NUL. Flatten it so the
       * command line is one printable string, like util.ProcCmdline. */
      for (ssize_t i = 0; i + 1 < n; i++)
        if (out->cmdline[i] == '\0')
          out->cmdline[i] = ' ';
      size_t len = strlen(out->cmdline);
      while (len > 0 && out->cmdline[len - 1] == ' ')
        out->cmdline[--len] = '\0';
    }
  }
  if (out->cmdline[0] == '\0') {
    /* cmdline can be empty when the kernel exposes no argument vector (for
     * example a process that rewrote its own argv). comm is always present. */
    int cfd = open("/proc/self/comm", O_RDONLY | O_CLOEXEC);
    if (cfd >= 0) {
      ssize_t n = read(cfd, out->cmdline, sizeof(out->cmdline) - 1);
      close(cfd);
      if (n > 0) {
        out->cmdline[n] = '\0';
        size_t len = strlen(out->cmdline);
        while (len > 0 &&
               (out->cmdline[len - 1] == '\n' || out->cmdline[len - 1] == '\r'))
          out->cmdline[--len] = '\0';
      }
    }
  }
}

int c2_platform_primary_ip(char *out, size_t cap) {
  if (out == NULL || cap == 0)
    return -1;
  struct ifaddrs *ifs = NULL;
  if (getifaddrs(&ifs) != 0)
    return -1;
  int rc = -1;
  for (struct ifaddrs *ifa = ifs; ifa != NULL; ifa = ifa->ifa_next) {
    if (ifa->ifa_addr == NULL || ifa->ifa_addr->sa_family != AF_INET)
      continue;
    if (!(ifa->ifa_flags & IFF_UP) || (ifa->ifa_flags & IFF_LOOPBACK))
      continue;
    const struct sockaddr_in *sin = (const struct sockaddr_in *)ifa->ifa_addr;
    if (inet_ntop(AF_INET, &sin->sin_addr, out, (socklen_t)cap) != NULL) {
      rc = 0;
      break;
    }
  }
  freeifaddrs(ifs);
  return rc;
}

int c2_platform_kernel(char *out, size_t cap) {
  if (out == NULL || cap == 0)
    return -1;
  struct utsname u;
  if (uname(&u) != 0)
    return -1;
  snprintf(out, cap, "%s", u.release);
  return 0;
}

int c2_platform_os_version(char *out, size_t cap) {
  if (out == NULL || cap == 0)
    return -1;
  FILE *f = fopen("/etc/os-release", "r");
  if (f != NULL) {
    char line[512];
    while (fgets(line, sizeof(line), f) != NULL) {
      if (strncmp(line, "PRETTY_NAME=", 12) != 0)
        continue;
      char *value = line + 12;
      size_t len = strlen(value);
      while (len > 0 && (value[len - 1] == '\n' || value[len - 1] == '\r'))
        value[--len] = '\0';
      if (len >= 2 && value[0] == '"' && value[len - 1] == '"') {
        value++;
        len -= 2;
      }
      if (len >= cap)
        len = cap - 1;
      memcpy(out, value, len);
      out[len] = '\0';
      fclose(f);
      return 0;
    }
    fclose(f);
  }

  struct utsname u;
  if (uname(&u) != 0)
    return -1;
  snprintf(out, cap, "%s %s", u.sysname, u.release);
  return 0;
}

int c2_platform_is_elevated(void) {
  return geteuid() == 0;
}

void c2_platform_sleep_ms(uint32_t ms) {
  struct timespec ts = {(time_t)(ms / 1000u), (long)(ms % 1000u) * 1000000L};
  while (nanosleep(&ts, &ts) != 0 && errno == EINTR)
    ;
}

uint64_t c2_platform_monotonic_ms(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
    return 0;
  return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static int random_urandom(uint8_t *buf, size_t len) {
  int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
  if (fd < 0)
    return -1;
  size_t off = 0;
  while (off < len) {
    ssize_t n = read(fd, buf + off, len - off);
    if (n < 0) {
      if (errno == EINTR)
        continue;
      close(fd);
      return -1;
    }
    if (n == 0)
      break;
    off += (size_t)n;
  }
  close(fd);
  return off == len ? 0 : -1;
}

int c2_platform_random(uint8_t *buf, size_t len) {
  if (buf == NULL && len != 0)
    return -1;
  if (len == 0)
    return 0;
#if C2_SYS_GETRANDOM >= 0
  size_t off = 0;
  while (off < len) {
    long n = syscall(C2_SYS_GETRANDOM, buf + off, len - off, 0);
    if (n > 0) {
      off += (size_t)n;
      continue;
    }
    if (n < 0 && errno == EINTR)
      continue;
    if (n < 0 && errno == ENOSYS)
      break;
    return -1;
  }
  if (off == len)
    return 0;
  return random_urandom(buf + off, len - off);
#else
  return random_urandom(buf, len);
#endif
}

/* ------------------------------------------------------------------------- */
/* Filesystem                                                                */
/* ------------------------------------------------------------------------- */

c2_status c2_fs_stat_path(const char *path, c2_fs_stat *out) {
  if (path == NULL || out == NULL)
    return C2_ERR_ARG;
  struct stat sb;
  if (stat(path, &sb) != 0)
    return C2_ERR_IO;
  memset(out, 0, sizeof(*out));
  out->size = (uint64_t)sb.st_size;
  out->mtime = (int64_t)sb.st_mtime;
  out->mode = (uint32_t)sb.st_mode;
  out->is_dir = S_ISDIR(sb.st_mode);
  out->is_regular = S_ISREG(sb.st_mode);
  out->is_symlink = S_ISLNK(sb.st_mode);
  return C2_OK;
}

c2_status c2_fs_list_dir(const char *path, c2_dir_cb cb, void *ctx) {
  if (path == NULL || cb == NULL)
    return C2_ERR_ARG;
  DIR *d = opendir(path);
  if (d == NULL)
    return C2_ERR_IO;
  c2_status st = C2_OK;
  struct dirent *e;
  while ((e = readdir(d)) != NULL) {
    if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
      continue;
    char full[C2_PATH_MAX];
    int n = snprintf(full, sizeof(full), "%s/%s", path, e->d_name);
    if (n < 0 || (size_t)n >= sizeof(full))
      continue;
    c2_fs_stat sb;
    if (c2_fs_stat_path(full, &sb) != C2_OK)
      continue;
    if (cb(ctx, e->d_name, &sb) != 0)
      break;
  }
  closedir(d);
  return st;
}

c2_status c2_fs_cwd(char *out, size_t cap) {
  if (out == NULL || cap == 0)
    return C2_ERR_ARG;
  if (getcwd(out, cap) == NULL)
    return C2_ERR_IO;
  return C2_OK;
}

c2_status c2_fs_chdir(const char *path) {
  if (path == NULL || path[0] == '\0' || chdir(path) != 0)
    return C2_ERR_IO;
  return C2_OK;
}

c2_status c2_fs_mkdir_p(const char *path) {
  if (path == NULL || path[0] == '\0')
    return C2_ERR_ARG;
  char tmp[C2_PATH_MAX];
  size_t len = strlen(path);
  if (len >= sizeof(tmp))
    return C2_ERR_ARG;
  memcpy(tmp, path, len + 1);

  for (char *p = tmp + 1; *p != '\0'; p++) {
    if (*p != '/')
      continue;
    *p = '\0';
    if (mkdir(tmp, 0700) != 0 && errno != EEXIST)
      return C2_ERR_IO;
    *p = '/';
  }
  size_t tail = strlen(tmp);
  if (tail > 1 && tmp[tail - 1] == '/')
    tmp[tail - 1] = '\0';
  if (mkdir(tmp, 0700) != 0 && errno != EEXIST)
    return C2_ERR_IO;
  return C2_OK;
}

c2_status c2_fs_format_time(int64_t mtime, char *out, size_t cap) {
  if (out == NULL || cap == 0)
    return C2_ERR_ARG;
  time_t t = (time_t)mtime;
  struct tm tm;
  if (localtime_r(&t, &tm) == NULL ||
      strftime(out, cap, "%Y-%m-%d %H:%M:%S", &tm) == 0) {
    snprintf(out, cap, "N/A");
    return C2_ERR_IO;
  }
  return C2_OK;
}

void c2_platform_wipe_rodata(void *ptr, size_t len) {
  if (ptr == NULL || len == 0)
    return;
  long page = sysconf(_SC_PAGESIZE);
  if (page <= 0)
    return;
  uintptr_t addr = (uintptr_t)ptr;
  uintptr_t start = addr & ~((uintptr_t)page - 1);
  uintptr_t end = (addr + len + (uintptr_t)page - 1) & ~((uintptr_t)page - 1);
  if (mprotect((void *)start, (size_t)(end - start), PROT_READ | PROT_WRITE) !=
      0)
    return;
  memset(ptr, 0, len);
  (void)mprotect((void *)start, (size_t)(end - start), PROT_READ);
}

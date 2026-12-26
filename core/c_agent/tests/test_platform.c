/*
 * test_platform.c — real-data tests for the platform contract.
 *
 * The Linux backend is exercised against the real filesystem, the real libc
 * dependency resolver and a real ET_DYN fixture. Nothing is mocked: the test
 * creates files, maps a shared object and calls its exports.
 */

#define _GNU_SOURCE

#include "platform.h"
#include "test.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef PLATFORM_FIXTURE_PATH
#define PLATFORM_FIXTURE_PATH "build/platform_fixture.so"
#endif

static unsigned char *read_all(const char *path, size_t *len) {
  FILE *f = fopen(path, "rb");
  if (f == NULL)
    return NULL;
  if (fseek(f, 0, SEEK_END) != 0) {
    fclose(f);
    return NULL;
  }
  long n = ftell(f);
  if (n < 0 || fseek(f, 0, SEEK_SET) != 0) {
    fclose(f);
    return NULL;
  }
  unsigned char *p = (unsigned char *)malloc((size_t)n ? (size_t)n : 1);
  if (p == NULL) {
    fclose(f);
    return NULL;
  }
  if (n > 0 && fread(p, 1, (size_t)n, f) != (size_t)n) {
    free(p);
    fclose(f);
    return NULL;
  }
  fclose(f);
  *len = (size_t)n;
  return p;
}

static int count_entry(void *ctx, const char *name, const c2_fs_stat *st) {
  (void)name;
  (void)st;
  (*(int *)ctx)++;
  return 0;
}

static void test_mode_string(void) {
  char out[11];
  c2_fs_mode_string(C2_S_IFREG | 0644, out);
  CHECK(strcmp(out, "-rw-r--r--") == 0);
  c2_fs_mode_string(C2_S_IFDIR | 0755, out);
  CHECK(strcmp(out, "drwxr-xr-x") == 0);
  c2_fs_mode_string(C2_S_IFLNK | 0777, out);
  CHECK(strcmp(out, "Lrwxrwxrwx") == 0);
  c2_fs_mode_string(C2_S_IFREG | C2_S_ISUID | 0755, out);
  CHECK(strcmp(out, "-rwsr-xr-x") == 0);
  c2_fs_mode_string(C2_S_IFREG | C2_S_ISGID | 0755, out);
  CHECK(strcmp(out, "-rwxr-sr-x") == 0);
  c2_fs_mode_string(C2_S_IFREG | C2_S_ISVTX | 0644, out);
  CHECK(strcmp(out, "-rw-r--r-T") == 0);
}

static void test_filesystem(void) {
  char dir[] = "/tmp/c2_platform_test_XXXXXX";
  CHECK(mkdtemp(dir) != NULL);

  char nested[C2_PATH_MAX], dest[C2_PATH_MAX], file_a[C2_PATH_MAX],
      file_b[C2_PATH_MAX];
  snprintf(nested, sizeof(nested), "%s/a/b", dir);
  snprintf(dest, sizeof(dest), "%s/a/b/file.bin", dir);
  snprintf(file_a, sizeof(file_a), "%s/a/b/one.txt", dir);
  snprintf(file_b, sizeof(file_b), "%s/a/b/two.txt", dir);

  /* Parent creation must create a/b, not the destination itself. */
  CHECK(c2_fs_mkdir_parents(dest) == C2_OK);
  c2_fs_stat st;
  CHECK(c2_fs_stat_path(nested, &st) == C2_OK);
  CHECK(st.is_dir);
  CHECK(!st.is_regular);
  CHECK(c2_fs_stat_path(dest, &st) != C2_OK);
  CHECK(c2_fs_mkdir_parents(dest) == C2_OK); /* idempotent */
  CHECK(c2_fs_mkdir_p(nested) == C2_OK);

  CHECK(c2_fs_mkdir_parents("relative.txt") == C2_OK);
  CHECK(c2_fs_mkdir_parents("/") == C2_OK);

  FILE *f = fopen(dest, "wb");
  CHECK(f != NULL);
  CHECK(fwrite("payload", 1, 7, f) == 7);
  CHECK(fclose(f) == 0);
  CHECK(c2_fs_stat_path(dest, &st) == C2_OK);
  CHECK_EQ_LONG((long)st.size, 7);
  CHECK(st.is_regular);
  CHECK(!st.is_dir);

  f = fopen(file_a, "wb");
  CHECK(f != NULL);
  fclose(f);
  f = fopen(file_b, "wb");
  CHECK(f != NULL);
  fclose(f);

  int entries = 0;
  CHECK(c2_fs_list_dir(nested, count_entry, &entries) == C2_OK);
  CHECK_EQ_LONG((long)entries, 3); /* file.bin, one.txt, two.txt */

  char old_cwd[C2_PATH_MAX];
  CHECK(c2_fs_cwd(old_cwd, sizeof(old_cwd)) == C2_OK);
  CHECK(c2_fs_chdir(nested) == C2_OK);
  char cwd[C2_PATH_MAX];
  CHECK(c2_fs_cwd(cwd, sizeof(cwd)) == C2_OK);
  CHECK(strcmp(cwd, nested) == 0);
  CHECK(c2_fs_chdir(old_cwd) == C2_OK);

  /* stat(2) follows a symlink, so the target type is what the contract
   * reports. */
  char link_path[C2_PATH_MAX];
  snprintf(link_path, sizeof(link_path), "%s/link.txt", nested);
  CHECK(symlink(dest, link_path) == 0);
  CHECK(c2_fs_stat_path(link_path, &st) == C2_OK);
  CHECK(st.is_regular);
  CHECK(!st.is_symlink);
  CHECK_EQ_LONG((long)st.size, 7);

  char date[64];
  CHECK(c2_fs_format_time(0, date, sizeof(date)) == C2_OK);
  CHECK(strcmp(date, "1970-01-01 00:00:00") == 0);

  unlink(link_path);
  unlink(dest);
  unlink(file_a);
  unlink(file_b);
  rmdir(nested);
  char a_dir[C2_PATH_MAX], a_b_dir[C2_PATH_MAX];
  snprintf(a_dir, sizeof(a_dir), "%s/a", dir);
  snprintf(a_b_dir, sizeof(a_b_dir), "%s/a/b", dir);
  rmdir(a_b_dir);
  rmdir(a_dir);
  rmdir(dir);
}

static void test_clock_random_and_wipe(void) {
  uint64_t before = c2_platform_monotonic_ms();
  c2_platform_sleep_ms(20);
  uint64_t after = c2_platform_monotonic_ms();
  CHECK(after >= before);
  CHECK(after - before >= 15);

  uint8_t a[32], b[32];
  CHECK(c2_platform_random(a, sizeof(a)) == 0);
  CHECK(c2_platform_random(b, sizeof(b)) == 0);
  CHECK(memcmp(a, b, sizeof(a)) != 0);

  char user[256];
  CHECK(c2_platform_username(user, sizeof(user)) == 0);
  CHECK(user[0] != '\0');

  char kernel[256];
  CHECK(c2_platform_kernel(kernel, sizeof(kernel)) == 0);
  CHECK(kernel[0] != '\0');
  char os_version[256];
  CHECK(c2_platform_os_version(os_version, sizeof(os_version)) == 0);
  CHECK(os_version[0] != '\0');

  c2_process_facts process;
  c2_platform_process_facts(&process);
  CHECK(process.has_pid);
  CHECK(process.pid == (int64_t)getpid());
  CHECK(process.cmdline[0] != '\0');
  CHECK(c2_platform_is_elevated() == (geteuid() == 0));

  char ip[64];
  int ip_rc = c2_platform_primary_ip(ip, sizeof(ip));
  CHECK(ip_rc == 0 || ip_rc == -1);
  if (ip_rc == 0)
    CHECK(strcmp(ip, "127.0.0.1") != 0);

  CHECK(strcmp(c2_platform_goos(), "linux") == 0);
  CHECK(strcmp(c2_platform_goarch(), "unknown") != 0);
  CHECK(strcmp(c2_platform_module_ext(), "so") == 0);
  char dependency[32];
  CHECK(c2_platform_bof_dependency(dependency, sizeof(dependency)) ==
        strlen("coffloader_linux"));
  CHECK(strcmp(dependency, "coffloader_linux") == 0);

  uint8_t *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  CHECK(page != MAP_FAILED);
  memset(page, 0x41, 4096);
  c2_platform_wipe_rodata(page, 64);
  CHECK(page[0] == 0 && page[63] == 0);
  CHECK(page[64] == 0x41);
  munmap(page, 4096);
}

static void test_lib_and_module(void) {
  size_t image_len = 0;
  unsigned char *image = read_all(PLATFORM_FIXTURE_PATH, &image_len);
  CHECK(image != NULL);
  CHECK(image_len > 64);
  if (image == NULL)
    return;

  char err[160] = {0};
  /* c2_lib uses the same memmod mapper, never dlopen. */
  {
    c2_lib lib = {0};
    CHECK(c2_lib_open(&lib, PLATFORM_FIXTURE_PATH) == 0);
    typedef int (*lib_value_fn)(void);
    lib_value_fn lib_value = (lib_value_fn)c2_lib_sym(&lib, "c2_fixture_value");
    CHECK(lib_value != NULL && lib_value() == 4242);
    c2_lib_close(&lib);
  }

  c2_module *m = c2_module_map(image, image_len, err, sizeof(err));
  CHECK(m != NULL);
  if (m != NULL) {
    typedef int (*value_fn)(void);
    typedef int (*add_fn)(int, int);
    typedef const char *(*name_fn)(void);
    value_fn value = (value_fn)c2_module_sym(m, "c2_fixture_value");
    add_fn add = (add_fn)c2_module_sym(m, "c2_fixture_add");
    name_fn name = (name_fn)c2_module_sym(m, "c2_fixture_name");
    CHECK(value != NULL);
    CHECK(add != NULL);
    CHECK(name != NULL);
    if (value != NULL)
      CHECK_EQ_LONG(value(), 4242);
    if (add != NULL)
      CHECK_EQ_LONG(add(20, 22), 42);
    if (name != NULL)
      CHECK(strcmp(name(), "fixture") == 0);
    CHECK(c2_module_sym(m, "definitely_not_a_symbol") == NULL);

    /* Hiding drops the image metadata and is terminal for lookups, but the
     * already-resolved code still runs. */
    c2_module_hide(m);
    CHECK(c2_module_sym(m, "c2_fixture_value") == NULL);
    if (value != NULL)
      CHECK_EQ_LONG(value(), 4242);
    c2_module_free(m);
  }

  CHECK(c2_module_map(image, 0, err, sizeof(err)) == NULL);
  CHECK(c2_module_map(image, 64, err, sizeof(err)) == NULL);
  CHECK(c2_module_map((const uint8_t *)"not an ELF image", 16, err,
                      sizeof(err)) == NULL);
  free(image);
}

static int udp_responder_start(uint16_t *port) {
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0)
    return -1;
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  if (bind(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
    close(fd);
    return -1;
  }
  socklen_t len = sizeof(addr);
  if (getsockname(fd, (struct sockaddr *)&addr, &len) != 0) {
    close(fd);
    return -1;
  }
  *port = ntohs(addr.sin_port);
  pid_t pid = fork();
  if (pid == 0) {
    alarm(5);
    uint8_t query[128];
    struct sockaddr_in peer;
    socklen_t peer_len = sizeof(peer);
    ssize_t n = recvfrom(fd, query, sizeof(query), 0, (struct sockaddr *)&peer,
                         &peer_len);
    if (n < 12)
      _exit(2);
    uint8_t reply[128];
    memcpy(reply, query, (size_t)n);
    reply[2] = 0x81;
    reply[3] = 0x80;
    ssize_t sent =
        sendto(fd, reply, (size_t)n, 0, (struct sockaddr *)&peer, peer_len);
    close(fd);
    _exit(sent == n ? 0 : 3);
  }
  close(fd);
  return (int)pid;
}

static void test_resolution_roots_and_udp(void) {
  c2_host_addr addr;
  memset(&addr, 0, sizeof(addr));
  CHECK(c2_platform_parse_ip("192.0.2.7", &addr) == 0);
  CHECK(addr.family == C2_HOST_FAMILY_V4 && addr.addr[3] == 7);
  memset(&addr, 0, sizeof(addr));
  CHECK(c2_platform_parse_ip("2001:db8::1", &addr) == 0);
  CHECK(addr.family == C2_HOST_FAMILY_V6 && addr.addr[15] == 1);
  CHECK(c2_platform_parse_ip("not-an-ip", &addr) != 0);

  c2_host_addr addrs[C2_HOST_ADDR_MAX];
  size_t count = 0;
  CHECK(c2_platform_resolve_host("localhost", addrs, C2_HOST_ADDR_MAX,
                                 &count) == 0);
  CHECK(count > 0);
  CHECK(c2_platform_resolve_host("", addrs, C2_HOST_ADDR_MAX, &count) != 0);

  int have_system_roots =
      access("/etc/ssl/certs/ca-certificates.crt", R_OK) == 0 ||
      access("/etc/pki/tls/certs/ca-bundle.crt", R_OK) == 0 ||
      access("/etc/ssl/cert.pem", R_OK) == 0;
  if (have_system_roots) {
    uint8_t *roots = NULL, *copy = NULL;
    size_t roots_len = 0, copy_len = 0;
    CHECK(c2_platform_system_roots_pem(&roots, &roots_len) == 0);
    CHECK(roots != NULL && roots_len > 0);
    CHECK(roots != NULL &&
          memmem(roots, roots_len, "BEGIN CERTIFICATE", 17) != NULL);
    CHECK(c2_platform_system_roots_pem(&copy, &copy_len) == 0);
    CHECK(copy != NULL && copy_len == roots_len);
    if (copy != NULL && roots != NULL && copy_len == roots_len)
      CHECK(memcmp(copy, roots, roots_len) == 0);
    free(copy);
    free(roots);
  }

  uint8_t query[12] = {0x12, 0x34, 0x01, 0x00, 0x00, 0x01,
                       0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
  uint8_t reply[32];
  size_t reply_len = 0;
  uint16_t port = 0;
  pid_t child = (pid_t)udp_responder_start(&port);
  CHECK(child > 0);
  if (child > 0) {
    char port_text[16];
    snprintf(port_text, sizeof(port_text), "%u", (unsigned)port);
    CHECK(c2_platform_udp_exchange("127.0.0.1", port_text, query, sizeof(query),
                                   reply, sizeof(reply), &reply_len,
                                   2000) == 0);
    CHECK_EQ_LONG(reply_len, sizeof(query));
    CHECK(reply[0] == 0x12 && reply[1] == 0x34 && reply[2] == 0x81 &&
          reply[3] == 0x80);
    int status = 0;
    CHECK(waitpid(child, &status, 0) == child);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  }
  size_t bad_len = 1;
  CHECK(c2_platform_udp_exchange("127.0.0.1", "0", query, sizeof(query), reply,
                                 sizeof(reply), &bad_len, 100) == -1);
  CHECK_EQ_LONG(bad_len, 0);
}

static void *thread_flag(void *arg) {
  atomic_store_explicit((atomic_int *)arg, 1, memory_order_release);
  return NULL;
}

static void test_thread_start(void) {
  atomic_int flag;
  atomic_init(&flag, 0);
  CHECK(c2_platform_thread_start(thread_flag, &flag) == 0);
  for (int i = 0;
       i < 2000 && atomic_load_explicit(&flag, memory_order_acquire) == 0; i++)
    c2_platform_sleep_ms(1);
  CHECK(atomic_load_explicit(&flag, memory_order_acquire) == 1);
}

int main(void) {
  setenv("TZ", "UTC", 1);
  tzset();
  test_mode_string();
  test_filesystem();
  test_clock_random_and_wipe();
  test_lib_and_module();
  test_resolution_roots_and_udp();
  test_thread_start();
  TEST_DONE();
}

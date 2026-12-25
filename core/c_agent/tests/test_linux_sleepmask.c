/*
 * test_linux_sleepmask.c — exercise the in-process Linux mask against real
 * process memory. A forked child samples the parent's heap, ELF code, caller
 * stack canary and argv[0] before, during and after the mask, and observes
 * that live workers are refused and the masking thread resumes normally.
 */

#define _GNU_SOURCE

#include "platform.h"
#include "platform/linux/sleepmask.h"

#include "test.h"

#include <fcntl.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#define CANARY_LEN 256u

static atomic_int g_worker_stop;

static void *busy_worker(void *arg) {
  (void)arg;
  while (!atomic_load_explicit(&g_worker_stop, memory_order_acquire))
    c2_platform_sleep_ms(1);
  return NULL;
}

static void read_mem(int fd, uintptr_t addr, void *buf, size_t len) {
  size_t off = 0;
  while (off < len) {
    ssize_t n = pread(fd, (uint8_t *)buf + off, len - off, (off_t)(addr + off));
    if (n <= 0)
      break;
    off += (size_t)n;
  }
}

int main(int argc, char **argv) {
  (void)argc;
  CHECK(c2_linux_sleepmask_available() == 1);

  /* Live tracked workers must block in-process sleep masking. */
  atomic_store(&g_worker_stop, 0);
  CHECK(c2_platform_thread_start(busy_worker, NULL) == 0);
  CHECK(c2_linux_sleepmask_sleep(1) == -1);
  atomic_store(&g_worker_stop, 1);
  CHECK(c2_platform_threads_wait_idle(2000) == 1);

  unsigned char *heap = malloc(CANARY_LEN);
  CHECK(heap != NULL);
  void *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  CHECK(page != MAP_FAILED);
  for (size_t i = 0; i < CANARY_LEN; i++) {
    heap[i] = (unsigned char)(0x31u * (unsigned)i + 0x17u);
  }
  /* A canary on the caller's stack must be encrypted while the mask sleeps and
   * restored on wake, while argv[0] stays readable. */
  volatile unsigned char stack_canary[CANARY_LEN];
  for (size_t i = 0; i < CANARY_LEN; i++)
    stack_canary[i] = (unsigned char)(0x5Au ^ (unsigned)i);
  const char *argv0 = (argv != NULL && argv[0] != NULL) ? argv[0] : "";
  size_t argv0_len = strlen(argv0);
  if (argv0_len > 64)
    argv0_len = 64;

  int go[2], done[2];
  CHECK(pipe(go) == 0 && pipe(done) == 0);
  pid_t child = fork();
  if (child == 0) {
    close(go[1]);
    close(done[0]);
    char c;
    if (read(go[0], &c, 1) != 1)
      _exit(2);
    close(go[0]);
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/mem", (int)getppid());
    int fd = open(path, O_RDONLY);
    if (fd < 0)
      _exit(3);
    unsigned char heap_before[CANARY_LEN], heap_during[CANARY_LEN];
    unsigned char code_before[64], code_during[64];
    unsigned char stack_before[CANARY_LEN], stack_during[CANARY_LEN];
    unsigned char argv_before[64], argv_during[64];
    read_mem(fd, (uintptr_t)heap, heap_before, sizeof(heap_before));
    read_mem(fd, (uintptr_t)(void *)&main, code_before, sizeof(code_before));
    read_mem(fd, (uintptr_t)(void *)stack_canary, stack_before,
             sizeof(stack_before));
    if (argv0_len > 0)
      read_mem(fd, (uintptr_t)argv0, argv_before, argv0_len);
    int saw_heap = 0, saw_code = 0, saw_stack = 0, argv_corrupted = 0;
    for (int i = 0; i < 200; i++) {
      read_mem(fd, (uintptr_t)heap, heap_during, sizeof(heap_during));
      read_mem(fd, (uintptr_t)(void *)&main, code_during, sizeof(code_during));
      read_mem(fd, (uintptr_t)(void *)stack_canary, stack_during,
               sizeof(stack_during));
      if (argv0_len > 0) {
        read_mem(fd, (uintptr_t)argv0, argv_during, argv0_len);
        if (memcmp(argv_before, argv_during, argv0_len) != 0)
          argv_corrupted = 1;
      }
      if (memcmp(heap_before, heap_during, sizeof(heap_before)) != 0)
        saw_heap = 1;
      if (memcmp(code_before, code_during, sizeof(code_before)) != 0)
        saw_code = 1;
      if (memcmp(stack_before, stack_during, sizeof(stack_before)) != 0)
        saw_stack = 1;
      if (saw_heap && saw_code && saw_stack)
        break;
      usleep(10000);
    }
    unsigned char heap_after[CANARY_LEN];
    unsigned char code_after[64];
    unsigned char stack_after[CANARY_LEN];
    int restored = 0;
    for (int i = 0; i < 400; i++) {
      read_mem(fd, (uintptr_t)heap, heap_after, sizeof(heap_after));
      read_mem(fd, (uintptr_t)(void *)&main, code_after, sizeof(code_after));
      read_mem(fd, (uintptr_t)(void *)stack_canary, stack_after,
               sizeof(stack_after));
      if (memcmp(heap_before, heap_after, sizeof(heap_after)) == 0 &&
          memcmp(code_before, code_after, sizeof(code_after)) == 0 &&
          memcmp(stack_before, stack_after, sizeof(stack_after)) == 0) {
        restored = 1;
        break;
      }
      usleep(10000);
    }
    close(fd);
    if (argv_corrupted)
      _exit(8);
    _exit(saw_heap && saw_code && saw_stack && restored
              ? 0
              : (restored
                     ? (saw_heap ? (saw_code ? (saw_stack ? 6 : 5) : 4) : 3)
                     : 7));
  }
  close(go[0]);
  close(done[1]);
  (void)prctl(PR_SET_PTRACER, (unsigned long)child, 0, 0, 0);
  CHECK(write(go[1], "G", 1) == 1);
  close(go[1]);

  int rc = c2_linux_sleepmask_sleep(1);
  int status = 0;
  CHECK(waitpid(child, &status, 0) == child);
  int ok = rc == 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0;
  if (!ok)
    fprintf(stderr, "  sleepmask rc=%d child=%d\n", rc,
            WIFEXITED(status) ? WEXITSTATUS(status) : -1);
  CHECK(ok);
  /* The provider must return with the caller's data, stack and code intact. */
  for (size_t i = 0; i < CANARY_LEN; i++) {
    CHECK(heap[i] == (unsigned char)(0x31u * (unsigned)i + 0x17u));
    CHECK(stack_canary[i] == (unsigned char)(0x5Au ^ (unsigned)i));
  }
  TEST_DONE();
}

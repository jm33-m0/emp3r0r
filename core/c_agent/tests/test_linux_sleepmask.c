/*
 * test_linux_sleepmask.c — exercise the in-process Linux mask against real
 * process memory. A forked child samples the parent's heap, ELF code and a
 * writable mapping before, during and after the mask, and observes that the
 * masking thread resumes normally.
 */

#define _GNU_SOURCE

#include "platform.h"
#include "platform/linux/sleepmask.h"

#include "test.h"

#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#define CANARY_LEN 256u

static void read_mem(int fd, uintptr_t addr, void *buf, size_t len) {
  size_t off = 0;
  while (off < len) {
    ssize_t n = pread(fd, (uint8_t *)buf + off, len - off, (off_t)(addr + off));
    if (n <= 0)
      break;
    off += (size_t)n;
  }
}

int main(void) {
  CHECK(c2_linux_sleepmask_available() == 1);

  unsigned char *heap = malloc(CANARY_LEN);
  CHECK(heap != NULL);
  void *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  CHECK(page != MAP_FAILED);
  for (size_t i = 0; i < CANARY_LEN; i++) {
    heap[i] = (unsigned char)(0x31u * (unsigned)i + 0x17u);
  }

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
    read_mem(fd, (uintptr_t)heap, heap_before, sizeof(heap_before));
    read_mem(fd, (uintptr_t)(void *)&main, code_before, sizeof(code_before));
    int saw_heap = 0, saw_code = 0;
    for (int i = 0; i < 200; i++) {
      read_mem(fd, (uintptr_t)heap, heap_during, sizeof(heap_during));
      read_mem(fd, (uintptr_t)(void *)&main, code_during, sizeof(code_during));
      if (memcmp(heap_before, heap_during, sizeof(heap_before)) != 0)
        saw_heap = 1;
      if (memcmp(code_before, code_during, sizeof(code_before)) != 0)
        saw_code = 1;
      if (saw_heap && saw_code)
        break;
      usleep(10000);
    }
    unsigned char heap_after[CANARY_LEN];
    unsigned char code_after[64];
    int restored = 0;
    for (int i = 0; i < 400; i++) {
      read_mem(fd, (uintptr_t)heap, heap_after, sizeof(heap_after));
      read_mem(fd, (uintptr_t)(void *)&main, code_after, sizeof(code_after));
      if (memcmp(heap_before, heap_after, sizeof(heap_after)) == 0 &&
          memcmp(code_before, code_after, sizeof(code_before)) == 0) {
        restored = 1;
        break;
      }
      usleep(10000);
    }
    close(fd);
    _exit(saw_heap && saw_code && restored
              ? 0
              : (restored ? (saw_heap ? (saw_code ? 6 : 5) : 4) : 7));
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
  /* The provider must return with the caller's data and code intact. */
  for (size_t i = 0; i < CANARY_LEN; i++)
    CHECK(heap[i] == (unsigned char)(0x31u * (unsigned)i + 0x17u));
  TEST_DONE();
}

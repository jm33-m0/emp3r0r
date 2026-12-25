/*
 * test_linux_threads.c — tracked worker lifecycle for the Linux backend.
 *
 * Covers genuine quiescence (a running worker is not idle), concurrent
 * start/reap, and slot reuse past the fixed registry capacity.
 */

#define _GNU_SOURCE

#include "platform.h"
#include "platform/linux/thread.h"

#include "test.h"

#include <pthread.h>
#include <stdatomic.h>
#include <unistd.h>

static atomic_int g_stop;
static atomic_int g_ran;

static void *worker_wait(void *arg) {
  (void)arg;
  while (!atomic_load_explicit(&g_stop, memory_order_acquire))
    c2_platform_sleep_ms(1);
  atomic_fetch_add_explicit(&g_ran, 1, memory_order_release);
  return NULL;
}

static void *worker_start_many(void *arg) {
  int count = (int)(intptr_t)arg;
  for (int i = 0; i < count; i++) {
    while (c2_linux_thread_start(worker_wait, NULL, C2_LINUX_THREAD_KIND_JOB) !=
           0)
      c2_platform_sleep_ms(1);
  }
  return NULL;
}

static void *worker_quick(void *arg) {
  (void)arg;
  atomic_fetch_add_explicit(&g_ran, 1, memory_order_release);
  return NULL;
}

int main(void) {
  CHECK(c2_platform_threads_idle() == 1);
  CHECK(c2_platform_threads_wait_idle(10) == 1);

  atomic_store(&g_stop, 0);
  atomic_store(&g_ran, 0);
  CHECK(c2_platform_thread_start(worker_wait, NULL) == 0);
  CHECK(c2_platform_threads_wait_idle(20) == 0);
  CHECK(c2_platform_threads_idle() == 0);
  atomic_store(&g_stop, 1);
  CHECK(c2_platform_threads_wait_idle(2000) == 1);
  CHECK(c2_platform_threads_idle() == 1);

  /* Two untracked starters race on the tracked registry. */
  atomic_store(&g_stop, 0);
  atomic_store(&g_ran, 0);
  pthread_t a, b;
  CHECK(c2_linux_pthread_spawn(worker_start_many, (void *)(intptr_t)8, &a) ==
        0);
  CHECK(c2_linux_pthread_spawn(worker_start_many, (void *)(intptr_t)8, &b) ==
        0);
  CHECK(c2_linux_pthread_join(a) == 0);
  CHECK(c2_linux_pthread_join(b) == 0);
  for (int i = 0; i < 2000 && c2_linux_threads_live(-1) < 16; i++)
    c2_platform_sleep_ms(1);
  CHECK(c2_linux_threads_live(-1) == 16);
  atomic_store(&g_stop, 1);
  CHECK(c2_platform_threads_wait_idle(5000) == 1);
  CHECK(atomic_load(&g_ran) == 16);

  /* More sequential workers than registry slots must reuse cleared slots,
   * including when no explicit wait_idle runs between spawns. */
  atomic_store(&g_ran, 0);
  for (int i = 0; i < 320; i++) {
    int started = 0;
    for (int retry = 0; retry < 1000; retry++) {
      if (c2_platform_thread_start(worker_quick, NULL) == 0) {
        started = 1;
        break;
      }
      c2_platform_sleep_ms(1);
    }
    CHECK(started == 1);
  }
  CHECK(c2_platform_threads_wait_idle(5000) == 1);
  CHECK(atomic_load(&g_ran) == 320);
  CHECK(c2_platform_threads_idle() == 1);
  TEST_DONE();
}

/*
 * thread.c — tracked worker threads for Windows.
 *
 * Handles stay open until c2_win_threads_idle() reaps them, so the sleep mask
 * can tell that a finished job's worker has actually exited the image before
 * encrypting it.
 */

#define WIN32_LEAN_AND_MEAN

#include "platform.h"

#include "api.h"
#include "thread.h"

#include <stdatomic.h>
#include <stdlib.h>

#define C2_WIN_MAX_WORKERS 256u

typedef struct {
  void *(*fn)(void *);
  void *arg;
} c2_thread_boot;

static HANDLE g_workers[C2_WIN_MAX_WORKERS];
static size_t g_worker_count;
static atomic_flag g_worker_lock = ATOMIC_FLAG_INIT;

static void workers_lock(void) {
  while (
      atomic_flag_test_and_set_explicit(&g_worker_lock, memory_order_acquire))
    ;
}

static void workers_unlock(void) {
  atomic_flag_clear_explicit(&g_worker_lock, memory_order_release);
}

static int workers_ready(void) {
  return c2_wa.wait_for_single_object != NULL && c2_wa.close_handle != NULL;
}

static DWORD WINAPI thread_boot(LPVOID param) {
  c2_thread_boot *boot = (c2_thread_boot *)param;
  void *(*fn)(void *) = boot->fn;
  void *arg = boot->arg;
  free(boot);
  (void)fn(arg);
  return 0;
}

static HANDLE workers_reap_locked(void) {
  if (!workers_ready())
    return NULL;
  size_t kept = 0;
  for (size_t i = 0; i < g_worker_count; i++) {
    if (c2_wa.wait_for_single_object(g_workers[i], 0) == WAIT_OBJECT_0) {
      (void)c2_wa.close_handle(g_workers[i]);
      continue;
    }
    g_workers[kept++] = g_workers[i];
  }
  g_worker_count = kept;
  /* Any live handle proves the OS thread has not exited. */
  return g_worker_count == 0 ? NULL : g_workers[0];
}

int c2_win_threads_idle(void) {
  if (!workers_ready())
    return 0;
  workers_lock();
  HANDLE live = workers_reap_locked();
  workers_unlock();
  return live == NULL ? 1 : 0;
}

int c2_win_threads_wait_idle(uint32_t timeout_ms) {
  if (!workers_ready())
    return -1;
  uint64_t deadline = (uint64_t)GetTickCount64() + timeout_ms;
  for (;;) {
    workers_lock();
    HANDLE live = workers_reap_locked();
    workers_unlock();
    if (live == NULL)
      return 1;
    uint64_t now = (uint64_t)GetTickCount64();
    if (now >= deadline)
      return 0;
    uint64_t left = deadline - now;
    uint32_t slice = left > 10u ? 10u : (uint32_t)left;
    /* Sleep outside the lock instead of waiting on `live`, which a concurrent
     * reap or thread start may close meanwhile. */
    c2_platform_sleep_ms(slice);
  }
}

int c2_platform_thread_start(void *(*fn)(void *), void *arg) {
  if (fn == NULL || !workers_ready() || c2_wa.create_thread == NULL)
    return -1;
  c2_thread_boot *boot = (c2_thread_boot *)malloc(sizeof(*boot));
  if (boot == NULL)
    return -1;
  boot->fn = fn;
  boot->arg = arg;

  workers_lock();
  (void)workers_reap_locked();
  if (g_worker_count >= C2_WIN_MAX_WORKERS) {
    workers_unlock();
    free(boot);
    return -1;
  }
  HANDLE thread = CreateThread(NULL, 0, thread_boot, boot, 0, NULL);
  if (thread == NULL) {
    workers_unlock();
    free(boot);
    return -1;
  }
  g_workers[g_worker_count++] = thread;
  workers_unlock();
  return 0;
}

int c2_platform_threads_idle(void) {
  return c2_win_threads_idle();
}

int c2_platform_threads_wait_idle(uint32_t timeout_ms) {
  return c2_win_threads_wait_idle(timeout_ms);
}

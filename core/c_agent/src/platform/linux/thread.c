/*
 * thread.c — tracked workers for Linux.
 *
 * Windows keeps a thread HANDLE until the sleep mask knows the worker has
 * left the image. Linux keeps each worker joinable and marks it finished
 * before the wrapper returns; reaping joins the OS thread, so callers can
 * wait for true exit rather than an application counter that may be decremented
 * while pthread teardown is still running.
 */

#define _GNU_SOURCE

#include "platform.h"

#include "platform/linux/dynload.h"
#include "platform/linux/thread.h"

#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#define C2_LINUX_MAX_THREADS 256u

typedef int (*c2_pthread_create_fn)(pthread_t *, const pthread_attr_t *,
                                    void *(*)(void *), void *);
typedef int (*c2_pthread_join_fn)(pthread_t, void **);

static c2_pthread_create_fn g_create;
static c2_pthread_join_fn g_join;
static atomic_int
    g_init_state; /* 0 uninit, 1 initialising, 2 ready, -1 failed */
static atomic_flag g_lock = ATOMIC_FLAG_INIT;

typedef struct {
  int in_use;
  int kind;
  int reaping;
  atomic_int done;
  pthread_t tid;
  void *(*fn)(void *);
  void *arg;
} c2_worker_slot;

static c2_worker_slot g_slots[C2_LINUX_MAX_THREADS];

static void slots_lock(void) {
  while (atomic_flag_test_and_set_explicit(&g_lock, memory_order_acquire))
    ;
}

static void slots_unlock(void) {
  atomic_flag_clear_explicit(&g_lock, memory_order_release);
}

static int pthread_runtime_load(void) {
  int state = atomic_load_explicit(&g_init_state, memory_order_acquire);
  if (state == 2)
    return 0;
  if (state == -1)
    return -1;
  int expected = 0;
  if (!atomic_compare_exchange_strong_explicit(&g_init_state, &expected, 1,
                                               memory_order_acq_rel,
                                               memory_order_acquire)) {
    while ((state =
                atomic_load_explicit(&g_init_state, memory_order_acquire)) == 1)
      c2_platform_sleep_ms(1);
    return state == 2 ? 0 : -1;
  }

  unsigned long end = 0;
  unsigned long base = dynload_find_libc(&end);
  if (base != 0 && end > base) {
    size_t len = (size_t)(end - base);
    g_create = (c2_pthread_create_fn)dynload_resolve_module(
        (const void *)base, len, "pthread_create");
    g_join = (c2_pthread_join_fn)dynload_resolve_module((const void *)base, len,
                                                        "pthread_join");
  }
  if (g_create == NULL || g_join == NULL) {
    dynload *dl = dynload_hosted();
    /* Pre-2.34 glibc keeps pthread_* in libpthread; musl and newer glibc
     * export them from libc. */
    void *handle = dynload_open(dl, "libpthread.so.0", 1);
    if (handle == NULL)
      handle = dynload_open(dl, "libc.so.6", 1);
    if (handle != NULL) {
      g_create =
          (c2_pthread_create_fn)dynload_sym(dl, handle, "pthread_create");
      g_join = (c2_pthread_join_fn)dynload_sym(dl, handle, "pthread_join");
    }
  }
  int ok = g_create != NULL && g_join != NULL;
  atomic_store_explicit(&g_init_state, ok ? 2 : -1, memory_order_release);
  return ok ? 0 : -1;
}

static void *thread_trampoline(void *arg) {
  c2_worker_slot *slot = (c2_worker_slot *)arg;
  void *(*fn)(void *) = slot->fn;
  void *fn_arg = slot->arg;
  (void)fn(fn_arg);
  atomic_store_explicit(&slot->done, 1, memory_order_release);
  return NULL;
}

static c2_worker_slot *find_free_slot_locked(int kind, void *(*fn)(void *),
                                             void *arg) {
  for (size_t i = 0; i < C2_LINUX_MAX_THREADS; i++) {
    if (!g_slots[i].in_use) {
      c2_worker_slot *slot = &g_slots[i];
      memset(slot, 0, sizeof(*slot));
      slot->in_use = 1;
      slot->kind = kind;
      slot->fn = fn;
      slot->arg = arg;
      atomic_init(&slot->done, 0);
      return slot;
    }
  }
  return NULL;
}

static int slot_start(int kind, void *(*fn)(void *), void *arg) {
  if (fn == NULL || pthread_runtime_load() != 0)
    return -1;

  /* Publish the tid before the wrapper can become reapable: the lock stays
   * held across pthread_create, which only performs a clone syscall. */
  slots_lock();
  c2_worker_slot *slot = find_free_slot_locked(kind, fn, arg);
  if (slot == NULL) {
    slots_unlock();
    c2_linux_thread_reap();
    slots_lock();
    slot = find_free_slot_locked(kind, fn, arg);
    if (slot == NULL) {
      slots_unlock();
      return -1;
    }
  }
  pthread_t tid;
  int rc = g_create(&tid, NULL, thread_trampoline, slot);
  if (rc != 0)
    memset(slot, 0, sizeof(*slot));
  else
    slot->tid = tid;
  slots_unlock();
  return rc == 0 ? 0 : -1;
}

int c2_linux_pthread_spawn(void *(*fn)(void *), void *arg, pthread_t *tid) {
  if (fn == NULL || tid == NULL || pthread_runtime_load() != 0)
    return -1;
  return g_create(tid, NULL, fn, arg) == 0 ? 0 : -1;
}

int c2_linux_pthread_join(pthread_t tid) {
  if (pthread_runtime_load() != 0)
    return -1;
  int rc;
  do {
    rc = g_join(tid, NULL);
  } while (rc == EINTR);
  return rc == 0 ? 0 : -1;
}

int c2_linux_thread_start(void *(*fn)(void *), void *arg, int kind) {
  return slot_start(kind, fn, arg);
}

/* Join finished slots outside the registry lock. */
void c2_linux_thread_reap(void) {
  if (pthread_runtime_load() != 0)
    return;
  for (;;) {
    pthread_t tid;
    size_t idx = C2_LINUX_MAX_THREADS;
    slots_lock();
    for (size_t i = 0; i < C2_LINUX_MAX_THREADS; i++) {
      c2_worker_slot *s = &g_slots[i];
      if (s->in_use && !s->reaping &&
          atomic_load_explicit(&s->done, memory_order_acquire)) {
        s->reaping = 1;
        tid = s->tid;
        idx = i;
        break;
      }
    }
    slots_unlock();
    if (idx == C2_LINUX_MAX_THREADS)
      break;
    (void)c2_linux_pthread_join(tid);
    slots_lock();
    memset(&g_slots[idx], 0, sizeof(g_slots[idx]));
    slots_unlock();
  }
}

/* Count slots whose OS thread has not yet been joined and cleared (including
 * workers currently being reaped so callers never observe false idle). */
static int slots_in_use(int kind) {
  int live = 0;
  slots_lock();
  for (size_t i = 0; i < C2_LINUX_MAX_THREADS; i++) {
    c2_worker_slot *s = &g_slots[i];
    if (s->in_use && (kind < 0 || s->kind == kind))
      live++;
  }
  slots_unlock();
  return live;
}

int c2_linux_threads_live(int kind) {
  return slots_in_use(kind);
}

int c2_platform_thread_start(void *(*fn)(void *), void *arg) {
  return c2_linux_thread_start(fn, arg, C2_LINUX_THREAD_KIND_JOB);
}

int c2_platform_threads_idle(void) {
  c2_linux_thread_reap();
  if (slots_in_use(-1) == 0) {
    /* Join anything that finished between the reap and the count. */
    c2_linux_thread_reap();
    return slots_in_use(-1) == 0;
  }
  return 0;
}

int c2_platform_threads_wait_idle(uint32_t timeout_ms) {
  if (pthread_runtime_load() != 0)
    return slots_in_use(-1) == 0 ? 1 : 0;
  uint64_t deadline = c2_platform_monotonic_ms() + timeout_ms;
  for (;;) {
    c2_linux_thread_reap();
    if (slots_in_use(-1) == 0) {
      c2_linux_thread_reap();
      if (slots_in_use(-1) == 0)
        return 1;
    }
    if (timeout_ms == 0)
      return 0;
    uint64_t now = c2_platform_monotonic_ms();
    if (now >= deadline)
      return 0;
    uint64_t left = deadline - now;
    c2_platform_sleep_ms(left > 10u ? 10u : (uint32_t)left);
  }
}

/*
 * thread.c — detached workers for Linux.
 *
 * pthread_create is resolved at run time: the agent's ELF has no -pthread
 * DT_NEEDED (raw PIC images and older glibc keep it in libpthread), so a
 * missing symbol falls back to the real loader before giving up.
 */

#define _GNU_SOURCE

#include "platform.h"

#include "platform/linux/dynload.h"

#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <string.h>

typedef int (*c2_pthread_create_fn)(pthread_t *, const pthread_attr_t *,
                                    void *(*)(void *), void *);
typedef int (*c2_pthread_detach_fn)(pthread_t);

static c2_pthread_create_fn g_create;
static c2_pthread_detach_fn g_detach;
static atomic_int g_ready;

static int thread_load(void) {
  int state = atomic_load_explicit(&g_ready, memory_order_acquire);
  if (state == 2)
    return 0;
  if (state == -1)
    return -1;

  unsigned long end = 0;
  unsigned long base = dynload_find_libc(&end);
  if (base != 0 && end > base) {
    size_t len = (size_t)(end - base);
    g_create = (c2_pthread_create_fn)dynload_resolve_module(
        (const void *)base, len, "pthread_create");
    g_detach = (c2_pthread_detach_fn)dynload_resolve_module(
        (const void *)base, len, "pthread_detach");
  }
  if (g_create == NULL || g_detach == NULL) {
    dynload *dl = dynload_hosted();
    void *handle = dynload_open(dl, "libpthread.so.0", 1);
    if (handle == NULL)
      handle = dynload_open(dl, "libc.so.6", 1);
    if (handle != NULL) {
      g_create =
          (c2_pthread_create_fn)dynload_sym(dl, handle, "pthread_create");
      g_detach =
          (c2_pthread_detach_fn)dynload_sym(dl, handle, "pthread_detach");
    }
  }
  if (g_create == NULL || g_detach == NULL) {
    atomic_store_explicit(&g_ready, -1, memory_order_release);
    return -1;
  }
  atomic_store_explicit(&g_ready, 2, memory_order_release);
  return 0;
}

int c2_platform_thread_start(void *(*fn)(void *), void *arg) {
  if (fn == NULL || thread_load() != 0)
    return -1;
  pthread_t thread;
  if (g_create(&thread, NULL, fn, arg) != 0)
    return -1;
  (void)g_detach(thread);
  return 0;
}

#ifndef C2_PLATFORM_LINUX_THREAD_H
#define C2_PLATFORM_LINUX_THREAD_H

/*
 * Linux worker-thread registry shared by the agent and relay backends.
 *
 * pthread symbols are resolved from the loaded libc at runtime because raw PIC
 * and binary-translation images have no -pthread DT_NEEDED. Tracked workers
 * stay joinable and carry a kind so quiescence can distinguish long-lived
 * relays from short-lived job workers.
 */

#include <pthread.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
  C2_LINUX_THREAD_KIND_JOB = 0,
  C2_LINUX_THREAD_KIND_RELAY = 1,
};

/* Start a tracked worker of `kind`. Returns 0 on success. */
int c2_linux_thread_start(void *(*fn)(void *), void *arg, int kind);

/* Join every tracked worker that has finished; safe to call concurrently. */
void c2_linux_thread_reap(void);

/* 1 while a tracked worker of `kind` is still running. */
int c2_linux_threads_live(int kind);

/* Raw pthread helpers for short-lived threads that a tracked relay manager
 * owns and joins itself. */
int c2_linux_pthread_spawn(void *(*fn)(void *), void *arg, pthread_t *tid);
int c2_linux_pthread_join(pthread_t tid);

#ifdef __cplusplus
}
#endif

#endif /* C2_PLATFORM_LINUX_THREAD_H */

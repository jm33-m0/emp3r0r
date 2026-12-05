/*
 * thread.c — detached workers for Windows.
 */

#define WIN32_LEAN_AND_MEAN

#include "platform.h"

#include "api.h"

#include <stdlib.h>

typedef struct {
  void *(*fn)(void *);
  void *arg;
} c2_thread_boot;

static DWORD WINAPI thread_boot(LPVOID param) {
  c2_thread_boot *boot = (c2_thread_boot *)param;
  void *(*fn)(void *) = boot->fn;
  void *arg = boot->arg;
  free(boot);
  (void)fn(arg);
  return 0;
}

int c2_platform_thread_start(void *(*fn)(void *), void *arg) {
  if (fn == NULL)
    return -1;
  c2_thread_boot *boot = (c2_thread_boot *)malloc(sizeof(*boot));
  if (boot == NULL)
    return -1;
  boot->fn = fn;
  boot->arg = arg;
  HANDLE thread = CreateThread(NULL, 0, thread_boot, boot, 0, NULL);
  if (thread == NULL) {
    free(boot);
    return -1;
  }
  CloseHandle(thread);
  return 0;
}

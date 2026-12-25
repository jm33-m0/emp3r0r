/*
 * relay.c — Linux host primitive for BOFs: the SOCKS5 relay.
 *
 * Relay managers are tracked workers (C2_LINUX_THREAD_KIND_RELAY), so the sleep
 * mask can refuse to run while a relay is alive and the agent can wait for a
 * manager to leave the image before masking. Each manager owns two short-lived
 * pump threads that it joins itself; those are not tracked because the manager
 * cannot become idle until both have exited.
 */

#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "platform.h"

#include "platform/linux/thread.h"

#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

#define C2_RELAY_READ_TIMEOUT_S 2
#define C2_RELAY_IDLE_MIN_S 1
#define C2_RELAY_IDLE_MAX_S (24 * 60 * 60)

typedef struct {
  c2_secureconn sc;
  int fd;
  int idle_s;
  atomic_uint_least64_t last_activity;
} c2_relay_ctx;

static void relay_touch(c2_relay_ctx *r) {
  atomic_store_explicit(&r->last_activity, (uint64_t)time(NULL),
                        memory_order_relaxed);
}

static void relay_stop(c2_relay_ctx *r) {
  c2_secureconn_abort(&r->sc);
  shutdown(r->fd, SHUT_RDWR);
}

static void *relay_target_to_c2(void *arg) {
  c2_relay_ctx *r = (c2_relay_ctx *)arg;
  uint8_t buf[8192];
  for (;;) {
    struct pollfd pfd = {r->fd, POLLIN, 0};
    int rc;
    do {
      rc = poll(&pfd, 1, 1000);
    } while (rc < 0 && errno == EINTR);
    if (rc < 0) {
      relay_stop(r);
      return NULL;
    }
    if (rc == 0) {
      uint64_t last =
          atomic_load_explicit(&r->last_activity, memory_order_relaxed);
      uint64_t now = (uint64_t)time(NULL);
      if (now > last && now - last > (uint64_t)r->idle_s) {
        relay_stop(r);
        return NULL;
      }
      continue;
    }
    if ((pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) != 0) {
      relay_stop(r);
      return NULL;
    }
    ssize_t n = recv(r->fd, buf, sizeof(buf), 0);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0) {
      relay_stop(r);
      return NULL;
    }
    relay_touch(r);
    if (c2_secureconn_write_bulk(&r->sc, buf, (size_t)n) != C2_OK) {
      relay_stop(r);
      return NULL;
    }
    relay_touch(r);
  }
}

static void *relay_c2_to_target(void *arg) {
  c2_relay_ctx *r = (c2_relay_ctx *)arg;
  uint8_t buf[8192];
  for (;;) {
    long n = c2_secureconn_read(&r->sc, buf, sizeof(buf));
    if (n <= 0) {
      relay_stop(r);
      return NULL;
    }
    relay_touch(r);
    size_t off = 0;
    while (off < (size_t)n) {
      ssize_t w = send(r->fd, buf + off, (size_t)n - off, MSG_NOSIGNAL);
      if (w < 0) {
        if (errno == EINTR)
          continue;
        relay_stop(r);
        return NULL;
      }
      off += (size_t)w;
    }
    relay_touch(r);
  }
}

static void *relay_manager(void *arg) {
  c2_relay_ctx *r = (c2_relay_ctx *)arg;
  pthread_t up, down;
  int have_up = c2_linux_pthread_spawn(relay_target_to_c2, r, &up) == 0;
  if (!have_up)
    c2_secureconn_abort(&r->sc);
  int have_down =
      have_up && c2_linux_pthread_spawn(relay_c2_to_target, r, &down) == 0;
  if (have_up && !have_down) {
    c2_secureconn_abort(&r->sc);
    shutdown(r->fd, SHUT_RDWR);
  }

  if (have_up)
    (void)c2_linux_pthread_join(up);
  if (have_down)
    (void)c2_linux_pthread_join(down);

  c2_secureconn_close(&r->sc);
  close(r->fd);
  free(r);
  return NULL;
}

void c2_platform_relay_reap(void) {
  c2_linux_thread_reap();
}

int c2_platform_relay_live(void) {
  return c2_linux_threads_live(C2_LINUX_THREAD_KIND_RELAY) > 0 ? 1 : 0;
}

int c2_platform_relay_start(c2_secureconn *sc, int fd, int idle_seconds,
                            char *err, int err_cap) {
  if (sc == NULL || fd < 0) {
    c2_err_set(err, err_cap, "invalid argument");
    return C2_ERR_ARG;
  }
  if (idle_seconds < C2_RELAY_IDLE_MIN_S)
    idle_seconds = C2_RELAY_IDLE_MIN_S;
  if (idle_seconds > C2_RELAY_IDLE_MAX_S)
    idle_seconds = C2_RELAY_IDLE_MAX_S;

  c2_platform_relay_reap();
  c2_relay_ctx *r = (c2_relay_ctx *)calloc(1, sizeof(*r));
  if (r == NULL) {
    c2_err_set(err, err_cap, "out of memory");
    return C2_ERR_NOMEM;
  }
  r->sc = *sc;
  r->fd = fd;
  r->idle_s = idle_seconds;
  relay_touch(r);

  if (c2_linux_thread_start(relay_manager, r, C2_LINUX_THREAD_KIND_RELAY) !=
      0) {
    memset(r, 0, sizeof(*r));
    free(r);
    c2_err_set(err, err_cap, "cannot start relay");
    return C2_ERR_NOMEM;
  }
  return C2_OK;
}

void c2_platform_close_socket(int fd) {
  if (fd >= 0)
    close(fd);
}

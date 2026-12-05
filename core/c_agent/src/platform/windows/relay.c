/*
 * relay.c — Windows host primitive for BOFs: the socket relay. The protocol-facing half of the same contract lives in
 * core/bof_host.c.
 */

#define WIN32_LEAN_AND_MEAN

#include "platform.h"

#include <windows.h>
#include <winsock2.h>

#include "api.h"

#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define C2_PROXY_MAX 128
#define C2_RELAY_IDLE_MIN_S 1
#define C2_RELAY_IDLE_MAX_S (24 * 60 * 60)

/* ------------------------------------------------------------------------- */

/* ------------------------------------------------------------------------- */
/* Socket relay                                                              */
/* ------------------------------------------------------------------------- */

typedef struct {
  c2_secureconn sc;
  SOCKET sock;
  int idle_s;
  atomic_uint_least64_t last_activity;
  HANDLE threads[2];
  int thread_count;
} relay_ctx;

static HANDLE g_relay_threads[C2_PROXY_MAX];
static size_t g_relay_count;

static int ensure_winsock(void) {
  static int ready;
  if (ready)
    return 0;
  WSADATA data;
  if (WSAStartup(MAKEWORD(2, 2), &data) != 0)
    return -1;
  ready = 1;
  return 0;
}

static void relay_touch(relay_ctx *r) {
  atomic_store_explicit(&r->last_activity, GetTickCount64(),
                        memory_order_relaxed);
}

static void relay_stop(relay_ctx *r) {
  c2_secureconn_abort(&r->sc);
  shutdown(r->sock, SD_BOTH);
}

static DWORD WINAPI relay_target_to_c2(LPVOID arg) {
  relay_ctx *r = (relay_ctx *)arg;
  uint8_t buf[8192];
  for (;;) {
    fd_set set;
    FD_ZERO(&set);
    FD_SET(r->sock, &set);
    struct timeval tv = {1, 0};
    int rc = select(0, &set, NULL, NULL, &tv);
    if (rc < 0) {
      relay_stop(r);
      return 0;
    }
    if (rc == 0) {
      uint64_t last =
          atomic_load_explicit(&r->last_activity, memory_order_relaxed);
      uint64_t now = GetTickCount64();
      if (now > last && now - last > (uint64_t)r->idle_s * 1000u) {
        relay_stop(r);
        return 0;
      }
      continue;
    }
    int n = recv(r->sock, (char *)buf, (int)sizeof(buf), 0);
    if (n <= 0) {
      relay_stop(r);
      return 0;
    }
    relay_touch(r);
    if (c2_secureconn_write_bulk(&r->sc, buf, (size_t)n) != C2_OK) {
      relay_stop(r);
      return 0;
    }
    relay_touch(r);
  }
}

static DWORD WINAPI relay_c2_to_target(LPVOID arg) {
  relay_ctx *r = (relay_ctx *)arg;
  uint8_t buf[8192];
  for (;;) {
    long n = c2_secureconn_read(&r->sc, buf, sizeof(buf));
    if (n <= 0) {
      relay_stop(r);
      return 0;
    }
    relay_touch(r);
    size_t off = 0;
    while (off < (size_t)n) {
      int w = send(r->sock, (const char *)buf + off, (int)((size_t)n - off), 0);
      if (w <= 0) {
        relay_stop(r);
        return 0;
      }
      off += (size_t)w;
    }
    relay_touch(r);
  }
}

static DWORD WINAPI relay_manager(LPVOID arg) {
  relay_ctx *r = (relay_ctx *)arg;
  for (int i = 0; i < r->thread_count; i++)
    WaitForSingleObject(r->threads[i], INFINITE);
  for (int i = 0; i < r->thread_count; i++)
    CloseHandle(r->threads[i]);
  c2_secureconn_close(&r->sc);
  closesocket(r->sock);
  free(r);
  return 0;
}

void c2_platform_relay_reap(void) {
  size_t kept = 0;
  for (size_t i = 0; i < g_relay_count; i++) {
    if (WaitForSingleObject(g_relay_threads[i], 0) == WAIT_OBJECT_0) {
      CloseHandle(g_relay_threads[i]);
      continue;
    }
    g_relay_threads[kept++] = g_relay_threads[i];
  }
  g_relay_count = kept;
}

int c2_platform_relay_live(void) {
  return g_relay_count > 0 ? 1 : 0;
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
  if (ensure_winsock() != 0) {
    c2_err_set(err, err_cap, "winsock unavailable");
    return C2_ERR_UNSUPPORTED;
  }

  c2_platform_relay_reap();
  if (g_relay_count >= C2_PROXY_MAX) {
    c2_err_set(err, err_cap, "too many relays");
    return C2_ERR_NOMEM;
  }

  relay_ctx *r = (relay_ctx *)calloc(1, sizeof(*r));
  if (r == NULL) {
    c2_err_set(err, err_cap, "out of memory");
    return C2_ERR_NOMEM;
  }
  r->sc = *sc;
  r->sock = (SOCKET)(uintptr_t)(unsigned int)fd;
  r->idle_s = idle_seconds;
  relay_touch(r);

  r->threads[0] = CreateThread(NULL, 0, relay_target_to_c2, r, 0, NULL);
  if (r->threads[0] == NULL) {
    free(r);
    c2_err_set(err, err_cap, "cannot start relay");
    return C2_ERR_NOMEM;
  }
  r->thread_count = 1;
  r->threads[1] = CreateThread(NULL, 0, relay_c2_to_target, r, 0, NULL);
  if (r->threads[1] == NULL) {
    c2_secureconn_abort(&r->sc);
    WaitForSingleObject(r->threads[0], INFINITE);
    CloseHandle(r->threads[0]);
    free(r);
    c2_err_set(err, err_cap, "cannot start relay");
    return C2_ERR_NOMEM;
  }
  r->thread_count = 2;

  HANDLE manager = CreateThread(NULL, 0, relay_manager, r, 0, NULL);
  if (manager == NULL) {
    relay_stop(r);
    for (int i = 0; i < r->thread_count; i++) {
      WaitForSingleObject(r->threads[i], INFINITE);
      CloseHandle(r->threads[i]);
    }
    free(r);
    c2_err_set(err, err_cap, "cannot start relay");
    return C2_ERR_NOMEM;
  }
  g_relay_threads[g_relay_count++] = manager;
  return C2_OK;
}

void c2_platform_close_socket(int fd) {
  if (fd >= 0)
    closesocket((SOCKET)(uintptr_t)(unsigned int)fd);
}

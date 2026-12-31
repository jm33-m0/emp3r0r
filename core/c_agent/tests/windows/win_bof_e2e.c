/*
 * win_bof_e2e.c — Windows guest test for the PE loader and COFFLoader runner.
 *
 * The harness maps the real COFFLoader DLL from memory, exercises export
 * lookup, rejects malformed PE images, and runs a real COFF object through
 * LoadAndRun. It is built by `make e2e-windows` and executed inside the
 * LitterBox guest over SSH; a crash or a missing marker fails the target.
 */

#include "bof.h"
#include "platform.h"

#include "../../src/platform/windows/afd.h"
#include "../../src/platform/windows/api.h"
#include "../../src/platform/windows/heap.h"
#include "../../src/platform/windows/image.h"
#include "../../src/platform/windows/sleepmask.h"
#include "../../src/platform/windows/thread.h"
#include "stager_iface.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

static int g_checks;
static int g_failed;

static void check(int ok, const char *what);

typedef struct {
  SOCKET listener;
  SOCKET client;
  char buf[64];
  int received;
  int echoed;
} afd_listener_ctx;

static DWORD WINAPI afd_echo_thread(LPVOID arg) {
  afd_listener_ctx *ctx = (afd_listener_ctx *)arg;
  ctx->client = accept(ctx->listener, NULL, NULL);
  if (ctx->client == INVALID_SOCKET)
    return 0;
  ctx->received = recv(ctx->client, ctx->buf, sizeof(ctx->buf), 0);
  if (ctx->received > 0)
    ctx->echoed = send(ctx->client, ctx->buf, ctx->received, 0);
  return 0;
}

static void afd_roundtrip_check(void) {
  afd_listener_ctx ctx;
  memset(&ctx, 0, sizeof(ctx));
  ctx.listener = INVALID_SOCKET;
  ctx.client = INVALID_SOCKET;
  SOCKET listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  check(listener != INVALID_SOCKET, "winsock listener socket");
  if (listener == INVALID_SOCKET)
    return;

  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  check(bind(listener, (const struct sockaddr *)&addr, sizeof(addr)) == 0,
        "winsock bind loopback");
  check(listen(listener, 1) == 0, "winsock listen");

  int addr_len = (int)sizeof(addr);
  check(getsockname(listener, (struct sockaddr *)&addr, &addr_len) == 0,
        "winsock getsockname");
  unsigned port = (unsigned)ntohs(addr.sin_port);
  char port_str[16];
  snprintf(port_str, sizeof(port_str), "%u", port);
  ctx.listener = listener;

  HANDLE thread = CreateThread(NULL, 0, afd_echo_thread, &ctx, 0, NULL);
  check(thread != NULL, "start winsock echo thread");
  int slot = c2_win_afd_connect("127.0.0.1", port_str, 5000);
  check(slot >= 0, "AFD connect to winsock listener");
  if (slot >= 0) {
    static const uint8_t ping[] = "ping";
    check(c2_win_afd_send(slot, ping, sizeof(ping) - 1) == 4, "AFD send");
    uint8_t pong[16];
    int n = c2_win_afd_recv(slot, pong, sizeof(pong));
    check(n == 4 && memcmp(pong, "ping", 4) == 0, "AFD recv echo");
    c2_win_afd_close(slot);
  }
  if (thread != NULL) {
    WaitForSingleObject(thread, 5000);
    CloseHandle(thread);
  }
  if (ctx.client != INVALID_SOCKET)
    closesocket(ctx.client);
  closesocket(listener);
}

typedef struct {
  SOCKET listener;
  SOCKET client;
  HANDLE stop_event;
  volatile int accepted;
} afd_hold_ctx;

static DWORD WINAPI afd_hold_thread(LPVOID arg) {
  afd_hold_ctx *ctx = (afd_hold_ctx *)arg;
  ctx->client = accept(ctx->listener, NULL, NULL);
  if (ctx->client == INVALID_SOCKET)
    return 0;
  ctx->accepted = 1;
  /* Hold the connection open without sending until signaled so the client's
   * receive times out and this thread exits before subsequent sleep-mask runs. */
  if (ctx->stop_event != NULL)
    WaitForSingleObject(ctx->stop_event, 10000);
  return 0;
}

static void afd_timeout_check(void) {
  afd_hold_ctx ctx;
  memset(&ctx, 0, sizeof(ctx));
  ctx.listener = INVALID_SOCKET;
  ctx.client = INVALID_SOCKET;
  ctx.stop_event = CreateEventA(NULL, TRUE, FALSE, NULL);
  check(ctx.stop_event != NULL, "create hold stop event");
  if (ctx.stop_event == NULL)
    return;
  ctx.listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  check(ctx.listener != INVALID_SOCKET, "winsock hold listener socket");
  if (ctx.listener == INVALID_SOCKET) {
    CloseHandle(ctx.stop_event);
    return;
  }
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  check(bind(ctx.listener, (const struct sockaddr *)&addr, sizeof(addr)) == 0 &&
            listen(ctx.listener, 1) == 0,
        "winsock hold listener bind/listen");
  int addr_len = (int)sizeof(addr);
  check(getsockname(ctx.listener, (struct sockaddr *)&addr, &addr_len) == 0,
        "winsock hold getsockname");
  char port_str[16];
  snprintf(port_str, sizeof(port_str), "%u", (unsigned)ntohs(addr.sin_port));
  HANDLE thread = CreateThread(NULL, 0, afd_hold_thread, &ctx, 0, NULL);
  check(thread != NULL, "start hold thread");
  int slot = c2_win_afd_connect("127.0.0.1", port_str, 1200);
  check(slot >= 0, "AFD connect (timeout case)");
  if (slot >= 0) {
    static const uint8_t ping[] = "ping";
    check(c2_win_afd_send(slot, ping, sizeof(ping) - 1) == 4,
          "AFD send (timeout case)");
    uint8_t buf[16];
    unsigned long long start = GetTickCount64();
    int n = c2_win_afd_recv(slot, buf, sizeof(buf));
    unsigned long long elapsed = GetTickCount64() - start;
    check(n < 0 && elapsed >= 900 && elapsed < 6000,
          "AFD receive honors socket timeout");
    c2_win_afd_close(slot);
  }
  if (c2_wa.set_event != NULL)
    (void)c2_wa.set_event(ctx.stop_event);
  if (ctx.listener != INVALID_SOCKET) {
    closesocket(ctx.listener);
    ctx.listener = INVALID_SOCKET;
  }
  if (thread != NULL) {
    check(WaitForSingleObject(thread, 5000) == WAIT_OBJECT_0,
          "hold thread exits");
    CloseHandle(thread);
  }
  CloseHandle(ctx.stop_event);
  if (ctx.client != INVALID_SOCKET)
    closesocket(ctx.client);
}

static DWORD WINAPI thread_probe(LPVOID arg) {
  *(volatile int *)arg = 1;
  return 0;
}

typedef LONG(NTAPI *nt_query_info_thread_fn)(HANDLE, ULONG, PVOID, ULONG,
                                             PULONG);

typedef struct {
  volatile int started;
  volatile int stop;
  uintptr_t arg_seen;
} spoof_thread_ctx;

static DWORD WINAPI spoof_thread_main(LPVOID arg) {
  spoof_thread_ctx *ctx = (spoof_thread_ctx *)arg;
  ctx->arg_seen = (uintptr_t)arg;
  ctx->started = 1;
  while (!ctx->stop)
    c2_platform_sleep_ms(1);
  return 0;
}

static void thread_start_spoof_check(void) {
  HMODULE ntdll = GetModuleHandleA("ntdll.dll");
  nt_query_info_thread_fn query = ntdll != NULL
                                      ? (nt_query_info_thread_fn)GetProcAddress(
                                            ntdll, "NtQueryInformationThread")
                                      : NULL;
  check(ntdll != NULL && query != NULL, "resolve NtQueryInformationThread");

  spoof_thread_ctx ctx;
  memset(&ctx, 0, sizeof(ctx));
  HANDLE thread = CreateThread(NULL, 0, spoof_thread_main, &ctx, 0, NULL);
  check(thread != NULL, "start spoofed worker thread");
  if (thread == NULL) {
    return;
  }
  for (int i = 0; i < 500 && !ctx.started; i++)
    c2_platform_sleep_ms(1);
  check(ctx.started == 1 && ctx.arg_seen == (uintptr_t)&ctx,
        "spoofed thread executes its start routine");
  if (query != NULL) {
    ULONG_PTR start_addr = 0;
    ULONG returned = 0;
    LONG st = query(thread, 9 /* ThreadQuerySetWin32StartAddress */,
                    &start_addr, (ULONG)sizeof(start_addr), &returned);
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    int in_ntdll = st == 0 && returned == (ULONG)sizeof(start_addr) &&
                   c2_wa.virtual_query((void *)start_addr, &mbi,
                                       (SIZE_T)sizeof(mbi)) != 0 &&
                   mbi.AllocationBase == (void *)ntdll;
    check(in_ntdll && start_addr != (ULONG_PTR)(uintptr_t)spoof_thread_main,
          "thread start address is inside ntdll");
  }
  ctx.stop = 1;
  check(WaitForSingleObject(thread, 3000) == WAIT_OBJECT_0,
        "spoofed worker thread exits");
  CloseHandle(thread);
}

static void *thread_noop(void *arg) {
  (void)arg;
  return NULL;
}

typedef struct {
  volatile int stop;
} worker_wait_ctx;

static void *thread_wait_stop(void *arg) {
  worker_wait_ctx *ctx = (worker_wait_ctx *)arg;
  while (!ctx->stop)
    c2_platform_sleep_ms(1);
  return NULL;
}

typedef struct {
  unsigned char key;
  volatile unsigned char *probe;
  int seen;
  int changed;
} heap_probe_ctx;

static int xor_block(void *ptr, size_t size, void *ctx) {
  heap_probe_ctx *pc = (heap_probe_ctx *)ctx;
  unsigned char *bytes = (unsigned char *)ptr;
  for (size_t i = 0; i < size; i++)
    bytes[i] ^= pc->key;
  if (size >= 64 && bytes == (unsigned char *)pc->probe) {
    pc->seen++;
    pc->changed = bytes[0] != 0x11 || bytes[63] != 0x11;
  }
  return 0;
}

typedef struct {
  unsigned char key;
  int calls;
  int fail_at;
} partial_heap_ctx;

static int partial_xor_block(void *ptr, size_t size, void *ctx) {
  partial_heap_ctx *pc = (partial_heap_ctx *)ctx;
  pc->calls++;
  if (pc->calls == pc->fail_at)
    return -1;
  unsigned char *bytes = (unsigned char *)ptr;
  for (size_t i = 0; i < size; i++)
    bytes[i] ^= pc->key;
  return 0;
}

static int fail_block(void *ptr, size_t size, void *ctx) {
  (void)ptr;
  (void)size;
  (void)ctx;
  return -1;
}

static void sleepmask_check(void) {
  unsigned char block[64];
  memset(block, 0xA5, sizeof(block));
  unsigned char key = 0x3C;

  unsigned char *probe = (unsigned char *)malloc(64);
  check(probe != NULL, "allocate tracked heap block");
  if (probe != NULL) {
    check(((uintptr_t)probe & (sizeof(void *) - 1u)) == 0,
          "tracked heap block aligned");
    memset(probe, 0x11, 64);
  }
  check(c2_win_heap_encrypt_all(fail_block, NULL) != 0,
        "heap encrypt reports callback failure");
  check(c2_win_heap_decrypt_all(NULL, NULL) != 0,
        "heap decrypt rejects missing callback");
  heap_probe_ctx pc = {.key = key, .probe = probe};
  check(c2_win_heap_encrypt_all(xor_block, &pc) == 0, "encrypt tracked heap");
  check(pc.seen == 1 && pc.changed, "encrypt modifies tracked block");
  pc.seen = 0;
  pc.changed = 0;
  check(c2_win_heap_decrypt_all(xor_block, &pc) == 0,
        "heap decrypt restores tracked heap");
  check(pc.seen == 1 && !pc.changed, "heap decrypt restores tracked block");
  if (probe != NULL) {
    volatile unsigned char *vp = probe;
    int restored = vp[0] == 0x11 && vp[63] == 0x11;
    char *grow = restored ? (char *)realloc(probe, 96) : NULL;
    check(grow != NULL && grow[0] == 0x11, "realloc preserves tracked data");
    if (grow != NULL) {
      volatile unsigned char *vg = (volatile unsigned char *)grow;
      memset(grow + 64, 0x22, 32);
      check(vg[64] == 0x22, "realloc block is writable");
      check(realloc(grow, SIZE_MAX) == NULL,
            "failed realloc keeps tracked block");
      check(vg[0] == 0x11 && vg[64] == 0x22, "failed realloc preserves data");
      char *shrunk = (char *)realloc(grow, 32);
      check(shrunk != NULL && shrunk[0] == 0x11 && shrunk[31] == 0x11,
            "shrinking realloc preserves tracked data");
      if (shrunk != NULL)
        free(shrunk);
    }
  }

  unsigned char *first = (unsigned char *)malloc(32);
  unsigned char *second = (unsigned char *)malloc(48);
  check(first != NULL && second != NULL, "allocate partial heap blocks");
  if (first != NULL && second != NULL) {
    memset(first, 0x33, 32);
    memset(second, 0x44, 48);
    partial_heap_ctx partial = {.key = 0x5A, .fail_at = 2};
    check(c2_win_heap_encrypt_all(partial_xor_block, &partial) != 0,
          "partial heap encrypt reports failure");
    heap_probe_ctx restore = {.key = 0x5A, .probe = NULL};
    check(c2_win_heap_decrypt_all(xor_block, &restore) == 0,
          "partial heap decrypt restores marked blocks");
    check(first[0] == 0x33 && first[31] == 0x33 && second[0] == 0x44 &&
              second[47] == 0x44,
          "partial heap failure leaves no encrypted block");
  }
  free(first);
  free(second);
  volatile size_t overflow_count = (size_t)-1;
  volatile size_t overflow_size = 2;
  check(calloc(overflow_count, overflow_size) == NULL,
        "calloc rejects overflow");
  int untouched = 1;
  for (size_t i = 0; i < sizeof(block); i++)
    if (block[i] != 0xA5)
      untouched = 0;
  check(untouched, "untracked stack data untouched");

  unsigned char *zeroed = (unsigned char *)calloc(1, 64);
  check(zeroed != NULL && zeroed[0] == 0 && zeroed[63] == 0,
        "calloc heap block starts zeroed");
  free(zeroed);

  unsigned char *secret = (unsigned char *)malloc(4096);
  check(secret != NULL, "allocate heap block for free zeroing");
  if (secret != NULL) {
    memset(secret, 0x5A, 4096);
    volatile unsigned char *dangling = secret;
    free(secret);
    /* free() zeroes the user area before returning it to the process heap;
     * RtlFreeHeap may then reuse the first bytes for free-list links, so the
     * tail is what proves the zeroing happened. */
    check(dangling[2048] == 0 && dangling[4095] == 0, "free zeroes heap block");
  }

  check(c2_win_threads_idle() == 1, "no workers before thread start");
  check(c2_platform_thread_start(thread_noop, NULL) == 0,
        "start tracked worker");
  check(c2_win_threads_wait_idle(5000) == 1, "worker reaped");
  check(c2_win_threads_idle() == 1, "worker idle after wait");

  unsigned long long start = GetTickCount64();
  check(c2_win_sleepmask_available() == 1, "windows sleep mask available");
  check(c2_win_sleepmask_sleep(1) == 0, "masked sleep one second");
  unsigned long long elapsed = GetTickCount64() - start;
  check(elapsed >= 900 && elapsed < 10000, "masked sleep duration");
  MEMORY_BASIC_INFORMATION code_mbi;
  memset(&code_mbi, 0, sizeof(code_mbi));
  int code_query =
      c2_wa.virtual_query((void *)(uintptr_t)&sleepmask_check, &code_mbi,
                          (SIZE_T)sizeof(code_mbi)) != 0;
  check(code_query && (code_mbi.Protect &
                       (PAGE_EXECUTE | PAGE_EXECUTE_READ |
                        PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0,
        "image is executable after masked sleep");

  check(c2_stager_mask_available() == 1, "stager mask available");
  worker_wait_ctx worker = {0};
  check(c2_platform_thread_start(thread_wait_stop, &worker) == 0,
        "start active worker before masked sleep");
  check(c2_win_threads_idle() == 0, "active worker reported busy");
  check(c2_win_threads_wait_idle(0) == 0, "zero wait does not report idle");
  check(c2_stager_masked_sleep(1) == -1,
        "stager refuses masked sleep with active worker");
  worker.stop = 1;
  check(c2_win_threads_wait_idle(5000) == 1, "active worker joins after stop");
  check(c2_stager_masked_sleep(1) == 0, "stager masked sleep one second");

  void *big = malloc(128);
  check(big != NULL, "allocate heap before masked sleep");
  if (big != NULL) {
    memset(big, 0x5A, 128);
    int sleep_ok = c2_win_sleepmask_sleep(1) == 0;
    check(sleep_ok, "masked sleep with live heap");
    volatile unsigned char *vb = (volatile unsigned char *)big;
    int survived = sleep_ok && vb[0] == 0x5A && vb[127] == 0x5A;
    check(survived, "heap survives masked sleep");
    if (survived)
      free(big);
  }
}

static int count_entry(void *ctx, const char *name, const c2_fs_stat *st) {
  (void)name;
  (void)st;
  (*(int *)ctx)++;
  return 0;
}

static void guest_report(const char *text) {
  if (text == NULL)
    return;
  HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
  DWORD wrote = 0;
  if (out != NULL && out != INVALID_HANDLE_VALUE)
    (void)c2_wa.write_file(out, text, (DWORD)strlen(text), &wrote, NULL);
}

static void check(int ok, const char *what) {
  g_checks++;
  if (!ok) {
    g_failed++;
    /* The agent's printf formats but does not emit. Report through the
     * resolved kernel32 WriteFile so a guest failure is visible over SSH. */
    char msg[256];
    int n = snprintf(msg, sizeof(msg), "FAIL: %s\n", what);
    if (n > 0)
      guest_report(msg);
  }
}

static unsigned char *slurp(const char *path, size_t *len) {
  FILE *f = fopen(path, "rb");
  if (f == NULL)
    return NULL;
  if (fseek(f, 0, SEEK_END) != 0) {
    fclose(f);
    return NULL;
  }
  long n = ftell(f);
  if (n <= 0 || fseek(f, 0, SEEK_SET) != 0) {
    fclose(f);
    return NULL;
  }
  unsigned char *p = (unsigned char *)malloc((size_t)n);
  if (p == NULL) {
    fclose(f);
    return NULL;
  }
  if (fread(p, 1, (size_t)n, f) != (size_t)n) {
    free(p);
    fclose(f);
    return NULL;
  }
  fclose(f);
  *len = (size_t)n;
  return p;
}

static IMAGE_NT_HEADERS *nt_of(unsigned char *image, size_t len) {
  if (len < sizeof(IMAGE_DOS_HEADER))
    return NULL;
  IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)image;
  if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0)
    return NULL;
  size_t off = (size_t)dos->e_lfanew;
  if (off > len - sizeof(IMAGE_NT_HEADERS))
    return NULL;
  IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(image + off);
  return nt->Signature == IMAGE_NT_SIGNATURE ? nt : NULL;
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IONBF, 0);
  if (c2_win_api_init() != 0)
    return 1;
  if (c2_win_api_ensure(C2_WIN_API_ALL) != 0)
    return 1;
  check(c2_win_syscall_ready() == 1, "indirect syscall table");
  {
    uint32_t ssn = 0;
    void *rip = NULL;
    check(c2_win_syscall_lookup(C2_HASH_NTPROTECTVIRTUALMEMORY, &ssn, &rip) ==
                  0 &&
              ssn != 0 && rip != NULL,
          "indirect timer NtProtectVirtualMemory stub");
    ssn = 0;
    rip = NULL;
    check(c2_win_syscall_lookup(C2_HASH_NTWAITFORSINGLEOBJECT, &ssn, &rip) ==
                  0 &&
              ssn != 0 && rip != NULL,
          "indirect timer NtWaitForSingleObject stub");
    ssn = 0;
    rip = NULL;
    check(c2_win_syscall_lookup(C2_HASH_NTSETEVENT, &ssn, &rip) == 0 &&
              ssn != 0 && rip != NULL,
          "indirect timer NtSetEvent stub");
    check(c2_win_syscall_restore_gadget() != NULL,
          "timer chain pop rsp restore gadget");
  }
  thread_start_spoof_check();
  afd_roundtrip_check();
  afd_timeout_check();
  guest_report(g_failed == 0 ? "AFD_ROUNDTRIP_OK\n" : "AFD_ROUNDTRIP_FAIL\n");
  {
    void *page = c2_win_alloc(NULL, 0x1000, PAGE_READWRITE);
    check(page != NULL, "indirect NtAllocateVirtualMemory");
    if (page != NULL) {
      ((unsigned char *)page)[0] = 0xC3; /* ret */
      DWORD old = 0;
      check(c2_win_protect(page, 0x1000, PAGE_EXECUTE_READ, &old),
            "indirect NtProtectVirtualMemory");
      ((void (*)(void))page)();
      check(c2_win_free(page), "indirect NtFreeVirtualMemory");
    }
  }
  c2_win_sleep_ms(1);
  if (argc != 3) {
    printf("usage: win_bof_e2e loader.dll bof.o\n");
    return 2;
  }

  size_t loader_len = 0, bof_len = 0;
  unsigned char *loader = slurp(argv[1], &loader_len);
  unsigned char *bof = slurp(argv[2], &bof_len);
  /* c2_lib uses the in-memory PE mapper, not LoadLibrary/LdrLoadDll. */
  {
    c2_lib lib = {0};
    check(c2_lib_open(&lib, argv[1]) == 0, "c2_lib map DLL");
    check(c2_lib_sym(&lib, "LoadAndRun") != NULL, "c2_lib resolve export");
    c2_lib_close(&lib);
  }

  check(loader != NULL && loader_len > 1024, "load COFFLoader DLL");
  check(bof != NULL && bof_len > 64, "load COFF object");
  if (loader == NULL || bof == NULL)
    return 1;

  char err[160] = {0};
  c2_module *mod = c2_module_map(loader, loader_len, err, sizeof(err));
  check(mod != NULL, "map COFFLoader DLL");
  if (mod != NULL) {
    uintptr_t mod_bases[4];
    size_t mod_count = 0;
    check(c2_win_module_bases(mod_bases, 4, &mod_count) == 0 && mod_count == 1,
          "mapped module tracked for masking");
    check(c2_win_sleepmask_sleep(1) == 0, "masked sleep with mapped module");
    check(c2_module_sym(mod, "LoadAndRun") != NULL,
          "mapped module survives masked sleep");
    check(c2_module_sym(mod, "no_such_export") == NULL,
          "reject missing export");
    c2_module_hide(mod);
    check(c2_module_sym(mod, "LoadAndRun") == NULL, "hide drops export names");
    c2_module_free(mod);
    check(c2_win_module_bases(mod_bases, 4, &mod_count) == 0 && mod_count == 0,
          "freed module removed from mask tracking");
  }

  /* Parser rejects truncated and corrupted images before any code runs. */
  check(c2_module_map(loader, 128, err, sizeof(err)) == NULL,
        "reject truncated image");
  check(c2_module_map((const uint8_t *)"not a PE image", 14, err,
                      sizeof(err)) == NULL,
        "reject non-PE input");

  unsigned char *copy = (unsigned char *)malloc(loader_len);
  check(copy != NULL, "copy loader for mutation");
  if (copy != NULL) {
    memcpy(copy, loader, loader_len);
    IMAGE_NT_HEADERS *nt = nt_of(copy, loader_len);
    check(nt != NULL, "read NT headers");
    if (nt != NULL) {
      nt->FileHeader.NumberOfSections = 0xffff;
      check(c2_module_map(copy, loader_len, err, sizeof(err)) == NULL,
            "reject oversized section count");

      memcpy(copy, loader, loader_len);
      nt = nt_of(copy, loader_len);
      nt->OptionalHeader.SizeOfImage = 0;
      check(c2_module_map(copy, loader_len, err, sizeof(err)) == NULL,
            "reject zero SizeOfImage");

      memcpy(copy, loader, loader_len);
      nt = nt_of(copy, loader_len);
      nt->FileHeader.Machine = 0;
      check(c2_module_map(copy, loader_len, err, sizeof(err)) == NULL,
            "reject wrong machine");

      memcpy(copy, loader, loader_len);
      nt = nt_of(copy, loader_len);
      nt->OptionalHeader.Magic = 0x10b; /* PE32 on a PE32+ host */
      check(c2_module_map(copy, loader_len, err, sizeof(err)) == NULL,
            "reject wrong optional-header magic");

      memcpy(copy, loader, loader_len);
      ((IMAGE_DOS_HEADER *)copy)->e_magic = 0;
      check(c2_module_map(copy, loader_len, err, sizeof(err)) == NULL,
            "reject bad DOS magic");

      memcpy(copy, loader, loader_len);
      ((IMAGE_DOS_HEADER *)copy)->e_lfanew = 0x7fffffff;
      check(c2_module_map(copy, loader_len, err, sizeof(err)) == NULL,
            "reject out-of-range NT header offset");

      memcpy(copy, loader, loader_len);
      nt = nt_of(copy, loader_len);
      nt->OptionalHeader.SizeOfHeaders = 0xffffffff;
      check(c2_module_map(copy, loader_len, err, sizeof(err)) == NULL,
            "reject oversized headers");

      memcpy(copy, loader, loader_len);
      nt = nt_of(copy, loader_len);
      nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT]
          .VirtualAddress = 0xffffffff;
      check(c2_module_map(copy, loader_len, err, sizeof(err)) == NULL,
            "reject out-of-range import directory");

      memcpy(copy, loader, loader_len);
      nt = nt_of(copy, loader_len);
      nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC]
          .VirtualAddress = 0xffffffff;
      nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size =
          0x1000;
      check(c2_module_map(copy, loader_len, err, sizeof(err)) == NULL,
            "reject out-of-range relocation directory");
    }
    free(copy);
  }

  /* Every truncation before the end of the image must be rejected without a
   * crash. */
  static const size_t truncations[] = {0, 1, 16, 64, 128, 256, 512, 1024};
  for (size_t i = 0; i < sizeof(truncations) / sizeof(truncations[0]); i++) {
    size_t n = truncations[i];
    if (n < loader_len) {
      check(c2_module_map(loader, n, err, sizeof(err)) == NULL,
            "reject truncated image length");
    }
  }

  /* The real runner: LoadAndRun with a real COFF object. */
  char *out = NULL;
  c2_status st =
      c2_bof_run(loader, loader_len, bof, bof_len, "go", NULL, 0, NULL, &out);
  check(st == C2_OK, "run COFF object");
  check(out != NULL && strstr(out, "BOF_RUNTIME_OK") != NULL,
        "capture BOF output");
  if (out != NULL)
    printf("bof output: %s\n", out);
  free(out);

  /* Platform contract: real filesystem, clock and CSPRNG. */
  char temp_dir[MAX_PATH];
  DWORD temp_len = GetTempPathA((DWORD)sizeof(temp_dir), temp_dir);
  if (temp_len == 0 || temp_len >= sizeof(temp_dir)) {
    snprintf(temp_dir, sizeof(temp_dir), "C:/Windows/Temp");
    temp_len = (DWORD)strlen(temp_dir);
  }
  for (size_t i = 0; temp_dir[i] != '\0'; i++) {
    if (temp_dir[i] == '\\')
      temp_dir[i] = '/';
  }
  while (temp_len > 1 && temp_dir[temp_len - 1] == '/') {
    temp_dir[--temp_len] = '\0';
  }
  char base[512], nested[640], probe[640];
  snprintf(base, sizeof(base), "%s/emp-e2e-fs-%lu", temp_dir,
           (unsigned long)GetCurrentProcessId());
  snprintf(nested, sizeof(nested), "%s/a/b", base);
  snprintf(probe, sizeof(probe), "%s/a/b/probe.txt", base);
  check(c2_fs_mkdir_p(base) == C2_OK, "mkdir_p base");
  check(c2_fs_mkdir_parents(probe) == C2_OK, "mkdir_parents");
  c2_fs_stat fs_st;
  check(c2_fs_stat_path(nested, &fs_st) == C2_OK && fs_st.is_dir,
        "stat nested directory");
  FILE *probe_file = fopen(probe, "wb");
  check(probe_file != NULL, "create probe file");
  if (probe_file != NULL) {
    check(fwrite("windows-platform", 1, 16, probe_file) == 16,
          "write probe file");
    fclose(probe_file);
  }
  check(c2_fs_stat_path(probe, &fs_st) == C2_OK && fs_st.size == 16,
        "stat probe file");
  int listed = 0;
  check(c2_fs_list_dir(nested, count_entry, &listed) == C2_OK && listed >= 1,
        "list directory");

  char renamed[640];
  snprintf(renamed, sizeof(renamed), "%s/a/b/probe2.txt", base);
  check(rename(probe, renamed) == 0, "rename probe file");
  check(c2_fs_stat_path(renamed, &fs_st) == C2_OK && fs_st.size == 16,
        "stat renamed file");
  check(remove(renamed) == 0, "delete renamed file");

  volatile int thread_ran = 0;
  HANDLE thread =
      CreateThread(NULL, 0, thread_probe, (LPVOID)&thread_ran, 0, NULL);
  check(thread != NULL, "create thread");
  if (thread != NULL) {
    check(WaitForSingleObject(thread, 2000) == WAIT_OBJECT_0,
          "wait for thread");
    check(thread_ran == 1, "thread ran");
    CloseHandle(thread);
  }
  char cwd[C2_PATH_MAX];
  check(c2_fs_cwd(cwd, sizeof(cwd)) == C2_OK, "read cwd");
  check(c2_fs_chdir(nested) == C2_OK, "chdir nested");
  char nested_cwd[C2_PATH_MAX];
  check(c2_fs_cwd(nested_cwd, sizeof(nested_cwd)) == C2_OK &&
            strstr(nested_cwd, "a") != NULL,
        "read new cwd");
  check(c2_fs_chdir(cwd) == C2_OK, "restore cwd");

  uint8_t rnd_a[16], rnd_b[16];
  check(c2_platform_random(rnd_a, sizeof(rnd_a)) == 0 &&
            c2_platform_random(rnd_b, sizeof(rnd_b)) == 0,
        "platform random");
  check(memcmp(rnd_a, rnd_b, sizeof(rnd_a)) != 0, "random is fresh");
  char user[256];
  check(c2_platform_username(user, sizeof(user)) == 0 && user[0] != '\0',
        "platform username");
  int elevated = c2_platform_is_elevated();
  check(elevated == 0 || elevated == 1, "token elevation");
  char token_err[128];
  check(c2_win_token_context_begin("missing-token", NULL, NULL, token_err,
                                   sizeof(token_err)) != 0 &&
            strstr(token_err, "not found") != NULL,
        "unknown module token rejected");
  check(c2_win_token_context_begin(NULL, NULL, NULL, token_err,
                                   sizeof(token_err)) == 0,
        "empty module token context");
  check(c2_win_token_context_begin(NULL, NULL, "AAAA", token_err,
                                   sizeof(token_err)) != 0 &&
            strstr(token_err, "unavailable") == NULL,
        "module ticket reaches LSA");
  c2_win_token_context_end();
  check(c2_platform_monotonic_ms() != 0, "monotonic clock");

  sleepmask_check();
  guest_report(g_failed == 0 ? "SLEEPMASK_OK\n" : "SLEEPMASK_FAIL\n");

  free(loader);
  free(bof);
  printf("win_bof_e2e: %d checks, %d failed\n", g_checks, g_failed);
  return g_failed == 0 ? 0 : 1;
}

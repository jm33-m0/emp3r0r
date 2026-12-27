/*
 * rvvm.c — portable RV32IMA guest runtime.
 *
 * The payload is a static RV32 musl executable produced by the C2 when a BOF
 * is built with --riscv. The interpreter maps its segments into a private
 * guest arena, builds the initial Linux stack and auxv, starts at musl's
 * _start, and the guest entry shim calls the BOF. Guest ecall instructions
 * enter the platform syscall gate.
 *
 * The interpreter core is the vendored single-header mini-rv32ima
 * (vendor/mini-rv32ima/, MIT). It is used unmodified; this file adapts it to
 * the agent:
 *
 *   - maps the executable into a private RV32 arena,
 *   - overrides the memory bus macros with alignment-safe, bounds-checked
 *     accessors,
 *   - implements the byte-console and exit MMIO registers,
 *   - enforces an instruction budget and reports guest traps,
 *   - hands guest ecalls to the platform gate.
 *
 * The image is untrusted: it is never mapped executable and is only ever read
 * through the guest bus helpers. Guest and host meet at the MMIO hooks and the
 * syscall gate, with explicit bounds checks.
 */

#include "rvvm.h"

#include "rvvm_abi.h"
#include "rvvm_internal.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#define RV_RAM_BASE 0x80000000u
/* 64 MiB of guest address space: the image and brk heap occupy the low part,
 * followed by a large mmap arena, a reserved stack window, and the argument
 * block at the top. Scanners that allocate and release per-entry buffers need
 * room even when the guest allocator is slow to return pages. */
#define RV_RAM_SIZE (64u << 20)

/* Byte console: a store writes one output byte. */
#define RV_UART_MMIO 0x10000000u

/* A store here stops the run and records the guest exit status. */
#define RV_EXIT_MMIO 0x10001000u

/* Instructions per run. A guest that spins is stopped instead of wedging the
 * agent's job thread. Scanning BOFs such as tasklist and find legitimately
 * run for hundreds of millions of guest instructions, so the bound is loose
 * enough to let them finish and only catches runaway guests. */
#ifndef RV_MAX_INSNS
#define RV_MAX_INSNS 0xffffffffu
#endif
#define RV_RAM_END (RV_RAM_BASE + RV_RAM_SIZE)
#define RV_TRAP_PC RV_RAM_END

/* Guest memory layout, ordered like a normal process:
 *   0x80000000  program header scratch
 *   0x80080000  image linked by the C2 (max 4 MiB)
 *   image end   brk heap, page-aligned, up to the mmap arena
 *   0x80700000  mmap arena (51 MiB)
 *   0x83a00000  end of mmap arena
 *   0x83c00000  stack, growing down through a reserved 2 MiB window
 *   0x83e00000  argument block, up to RAM_END
 *
 * The program headers live below the image so the heap can use the whole gap
 * between the image and the mmap arena instead of the few bytes after the
 * scratch copy.
 */
#define RV_EXEC_IMAGE_BASE 0x80080000u
#define RV_EXEC_IMAGE_END 0x80480000u
#define RV_PHDR_BASE RV_RAM_BASE
#define RV_MAP_BASE 0x80700000u
#define RV_MAP_SIZE 0x03300000u /* 51 MiB, ending at 0x83a00000 */
#define RV_EXEC_STACK_TOP 0x83c00000u
#define RV_EXEC_ARGS_BASE 0x83e00000u
#define RV_EXEC_ARGS_TOP (RV_RAM_END - 8u)
#define RV_PAGE_SIZE 4096u

/* Never decode more than this many instructions before checking exit/trap. */
#define RV_CHUNK 4096u

/* Keep the result below the agent's 10 MiB tunnel frame cap so one BOF run
 * fits in one response even when a scanner prints a lot. */
#define RV_OUT_CAP (8u << 20)
#define RV_BOF_ARGS_MAX (RV_EXEC_ARGS_TOP - RV_EXEC_ARGS_BASE)

/* MMIO registers: the guest only needs a byte console and an exit register.
 * Everything is inside MINIRV32_MMIO_RANGE. */

#define RV_ELFCLASS32 1
#define RV_ELFDATA2LSB 1
#define RV_EV_CURRENT 1
#define RV_ET_EXEC 2
#define RV_EM_RISCV 243
#define RV_PT_LOAD 1
#define RV_ELF32_EHDR 52
#define RV_ELF32_PHDR 32
#define RV_ELF32_SHDR 40

static void *rv_host_ctx;
static c2_bof_read_fn rv_host_read;
static c2_bof_write_fn rv_host_write;
static c2_bof_upload_fn rv_host_upload;
static c2_bof_sha256_fn rv_host_sha256;
static c2_bof_relay_fn rv_host_relay;
static c2_bof_list_fn rv_host_list;

struct MiniRV32IMAState;
static void rv_host_postexec(struct MiniRV32IMAState *state, uint32_t *pc,
                             uint32_t ir, uint32_t *trap);

static uint8_t *rv_ram;
static char *rv_out;
static size_t rv_out_len;
static size_t rv_out_cap;
static char rv_err[160];
static int rv_guest_status;
static int rv_stopped;
static int rv_bad_bus;
static uint32_t rv_insn_budget = RV_MAX_INSNS;
static uint32_t rv_heap_cur;
static uint32_t rv_brk_min;

#ifdef RV_TRACE
/* Debug builds (tools/rvvmrun) can trace the syscall gate to a stream chosen
 * at run time; the shipped agent compiles this out. */
static FILE *rv_trace;
static uint64_t rv_trace_insns;
#endif

/* One byte per mmap-arena page: 0 free, 1 mapped. A page bitmap models the
 * guest mmap/munmap arena exactly, including partial unmaps, so a guest
 * allocator that releases sub-ranges cannot leak the whole arena. */
#define RV_MAP_PAGES (RV_MAP_SIZE / RV_PAGE_SIZE)
static uint8_t rv_map_used[RV_MAP_PAGES];

void rvvm_set_err(const char *msg) {
  size_t i = 0;
  if (rv_err[0] != '\0')
    return;
  while (msg[i] != '\0' && i < sizeof(rv_err) - 1) {
    rv_err[i] = msg[i];
    i++;
  }
  rv_err[i] = '\0';
}

/* The output buffer grows like any heap string, so the agent does not carry a
 * megabyte of static storage that only exists while a BOF writes output. */
static int rv_out_reserve(size_t extra) {
  size_t need = rv_out_len + extra + 1u;
  if (need <= rv_out_cap)
    return 0;
  size_t cap = rv_out_cap != 0 ? rv_out_cap : 256u;
  while (cap < need && cap < RV_OUT_CAP)
    cap <<= 1;
  if (cap > RV_OUT_CAP)
    cap = RV_OUT_CAP;
  char *p = (char *)realloc(rv_out, cap);
  if (p == NULL) {
    rvvm_set_err("out of memory");
    rv_stopped = 1;
    return -1;
  }
  rv_out = p;
  rv_out_cap = cap;
  return 0;
}

int rvvm_out_append(const void *data, size_t len) {
  if (len > RV_OUT_CAP - 1u - rv_out_len) {
    rvvm_set_err("output limit reached");
    rv_stopped = 1;
    return -1;
  }
  if (rv_out_reserve(len) != 0)
    return -1;
  if (len > 0)
    rvvm_memcpy(rv_out + rv_out_len, data, len);
  rv_out_len += len;
  rv_out[rv_out_len] = '\0';
  return 0;
}

/* Local byte helpers keep guest memory operations independent of the host's
 * memcpy/memset symbol resolution. */
void rvvm_memzero(void *dst, size_t n) {
  unsigned char *d = (unsigned char *)dst;
  for (size_t i = 0; i < n; i++)
    d[i] = 0;
}

void rvvm_memcpy(void *dst, const void *src, size_t n) {
  unsigned char *d = (unsigned char *)dst;
  const unsigned char *s = (const unsigned char *)src;
  for (size_t i = 0; i < n; i++)
    d[i] = s[i];
}

/* Compare two bounded names (no assumption about NUL terminators). */
static int rv_name_eq(const char *a, size_t alen, const char *b, size_t blen) {
  if (alen != blen)
    return 0;
  for (size_t i = 0; i < alen; i++) {
    if (a[i] != b[i])
      return 0;
  }
  return 1;
}

/* Length of a name within `avail` bytes, stopping at NUL. */
static size_t rv_name_len(const char *s, size_t avail) {
  size_t n = 0;
  while (n < avail && s[n] != '\0')
    n++;
  return n;
}

/* Append `text` to `prefix` and publish it as the run error. */
static void rv_set_err_text(const char *prefix, const char *text, size_t len) {
  char msg[160];
  size_t p = 0;
  while (prefix[p] != '\0' && p < sizeof(msg) - 1) {
    msg[p] = prefix[p];
    p++;
  }
  for (size_t i = 0; i < len && p < sizeof(msg) - 1; i++) {
    if (text[i] == '\0')
      break;
    msg[p++] = text[i];
  }
  msg[p] = '\0';
  rvvm_set_err(msg);
}

static void rv_set_err_hex(const char *prefix, uint32_t value) {
  static const char hex[] = "0123456789abcdef";
  char text[15] = " at 0x";
  for (size_t i = 0; i < 8; i++)
    text[6 + i] = hex[(value >> (28 - 4 * i)) & 0xfu];
  rv_set_err_text(prefix, text, sizeof(text));
}

/* Guest RAM is a host allocation; guest addresses are translated by
 * rvvm_guest_ptr(), so the arena does not have to sit at the guest's own
 * addresses and never needs executable permissions. */
static int rv_ram_map(void) {
  if (rv_ram != NULL)
    return 0;
  rv_ram = rvvm_platform_ram_alloc(RV_RAM_SIZE);
  if (rv_ram == NULL) {
    rvvm_set_err("out of memory");
    return -1;
  }
  return 0;
}

static void rv_ram_unmap(void) {
  if (rv_ram != NULL) {
    rvvm_platform_ram_free(rv_ram, RV_RAM_SIZE);
    rv_ram = NULL;
  }
}

/* ---- guest memory bus ---------------------------------------------------- */
/* mini-rv32ima bounds-checks data accesses before calling these, but the
 * instruction fetch only checks `ofs < RAM_SIZE`, so the helpers check again
 * and latch a fault instead of reading past the arena. Byte-wise access keeps
 * unaligned guest loads legal and avoids host alignment UB. */

static int rv_in_ram(uint32_t off, uint32_t n) {
  return off <= RV_RAM_SIZE && n <= RV_RAM_SIZE - off;
}

static uint8_t rv_rd8(uint32_t off) {
  if (!rv_in_ram(off, 1)) {
    rv_bad_bus = 1;
    return 0;
  }
  return rv_ram[off];
}

static uint16_t rv_rd16(uint32_t off) {
  if (!rv_in_ram(off, 2)) {
    rv_bad_bus = 1;
    return 0;
  }
  return (uint16_t)(rv_ram[off] | ((uint16_t)rv_ram[off + 1] << 8));
}

static uint32_t rv_rd32(uint32_t off) {
  if (!rv_in_ram(off, 4)) {
    rv_bad_bus = 1;
    return 0;
  }
  return (uint32_t)rv_ram[off] | ((uint32_t)rv_ram[off + 1] << 8) |
         ((uint32_t)rv_ram[off + 2] << 16) | ((uint32_t)rv_ram[off + 3] << 24);
}

static void rv_wr8(uint32_t off, uint8_t v) {
  if (!rv_in_ram(off, 1)) {
    rv_bad_bus = 1;
    return;
  }
  rv_ram[off] = v;
}

static void rv_wr16(uint32_t off, uint16_t v) {
  if (!rv_in_ram(off, 2)) {
    rv_bad_bus = 1;
    return;
  }
  rv_ram[off] = (uint8_t)v;
  rv_ram[off + 1] = (uint8_t)(v >> 8);
}

static void rv_wr32(uint32_t off, uint32_t v) {
  if (!rv_in_ram(off, 4)) {
    rv_bad_bus = 1;
    return;
  }
  rv_ram[off] = (uint8_t)v;
  rv_ram[off + 1] = (uint8_t)(v >> 8);
  rv_ram[off + 2] = (uint8_t)(v >> 16);
  rv_ram[off + 3] = (uint8_t)(v >> 24);
}

int64_t rvvm_le64(const uint8_t *p) {
  uint64_t v = 0;
  for (int i = 0; i < 8; i++)
    v |= (uint64_t)p[i] << (8 * i);
  return (int64_t)v;
}

/* A guest timespec (time64 layout) is two little-endian 64-bit words. */
int64_t rvvm_guest_rd64(uint32_t addr) {
  const uint8_t *p = rvvm_guest_ptr(addr, 8);
  if (p == NULL)
    return -1;
  return rvvm_le64(p);
}

void rvvm_guest_wr16(uint32_t addr, uint16_t v) {
  if (addr < RV_RAM_BASE) {
    rv_bad_bus = 1;
    return;
  }
  rv_wr16(addr - RV_RAM_BASE, v);
}

void rvvm_guest_wr32(uint32_t addr, uint32_t v) {
  if (addr < RV_RAM_BASE) {
    rv_bad_bus = 1;
    return;
  }
  rv_wr32(addr - RV_RAM_BASE, v);
}

void rvvm_guest_wr64(uint32_t addr, uint64_t v) {
  rvvm_guest_wr32(addr, (uint32_t)v);
  rvvm_guest_wr32(addr + 4u, (uint32_t)(v >> 32));
}

void rvvm_stop(int status) {
  rv_guest_status = status;
  rv_stopped = 1;
}

uint32_t rvvm_guest_brk(uint32_t want) {
  if (want != 0) {
    /* musl may ask for a page-aligned break below the loaded image; clamp it
     * up instead of rejecting the request, otherwise musl routes every
     * allocation through the mmap arena. */
    if (want < rv_brk_min)
      want = rv_brk_min;
    if (want <= RV_MAP_BASE)
      rv_heap_cur = want;
  }
  return rv_heap_cur;
}

static void rv_mmio_store(uint32_t addr, uint32_t val) {
  if (rv_stopped)
    return;
  switch (addr) {
  case RV_UART_MMIO: {
    uint8_t ch = (uint8_t)val;
    if (rvvm_out_append(&ch, 1) != 0)
      rv_stopped = 1;
    return;
  }
  case RV_EXIT_MMIO:
    rv_guest_status = (int)val;
    rv_stopped = 1;
    return;
  default:
    rvvm_set_err("bad mmio store");
    rv_stopped = 1;
    return;
  }
}

static uint32_t rv_mmio_load(uint32_t addr) {
  (void)addr;
  rvvm_set_err("bad mmio load");
  rv_stopped = 1;
  return 0;
}
/* ---- interpreter core (vendored, unmodified) ----------------------------- */

#define MINI_RV32_RAM_SIZE RV_RAM_SIZE
#define MINIRV32_RAM_IMAGE_OFFSET RV_RAM_BASE
#define MINIRV32WARN(...) ((void)0)
#define MINIRV32_HANDLE_MEM_STORE_CONTROL(a, v)                                \
  rv_mmio_store((uint32_t)(a), (uint32_t)(v))
#define MINIRV32_HANDLE_MEM_LOAD_CONTROL(a, v)                                 \
  ((v) = rv_mmio_load((uint32_t)(a)))
#define MINIRV32_CUSTOM_MEMORY_BUS 1
#define MINIRV32_STORE1(ofs, val) rv_wr8((uint32_t)(ofs), (uint8_t)(val))
#define MINIRV32_STORE2(ofs, val) rv_wr16((uint32_t)(ofs), (uint16_t)(val))
#define MINIRV32_STORE4(ofs, val) rv_wr32((uint32_t)(ofs), (uint32_t)(val))
#define MINIRV32_LOAD1(ofs) rv_rd8((uint32_t)(ofs))
#define MINIRV32_LOAD2(ofs) rv_rd16((uint32_t)(ofs))
#define MINIRV32_LOAD4(ofs) rv_rd32((uint32_t)(ofs))
#define MINIRV32_LOAD1_SIGNED(ofs) ((int8_t)rv_rd8((uint32_t)(ofs)))
#define MINIRV32_LOAD2_SIGNED(ofs) ((int16_t)rv_rd16((uint32_t)(ofs)))
#define MINIRV32_POSTEXEC(pc, ir, trap)                                        \
  rv_host_postexec(state, &(pc), (ir), &(trap))
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#define MINIRV32_IMPLEMENTATION
#include "mini-rv32ima.h"
#pragma GCC diagnostic pop

uint8_t *rvvm_guest_ptr(uint32_t addr, uint32_t len) {
  if (addr < RV_RAM_BASE || !rv_in_ram(addr - RV_RAM_BASE, len))
    return NULL;
  return rv_ram + (addr - RV_RAM_BASE);
}

/* Copy a NUL-terminated guest path into `out`; returns 0 or -1. */
int rvvm_guest_path(uint32_t addr, char *out, size_t cap) {
  if (cap == 0)
    return -1;
  for (size_t i = 0; i < cap; i++) {
    if (addr < RV_RAM_BASE || addr - RV_RAM_BASE >= RV_RAM_SIZE)
      return -1;
    out[i] = (char)rv_ram[addr - RV_RAM_BASE];
    if (out[i] == '\0')
      return 0;
    addr++;
  }
  out[cap - 1] = '\0';
  return -1;
}

/* Reserve `pages` contiguous free pages in the mmap arena and return the first
 * page index, or RV_MAP_PAGES when full. */
static size_t rv_map_find_free(size_t pages) {
  for (size_t i = 0; i + pages <= RV_MAP_PAGES; i++) {
    if (rv_map_used[i])
      continue;
    size_t j = i;
    while (j < i + pages && !rv_map_used[j])
      j++;
    if (j == i + pages)
      return i;
    i = j;
  }
  return RV_MAP_PAGES;
}

uint32_t rvvm_guest_mmap(uint32_t len) {
  if (len == 0 || len > RV_MAP_SIZE)
    return 0;
  if (len > UINT32_MAX - (RV_PAGE_SIZE - 1u))
    return 0;
  size_t pages = ((size_t)len + RV_PAGE_SIZE - 1u) / RV_PAGE_SIZE;
  size_t i = rv_map_find_free(pages);
  if (i == RV_MAP_PAGES)
    return 0;
  for (size_t j = 0; j < pages; j++)
    rv_map_used[i + j] = 1;
  uint32_t addr = RV_MAP_BASE + (uint32_t)i * RV_PAGE_SIZE;
  rvvm_memzero(rv_ram + (addr - RV_RAM_BASE), pages * RV_PAGE_SIZE);
  return addr;
}

uint32_t rvvm_guest_mmap_fd(uint32_t len, int prot, int flags, int host_fd,
                            uint64_t off, int *err_out) {
  if (err_out != NULL)
    *err_out = -RVVM_EINVAL;
  if (len == 0 || len > RV_MAP_SIZE || len > UINT32_MAX - (RV_PAGE_SIZE - 1u))
    return 0;
  size_t pages = ((size_t)len + RV_PAGE_SIZE - 1u) / RV_PAGE_SIZE;
  size_t i = rv_map_find_free(pages);
  if (i == RV_MAP_PAGES) {
    if (err_out != NULL)
      *err_out = -RVVM_ENOMEM;
    return 0;
  }
  uint32_t addr = RV_MAP_BASE + (uint32_t)i * RV_PAGE_SIZE;
  int rc =
      rvvm_platform_ram_map_fd(rv_ram + (addr - RV_RAM_BASE),
                               pages * RV_PAGE_SIZE, prot, flags, host_fd, off);
  if (rc != 0) {
    if (err_out != NULL)
      *err_out = rc;
    return 0;
  }
  for (size_t j = 0; j < pages; j++)
    rv_map_used[i + j] = 2;
  if (err_out != NULL)
    *err_out = 0;
  return addr;
}

void rvvm_guest_munmap(uint32_t addr, uint32_t len) {
  if (len == 0 || addr < RV_MAP_BASE || addr - RV_MAP_BASE >= RV_MAP_SIZE)
    return;
  uint32_t max_bytes = RV_MAP_SIZE - (addr - RV_MAP_BASE);
  if (len > max_bytes)
    len = max_bytes;
  size_t first = (addr - RV_MAP_BASE) / RV_PAGE_SIZE;
  size_t pages = ((size_t)len + RV_PAGE_SIZE - 1u) / RV_PAGE_SIZE;
  if (first + pages > RV_MAP_PAGES)
    pages = RV_MAP_PAGES - first;
  size_t i = 0;
  while (i < pages) {
    if (rv_map_used[first + i] == 2) {
      size_t run = i;
      while (run < pages && rv_map_used[first + run] == 2)
        run++;
      uint32_t raddr = RV_MAP_BASE + (uint32_t)(first + i) * RV_PAGE_SIZE;
      rvvm_platform_ram_reset_range(rv_ram + (raddr - RV_RAM_BASE),
                                    (run - i) * RV_PAGE_SIZE);
      for (size_t k = i; k < run; k++)
        rv_map_used[first + k] = 0;
      i = run;
    } else {
      rv_map_used[first + i] = 0;
      i++;
    }
  }
}

uint32_t rvvm_guest_mremap(uint32_t old_addr, uint32_t old_len,
                           uint32_t new_len, uint32_t flags, int *err_out) {
  if (err_out != NULL)
    *err_out = -RVVM_EINVAL;
  /* MREMAP_FIXED (2) and MREMAP_DONTUNMAP (4) are not supported. */
  if ((flags & ~1u) != 0 || old_len == 0 || new_len == 0 ||
      new_len > RV_MAP_SIZE || (old_addr & (RV_PAGE_SIZE - 1u)) != 0 ||
      old_addr < RV_MAP_BASE || old_addr - RV_MAP_BASE >= RV_MAP_SIZE)
    return 0;
  if (old_len > RV_MAP_SIZE - (old_addr - RV_MAP_BASE) ||
      old_len > UINT32_MAX - (RV_PAGE_SIZE - 1u) ||
      new_len > UINT32_MAX - (RV_PAGE_SIZE - 1u))
    return 0;
  size_t first = (old_addr - RV_MAP_BASE) / RV_PAGE_SIZE;
  size_t old_pages = ((size_t)old_len + RV_PAGE_SIZE - 1u) / RV_PAGE_SIZE;
  size_t new_pages = ((size_t)new_len + RV_PAGE_SIZE - 1u) / RV_PAGE_SIZE;
  if (first + old_pages > RV_MAP_PAGES)
    return 0;
  for (size_t i = 0; i < old_pages; i++) {
    if (rv_map_used[first + i] != 1)
      return 0; /* only anonymous mappings may be remapped */
  }
  if (new_pages <= old_pages) {
    for (size_t i = new_pages; i < old_pages; i++)
      rv_map_used[first + i] = 0;
    if (err_out != NULL)
      *err_out = 0;
    return old_addr;
  }
  /* Try growing in place if the trailing pages are free. */
  if (first + new_pages <= RV_MAP_PAGES) {
    size_t ok = 1;
    for (size_t i = old_pages; i < new_pages; i++) {
      if (rv_map_used[first + i] != 0) {
        ok = 0;
        break;
      }
    }
    if (ok) {
      for (size_t i = old_pages; i < new_pages; i++)
        rv_map_used[first + i] = 1;
      rvvm_memzero(rv_ram + (old_addr - RV_RAM_BASE) + old_pages * RV_PAGE_SIZE,
                   (new_pages - old_pages) * RV_PAGE_SIZE);
      if (err_out != NULL)
        *err_out = 0;
      return old_addr;
    }
  }
  if ((flags & 1u /* MREMAP_MAYMOVE */) == 0) {
    if (err_out != NULL)
      *err_out = -RVVM_ENOMEM;
    return 0;
  }
  uint32_t moved = rvvm_guest_mmap(new_len);
  if (moved == 0) {
    if (err_out != NULL)
      *err_out = -RVVM_ENOMEM;
    return 0;
  }
  rvvm_memcpy(rv_ram + (moved - RV_RAM_BASE), rv_ram + (old_addr - RV_RAM_BASE),
              old_pages * RV_PAGE_SIZE);
  for (size_t i = 0; i < old_pages; i++)
    rv_map_used[first + i] = 0;
  if (err_out != NULL)
    *err_out = 0;
  return moved;
}

/* Host file transfer: every path and buffer crosses the guest boundary here,
 * and each one is bounds-checked against guest RAM before it is touched. */
int64_t rvvm_host_read_into_guest(const char *path, uint32_t out_addr,
                                  uint32_t cap) {
  uint8_t *data = NULL;
  size_t len = 0;
  char err[160] = {0};
  if (rv_host_read == NULL)
    return -RVVM_ENOSYS;
  int rc = rv_host_read(rv_host_ctx, path, &data, &len, err, (int)sizeof(err));
  if (rc != 0) {
    free(data);
    return rc;
  }
  /* A NULL destination is a size query: the guest allocates and asks again. */
  if (out_addr == 0) {
    free(data);
    return (int64_t)len;
  }
  if (len > cap) {
    free(data);
    return -RVVM_ERANGE;
  }
  if (len > 0) {
    void *dst = rvvm_guest_ptr(out_addr, (uint32_t)len);
    if (dst == NULL) {
      free(data);
      return -RVVM_EFAULT;
    }
    rvvm_memcpy(dst, data, len);
  }
  free(data);
  return (int64_t)len;
}

int64_t rvvm_host_write_from_guest(const char *path, uint32_t src_addr,
                                   uint32_t len) {
  const void *src = rvvm_guest_ptr(src_addr, len);
  if (src == NULL && len != 0)
    return -RVVM_EFAULT;
  if (rv_host_write == NULL)
    return -RVVM_ENOSYS;
  char err[160] = {0};
  return rv_host_write(rv_host_ctx, path, src, len, err, (int)sizeof(err));
}

int64_t rvvm_host_upload_from_guest(uint32_t token_addr, uint32_t path_addr,
                                    uint32_t offset) {
  char token[RVVM_PATH_MAX];
  char path[RVVM_PATH_MAX];
  if (rvvm_guest_path(token_addr, token, sizeof(token)) != 0 ||
      rvvm_guest_path(path_addr, path, sizeof(path)) != 0)
    return -RVVM_EINVAL;
  if (rv_host_upload == NULL)
    return -RVVM_ENOSYS;
  char err[160] = {0};
  return rv_host_upload(rv_host_ctx, token, path, (unsigned long)offset, err,
                        (int)sizeof(err));
}

int64_t rvvm_host_sha256_to_guest(uint32_t src_addr, uint32_t len,
                                  uint32_t hex_addr, uint32_t hex_cap) {
  const void *src = rvvm_guest_ptr(src_addr, len);
  if (src == NULL && len != 0)
    return -RVVM_EFAULT;
  void *hex = rvvm_guest_ptr(hex_addr, hex_cap);
  if (hex == NULL || hex_cap < 65)
    return -RVVM_EINVAL;
  if (rv_host_sha256 == NULL)
    return -RVVM_ENOSYS;
  char err[160] = {0};
  return rv_host_sha256(rv_host_ctx, src, len, (char *)hex, hex_cap, err,
                        (int)sizeof(err));
}

/* Hand a connected socket to the agent's relay; the token was copied out of
 * guest RAM by the platform gate before taking ownership of the descriptor. */
int64_t rvvm_host_relay_from_guest(const char *token, int fd,
                                   uint32_t idle_seconds) {
  if (token == NULL)
    return -RVVM_EINVAL;
  if (rv_host_relay == NULL)
    return -RVVM_ENOSYS;
  char err[160] = {0};
  return rv_host_relay(rv_host_ctx, token, fd, (int)idle_seconds, err,
                       (int)sizeof(err));
}

/* A directory entry is encoded as:
 *   u32 name_len; u32 is_dir; u64 size; name bytes
 * The guest asks for the required size first (out_addr == 0) and then fills a
 * caller-owned buffer. */
typedef struct {
  uint8_t *buf;
  size_t len;
  size_t cap;
  int failed;
} rv_list_enc;

static void rv_list_put32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)v;
  p[1] = (uint8_t)(v >> 8);
  p[2] = (uint8_t)(v >> 16);
  p[3] = (uint8_t)(v >> 24);
}

#define RV_LIST_MAX (4u << 20)

static int rv_list_visit(void *vctx, const char *name, uint64_t size,
                         int is_dir) {
  rv_list_enc *enc = (rv_list_enc *)vctx;
  if (enc == NULL || name == NULL) {
    if (enc != NULL)
      enc->failed = 1;
    return 1;
  }
  size_t n = strlen(name);
  if (n > RV_LIST_MAX - 16u) {
    enc->failed = 1;
    return 1;
  }
  size_t need = 16u + n;
  if (enc->len > RV_LIST_MAX - need) {
    enc->failed = 1;
    return 1;
  }
  if (enc->len + need > enc->cap) {
    size_t cap = enc->cap != 0 ? enc->cap : 4096u;
    while (cap < enc->len + need) {
      if (cap > RV_LIST_MAX / 2u) {
        cap = RV_LIST_MAX;
        break;
      }
      cap *= 2;
    }
    uint8_t *p = (uint8_t *)realloc(enc->buf, cap);
    if (p == NULL) {
      enc->failed = 1;
      return 1;
    }
    enc->buf = p;
    enc->cap = cap;
  }
  uint8_t *p = enc->buf + enc->len;
  rv_list_put32(p, (uint32_t)n);
  rv_list_put32(p + 4, is_dir ? 1u : 0u);
  for (size_t i = 0; i < 8; i++)
    p[8 + i] = (uint8_t)(size >> (8 * i));
  if (n > 0)
    rvvm_memcpy(p + 16, name, n);
  enc->len += need;
  return 0;
}

int64_t rvvm_host_list_to_guest(const char *path, uint32_t out_addr,
                                uint32_t cap) {
  if (path == NULL)
    return -RVVM_EINVAL;
  if (rv_host_list == NULL)
    return -RVVM_ENOSYS;
  rv_list_enc enc = {0};
  char err[160] = {0};
  int rc = rv_host_list(rv_host_ctx, path, rv_list_visit, &enc, err,
                        (int)sizeof(err));
  if (rc != 0 || enc.failed) {
    free(enc.buf);
    return enc.failed ? -RVVM_ENOMEM : rc;
  }
  if (out_addr == 0) {
    free(enc.buf);
    return (int64_t)enc.len;
  }
  if (enc.len > cap) {
    free(enc.buf);
    return -RVVM_ERANGE;
  }
  if (enc.len > 0) {
    void *dst = rvvm_guest_ptr(out_addr, (uint32_t)enc.len);
    if (dst == NULL) {
      free(enc.buf);
      return -RVVM_EFAULT;
    }
    rvvm_memcpy(dst, enc.buf, enc.len);
  }
  free(enc.buf);
  return (int64_t)enc.len;
}

#ifdef RV_TRACE
static void rv_trace_ecall(uint32_t nr, const uint32_t *a, int64_t result) {
  const char *name = rvvm_platform_syscall_name(nr);
  if (name != NULL)
    fprintf(rv_trace,
            "[rv] %s a0=0x%08x a1=0x%08x a2=0x%08x a3=0x%08x a4=0x%08x "
            "a5=0x%08x = %lld\n",
            name, a[0], a[1], a[2], a[3], a[4], a[5], (long long)result);
  else
    fprintf(rv_trace,
            "[rv] syscall %u a0=0x%08x a1=0x%08x a2=0x%08x a3=0x%08x "
            "a4=0x%08x a5=0x%08x = %lld\n",
            nr, a[0], a[1], a[2], a[3], a[4], a[5], (long long)result);
}

static void rv_trace_summary(void) {
  if (rv_trace == NULL)
    return;
  fprintf(rv_trace, "[rv] %llu guest instructions, exit status %d\n",
          (unsigned long long)rv_trace_insns, rv_guest_status);
}
#endif

/* Guest ECALL: a7 is the Linux syscall number. */
static void rv_host_postexec(struct MiniRV32IMAState *state, uint32_t *pc,
                             uint32_t ir, uint32_t *trap) {
  (void)ir;
#ifdef RV_TRACE
  rv_trace_insns++;
#endif
  if (rv_stopped)
    return;
  if (*trap != 12)
    return; /* M-mode ECALL is trap 12 here; everything else is a real trap. */
  int64_t result = rvvm_platform_syscall(
      state->regs[17], state->regs[10], state->regs[11], state->regs[12],
      state->regs[13], state->regs[14], state->regs[15]);
#ifdef RV_TRACE
  if (rv_trace != NULL) {
    const uint32_t a[6] = {state->regs[10], state->regs[11], state->regs[12],
                           state->regs[13], state->regs[14], state->regs[15]};
    rv_trace_ecall(state->regs[17], a, result);
  }
#endif
  state->regs[10] = (uint32_t)result;
  state->regs[11] = (uint32_t)(result >> 32);
  *trap = 0;
  *pc += 4;
}
/* ---- ELF helpers --------------------------------------------------------- */

static uint16_t rv_le16(const uint8_t *p) {
  return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

uint32_t rvvm_le32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}

static int rv_range_ok(size_t off, size_t len, size_t total) {
  return off <= total && len <= total - off;
}

static const char *rv_trap_name(uint32_t cause) {
  switch (cause) {
  case 0:
    return "instruction address misaligned";
  case 1:
    return "instruction access fault";
  case 2:
    return "illegal instruction";
  case 3:
    return "breakpoint";
  case 5:
    return "load access fault";
  case 7:
    return "store access fault";
  case 8:
    return "environment call from U-mode";
  case 11:
    return "environment call from M-mode";
  default:
    return "guest trap";
  }
}

static int rv_run_state(struct MiniRV32IMAState *state) {
  uint32_t remaining = rv_insn_budget;
  /* A step returns early when the guest traps (an ecall, for example), but the
   * chunk it was given is charged in full. That over-counts slightly, which
   * keeps the guard conservative, and guarantees a guest that never retires
   * an instruction still cannot loop here forever. */
  while (remaining > 0 && !rv_stopped && rv_err[0] == '\0') {
    uint32_t n = remaining < RV_CHUNK ? remaining : RV_CHUNK;
    (void)MiniRV32IMAStep(state, rv_ram, 0, 0, (int)n);
    remaining -= n;

    if (rv_bad_bus) {
      rvvm_set_err("guest memory access out of range");
      return -1;
    }
    if (state->pc == RV_TRAP_PC) {
      rv_set_err_hex(rv_trap_name(state->mcause), state->mepc);
      return -1;
    }
  }
  if (rv_err[0] != '\0')
    return -1;
  if (remaining == 0 && !rv_stopped) {
    rvvm_set_err("instruction budget exceeded");
    return -1;
  }
  return 0;
}

static void rv_clear_output(void) {
  free(rv_out);
  rv_out = NULL;
  rv_out_len = 0;
  rv_out_cap = 0;
}

static void rv_reset(void) {
  rv_clear_output();
  rv_err[0] = '\0';
  rv_guest_status = 0;
  rv_stopped = 0;
  rv_bad_bus = 0;
  rv_insn_budget = RV_MAX_INSNS;
  rv_brk_min = 0;
  rv_heap_cur = 0;
  rvvm_memzero(rv_map_used, sizeof(rv_map_used));
  rvvm_platform_reset();
#ifdef RV_TRACE
  rv_trace_insns = 0;
#endif
}

/* The guest entry shim reserves a section for the argument handoff. Return
 * its guest address so the interpreter can fill it in; zero means the image
 * carries no shim and runs without arguments. */
static uint32_t rv_exec_hdr(const uint8_t *img, size_t len) {
  static const char hdr_name[] = ".rvhdr";
  if (len < RV_ELF32_EHDR)
    return 0;
  uint32_t shoff = rvvm_le32(img + 32);
  uint16_t shent = rv_le16(img + 46);
  uint16_t shnum = rv_le16(img + 48);
  uint16_t shstrndx = rv_le16(img + 50);
  if (shent < RV_ELF32_SHDR || shnum == 0 || shstrndx >= shnum ||
      !rv_range_ok(shoff, (size_t)shnum * shent, len))
    return 0;
  const uint8_t *strsh = img + shoff + (size_t)shstrndx * shent;
  uint32_t soff = rvvm_le32(strsh + 16);
  uint32_t ssize = rvvm_le32(strsh + 20);
  if (!rv_range_ok(soff, ssize, len))
    return 0;
  for (uint16_t i = 0; i < shnum; i++) {
    const uint8_t *sh = img + shoff + (size_t)i * shent;
    uint32_t name = rvvm_le32(sh);
    uint32_t addr = rvvm_le32(sh + 12);
    uint32_t size = rvvm_le32(sh + 20);
    if (name == 0 || name >= ssize || size < 12)
      continue;
    const char *sname = (const char *)(img + soff + name);
    if (!rv_name_eq(sname, rv_name_len(sname, ssize - name), hdr_name,
                    sizeof(hdr_name) - 1))
      continue;
    return rvvm_guest_ptr(addr, 12) != NULL ? addr : 0;
  }
  return 0;
}

static int rv_elf_exec_ok(const uint8_t *img, size_t len) {
  if (len < RV_ELF32_EHDR) {
    rvvm_set_err("image too small");
    return 0;
  }
  if (img[0] != 0x7f || img[1] != 'E' || img[2] != 'L' || img[3] != 'F') {
    rvvm_set_err("not an ELF image");
    return 0;
  }
  if (img[4] != RV_ELFCLASS32 || img[5] != RV_ELFDATA2LSB ||
      img[6] != RV_EV_CURRENT) {
    rvvm_set_err("not a little-endian ELF32 image");
    return 0;
  }
  if (rv_le16(img + 16) != RV_ET_EXEC) {
    rvvm_set_err("not an executable image");
    return 0;
  }
  if (rv_le16(img + 18) != RV_EM_RISCV) {
    rvvm_set_err("unsupported guest image");
    return 0;
  }
  return 1;
}

static int rv_run_exec(const uint8_t *image, size_t len,
                       const struct rv_bof_args *args) {
  if (!rv_elf_exec_ok(image, len))
    return -1;
  struct MiniRV32IMAState state;
  uint32_t entry = rvvm_le32(image + 24);
  uint32_t phoff = rvvm_le32(image + 28);
  uint16_t phent = rv_le16(image + 42);
  uint16_t phnum = rv_le16(image + 44);
  uint32_t phdr_addr = RV_PHDR_BASE;
  uint32_t arg_addr = 0;
  uint32_t base = RV_EXEC_STACK_TOP;

  if (phent < RV_ELF32_PHDR || phnum == 0) {
    rvvm_set_err("bad program headers");
    return -1;
  }
  if (entry < RV_RAM_BASE || entry >= RV_RAM_END) {
    rvvm_set_err("bad executable entry point");
    return -1;
  }
  size_t phdr_bytes = (size_t)phnum * phent;
  if (!rv_range_ok(phoff, phdr_bytes, len) ||
      phdr_bytes > RV_EXEC_IMAGE_BASE - RV_RAM_BASE) {
    rvvm_set_err("bad program headers");
    return -1;
  }
  rvvm_memcpy(rv_ram + (phdr_addr - RV_RAM_BASE), image + phoff, phdr_bytes);
  uint32_t image_end = 0;

  for (uint16_t i = 0; i < phnum; i++) {
    const uint8_t *ph = image + phoff + (size_t)i * phent;
    if (rvvm_le32(ph) != RV_PT_LOAD)
      continue;
    uint32_t off = rvvm_le32(ph + 4);
    uint32_t vaddr = rvvm_le32(ph + 8);
    uint32_t filesz = rvvm_le32(ph + 16);
    uint32_t memsz = rvvm_le32(ph + 20);
    if (vaddr < RV_RAM_BASE || vaddr >= RV_EXEC_IMAGE_END || filesz > memsz ||
        memsz > RV_EXEC_IMAGE_END - vaddr || !rv_range_ok(off, filesz, len)) {
      rvvm_set_err("bad executable segment");
      return -1;
    }
    uint8_t *dst = rv_ram + (vaddr - RV_RAM_BASE);
    rvvm_memzero(dst, memsz);
    rvvm_memcpy(dst, image + off, filesz);
    if (vaddr + memsz > image_end)
      image_end = vaddr + memsz;
  }
  rv_brk_min = (image_end + RV_PAGE_SIZE - 1u) & ~(RV_PAGE_SIZE - 1u);
  if (rv_brk_min < RV_RAM_BASE)
    rv_brk_min = RV_RAM_BASE;
  if (rv_brk_min > RV_MAP_BASE) {
    rvvm_set_err("image does not fit in guest RAM");
    return -1;
  }
  rv_heap_cur = rv_brk_min;

  if (args != NULL && args->len > 0) {
    if (args->buf == NULL || args->len > RV_BOF_ARGS_MAX) {
      rvvm_set_err("bad argument block");
      return -1;
    }
    uint32_t arg_len = (uint32_t)args->len;
    arg_addr = RV_EXEC_ARGS_TOP - ((arg_len + 15u) & ~15u);
    if (arg_addr < RV_EXEC_ARGS_BASE) {
      rvvm_set_err("bad argument block");
      return -1;
    }
    rvvm_memcpy(rv_ram + (arg_addr - RV_RAM_BASE), args->buf, arg_len);
  }

  uint32_t hdr = rv_exec_hdr(image, len);
  if (hdr != 0) {
    rv_wr32(hdr - RV_RAM_BASE, arg_addr);
    rv_wr32(hdr - RV_RAM_BASE + 4, args != NULL ? (uint32_t)args->len : 0);
  }

  /* Initial stack: argc, argv, envp, auxv. The guest environment is the
   * agent's environment, like a native BOF sees through getEnviron(). */
  const char execfn[] = "/bin/sh";
  const uint8_t *env_block = args != NULL ? args->env : NULL;
  size_t env_block_len = args != NULL ? args->env_len : 0;
  if (env_block_len > 0 && env_block == NULL) {
    rvvm_set_err("bad environment");
    return -1;
  }
  if (env_block_len > RVVM_ENV_MAX) {
    rvvm_set_err("environment too large");
    return -1;
  }
  uint32_t envc = 0;
  if (env_block != NULL) {
    size_t off = 0;
    while (off < env_block_len && envc < RVVM_ENV_MAX_ENTRIES) {
      size_t elen = 0;
      while (off + elen < env_block_len && env_block[off + elen] != '\0')
        elen++;
      if (elen == 0)
        break;
      envc++;
      if (off + elen >= env_block_len)
        break;
      off += elen + 1;
    }
  }
  /* 1 argc + 2 argv + (envc + 1) envp + 13 aux pairs. */
  uint64_t ptr_words = 1u + 2u + (uint64_t)envc + 1u + 26u;
  if (ptr_words > UINT32_MAX / 4u) {
    rvvm_set_err("environment too large");
    return -1;
  }
  uint32_t str = base + (uint32_t)((ptr_words * 4u + 15u) & ~15u);
  if (str < base || str + sizeof(execfn) > RV_EXEC_ARGS_BASE) {
    rvvm_set_err("environment too large");
    return -1;
  }
  uint32_t envp = base + 12u;
  uint32_t p = str;
  rvvm_memcpy(rv_ram + (p - RV_RAM_BASE), execfn, sizeof(execfn));
  p += sizeof(execfn);
  uint32_t written = 0;
  size_t env_off = 0;
  for (; written < envc && env_off < env_block_len; written++) {
    size_t elen = 0;
    while (env_off + elen < env_block_len && env_block[env_off + elen] != '\0')
      elen++;
    if (elen == 0 || elen + 1u > RV_EXEC_ARGS_BASE - p)
      break;
    rvvm_memcpy(rv_ram + (p - RV_RAM_BASE), env_block + env_off, elen);
    rv_wr8((p - RV_RAM_BASE) + (uint32_t)elen, 0);
    rv_wr32(envp - RV_RAM_BASE + written * 4u, p);
    p += (uint32_t)(elen + 1u);
    if (env_off + elen >= env_block_len) {
      written++;
      break;
    }
    env_off += elen + 1u;
  }
  if (p > RV_EXEC_ARGS_BASE - 16u) {
    rvvm_set_err("environment too large");
    return -1;
  }
  uint32_t rnd = p;
  if (rvvm_platform_random(rv_ram + (rnd - RV_RAM_BASE), 16) != 0) {
    rvvm_set_err("random unavailable");
    return -1;
  }
  uint32_t aux = envp + (written + 1u) * 4u;

  rv_wr32(base - RV_RAM_BASE + 0, 1);            /* argc */
  rv_wr32(base - RV_RAM_BASE + 4, str);          /* argv[0] */
  rv_wr32(base - RV_RAM_BASE + 8, 0);            /* argv terminator */
  rv_wr32(envp - RV_RAM_BASE + written * 4u, 0); /* envp terminator */
  if (hdr != 0)
    rv_wr32(hdr - RV_RAM_BASE + 8, envp); /* getEnviron fallback */
#define RV_AUX(k, v)                                                           \
  do {                                                                         \
    rv_wr32(aux - RV_RAM_BASE, (k));                                           \
    rv_wr32(aux - RV_RAM_BASE + 4, (v));                                       \
    aux += 8;                                                                  \
  } while (0)
  RV_AUX(3, phdr_addr);    /* AT_PHDR */
  RV_AUX(4, phent);        /* AT_PHENT */
  RV_AUX(5, phnum);        /* AT_PHNUM */
  RV_AUX(6, RV_PAGE_SIZE); /* AT_PAGESZ */
  RV_AUX(7, 0);            /* AT_BASE */
  RV_AUX(9, entry);        /* AT_ENTRY */
  uint32_t uid = 0, euid = 0, gid = 0, egid = 0;
  rvvm_platform_ids(&uid, &euid, &gid, &egid);
  RV_AUX(11, uid);  /* AT_UID */
  RV_AUX(12, euid); /* AT_EUID */
  RV_AUX(13, gid);  /* AT_GID */
  RV_AUX(14, egid); /* AT_EGID */
  RV_AUX(25, rnd);  /* AT_RANDOM */
  RV_AUX(31, str);  /* AT_EXECFN */
  RV_AUX(0, 0);     /* AT_NULL */
#undef RV_AUX

  rvvm_memzero(&state, sizeof(state));
  state.pc = entry;
  state.regs[2] = base;
  state.regs[10] = 1;
  state.mtvec = RV_TRAP_PC;
  state.extraflags = 3;
  return rv_run_state(&state);
}

char *rvvm_run(const uint8_t *image, size_t len,
               const struct rv_bof_args *args) {
  rv_reset();
  if (rv_ram_map() != 0)
    return NULL;

  if (image == NULL || len == 0) {
    rvvm_set_err("empty image");
    rv_ram_unmap();
    return NULL;
  }
  if (rv_run_exec(image, len, args) != 0) {
#ifdef RV_TRACE
    rv_trace_summary();
#endif
    rvvm_platform_reset();
    rv_clear_output();
    rv_ram_unmap();
    return NULL;
  }
  if (rv_out == NULL) {
    rv_out = (char *)malloc(1);
    if (rv_out == NULL) {
      rvvm_set_err("out of memory");
      rvvm_platform_reset();
      rv_ram_unmap();
      return NULL;
    }
    rv_out[0] = '\0';
    rv_out_cap = 1;
  }
#ifdef RV_TRACE
  rv_trace_summary();
#endif
  rvvm_platform_reset();
  rv_ram_unmap();
  return rv_out;
}

const char *rvvm_last_error(void) {
  return rv_err;
}

int rvvm_exit_code(void) {
  return rv_guest_status;
}

#ifdef RV_TRACE
void rvvm_set_trace(FILE *out) {
  rv_trace = out;
  rv_trace_insns = 0;
}
#endif

void rvvm_set_host_bridge(void *ctx, c2_bof_read_fn read, c2_bof_write_fn write,
                          c2_bof_upload_fn upload, c2_bof_sha256_fn sha256,
                          c2_bof_relay_fn relay, c2_bof_list_fn list) {
  rv_host_ctx = ctx;
  rv_host_read = read;
  rv_host_write = write;
  rv_host_upload = upload;
  rv_host_sha256 = sha256;
  rv_host_relay = relay;
  rv_host_list = list;
}

void rvvm_free(char *out) {
  if (out == NULL || out != rv_out)
    return;
  rv_clear_output();
}

/*
 * sleepmask.c — in-process Linux sleep mask.
 *
 * Unlike the stager mask, this runs inside the agent image. The provider's
 * own code is placed in the page-aligned c2_mask_keep section, which is
 * excluded from the masked ranges and contains no libc calls; mapped ELF
 * images (including anonymous loaders), the process heap and the caller's
 * frames on the live stack are rewritten to RW, XORed, slept and restored.
 * Runtime anonymous mappings (TLS, rseq, shadow stack), shared mappings, and
 * argv/env stay untouched. c2_mask_keep_sleep executes below the caller's
 * stack floor so it never encrypts its own active stack frame.
 */

#define _GNU_SOURCE

#include "platform.h"

#include "platform/linux/sleepmask.h"
#include "platform/linux/syscall.h"
#include "util/maps.h"
#include "util/mask_ranges.h"

#include <errno.h>
#include <fcntl.h>

#ifndef AT_FDCWD
#define AT_FDCWD -100
#endif

#define C2_MASK_KEY_LEN 32u
#define C2_MASK_MAP_TEXT_CAP (512u * 1024u)
#define C2_MASK_MAX_MAPS 2048u
#define C2_MASK_MAX_RANGES 4096u
#define C2_MASK_MAX_PHNUM 1024u
#define C2_MASK_PH_BUF 64u
#define C2_MASK_ELF_HDR_BUF 64u
#define C2_MASK_ET_EXEC 2u
#define C2_MASK_ET_DYN 3u
#define C2_MASK_PT_LOAD 1u

extern char __start_c2_mask_keep[] __attribute__((weak));
extern char __stop_c2_mask_keep[] __attribute__((weak));

struct c2_mask_keep_args {
  struct c2_map *prot_ranges;
  size_t nprot;
  struct c2_map *xor_ranges;
  size_t nxor;
  uint8_t *key;
  unsigned seconds;
};

struct c2_mask_scratch {
  char text[C2_MASK_MAP_TEXT_CAP];
  struct c2_map maps[C2_MASK_MAX_MAPS];
  struct c2_map prot_ranges[C2_MASK_MAX_RANGES];
  struct c2_map xor_ranges[C2_MASK_MAX_RANGES];
  uint8_t selected[C2_MASK_MAX_MAPS];
  uint8_t key[C2_MASK_KEY_LEN];
  struct c2_mask_keep_args args;
};

static uint16_t rd16(const uint8_t *p) {
  return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}

static uint64_t rd64(const uint8_t *p) {
  return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}

static int read_mem(int memfd, uintptr_t addr, void *buf, size_t len) {
  size_t off = 0;
  while (off < len) {
    long n = c2_linux_pread64(memfd, (uint8_t *)buf + off, len - off,
                              (uint64_t)addr + (uint64_t)off);
    if (n == -EINTR)
      continue;
    if (n <= 0)
      return -1;
    off += (size_t)n;
  }
  return 0;
}

/* Read argv/env bounds from /proc/self/stat (fields 48..51) so /proc/<pid>/
 * cmdline and environ stay coherent while the stack is masked. */
static int read_proc_stat_ranges(uintptr_t *arg_start, uintptr_t *arg_end,
                                 uintptr_t *env_start, uintptr_t *env_end) {
  char buf[512];
  long fd =
      c2_linux_openat(AT_FDCWD, "/proc/self/stat", O_RDONLY | O_CLOEXEC, 0);
  if (fd < 0)
    return 0;
  size_t n = 0;
  while (n + 1 < sizeof(buf)) {
    long r = c2_linux_read((int)fd, buf + n, sizeof(buf) - 1 - n);
    if (r == -EINTR)
      continue;
    if (r <= 0)
      break;
    n += (size_t)r;
  }
  (void)c2_linux_close((int)fd);
  if (n == 0)
    return 0;
  size_t end = n;
  while (end > 0 && buf[end - 1] != ')')
    end--;
  if (end == 0)
    return 0;

  uintptr_t v[4] = {0, 0, 0, 0};
  int field = 3;
  const char *p = buf + end;
  const char *limit = buf + n;
  while (field <= 51 && p < limit) {
    while (p < limit && *p == ' ')
      p++;
    if (p >= limit || *p < '0' || *p > '9') {
      while (p < limit && *p != ' ')
        p++;
      field++;
      continue;
    }
    uintptr_t x = 0;
    int overflow = 0;
    while (p < limit && *p >= '0' && *p <= '9') {
      unsigned d = (unsigned)(*p - '0');
      if (x > (UINTPTR_MAX - d) / 10u)
        overflow = 1;
      else
        x = x * 10u + d;
      p++;
    }
    if (!overflow && field >= 48)
      v[field - 48] = x;
    field++;
  }
  if (v[0] == 0 || v[1] <= v[0] || v[2] == 0 || v[3] <= v[2])
    return 0;
  *arg_start = v[0];
  *arg_end = v[1];
  *env_start = v[2];
  *env_end = v[3];
  return 1;
}

/* Parse the ELF header at `base` and mark every private readable mapping
 * overlapping one of its PT_LOAD segments. Header and program headers are read
 * through /proc/self/mem, so a guard page inside a reported VMA cannot fault
 * the provider. */
static void mark_elf_image(struct c2_mask_scratch *sc, int memfd, size_t img,
                           size_t nmaps, uintptr_t pmask) {
  uintptr_t base = sc->maps[img].start;
  uintptr_t map_end = sc->maps[img].end;
  size_t map_len = (size_t)(map_end - base);
  uint8_t eh[C2_MASK_ELF_HDR_BUF];
  if (map_len < sizeof(eh) || read_mem(memfd, base, eh, sizeof(eh)) != 0)
    return;
  if (eh[0] != 0x7f || eh[1] != 'E' || eh[2] != 'L' || eh[3] != 'F')
    return;
  if ((eh[4] != 1 && eh[4] != 2) || eh[5] != 1)
    return;
  int elf64 = eh[4] == 2;
  uint16_t type = rd16(eh + 16);
  if (type != C2_MASK_ET_DYN && type != C2_MASK_ET_EXEC)
    return;
  uint64_t phoff = elf64 ? rd64(eh + 32) : rd32(eh + 28);
  uint16_t phentsize = elf64 ? rd16(eh + 54) : rd16(eh + 42);
  uint16_t phnum = elf64 ? rd16(eh + 56) : rd16(eh + 44);
  size_t min_ph = elf64 ? 56u : 32u;
  if (phentsize < min_ph || phentsize > C2_MASK_PH_BUF || phnum == 0 ||
      phnum > C2_MASK_MAX_PHNUM)
    return;
  uint64_t phbytes = (uint64_t)phnum * phentsize;
  if (phoff > (uint64_t)map_len || phbytes > (uint64_t)map_len - phoff)
    return;
  uintptr_t bias = type == C2_MASK_ET_DYN ? base : 0;
  for (uint16_t i = 0; i < phnum; i++) {
    uint8_t ph[C2_MASK_PH_BUF];
    if (read_mem(memfd, base + (uintptr_t)phoff + (uintptr_t)i * phentsize, ph,
                 phentsize) != 0)
      return;
    if (rd32(ph) != C2_MASK_PT_LOAD)
      continue;
    uint64_t vaddr = elf64 ? rd64(ph + 16) : rd32(ph + 8);
    uint64_t memsz = elf64 ? rd64(ph + 40) : rd32(ph + 20);
    if (memsz == 0 || vaddr > UINTPTR_MAX || memsz > UINTPTR_MAX)
      continue;
    if (bias > UINTPTR_MAX - (uintptr_t)vaddr)
      continue;
    uintptr_t seg_start = bias + (uintptr_t)vaddr;
    if ((uintptr_t)memsz > UINTPTR_MAX - seg_start)
      continue;
    uintptr_t seg_end = seg_start + (uintptr_t)memsz;
    seg_start &= ~pmask;
    if (seg_end > UINTPTR_MAX - pmask)
      continue;
    seg_end = (seg_end + pmask) & ~pmask;
    if (seg_end <= seg_start)
      continue;
    for (size_t j = 0; j < nmaps; j++) {
      if (sc->maps[j].shared || sc->maps[j].special == C2_MAP_SPECIAL_KERNEL)
        continue;
      if (sc->maps[j].end <= seg_start || seg_end <= sc->maps[j].start)
        continue;
      if (sc->maps[j].prot & PROT_READ)
        sc->selected[j] = 1;
    }
  }
}

static ssize_t read_maps_text(char *buf, size_t cap) {
  char path[16];
  if (c2_proc_maps_path(path, sizeof(path)) == 0)
    return -1;
  long fd = c2_linux_openat(AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0);
  if (fd < 0)
    return -1;
  size_t off = 0;
  for (;;) {
    if (off + 1 >= cap) {
      (void)c2_linux_close((int)fd);
      return -1;
    }
    long n = c2_linux_read((int)fd, buf + off, cap - 1 - off);
    if (n == -EINTR)
      continue;
    if (n < 0) {
      (void)c2_linux_close((int)fd);
      return -1;
    }
    if (n == 0)
      break;
    off += (size_t)n;
  }
  (void)c2_linux_close((int)fd);
  buf[off] = '\0';
  return (ssize_t)off;
}

static int append_ranges(uintptr_t start, uintptr_t end, int prot,
                         const uintptr_t ex[][2], size_t nex,
                         struct c2_map *out, size_t cap, size_t *count) {
  if (end <= start)
    return 0;
  /* Compute segments in a small scratch array first so hitting `cap` is
   * detected without silently dropping tail segments. */
  struct c2_map tmp[8];
  size_t added = mask_add_map_ex(start, end, prot, ex, nex, tmp, 8, 0);
  if (added > cap - *count)
    return -1;
  for (size_t i = 0; i < added; i++)
    out[(*count)++] = tmp[i];
  return 0;
}

/* Read AT_PAGESZ (6) from /proc/self/auxv via direct syscalls so the mask
 * aligns to the kernel's true page size (4/16/64 KiB) without pulling in
 * <unistd.h> or libc. Falls back to PAGE_SIZE if auxv is unavailable. */
static size_t read_page_size(void) {
  long fd =
      c2_linux_openat(AT_FDCWD, "/proc/self/auxv", O_RDONLY | O_CLOEXEC, 0);
  if (fd >= 0) {
    uintptr_t pair[2];
    size_t got = 0;
    for (int iter = 0; iter < 512; iter++) {
      long n =
          c2_linux_read((int)fd, (uint8_t *)pair + got, sizeof(pair) - got);
      if (n == -EINTR)
        continue;
      if (n <= 0)
        break;
      got += (size_t)n;
      if (got < sizeof(pair))
        continue;
      got = 0;
      if (pair[0] == 0)
        break;
      if (pair[0] == 6u && pair[1] >= 4096u &&
          (pair[1] & (pair[1] - 1u)) == 0) {
        (void)c2_linux_close((int)fd);
        return (size_t)pair[1];
      }
    }
    (void)c2_linux_close((int)fd);
  }
  return (size_t)PAGE_SIZE;
}

int c2_linux_sleepmask_available(void) {
  uintptr_t s = (uintptr_t)__start_c2_mask_keep;
  uintptr_t e = (uintptr_t)__stop_c2_mask_keep;
  return s != 0 && e > s ? 1 : 0;
}

int c2_linux_sleepmask_sleep(unsigned seconds) {
  if (seconds == 0)
    seconds = 1;
  /* The image and stack are encrypted in place, so no tracked worker may still
   * be executing agent code. Refusing here protects direct callers too. */
  if (c2_platform_threads_idle() != 1)
    return -1;

  size_t page = read_page_size();
  if (page == 0 || (page & (page - 1u)) != 0)
    return -1;
  uintptr_t pmask = (uintptr_t)page - 1u;
  uintptr_t keep_raw_s = (uintptr_t)__start_c2_mask_keep;
  uintptr_t keep_raw_e = (uintptr_t)__stop_c2_mask_keep;
  if (keep_raw_s == 0 || keep_raw_e <= keep_raw_s ||
      keep_raw_e > UINTPTR_MAX - pmask)
    return -1;
  uintptr_t keep_start = keep_raw_s & ~pmask;
  uintptr_t keep_end = (keep_raw_e + pmask) & ~pmask;

  size_t scratch_len = (sizeof(struct c2_mask_scratch) + pmask) & ~pmask;
  long map_rc = c2_linux_mmap(NULL, scratch_len, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (c2_linux_is_err(map_rc))
    return -1;
  struct c2_mask_scratch *sc = (struct c2_mask_scratch *)(uintptr_t)map_rc;
  ssize_t text_len = read_maps_text(sc->text, sizeof(sc->text));
  if (text_len <= 0)
    goto fail;
  size_t nmaps =
      c2_maps_parse(sc->text, (size_t)text_len, sc->maps, C2_MASK_MAX_MAPS);
  if (nmaps == 0 || nmaps == C2_MASK_MAX_MAPS)
    goto fail;

  /* The stack grows downward: c2_mask_keep_sleep()'s own frame and incoming
   * argument sit strictly below &sp_marker, while the caller's frames sit at
   * or above &sp_marker. Masking from sp upward never corrupts the active
   * sleep-mask frame on any architecture or optimization level. */
  volatile uintptr_t sp_marker = 0;
  uintptr_t sp = (uintptr_t)&sp_marker;
  size_t stack_idx = (size_t)-1;
  for (size_t i = 0; i < nmaps; i++) {
    const struct c2_map *m = &sc->maps[i];
    if (!m->shared && m->start <= sp && sp < m->end && (m->prot & PROT_READ) &&
        (m->prot & PROT_WRITE)) {
      stack_idx = i;
      break;
    }
  }

  uintptr_t arg_start = 0, arg_end = 0, env_start = 0, env_end = 0;
  int have_argv_env =
      read_proc_stat_ranges(&arg_start, &arg_end, &env_start, &env_end);

  uintptr_t scratch_start = (uintptr_t)sc;
  uintptr_t scratch_end = scratch_start + scratch_len;
  for (size_t i = 0; i < nmaps; i++) {
    const struct c2_map *m = &sc->maps[i];
    if (m->shared || !(m->prot & PROT_READ) ||
        m->special == C2_MAP_SPECIAL_KERNEL)
      continue;
    if (m->special == C2_MAP_SPECIAL_HEAP ||
        m->special == C2_MAP_SPECIAL_STACK || i == stack_idx)
      sc->selected[i] = 1;
  }

  long memfd =
      c2_linux_openat(AT_FDCWD, "/proc/self/mem", O_RDONLY | O_CLOEXEC, 0);
  for (size_t i = 0; memfd >= 0 && i < nmaps; i++) {
    const struct c2_map *m = &sc->maps[i];
    if (m->shared || !(m->prot & PROT_READ) ||
        m->special == C2_MAP_SPECIAL_KERNEL ||
        m->end - m->start < C2_MASK_ELF_HDR_BUF)
      continue;
    mark_elf_image(sc, (int)memfd, i, nmaps, pmask);
  }
  if (memfd >= 0)
    (void)c2_linux_close((int)memfd);

  uintptr_t base_ex[2][2] = {{keep_start, keep_end},
                             {scratch_start, scratch_end}};
  uintptr_t stack_ex[4][2] = {{keep_start, keep_end},
                              {scratch_start, scratch_end},
                              {arg_start, arg_end},
                              {env_start, env_end}};
  size_t nprot = 0;
  size_t nxor = 0;
  for (size_t i = 0; i < nmaps; i++) {
    if (!sc->selected[i])
      continue;
    const struct c2_map *m = &sc->maps[i];
    if (m->shared || !(m->prot & PROT_READ))
      continue;
    if (m->special == C2_MAP_SPECIAL_STACK && !have_argv_env)
      continue;

    int is_stack = (i == stack_idx || m->special == C2_MAP_SPECIAL_STACK);
    if (m->prot != (PROT_READ | PROT_WRITE)) {
      if (append_ranges(m->start, m->end, m->prot, base_ex, 2, sc->prot_ranges,
                        C2_MASK_MAX_RANGES, &nprot) != 0)
        goto fail;
    }

    uintptr_t xor_start = m->start;
    if (i == stack_idx && sp > xor_start)
      xor_start = sp;
    if (is_stack && have_argv_env) {
      if (append_ranges(xor_start, m->end, m->prot, stack_ex, 4, sc->xor_ranges,
                        C2_MASK_MAX_RANGES, &nxor) != 0)
        goto fail;
    } else {
      if (append_ranges(xor_start, m->end, m->prot, base_ex, 2, sc->xor_ranges,
                        C2_MASK_MAX_RANGES, &nxor) != 0)
        goto fail;
    }
  }
  if (nxor == 0)
    goto fail;

  if (c2_platform_random(sc->key, sizeof(sc->key)) != 0)
    goto fail;

  sc->args.prot_ranges = sc->prot_ranges;
  sc->args.nprot = nprot;
  sc->args.xor_ranges = sc->xor_ranges;
  sc->args.nxor = nxor;
  sc->args.key = sc->key;
  sc->args.seconds = seconds;

  extern int c2_mask_keep_sleep(struct c2_mask_keep_args * args);
  int rc = c2_mask_keep_sleep(&sc->args);
  (void)c2_linux_munmap(sc, scratch_len);
  return rc;
fail:
  (void)c2_linux_munmap(sc, scratch_len);
  return -1;
}

static inline __attribute__((always_inline)) void
c2_mask_flush_icache(uintptr_t start, uintptr_t end) {
#if defined(__aarch64__)
  uint64_t ctr = 0;
  __asm__ __volatile__("mrs %0, ctr_el0" : "=r"(ctr));
  size_t iline = (size_t)4u << (ctr & 0xfu);
  size_t dline = (size_t)4u << ((ctr >> 16) & 0xfu);
  for (uintptr_t p = start & ~(dline - 1u); p < end; p += dline)
    __asm__ __volatile__("dc cvau, %0" : : "r"(p) : "memory");
  __asm__ __volatile__("dsb ish" : : : "memory");
  for (uintptr_t p = start & ~(iline - 1u); p < end; p += iline)
    __asm__ __volatile__("ic ivau, %0" : : "r"(p) : "memory");
  __asm__ __volatile__("dsb ish\n\tisb" : : : "memory");
#elif defined(__arm__)
  (void)C2_LX3(0xf0002, start, end, 0);
#elif defined(__riscv) && (__riscv_xlen == 64)
  (void)C2_LX3(259, start, end, 0); /* __NR_riscv_flush_icache */
  __asm__ __volatile__("fence.i" : : : "memory");
#else
  (void)start;
  (void)end;
#endif
}

/*
 * Everything below runs while the rest of the image and caller stack may be
 * encrypted. It lives in c2_mask_keep, uses only direct syscall wrappers,
 * touches no libc state, and reads its control block from the excluded scratch
 * mapping. Its own frame sits below the masked stack range.
 */
__attribute__((section("c2_mask_keep"), aligned(4096), noinline, used)) int
c2_mask_keep_sleep(struct c2_mask_keep_args *args) {
  struct c2_map *prot_ranges = args->prot_ranges;
  size_t nprot = args->nprot;
  struct c2_map *xor_ranges = args->xor_ranges;
  size_t nxor = args->nxor;
  uint8_t *key = args->key;
  unsigned seconds = args->seconds;

  size_t changed = 0;
  for (; changed < nprot; changed++) {
    if (c2_linux_mprotect(
            (void *)prot_ranges[changed].start,
            (size_t)(prot_ranges[changed].end - prot_ranges[changed].start),
            PROT_READ | PROT_WRITE) != 0)
      break;
  }
  if (changed != nprot) {
    for (size_t i = 0; i < changed; i++)
      (void)c2_linux_mprotect(
          (void *)prot_ranges[i].start,
          (size_t)(prot_ranges[i].end - prot_ranges[i].start),
          prot_ranges[i].prot);
    for (size_t i = 0; i < C2_MASK_KEY_LEN; i++)
      ((volatile uint8_t *)key)[i] = 0;
    return -1;
  }
  for (size_t i = 0; i < nxor; i++) {
    volatile uint8_t *p = (volatile uint8_t *)xor_ranges[i].start;
    size_t len = (size_t)(xor_ranges[i].end - xor_ranges[i].start);
    for (size_t j = 0; j < len; j++)
      p[j] ^= key[j & (C2_MASK_KEY_LEN - 1)];
  }
  struct c2_linux_timespec ts;
  ts.tv_sec = (long)seconds;
  ts.tv_nsec = 0;
  while (c2_linux_nanosleep(&ts, &ts) == -EINTR)
    ;
  for (size_t i = 0; i < nxor; i++) {
    volatile uint8_t *p = (volatile uint8_t *)xor_ranges[i].start;
    size_t len = (size_t)(xor_ranges[i].end - xor_ranges[i].start);
    for (size_t j = 0; j < len; j++)
      p[j] ^= key[j & (C2_MASK_KEY_LEN - 1)];
  }
  for (size_t i = 0; i < C2_MASK_KEY_LEN; i++)
    ((volatile uint8_t *)key)[i] = 0;
  int ok = 1;
  for (size_t i = 0; i < nprot; i++) {
    if (c2_linux_mprotect((void *)prot_ranges[i].start,
                          (size_t)(prot_ranges[i].end - prot_ranges[i].start),
                          prot_ranges[i].prot) != 0)
      ok = 0;
    if (prot_ranges[i].prot & PROT_EXEC)
      c2_mask_flush_icache(prot_ranges[i].start, prot_ranges[i].end);
  }
  return ok ? 0 : -1;
}

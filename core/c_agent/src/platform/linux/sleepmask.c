/*
 * sleepmask.c — in-process Linux sleep mask.
 *
 * Unlike the stager mask, this runs inside the agent image. The provider's
 * own code is placed in the page-aligned c2_mask_keep section, which is
 * excluded from the masked ranges and contains no libc calls; mapped ELF
 * images (including anonymous loaders), the process heap and the live part of
 * the calling stack are rewritten to RW, XORed, slept and restored. Runtime
 * anonymous mappings (TLS, rseq, shadow stack) stay untouched. The caller's
 * own frames above the stack margin are masked too, but no call is made into
 * them until after the restore.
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
#define C2_MASK_STACK_MARGIN 8192u
#define C2_MASK_ET_EXEC 2u
#define C2_MASK_ET_DYN 3u
#define C2_MASK_PT_LOAD 1u

extern char __start_c2_mask_keep[] __attribute__((weak));
extern char __stop_c2_mask_keep[] __attribute__((weak));

struct c2_mask_scratch {
  char text[C2_MASK_MAP_TEXT_CAP];
  struct c2_map maps[C2_MASK_MAX_MAPS];
  struct c2_map ranges[C2_MASK_MAX_RANGES];
  uint8_t selected[C2_MASK_MAX_MAPS];
  uint8_t key[C2_MASK_KEY_LEN];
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
                              (long)(addr + off));
    if (n == -EINTR)
      continue;
    if (n <= 0)
      return -1;
    off += (size_t)n;
  }
  return 0;
}

/* Parse the ELF header at `base` and mark every mapping overlapping one of its
 * PT_LOAD segments. Header and program headers are read through /proc/self/mem,
 * so a guard page inside a reported VMA cannot fault the provider. */
static void mark_elf_image(struct c2_mask_scratch *sc, int memfd, size_t img,
                           size_t nmaps) {
  uintptr_t base = sc->maps[img].start;
  uintptr_t map_end = sc->maps[img].end;
  uint8_t eh[C2_MASK_ELF_HDR_BUF];
  if (map_end - base < sizeof(eh) || read_mem(memfd, base, eh, sizeof(eh)) != 0)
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
  if (phoff > (1u << 20) || phbytes > (64u * 1024u))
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
    if (memsz == 0)
      continue;
    uintptr_t seg_start = (uintptr_t)(bias + vaddr);
    uintptr_t seg_end = seg_start + (uintptr_t)memsz;
    if (seg_end <= seg_start)
      continue;
    for (size_t j = 0; j < nmaps; j++) {
      if (sc->maps[j].end <= seg_start || seg_end <= sc->maps[j].start)
        continue;
      if (sc->maps[j].prot & PROT_READ)
        sc->selected[j] = 1;
    }
  }
}

static ssize_t read_maps_text(char *buf, size_t cap) {
  long fd =
      c2_linux_openat(AT_FDCWD, "/proc/self/maps", O_RDONLY | O_CLOEXEC, 0);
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

int c2_linux_sleepmask_available(void) {
  return __start_c2_mask_keep != NULL && __stop_c2_mask_keep != NULL &&
                 __stop_c2_mask_keep > __start_c2_mask_keep
             ? 1
             : 0;
}

int c2_linux_sleepmask_sleep(unsigned seconds) {
  if (seconds == 0)
    seconds = 1;
  long page = PAGE_SIZE;
  if (page <= 0)
    return -1;
  uintptr_t pmask = (uintptr_t)page - 1;
  uintptr_t keep_raw_s = (uintptr_t)__start_c2_mask_keep;
  uintptr_t keep_raw_e = (uintptr_t)__stop_c2_mask_keep;
  if (keep_raw_s == 0 || keep_raw_e <= keep_raw_s)
    return -1;
  uintptr_t keep_start = keep_raw_s & ~pmask;
  uintptr_t keep_end = (keep_raw_e + pmask) & ~pmask;

  size_t scratch_len = PAGE_ALIGN_UP(sizeof(struct c2_mask_scratch));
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

  volatile uintptr_t sp_marker = 0;
  uintptr_t sp = (uintptr_t)&sp_marker;
  size_t stack_idx = (size_t)-1;
  uintptr_t stack_live = 0;
  for (size_t i = 0; i < nmaps; i++) {
    const struct c2_map *m = &sc->maps[i];
    if (m->start <= sp && sp < m->end && (m->prot & PROT_READ) &&
        (m->prot & PROT_WRITE)) {
      stack_idx = i;
      uintptr_t live = sp > m->start + C2_MASK_STACK_MARGIN
                           ? sp - C2_MASK_STACK_MARGIN
                           : m->start;
      live &= ~pmask;
      if (live < m->start)
        live = m->start;
      stack_live = live;
      break;
    }
  }

  uintptr_t scratch_start = (uintptr_t)sc;
  uintptr_t scratch_end = scratch_start + scratch_len;
  for (size_t i = 0; i < nmaps; i++) {
    const struct c2_map *m = &sc->maps[i];
    if (!(m->prot & PROT_READ) || m->special == C2_MAP_SPECIAL_KERNEL)
      continue;
    if (m->special == C2_MAP_SPECIAL_HEAP ||
        m->special == C2_MAP_SPECIAL_STACK || i == stack_idx)
      sc->selected[i] = 1;
  }

  long memfd =
      c2_linux_openat(AT_FDCWD, "/proc/self/mem", O_RDONLY | O_CLOEXEC, 0);
  for (size_t i = 0; memfd >= 0 && i < nmaps; i++) {
    const struct c2_map *m = &sc->maps[i];
    if (!(m->prot & PROT_READ) || m->special == C2_MAP_SPECIAL_KERNEL ||
        m->end - m->start < C2_MASK_ELF_HDR_BUF)
      continue;
    mark_elf_image(sc, (int)memfd, i, nmaps);
  }
  if (memfd >= 0)
    (void)c2_linux_close((int)memfd);

  uintptr_t ex[2][2] = {{keep_start, keep_end}, {scratch_start, scratch_end}};
  size_t nranges = 0;
  for (size_t i = 0; i < nmaps && nranges < C2_MASK_MAX_RANGES; i++) {
    if (!sc->selected[i])
      continue;
    const struct c2_map *m = &sc->maps[i];
    uintptr_t start = m->start;
    uintptr_t end = m->end;
    if (i == stack_idx) {
      if (stack_live > start)
        start = stack_live;
    }
    if (end <= start)
      continue;
    size_t before = nranges;
    nranges = mask_add_map_ex(start, end, m->prot, ex, 2, sc->ranges,
                              C2_MASK_MAX_RANGES, nranges);
    if (nranges == C2_MASK_MAX_RANGES && before < nranges)
      goto fail;
  }
  if (nranges == 0)
    goto fail;

  if (c2_platform_random(sc->key, sizeof(sc->key)) != 0)
    goto fail;

  extern int c2_mask_keep_sleep(struct c2_map * ranges, size_t nranges,
                                uint8_t *key, unsigned seconds);
  int rc = c2_mask_keep_sleep(sc->ranges, nranges, sc->key, seconds);
  (void)c2_linux_munmap(sc, scratch_len);
  return rc;
fail:
  (void)c2_linux_munmap(sc, scratch_len);
  return -1;
}

/*
 * Everything below runs while the rest of the image may be encrypted. It lives
 * in c2_mask_keep, uses only direct syscall wrappers and touches no libc state.
 * The caller's frames, including the arguments, sit above the stack margin and
 * are masked; this function only uses its own frame below the margin.
 */
__attribute__((section("c2_mask_keep"), aligned(4096), noinline, used)) int
c2_mask_keep_sleep(struct c2_map *ranges, size_t nranges, uint8_t *key,
                   unsigned seconds) {
  size_t changed = 0;
  for (; changed < nranges; changed++) {
    if (c2_linux_mprotect((void *)ranges[changed].start,
                          (size_t)(ranges[changed].end - ranges[changed].start),
                          PROT_READ | PROT_WRITE) != 0)
      break;
  }
  if (changed != nranges) {
    for (size_t i = 0; i < changed; i++)
      (void)c2_linux_mprotect((void *)ranges[i].start,
                              (size_t)(ranges[i].end - ranges[i].start),
                              ranges[i].prot);
    for (size_t i = 0; i < C2_MASK_KEY_LEN; i++)
      ((volatile uint8_t *)key)[i] = 0;
    return -1;
  }
  for (size_t i = 0; i < nranges; i++) {
    volatile uint8_t *p = (volatile uint8_t *)ranges[i].start;
    size_t len = (size_t)(ranges[i].end - ranges[i].start);
    for (size_t j = 0; j < len; j++)
      p[j] ^= key[j & (C2_MASK_KEY_LEN - 1)];
  }
  struct c2_linux_timespec ts;
  ts.tv_sec = (long)seconds;
  ts.tv_nsec = 0;
  while (c2_linux_nanosleep(&ts, &ts) == -EINTR)
    ;
  for (size_t i = 0; i < nranges; i++) {
    volatile uint8_t *p = (volatile uint8_t *)ranges[i].start;
    size_t len = (size_t)(ranges[i].end - ranges[i].start);
    for (size_t j = 0; j < len; j++)
      p[j] ^= key[j & (C2_MASK_KEY_LEN - 1)];
  }
  for (size_t i = 0; i < C2_MASK_KEY_LEN; i++)
    ((volatile uint8_t *)key)[i] = 0;
  int ok = 1;
  for (size_t i = 0; i < nranges; i++) {
    if (c2_linux_mprotect((void *)ranges[i].start,
                          (size_t)(ranges[i].end - ranges[i].start),
                          ranges[i].prot) != 0)
      ok = 0;
  }
  return ok ? 0 : -1;
}

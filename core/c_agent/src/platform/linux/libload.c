/*
 * libload.c — runtime shared libraries through the in-memory ELF mapper.
 *
 * A library file is read into memory and mapped by elfload, the C counterpart
 * of memmod. dlopen/dlsym are not used for dependencies.
 */

#define _GNU_SOURCE

#include "platform.h"

#include "platform/linux/dynload.h"

#include "platform/linux/elfload.h"

#include "obf.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef C2_AGENT_TRACE
#define LIB_TRACE(...)                                                         \
  do {                                                                         \
    fprintf(stderr, __VA_ARGS__);                                              \
    fflush(stderr);                                                            \
  } while (0)
#else
#define LIB_TRACE(...)                                                         \
  do {                                                                         \
  } while (0)
#endif

/* ------------------------------------------------------------------------- */
/* Dynamic libraries                                                         */
/* ------------------------------------------------------------------------- */

/* Read a shared object into memory. No standard loader is involved: the image
 * is mapped and relocated by elfload_map, the C counterpart of memmod. */
static int lib_read_image(const char *path, uint8_t **out, size_t *out_len) {
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0)
    return -1;
  struct stat st;
  if (fstat(fd, &st) != 0 || st.st_size <= 0 ||
      (uint64_t)st.st_size > (64u * 1024u * 1024u)) {
    close(fd);
    return -1;
  }
  size_t len = (size_t)st.st_size;
  uint8_t *buf = (uint8_t *)malloc(len);
  if (buf == NULL) {
    close(fd);
    return -1;
  }
  size_t off = 0;
  while (off < len) {
    ssize_t n = read(fd, buf + off, len - off);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0) {
      free(buf);
      close(fd);
      return -1;
    }
    off += (size_t)n;
  }
  close(fd);
  *out = buf;
  *out_len = len;
  return 0;
}

static int lib_find_path(const char *name, char *out, size_t cap) {
  if (name == NULL || name[0] == '\0' || out == NULL)
    return -1;
  if (strchr(name, '/') != NULL) {
    if (snprintf(out, cap, "%s", name) < (int)cap && access(out, R_OK) == 0)
      return 0;
    return -1;
  }
  static const char *roots[] = {"/lib", "/usr/lib", "/lib64", "/usr/lib64",
                                "/usr/local/lib"};
  static const char *archdirs[] = {
#if defined(__x86_64__)
      "x86_64-linux-gnu",
#elif defined(__aarch64__)
      "aarch64-linux-gnu",
#elif defined(__i386__)
      "i386-linux-gnu",
#elif defined(__arm__)
      "arm-linux-gnueabihf",
#elif defined(__riscv)
      "riscv64-linux-gnu",
#endif
      NULL};
  for (size_t i = 0; i < sizeof(roots) / sizeof(roots[0]); i++) {
    for (size_t j = 0; archdirs[j] != NULL; j++) {
      if (snprintf(out, cap, "%s/%s/%s", roots[i], archdirs[j], name) >=
          (int)cap)
        continue;
      if (access(out, R_OK) == 0)
        return 0;
    }
    if (snprintf(out, cap, "%s/%s", roots[i], name) >= (int)cap)
      continue;
    if (access(out, R_OK) == 0)
      return 0;
  }
  return -1;
}

typedef struct {
  c2_lib *deps;
  size_t count;
  size_t cap;
} lib_deps;

/* Grow the dependency list to hold one more entry. Libraries such as libcurl
 * carry more DT_NEEDED entries than a fixed array can hold. */
static c2_lib *lib_deps_push(lib_deps *deps) {
  if (deps->count == deps->cap) {
    size_t cap = deps->cap == 0 ? 8 : deps->cap * 2;
    c2_lib *grown = (c2_lib *)realloc(deps->deps, cap * sizeof(*grown));
    if (grown == NULL)
      return NULL;
    deps->deps = grown;
    deps->cap = cap;
  }
  c2_lib *dep = &deps->deps[deps->count];
  memset(dep, 0, sizeof(*dep));
  return dep;
}

static uint16_t rd16(const uint8_t *p) {
  return (uint16_t)(p[0] | (p[1] << 8));
}
static uint32_t rd32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}
static uint64_t rd64(const uint8_t *p) {
  return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}

static int needed_path(const uint8_t *image, size_t len, uint64_t vaddr,
                       size_t *out) {
  if (len < 64 || rd32(image) != 0x464c457f)
    return -1;
  uint64_t phoff = rd64(image + 32);
  uint16_t phentsize = rd16(image + 54);
  uint16_t phnum = rd16(image + 56);
  if (phentsize != 56 || phoff > len ||
      (uint64_t)phnum * phentsize > len - phoff)
    return -1;
  for (uint16_t i = 0; i < phnum; i++) {
    const uint8_t *ph = image + phoff + (size_t)i * phentsize;
    if (rd32(ph) != 1) /* PT_LOAD */
      continue;
    uint64_t off = rd64(ph + 8);
    uint64_t va = rd64(ph + 16);
    uint64_t filesz = rd64(ph + 32);
    if (vaddr >= va && vaddr < va + filesz) {
      uint64_t file_off = off + (vaddr - va);
      if (file_off >= len)
        return -1;
      *out = (size_t)file_off;
      return 0;
    }
  }
  return -1;
}

static int load_needed(c2_lib *lib, const uint8_t *image, size_t len) {
  lib_deps *deps = (lib_deps *)calloc(1, sizeof(*deps));
  if (deps == NULL)
    return -1;
  lib->state = deps;
  if (len < 64 || rd32(image) != 0x464c457f)
    return 0;
  uint64_t phoff = rd64(image + 32);
  uint16_t phentsize = rd16(image + 54);
  uint16_t phnum = rd16(image + 56);
  if (phentsize != 56 || phoff > len ||
      (uint64_t)phnum * phentsize > len - phoff)
    return 0;
  uint64_t dyn_off = 0, dyn_sz = 0, strtab = 0, strsz = 0;
  for (uint16_t i = 0; i < phnum; i++) {
    const uint8_t *ph = image + phoff + (size_t)i * phentsize;
    if (rd32(ph) == 2) { /* PT_DYNAMIC */
      dyn_off = rd64(ph + 8);
      dyn_sz = rd64(ph + 32);
    }
  }
  if (dyn_off == 0 || dyn_off > len || dyn_sz > len - dyn_off)
    return 0;
  for (uint64_t off = 0; off + 16 <= dyn_sz; off += 16) {
    const uint8_t *d = image + dyn_off + off;
    uint64_t tag = rd64(d), val = rd64(d + 8);
    if (tag == 5)
      strtab = val;
    else if (tag == 10)
      strsz = val;
  }
  if (strtab == 0 || strsz == 0)
    return 0;
  size_t strfile = 0;
  if (needed_path(image, len, strtab, &strfile) != 0 || strsz > len - strfile)
    return 0;
  /* libc/libm/libpthread/libdl/ld-linux prefixes, XORed with C2_OBF_KEY. */
  static const uint8_t skip_enc[] = {
      0x36, 0x33, 0x38, 0x39, 0x74, 0x29, 0x35, 0x5a, 0x36, 0x33, 0x38, 0x37,
      0x74, 0x29, 0x35, 0x5a, 0x36, 0x33, 0x38, 0x2a, 0x2e, 0x32, 0x28, 0x3f,
      0x3b, 0x3e, 0x5a, 0x36, 0x33, 0x38, 0x3e, 0x36, 0x74, 0x29, 0x35, 0x5a,
      0x36, 0x3e, 0x77, 0x36, 0x33, 0x34, 0x2f, 0x22, 0x5a,
  };
  char skip_buf[64];
  const char *skip[5];
  size_t skip_count =
      c2_obf_list(skip_enc, sizeof(skip_enc), skip_buf, sizeof(skip_buf), skip,
                  sizeof(skip) / sizeof(skip[0]));
  for (uint64_t off = 0; off + 16 <= dyn_sz; off += 16) {
    const uint8_t *d = image + dyn_off + off;
    if (rd64(d) != 1) /* DT_NEEDED */
      continue;
    uint64_t name_off = rd64(d + 8);
    if (name_off >= strsz || name_off >= len - strfile)
      return -1;
    const char *name = (const char *)image + strfile + name_off;
    size_t max = (size_t)(len - strfile - name_off);
    if (memchr(name, 0, max) == NULL)
      return -1;
    int skip_dep = 0;
    for (size_t i = 0; i < skip_count; i++) {
      if (strncmp(name, skip[i], strlen(skip[i])) == 0) {
        skip_dep = 1;
        break;
      }
    }
    if (skip_dep)
      continue;
    c2_lib *dep = lib_deps_push(deps);
    if (dep == NULL)
      continue;
    if (c2_lib_open(dep, name) != 0) {
      LIB_TRACE("[libload] dep %s failed\n", name);
      continue;
    }
    deps->count++;
  }
  return 0;
}
int c2_lib_open(c2_lib *lib, const char *name) {
  if (lib == NULL || name == NULL || name[0] == '\0')
    return -1;
  char path[1024];
  if (lib_find_path(name, path, sizeof(path)) != 0) {
    LIB_TRACE("[libload] %s: not found\n", name);
    return -1;
  }
  uint8_t *image = NULL;
  size_t image_len = 0;
  if (lib_read_image(path, &image, &image_len) != 0) {
    LIB_TRACE("[libload] %s: unreadable\n", path);
    return -1;
  }
  if (load_needed(lib, image, image_len) != 0) {
    free(image);
    return -1;
  }
  char err[160];
  elfload_module *mod = elfload_map(image, image_len, err, sizeof(err));
  free(image);
  if (mod == NULL) {
    LIB_TRACE("[libload] %s: %s\n", path, err);
    c2_lib_close(lib);
    return -1;
  }
  lib->handle = mod;
  LIB_TRACE("[libload] %s ok\n", path);
  return 0;
}

/* Process-wide context for the host-loader fallback; the agent is
 * single-threaded for transport work. */
static dynload g_host_loader;

int c2_lib_open_host(c2_lib *lib, const char *name) {
  if (lib == NULL || name == NULL || name[0] == '\0')
    return -1;
  void *handle = dynload_open(&g_host_loader, name, RTLD_LAZY | RTLD_LOCAL);
  if (handle == NULL)
    return -1;
  lib->handle = handle;
  lib->host_loaded = 1;
  return 0;
}

void *c2_lib_sym(const c2_lib *lib, const char *name) {
  if (lib == NULL || lib->handle == NULL || name == NULL)
    return NULL;
  if (lib->host_loaded)
    return dynload_sym(&g_host_loader, lib->handle, name);
  return elfload_sym((const elfload_module *)lib->handle, name);
}

void c2_lib_close(c2_lib *lib) {
  if (lib == NULL)
    return;
  if (lib->host_loaded) {
    if (lib->handle != NULL)
      (void)dynload_close(&g_host_loader, lib->handle);
    lib->handle = NULL;
    lib->host_loaded = 0;
    return;
  }
  if (lib->handle != NULL)
    elfload_free((elfload_module *)lib->handle);
  lib_deps *deps = (lib_deps *)lib->state;
  if (deps != NULL) {
    for (size_t i = 0; i < deps->count; i++)
      c2_lib_close(&deps->deps[i]);
    free(deps->deps);
    free(deps);
  }
  lib->handle = NULL;
  lib->state = NULL;
}

/*
 * image.c — Linux in-memory module backend.
 *
 * The format-specific work is elfload.c; this file is the thin c2_module
 * wrapper that lets protocol code map a shared object, resolve an export and
 * release it without knowing it is an ELF image.
 */

#include "platform.h"

#include "platform/linux/elfload.h"

struct c2_module {
  elfload_module *elf;
};

c2_module *c2_module_map(const uint8_t *image, size_t len, char *err,
                         size_t err_cap) {
  if (image == NULL || len == 0)
    return NULL;
  elfload_module *elf = elfload_map(image, len, err, err_cap);
  if (elf == NULL)
    return NULL;
  c2_module *m = (c2_module *)calloc(1, sizeof(*m));
  if (m == NULL) {
    elfload_free(elf);
    c2_err_set(err, (int)err_cap, "out of memory");
    return NULL;
  }
  m->elf = elf;
  return m;
}

void *c2_module_sym(const c2_module *m, const char *name) {
  if (m == NULL || name == NULL)
    return NULL;
  return elfload_sym(m->elf, name);
}

void c2_module_hide(c2_module *m) {
  if (m == NULL)
    return;
  elfload_hide(m->elf);
}

void c2_module_free(c2_module *m) {
  if (m == NULL)
    return;
  elfload_free(m->elf);
  free(m);
}

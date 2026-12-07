/*
 * pe_export.c — bounds-checked PE export resolution.
 *
 * Every RVA, count and string offset comes from an untrusted image. All
 * accesses are checked against both SizeOfImage and the mapped region size
 * before they happen.
 */

#include "pe_export.h"

#include <string.h>

#define PE_DOS_SIGNATURE 0x5a4d
#define PE_NT_SIGNATURE 0x00004550
#define PE_OPTIONAL_MAGIC_32 0x10b
#define PE_OPTIONAL_MAGIC_64 0x20b
#define PE_EXPORT_SIZE 40

static uint16_t rd16(const uint8_t *p) {
  return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}

static int array_ok(uint32_t rva, uint32_t count, size_t element,
                    size_t image_size) {
  if (rva > image_size)
    return 0;
  return count <= (image_size - rva) / element;
}

uint32_t c2_pe_hash_ascii_n(const char *name, size_t len) {
  uint32_t h = 1572;
  if (name == NULL)
    return 0;
  for (size_t i = 0; i < len && name[i] != '\0'; i++) {
    unsigned char c = (unsigned char)name[i];
    if (c >= 'A' && c <= 'Z')
      c = (unsigned char)(c + 32);
    h = ((h << 5) + h) + c;
  }
  return h;
}

uint32_t c2_pe_hash_ascii(const char *name) {
  if (name == NULL)
    return 0;
  size_t n = 0;
  while (name[n] != '\0')
    n++;
  return c2_pe_hash_ascii_n(name, n);
}

static int nt_header(const uint8_t *base, size_t size, size_t *nt_off,
                     size_t *image_size) {
  if (base == NULL || size < 0x40 || rd16(base) != PE_DOS_SIGNATURE)
    return 0;
  uint32_t lfanew = rd32(base + 0x3c);
  if (lfanew > size || size - lfanew < 24)
    return 0;
  size_t nt = lfanew;
  if (rd32(base + nt) != PE_NT_SIGNATURE)
    return 0;
  size_t opt = nt + 24;
  if (opt > size || size - opt < 64)
    return 0;
  uint16_t magic = rd16(base + opt);
  size_t dir_off;
  if (magic == PE_OPTIONAL_MAGIC_64)
    dir_off = 112;
  else if (magic == PE_OPTIONAL_MAGIC_32)
    dir_off = 96;
  else
    return 0;
  if (dir_off > size - opt || size - opt - dir_off < 8)
    return 0;
  uint32_t image = rd32(base + opt + 56);
  if (image == 0 || image > size)
    return 0;
  *nt_off = nt;
  *image_size = image;
  return 1;
}

size_t c2_pe_image_size(const void *base) {
  if (base == NULL)
    return 0;
  const uint8_t *p = (const uint8_t *)base;
  uint32_t lfanew = rd32(p + 0x3c);
  /* Only the fields needed to locate SizeOfImage are read. The caller owns a
   * valid mapped image header; explicit-size parsing lives in
   * c2_pe_export_lookup. */
  const uint8_t *nt = p + lfanew;
  uint16_t magic = rd16(nt + 24);
  if (magic != PE_OPTIONAL_MAGIC_64 && magic != PE_OPTIONAL_MAGIC_32)
    return 0;
  return (size_t)rd32(nt + 24 + 56);
}

void *c2_pe_export_lookup(const uint8_t *base, size_t size, uint32_t hash,
                          unsigned ordinal, c2_pe_forward_fn forward,
                          void *ctx) {
  size_t nt, image_size;
  if (!nt_header(base, size, &nt, &image_size))
    return NULL;
  size_t opt = nt + 24;
  uint16_t magic = rd16(base + opt);
  size_t dir_off = magic == PE_OPTIONAL_MAGIC_64 ? 112 : 96;
  uint32_t dir_rva = rd32(base + opt + dir_off);
  uint32_t dir_size = rd32(base + opt + dir_off + 4);
  if (dir_rva == 0 || dir_size < PE_EXPORT_SIZE || dir_rva >= image_size ||
      dir_size > image_size - dir_rva)
    return NULL;
  if (dir_rva > size || size - dir_rva < PE_EXPORT_SIZE)
    return NULL;

  const uint8_t *exp = base + dir_rva;
  uint32_t base_ordinal = rd32(exp + 16);
  uint32_t functions_count = rd32(exp + 20);
  uint32_t names_count = rd32(exp + 24);
  uint32_t functions_rva = rd32(exp + 28);
  uint32_t names_rva = rd32(exp + 32);
  uint32_t ords_rva = rd32(exp + 36);
  if (functions_count == 0 ||
      !array_ok(functions_rva, functions_count, 4, image_size) ||
      (names_count != 0 && (!array_ok(names_rva, names_count, 4, image_size) ||
                            !array_ok(ords_rva, names_count, 2, image_size))))
    return NULL;

  uint32_t index = 0;
  if (hash != 0) {
    if (names_count == 0)
      return NULL;
    for (uint32_t i = 0; i < names_count; i++) {
      uint32_t name_rva = rd32(base + names_rva + (size_t)i * 4);
      if (name_rva >= image_size || name_rva >= size)
        return NULL;
      size_t left = size - name_rva;
      size_t n = 0;
      while (n < left && base[name_rva + n] != '\0')
        n++;
      if (n == left)
        return NULL;
      if (c2_pe_hash_ascii_n((const char *)base + name_rva, n) == hash) {
        index = rd16(base + ords_rva + (size_t)i * 2);
        break;
      }
      if (i + 1 == names_count)
        return NULL;
    }
  } else {
    if (ordinal < base_ordinal || ordinal - base_ordinal >= functions_count)
      return NULL;
    index = ordinal - base_ordinal;
  }
  if (index >= functions_count)
    return NULL;

  uint32_t rva = rd32(base + functions_rva + (size_t)index * 4);
  if (rva == 0 || rva >= image_size)
    return NULL;
  if (rva >= dir_rva && rva < dir_rva + dir_size) {
    if (forward == NULL || rva >= size)
      return NULL;
    size_t limit = dir_rva + dir_size - rva;
    if (limit > size - rva)
      limit = size - rva;
    const uint8_t *text = base + rva;
    const uint8_t *dot = memchr(text, '.', limit);
    if (dot == NULL)
      return NULL;
    size_t module_len = (size_t)(dot - text);
    /* An embedded NUL would make the module name shorter than the bytes before
     * the dot, so a hostile string could forward to "" or a truncated name. */
    if (module_len == 0 || module_len >= 128 ||
        memchr(text, '\0', module_len) != NULL)
      return NULL;
    char module[128];
    memcpy(module, text, module_len);
    module[module_len] = '\0';

    const uint8_t *symbol = dot + 1;
    size_t symbol_left = limit - (size_t)(symbol - text);
    size_t symbol_len = 0;
    while (symbol_len < symbol_left && symbol[symbol_len] != '\0' &&
           symbol_len + 1 < 128)
      symbol_len++;
    if (symbol_len == 0 || symbol_len == symbol_left ||
        symbol[symbol_len] != '\0')
      return NULL;
    char name[128];
    memcpy(name, symbol, symbol_len);
    name[symbol_len] = '\0';
    if (name[0] == '#') {
      unsigned value = 0;
      const char *digits = name + 1;
      if (*digits == '\0')
        return NULL;
      for (const char *p = digits; *p != '\0'; p++) {
        if (*p < '0' || *p > '9')
          return NULL;
        unsigned d = (unsigned)(*p - '0');
        if (value > (UINT32_MAX - d) / 10)
          return NULL;
        value = value * 10 + d;
      }
      return forward(ctx, module, NULL, value);
    }
    return forward(ctx, module, name, 0);
  }
  return (void *)(base + rva);
}
